#include "helper.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>

#include "init_agent_protocol.hpp"

// Linked into the resident init agent; keep IPC syscall-only. Hooks also run
// in init's forked children before exec: avoid allocation, locks and filesystem
// writes here, and bound all waits if the monitor disappears.
namespace {
char socket_path[sizeof(sockaddr_un::sun_path)] = {};

int event_socket() {
    if (!socket_path[0]) return -1;
    int fd = static_cast<int>(
        syscall(SYS_socket, AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (fd < 0) return -1;
    sockaddr_un local{.sun_family = AF_UNIX};
    // The kernel assigns an abstract reply address, avoiding a filesystem
    // bind/unlink operation in the forked child.
    if (syscall(SYS_bind, fd, &local, sizeof(sa_family_t)) != 0) {
        syscall(SYS_close, fd);
        return -1;
    }
    return fd;
}

bool send_frame(int fd, const void *data, size_t size, bool retry = false) {
    sockaddr_un remote{.sun_family = AF_UNIX};
    memcpy(remote.sun_path, socket_path, sizeof(remote.sun_path));
    const socklen_t len = static_cast<socklen_t>(
        sizeof(sa_family_t) + strnlen(remote.sun_path, sizeof(remote.sun_path)) + 1);
    for (int attempt = 0;; ++attempt) {
        if (syscall(SYS_sendto, fd, data, size, MSG_DONTWAIT, &remote, len) ==
            static_cast<long>(size))
            return true;
        // Missing/dead monitors and permission failures never delay init.
        if (!retry || attempt == 3 || (errno != EAGAIN && errno != ENOBUFS && errno != EINTR))
            return false;
        timespec backoff{.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000L};
        (void) syscall(SYS_nanosleep, &backoff, nullptr);
    }
}

bool receive_control(int fd, uint8_t &control, int milliseconds) {
    timespec now{};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return false;
    const int64_t deadline =
        int64_t(now.tv_sec) * 1000000000 + now.tv_nsec + int64_t(milliseconds) * 1000000;
    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return false;
        const int64_t left = deadline - (int64_t(now.tv_sec) * 1000000000 + now.tv_nsec);
        if (left <= 0) return false;
        timespec timeout{.tv_sec = static_cast<time_t>(left / 1000000000),
                         .tv_nsec = static_cast<long>(left % 1000000000)};
        pollfd pfd{.fd = fd, .events = POLLIN};
        const long ready = syscall(SYS_ppoll, &pfd, 1, &timeout, nullptr, 0);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(pfd.revents & POLLIN)) return false;
        if (syscall(SYS_recvfrom, fd, &control, sizeof(control), MSG_DONTWAIT, nullptr, nullptr) ==
            1)
            return true;
        if (errno != EINTR && errno != EAGAIN) return false;
    }
}

}  // namespace

extern "C" int neo_init_helper_configure(const char *workdir) {
    if (!workdir) return 0;
    const size_t len = strnlen(workdir, sizeof(socket_path));
    if (len >= sizeof(socket_path) - sizeof(init_agent::kSocketName)) return 0;
    memset(socket_path, 0, sizeof(socket_path));
    memcpy(socket_path, workdir, len);
    memcpy(socket_path + len, init_agent::kSocketName, sizeof(init_agent::kSocketName));
    return 1;
}

extern "C" void neo_init_helper_before_exec(const char *file) {
    const int fd = event_socket();
    if (fd < 0) return;
    const int32_t pid = static_cast<int32_t>(syscall(SYS_getpid));
    init_agent::Event event{.magic = init_agent::kMagic,
                            .version = init_agent::kVersion,
                            .kind = init_agent::BeforeExec,
                            .pid = pid};
    if (file) {
        const size_t len = strnlen(file, sizeof(event.path) - 1);
        memcpy(event.path, file, len);
    }
    uint8_t control = init_agent::Proceed;
    if (send_frame(fd, &event, sizeof(event), true)) (void) receive_control(fd, control, 1000);
    syscall(SYS_close, fd);
}

extern "C" void neo_init_helper_child_reaped(pid_t child, int status) {
    const int fd = event_socket();
    if (fd < 0) return;
    init_agent::Event event{.magic = init_agent::kMagic,
                            .version = init_agent::kVersion,
                            .kind = init_agent::ChildReaped,
                            .pid = static_cast<int32_t>(child),
                            .status = status};
    (void) send_frame(fd, &event, sizeof(event));
    // A wait4 observer must not delay the parent on monitor failure.
    syscall(SYS_close, fd);
}
