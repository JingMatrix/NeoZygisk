#include <fcntl.h>
#include <libgen.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <csignal>
#include <cstring>
#include <sstream>

#include "daemon.hpp"
#include "files.hpp"
#include "init_agent_protocol.hpp"
#include "logging.hpp"
#include "main.hpp"
#include "monitor.hpp"
#include "process.hpp"
#include "utils.hpp"

// --- AppMonitor Method Implementations ---

AppMonitor::AppMonitor()
    : event_loop_(),
      socket_handler_(*this),
      ptrace_handler_(*this),
      init_event_handler_(*this),
      init_event_sweep_handler_(*this),
#if defined(__LP64__)
      zygote_(*this, true),
#else
      zygote_(*this, false),
#endif
      tracing_state_(TRACING) {
}

AppMonitor::~AppMonitor() {
    // Closing a receiver cannot release monitor ownership during fallback.
    init_event_handler_.Close();
}

AppMonitor::MonitorLock::~MonitorLock() {
    if (fd >= 0) close(fd);
}

bool AppMonitor::prepare_environment() { return acquire_lock() && load_status_metadata(); }

bool AppMonitor::acquire_lock() {
    const std::string path = zygiskd::GetTmpPath() + init_agent::kSocketName + ".lock";
    ownership_.fd = open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (ownership_.fd < 0 || flock(ownership_.fd, LOCK_EX | LOCK_NB) == -1) {
        PLOGE("acquire monitor ownership");
        return false;
    }
    return true;
}

bool AppMonitor::publish_ready() {
    // A handler with no usable fd would leave the monitor blind: `ctl` would appear to
    // succeed while nothing ever heard it. Publish the socket only after the selected
    // backend is ready, while holding the monitor ownership lock.
    if (!socket_handler_.Init() || !event_loop_.RegisterHandler(socket_handler_, EPOLLIN | EPOLLET))
        return false;
    update_status();
    return true;
}

bool AppMonitor::enter_ptrace_fallback(std::string reason, bool attempted_agent) {
    if (init_event_handler_.GetFd() >= 0) event_loop_.UnregisterHandler(init_event_handler_);
    init_event_handler_.Close();
    if (has_library_mapped(1, "libinit_agent.so")) {
        LOGE("cannot fall back to ptrace while an init agent remains mapped");
        return false;
    }
    // Only one process may trace init. Even with the ownership lock held, an old
    // tracer may still be attached, so the fallback must not proceed if seizing fails.
    if (get_tracer_pid(1) > 0 || ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
        LOGE("cannot enter init ptrace backend after: %s", reason.c_str());
        return false;
    }
    init_backend_ = InitBackend::Ptrace;
    ptrace_fallback_ = attempted_agent;
    if (attempted_agent)
        LOGW("init agent fallback to ptrace: %s", reason.c_str());
    else
        LOGI("using init ptrace backend: %s", reason.c_str());
    return publish_ready();
}

void AppMonitor::run() {
    if (!event_loop_.Init()) return;
    if (!ptrace_handler_.Init()) {
        LOGE("failed to initialise the child-process signal handler, exiting...");
        return;
    }
    if (!event_loop_.RegisterHandler(ptrace_handler_, EPOLLIN | EPOLLET)) return;
    if (!init_event_sweep_handler_.Init() ||
        !event_loop_.RegisterHandler(init_event_sweep_handler_, EPOLLIN | EPOLLET))
        return;
    const std::string agent =
        zygiskd::GetTmpPath() + (sizeof(void *) == 8 ? "/lib64/" : "/lib/") + "libinit_agent.so";
    if (access(agent.c_str(), R_OK) != 0) {
        if (enter_ptrace_fallback("agent library unavailable", false)) event_loop_.Loop();
        return;
    }
    if (!init_event_handler_.Init() ||
        !event_loop_.RegisterHandler(init_event_handler_, EPOLLIN | EPOLLET)) {
        if (enter_ptrace_fallback("init event receiver unavailable", true)) event_loop_.Loop();
        return;
    }
    // Bootstrap init once. The injector detaches before returning; subsequent
    // discovery comes from the resident payload's lifecycle events.
    const std::string tracer =
        get_module_dir() + (sizeof(void *) == 8 ? "/bin/zygisk-ptrace64" : "/bin/zygisk-ptrace32");
    init_injector_ = fork();
    if (init_injector_ == 0) {
        execl(tracer.c_str(), tracer.c_str(), "trace", "1", "--init-agent", nullptr);
        PLOGE("execute init lifecycle injector %s", tracer.c_str());
        _exit(127);
    }
    if (init_injector_ < 0) {
        PLOGE("fork init lifecycle injector");
        if (enter_ptrace_fallback("fork init injector failed", true)) event_loop_.Loop();
        return;
    }
    event_loop_.Loop();
}

void AppMonitor::finish_bootstrap(int status) {
    init_injector_ = -1;
    if (WIFEXITED(status) && WEXITSTATUS(status) == TRACE_ROLLBACK_FAILED) {
        LOGE("init hook rollback could not be verified; refusing ptrace fallback");
        event_loop_.Stop();
        return;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != TRACE_HOOKED) {
        if (!enter_ptrace_fallback("bootstrap " + parse_status(status), true)) event_loop_.Stop();
        return;
    }
    if (get_tracer_pid(1) > 0) {
        LOGE("bootstrap exited but PID 1 is still traced; refusing readiness");
        event_loop_.Stop();
        return;
    }
    init_backend_ = InitBackend::Agent;
    if (!publish_ready()) {
        event_loop_.Stop();
        return;
    }
    LOGI("init agent installed and PID 1 detached");
    schedule_recovery();
}

void AppMonitor::schedule_recovery() {
    if (init_backend_ == InitBackend::Agent && tracing_state_ == TRACING && recovery_.schedule())
        LOGI("watching for a missed zygote in a bounded recovery window");
}

void AppMonitor::sweep_recovery() {
    if (init_backend_ != InitBackend::Agent || tracing_state_ != TRACING) {
        recovery_.cancel();
        return;
    }
    recovery_.tick(zygote_);
}

void AppMonitor::request_start() {
    if (tracing_state_ == STOPPING)
        tracing_state_ = TRACING;
    else if (tracing_state_ == STOPPED) {
        if (init_backend_ == InitBackend::Ptrace &&
            ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
            PLOGE("seize init");
            return;
        }
        LOGI("start processing init lifecycle events");
        tracing_state_ = TRACING;
    }
    update_status();
}

void AppMonitor::request_stop(std::string reason) {
    recovery_.cancel();
    if (tracing_state_ == TRACING) {
        LOGI("stop tracing requested");
        tracing_state_ = STOPPING;
        monitor_stop_reason_ = std::move(reason);
        if (init_backend_ == InitBackend::Ptrace)
            ptrace(PTRACE_INTERRUPT, 1, 0, 0);
        else
            tracing_state_ = STOPPED;
        update_status();
    }
}

void AppMonitor::request_exit() {
    recovery_.cancel();
    LOGI("prepare for exit ...");
    tracing_state_ = EXITING;
    monitor_stop_reason_ = "user requested";
    update_status();
    event_loop_.Stop();
}

RearmResult AppMonitor::request_rearm(bool ignore_disable) {
    LOGI("rearm requested");
    // A rearm asks for injection, so lift a stop the monitor put itself into after a
    // crash loop or a daemon that died with the previous root session.
    if (tracing_state_ != TRACING) request_start();
    const auto result = zygote_.rearm(ignore_disable);
    if (result == RearmResult::Failed) request_stop("rearm failed");
    return result;
}

void AppMonitor::drain_init_events() {
    if (init_event_handler_.GetFd() >= 0) init_event_handler_.HandleEvent(event_loop_, EPOLLIN);
}

// Both SIGCHLD dispatch and rearm use the same ownership map and completion
// dispatcher. Only the first successful wait consumes an injector's result.
void AppMonitor::reap_finished_injectors() { ptrace_handler_.ReapFinishedInjectors(); }

bool AppMonitor::load_status_metadata() {
    prop_path_ = zygiskd::GetTmpPath() + "/module.prop";
    close(open(prop_path_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644));
    // From the module directory, never the working directory: the late-load entry point is
    // a root shell, whose working directory is wherever the user happened to be.
    const auto module_prop = get_module_dir() + "/module.prop";
    auto orig_prop = xopen_file(module_prop.c_str(), "r");
    if (orig_prop == nullptr) {
        PLOGE("open %s", module_prop.c_str());
        return false;
    }
    // Two things worth showing: the metadata, as one block whatever order the file lists
    // it in, and the description, which closes the readout.
    file_readline(false, orig_prop.get(), [&](std::string_view line) -> bool {
        // A release feed URL is of no use in a status readout.
        if (line.starts_with("updateJson=")) return true;
        if (line.starts_with("description=")) {
            description_ += line.substr(sizeof("description"));
        } else {
            metadata_section_ += "\t";
            metadata_section_ += line;
        }
        return true;
    });
    update_status();
    return true;
}

void AppMonitor::write_abi_status_section(std::string &status_text, std::string &daemon_detail,
                                          const Status &daemon_status) {
    auto abi_name = zygote_.abi_name_;
    if (!daemon_status.supported) return;

    // "monitor: ", "zygote64:" and "daemon64:" are all nine columns wide, so a single
    // following tab lands every state in the same column.
    status_text += "\n\tzygote";
    status_text += abi_name;
    status_text += ":";
    if (tracing_state_ != TRACING) {
        status_text += "\t❓ unknown";
    } else {
        switch (daemon_status.zygote) {
        case ZygoteState::Injecting:
            status_text += "\t⏳ injecting";
            break;
        case ZygoteState::Injected:
            status_text += "\t😋 injected";
            break;
        case ZygoteState::NeedsRestart:
            // Our library may still be mapped without confirmed hooks, and a second
            // injection cannot reach a process that already carries it.
            status_text += "\t⚠️ needs restart";
            break;
        default:
            status_text += "\t❌ not injected";
            break;
        }
    }

    status_text += "\n\tdaemon";
    status_text += abi_name;
    status_text += ":";
    if (daemon_status.daemon_running) {
        status_text += "\t😋 running";
        // What the daemon reports about itself -- the root implementation and the
        // modules it loaded -- is a block of its own, not a continuation of this line.
        daemon_detail = daemon_status.daemon_info;
    } else {
        status_text += "\t❌ crashed";
        if (!daemon_status.daemon_error_info.empty()) {
            status_text += " (";
            status_text += daemon_status.daemon_error_info;
            status_text += ")";
        }
    }
}

void AppMonitor::update_status() {
    auto prop_file = xopen_file(prop_path_.c_str(), "w");
    if (!prop_file) {
        PLOGE("open module.prop");
        return;
    }

    // The live state of the monitor and of each ABI, as one aligned block.
    std::string status_text = "\tmonitor: \t";
    switch (tracing_state_) {
    case TRACING:
        switch (init_backend_) {
        case InitBackend::Bootstrapping:
            status_text += "⏳ installing init agent";
            break;
        case InitBackend::Agent:
            status_text += "😋 init agent";
            break;
        case InitBackend::Ptrace:
            status_text += ptrace_fallback_ ? "😋 tracing (fallback)" : "😋 tracing";
            break;
        }
        break;
    case STOPPING:
    case STOPPED:
        status_text += "❌ stopped";
        break;
    case EXITING:
        status_text += "❌ exited";
        break;
    }
    if (tracing_state_ != TRACING && !monitor_stop_reason_.empty()) {
        status_text += " (";
        status_text += monitor_stop_reason_;
        status_text += ")";
    }

    std::string daemon_detail;
    write_abi_status_section(status_text, daemon_detail, zygote_.get_status());

    // Blocks separated by one blank line, so the layout follows what the information is
    // rather than module.prop's key order. An absent block drops out entirely.
    std::stringstream ss;
    for (const auto &block : {metadata_section_, status_text, daemon_detail, description_}) {
        auto trimmed = std::string_view(block);
        while (!trimmed.empty() && trimmed.back() == '\n') trimmed.remove_suffix(1);
        if (trimmed.empty()) continue;
        if (ss.tellp() > 0) ss << "\n\n";
        ss << trimmed;
    }
    ss << "\n";
    const std::string final_output = ss.str();
    fwrite(final_output.c_str(), 1, final_output.length(), prop_file.get());
}

// --- SocketHandler Method Implementations ---

int AppMonitor::SocketHandler::GetFd() { return sock_fd_; }

AppMonitor::SocketHandler::~SocketHandler() {
    if (sock_fd_ >= 0) close(sock_fd_);
}

void AppMonitor::SocketHandler::answer(const sockaddr_un &peer, socklen_t peerlen,
                                       RearmResult result) {
    // An unbound sender has no address to answer at, which is the normal case: only a
    // caller that bound a name wants a reply.
    if (peerlen <= static_cast<socklen_t>(sizeof(sa_family_t))) return;
    const auto byte = static_cast<uint8_t>(result);
    if (sendto(sock_fd_, &byte, sizeof(byte), 0, reinterpret_cast<const sockaddr *>(&peer),
               peerlen) == -1)
        PLOGE("answer the rearm with %s", name_of(result));
}

bool AppMonitor::SocketHandler::Init() {
    sock_fd_ = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sock_fd_ == -1) {
        PLOGE("socket create");
        return false;
    }
    sockaddr_un addr{.sun_family = AF_UNIX, .sun_path = {0}};
    sprintf(addr.sun_path, "%s/%s", zygiskd::GetTmpPath().c_str(), AppMonitor::SOCKET_NAME);
    const socklen_t socklen = sizeof(sa_family_t) + strlen(addr.sun_path);
    // A filesystem socket outlives whoever bound it, and the work directory outlives a
    // root session, so this name can still be held by a monitor that is gone. A live owner
    // is kept out by the ownership lock, so a stale name here is ours to claim.
    if (unlink(addr.sun_path) == -1 && errno != ENOENT)
        PLOGE("unlink stale control socket %s", addr.sun_path);
    if (bind(sock_fd_, reinterpret_cast<sockaddr *>(&addr), socklen) == -1) {
        PLOGE("bind socket");
        return false;
    }
    return true;
}

void AppMonitor::SocketHandler::HandleEvent(EventLoop &, uint32_t) {
    for (;;) {
        buf_.resize(sizeof(CtlMessage));
        auto &header = *reinterpret_cast<CtlMessage *>(buf_.data());
        ssize_t nread = recv(sock_fd_, &header, sizeof(CtlMessage), MSG_PEEK | MSG_TRUNC);
        if (nread == -1) {
            if (errno == EAGAIN) break;
            PLOGE("SocketHandler: recv(peek)");
            continue;
        }
        // Only these carry a payload; every other command is the bare enum value.
        ssize_t real_size;
        if (header.cmd == REARM || header.cmd == ZYGOTE_INJECTED || header.cmd == DAEMON_SET_INFO ||
            header.cmd == DAEMON_SET_ERROR_INFO) {
            if (static_cast<size_t>(nread) < sizeof(CtlMessage)) {
                LOGE("SocketHandler: incomplete header for command %s (%d), size %zd",
                     name_of(header.cmd), header.cmd, nread);
                recv(sock_fd_, buf_.data(), buf_.size(), 0);
                continue;
            }
            real_size = sizeof(CtlMessage) + header.length;
        } else {
            if (static_cast<size_t>(nread) != sizeof(Command)) {
                LOGE("SocketHandler: invalid size for command %s (%d), size %zd",
                     name_of(header.cmd), header.cmd, nread);
                recv(sock_fd_, buf_.data(), buf_.size(), 0);
                continue;
            }
            real_size = sizeof(Command);
        }
        buf_.resize(real_size);
        auto &message = *reinterpret_cast<CtlMessage *>(buf_.data());
        // Read the sender's address along with the message: a `ctl rearm` waits for the
        // verdict, and only an address can carry it back.
        sockaddr_un peer{};
        socklen_t peerlen = sizeof(peer);
        nread = recvfrom(sock_fd_, buf_.data(), real_size, 0, reinterpret_cast<sockaddr *>(&peer),
                         &peerlen);
        if (nread == -1) {
            PLOGE("recv(read)");
            continue;
        }
        if (nread != real_size) {
            LOGE("SocketHandler: expected %zd bytes, but received %zd", real_size, nread);
            continue;
        }
        switch (message.cmd) {
        case START:
            monitor_.request_start();
            break;
        case STOP:
            monitor_.request_stop("user requested");
            break;
        case EXIT:
            monitor_.request_exit();
            break;
        case REARM: {
            // The flag rides the request rather than the daemon's environment, so it holds
            // for the rearm that asked for it and for nothing else.
            const bool ignore_disable = message.length == 1 && message.data[0] != 0;
            answer(peer, peerlen, monitor_.request_rearm(ignore_disable));
            break;
        }
        case ZYGOTE_INJECTED: {
            pid_t injected = -1;
            if (message.length == sizeof(injected))
                memcpy(&injected, message.data, sizeof(injected));
            else
                LOGW("SocketHandler: zygote_injected carries %d bytes, expected %zu",
                     message.length, sizeof(injected));
            // The daemon names the process whose heartbeat it answered, but the heartbeat
            // precedes hook installation; injector exit confirms successful installation.
            LOGV("daemon answered heartbeat for pid %d; awaiting injector result", injected);
            break;
        }
        case DAEMON_SET_INFO:
            monitor_.zygote_.set_daemon_info({message.data, (size_t) message.length});
            monitor_.update_status();
            break;
        case DAEMON_SET_ERROR_INFO:
            monitor_.zygote_.set_daemon_crashed({message.data, (size_t) message.length});
            monitor_.update_status();
            break;
        case SYSTEM_SERVER_STARTED:
            LOGV("system server started, module.prop updated");
            break;
        default:
            LOGW("SocketHandler: ignoring unknown command %d", message.cmd);
            break;
        }
    }
}

// --- InitEventSweepHandler Method Implementations ---

AppMonitor::InitEventSweepHandler::~InitEventSweepHandler() {
    if (timer_fd_ >= 0) close(timer_fd_);
}

bool AppMonitor::InitEventSweepHandler::Init() {
    timer_fd_ = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (timer_fd_ == -1) {
        PLOGE("create init candidate expiry timer");
        return false;
    }
    itimerspec timer{};
    timer.it_interval.tv_nsec = 200 * 1000 * 1000L;
    timer.it_value = timer.it_interval;
    if (timerfd_settime(timer_fd_, 0, &timer, nullptr) == -1) {
        PLOGE("arm init candidate expiry timer");
        return false;
    }
    return true;
}

int AppMonitor::InitEventSweepHandler::GetFd() { return timer_fd_; }

void AppMonitor::InitEventSweepHandler::HandleEvent(EventLoop &, uint32_t) {
    uint64_t expirations = 0;
    while (read(timer_fd_, &expirations, sizeof(expirations)) == sizeof(expirations)) {
    }
    monitor_.ptrace_handler_.SweepCandidates();
    monitor_.sweep_recovery();
}

// --- InitEventHandler Method Implementations ---

int AppMonitor::InitEventHandler::GetFd() { return sock_fd_; }
AppMonitor::InitEventHandler::~InitEventHandler() { Close(); }

void AppMonitor::InitEventHandler::Close() {
    if (sock_fd_ >= 0) close(sock_fd_);
    sock_fd_ = -1;
    if (owns_socket_ && !socket_path_.empty()) unlink(socket_path_.c_str());
    owns_socket_ = false;
}

bool AppMonitor::InitEventHandler::Init() {
    socket_path_ = zygiskd::GetTmpPath() + init_agent::kSocketName;
    if (socket_path_.size() >= sizeof(sockaddr_un::sun_path)) return false;
    const int attr = open("/proc/thread-self/attr/sockcreate", O_WRONLY | O_CLOEXEC);
    if (attr < 0) return false;
    constexpr char context[] = "u:r:init:s0";
    if (write(attr, context, sizeof(context) - 1) != sizeof(context) - 1) {
        close(attr);
        return false;
    }
    sock_fd_ = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    const int socket_errno = errno;
    const bool restored = write(attr, "\n", 1) == 1;
    close(attr);
    if (!restored) return false;
    errno = socket_errno;
    if (sock_fd_ == -1) return false;
    int passcred = 1;
    if (setsockopt(sock_fd_, SOL_SOCKET, SO_PASSCRED, &passcred, sizeof(passcred)) == -1)
        return false;
    sockaddr_un local{};
    local.sun_family = AF_UNIX;
    memcpy(local.sun_path, socket_path_.c_str(), socket_path_.size() + 1);
    if (unlink(socket_path_.c_str()) == -1 && errno != ENOENT) return false;
    const auto len = static_cast<socklen_t>(sizeof(sa_family_t) + socket_path_.size() + 1);
    if (bind(sock_fd_, reinterpret_cast<sockaddr *>(&local), len) == -1) return false;
    owns_socket_ = true;
    if (chmod(socket_path_.c_str(), 0600) == -1) return false;
    constexpr char file_context[] = "u:object_r:zygisk_file:s0";
    if (lsetxattr(socket_path_.c_str(), "security.selinux", file_context, sizeof(file_context),
                  0) == -1) {
        PLOGE("label init event socket as zygisk IPC");
        return false;
    }
    LOGI("init event receiver listening");
    return true;
}

void AppMonitor::InitEventHandler::HandleEvent(EventLoop &, uint32_t) {
    // A fallback may have closed this fd earlier in the same epoll batch.
    if (sock_fd_ < 0) return;
    for (;;) {
        init_agent::Event event{};
        sockaddr_un peer{};
        char ancillary[CMSG_SPACE(sizeof(ucred))] = {};
        iovec iov{.iov_base = &event, .iov_len = sizeof(event)};
        msghdr message{};
        message.msg_name = &peer;
        message.msg_namelen = sizeof(peer);
        message.msg_iov = &iov;
        message.msg_iovlen = 1;
        message.msg_control = ancillary;
        message.msg_controllen = sizeof(ancillary);
        const ssize_t received = recvmsg(sock_fd_, &message, MSG_DONTWAIT);
        if (received == -1) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) PLOGE("receive init event");
            break;
        }
        if (received != sizeof(init_agent::Event) || message.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
            continue;
        ucred credentials{};
        bool authenticated = false;
        for (cmsghdr *cmsg = CMSG_FIRSTHDR(&message); cmsg; cmsg = CMSG_NXTHDR(&message, cmsg)) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_CREDENTIALS &&
                cmsg->cmsg_len >= CMSG_LEN(sizeof(ucred))) {
                memcpy(&credentials, CMSG_DATA(cmsg), sizeof(credentials));
                authenticated = true;
                break;
            }
        }
        if (!authenticated || credentials.uid != 0) continue;
        if (event.magic != init_agent::kMagic || event.version != init_agent::kVersion) continue;
        event.path[sizeof(event.path) - 1] = '\0';
        if (event.kind == init_agent::BeforeExec && event.pid == credentials.pid) {
            if (monitor_.tracing_state_ == TRACING) {
                // Identity is established after exec, never from the supplied path.
                const bool attached = monitor_.ptrace_handler_.adopt_exec_child(event.pid);
                LOGI("init agent reported pre-exec pid %d (%s), attach=%d", event.pid, event.path,
                     attached);
            }
            if (message.msg_namelen > static_cast<socklen_t>(sizeof(sa_family_t))) {
                const uint8_t control = init_agent::Proceed;
                (void) sendto(sock_fd_, &control, sizeof(control), MSG_DONTWAIT,
                              reinterpret_cast<sockaddr *>(&peer), message.msg_namelen);
            }
        } else if (event.kind == init_agent::ChildReaped && credentials.pid == 1) {
            const auto before = monitor_.zygote_.get_status().zygote;
            monitor_.zygote_.notify_reaped(event.pid);
            if (before != ZygoteState::NotInjected &&
                monitor_.zygote_.get_status().zygote == ZygoteState::NotInjected)
                monitor_.schedule_recovery();
            monitor_.update_status();
            LOGV("init agent reaped pid %d status %d", event.pid, event.status);
        }
    }
}

// --- SigChldHandler Method Implementations ---

int AppMonitor::SigChldHandler::GetFd() { return signal_fd_; }
AppMonitor::SigChldHandler::~SigChldHandler() {
    if (signal_fd_ >= 0) close(signal_fd_);
}

bool AppMonitor::SigChldHandler::Init() {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &mask, nullptr) == -1) {
        PLOGE("set sigprocmask");
        return false;
    }
    signal_fd_ = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (signal_fd_ == -1) {
        PLOGE("create signalfd");
        return false;
    }
    return true;
}

bool AppMonitor::SigChldHandler::adopt_exec_child(pid_t pid) {
    if (pid <= 1 || monitor_.tracing_state_ != TRACING) return false;
    if (process_.count(pid) || stub_processes_.count(pid)) return true;
    if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_TRACEEXEC) == -1) {
        PLOGE("init event seize pid %d", pid);
        return false;
    }
    process_.insert(pid);
    deadlines_[pid] = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    if (get_program(pid) != get_program(1) && ptrace(PTRACE_INTERRUPT, pid, 0, 0) == 0)
        detaching_.insert(pid);
    return true;
}

void AppMonitor::SigChldHandler::ReapFinishedInjectors() {
    for (auto it = injectors_.begin(); it != injectors_.end();) {
        const pid_t injector = it->first;
        ++it;  // handleChildEvent erases the owned entry.
        int status = 0;
        pid_t result;
        do {
            result = waitpid(injector, &status, WNOHANG | __WALL);
        } while (result < 0 && errno == EINTR);
        if (result == injector) handleChildEvent(injector, status);
    }
}

bool AppMonitor::SigChldHandler::handleLateExec(int pid, int &status) {
    if (!WIFSTOPPED(status)) return false;
    const auto program = get_program(pid);
    if (program.find("stub_zygote") != std::string::npos ||
        program.find("hyos_spawner") != std::string::npos) {
        stub_processes_.insert(pid);
        if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC) == 0 &&
            ptrace(PTRACE_CONT, pid, 0, 0) == 0)
            return true;
        stub_processes_.erase(pid);
    } else if (program == monitor_.zygote_.program_path_) {
        monitor_.schedule_recovery();
    }
    return false;
}

void AppMonitor::SigChldHandler::SweepCandidates() {
    const auto now = std::chrono::steady_clock::now();
    for (auto it = deadlines_.begin(); it != deadlines_.end();) {
        if (now < it->second) {
            ++it;
            continue;
        }
        const pid_t pid = it->first;
        if (ptrace(PTRACE_INTERRUPT, pid, 0, 0) == 0) {
            detaching_.insert(pid);
        } else if (errno == ESRCH) {
            process_.erase(pid);
        } else {
            ++it;
            continue;
        }
        it = deadlines_.erase(it);
    }
}

/**
 * @brief The central dispatcher for process state changes and signal handling.
 *
 * This method is the primary entry point for child-process monitoring.
 * It is invoked by the `EventLoop` when the underlying `signalfd` becomes readable,
 * indicating that the kernel has delivered one or more `SIGCHLD` signals.
 *
 * Its responsibility is to consume the signal notification, reap pending process
 * events using `waitpid`, and dispatch them according to the hierarchical architecture.
 *
 * @section Architecture: Hierarchical Monitoring
 *
 * To support complex boot chains (e.g., `init -> stub -> zygote`), this handler implements
 * a recursive monitoring strategy rather than a flat list. It also handles the completion
 * of the init bootstrap and Zygote injectors before dispatching other child events.
 * It categorizes processes into five distinct roles and processes them in strict priority order:
 *
 * 1.  Completion Events
 *     - Criteria: PID matches `init_injector_` or is present in `injectors_`.
 *     - Role: These are injector children whose completion is owned by the monitor.
 *     - Action: On exit or termination, delegate the init bootstrap result to
 *       `finish_bootstrap()`, or remove the Zygote injector from `injectors_` and
 *       report its result to `finish_injection()`. Non-terminal events are not
 *       passed to the process discovery handlers.
 *
 * 2.  Process Factories (Init & Stubs)
 *     - Criteria: PID is `1` (init) in the ptrace backend OR present in `stub_processes_`.
 *     - Role: These are parent nodes in the process tree.
 *     - Action: Delegated to `handleParentEvent()`. We monitor these processes
 *       primarily for `PTRACE_EVENT_FORK` to discover new children (potential Zygotes)
 *       or, in the case of stubs, for their termination.
 *
 * 3.  Helper Daemons
 *     - Criteria: PID matches a known `zygiskd` instance.
 *     - Role: Self-monitoring mechanism.
 *     - Action: Checks if the daemon has crashed or exited unexpectedly and
 *       updates the global status accordingly.
 *
 * 4.  Transitioning Candidates
 *     - Criteria: PID is present in the `process_` set.
 *     - Role: These are children whose identity is not yet established.
 *       They are being traced while waiting for an `execve` event.
 *     - Action: Delegated to `handleTracedProcess()`. This determines if the
 *       process has become a Zygote (triggering injection), an intermediate Stub
 *       (triggering promotion to a Process Factory), or an irrelevant process
 *       (triggering detachment). It also handles expired observation deadlines.
 *
 * 5.  New Discoveries
 *     - Criteria: PID is unknown and `WIFSTOPPED(status)` is true.
 *     - Role: Unexpected or previously unobserved children of a monitored parent.
 *     - Action: Delegated to `handleNewProcess()`. The monitor configures
 *       `PTRACE_O_TRACEEXEC` on the stopped child and adds the PID to the candidate set
 *       (`process_`) to await its identity. Unrelated exits are ignored.
 */
void AppMonitor::SigChldHandler::HandleEvent(EventLoop &, uint32_t) {
    for (;;) {
        signalfd_siginfo fdsi;
        const ssize_t count = read(signal_fd_, &fdsi, sizeof(fdsi));
        if (count == -1) {
            if (errno == EAGAIN) break;
            PLOGE("read signalfd");
            continue;
        }
        if (count != sizeof(fdsi) || fdsi.ssi_signo != SIGCHLD) continue;
        int pid;
        while ((pid = waitpid(-1, &status_, __WALL | WNOHANG)) > 0) handleChildEvent(pid, status_);
        if (pid == -1 && errno != ECHILD && monitor_.tracing_state_ != STOPPED) PLOGE("waitpid");
    }
}

/**
 * @brief The primary dispatcher for child process state changes.
 *
 * This function routes signals caught by waitpid() to the appropriate specialized
 * handler based on the process's current role in our monitoring hierarchy.
 */
void AppMonitor::SigChldHandler::handleChildEvent(int pid, int &status) {
    // Role 1: Completion Events
    // Route terminal events to the owner of the corresponding injector before
    // considering the process for any of the discovery roles below.
    if (pid == monitor_.init_injector_) {
        if (WIFEXITED(status) || WIFSIGNALED(status)) monitor_.finish_bootstrap(status);
        return;
    }
    if (auto it = injectors_.find(pid); it != injectors_.end()) {
        if (!WIFEXITED(status) && !WIFSIGNALED(status)) return;
        const pid_t target = it->second;
        injectors_.erase(it);
        monitor_.zygote_.finish_injection(target, status);
        monitor_.update_status();
        return;
    }

    // Role 2: Process Factories (Init and Stub Zygotes)
    // These processes are monitored for PTRACE_EVENT_FORK to discover new children.
    // Init belongs to this role only when the ptrace backend is active.
    if (stub_processes_.count(pid) || (pid == 1 && monitor_.init_backend_ == InitBackend::Ptrace)) {
        handleParentEvent(pid, status);
        return;
    }

    // Role 3: Helper Daemons
    // Check if this is one of our own zygiskd daemon instances exiting.
    if (monitor_.zygote_.handle_daemon_exit_if_match(pid, status)) return;

    // Role 4 & 5: Transitioning Candidates and New Discoveries
    // If the process is known to be in the pre-exec stage, evaluate its state.
    // Otherwise, treat it as a newly discovered process only if it is stopped.
    // Unrelated exits do not enter the discovery path.
    if (process_.count(pid))
        handleTracedProcess(pid, status);
    else if (WIFSTOPPED(status))
        handleNewProcess(pid);
}

/**
 * @brief Handles events for parent processes (Init and Stub Zygotes).
 *
 * This handler manages the discovery of new processes via fork() and acts as a
 * shield to protect fragile parent processes (like stub_zygote) from kernel
 * signals generated by our ptrace manipulation of their children. Init itself
 * is monitored here only in the ptrace backend.
 */
void AppMonitor::SigChldHandler::handleParentEvent(int pid, int &status) {
    // Case 1: Init has paused in response to our PTRACE_INTERRUPT stop request.
    if (pid == 1 && monitor_.init_backend_ == InitBackend::Ptrace &&
        stopped_with(status, SIGTRAP, PTRACE_EVENT_STOP) && monitor_.tracing_state_ == STOPPING) {
        if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) PLOGE("detach init");
        monitor_.tracing_state_ = STOPPED;
        monitor_.update_status();
        return;
    }
    // Case 2: The parent successfully forked a new child.
    if (stopped_with(status, SIGTRAP, PTRACE_EVENT_FORK)) {
        long child_pid;
        if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &child_pid) != -1)
            LOGV("parent %d forked %ld", pid, child_pid);
        else
            PLOGE("geteventmsg on parent %d", pid);
    } else if (WIFEXITED(status) || WIFSIGNALED(status)) {
        // Case 3: An intermediate stub process died naturally or crashed.
        LOGI("stub process %d exited (status: %d)", pid, status);
        stub_processes_.erase(pid);
        return;
    }

    // Case 4: The parent was stopped.
    // We must act as a proxy: deciding whether to suppress the signal or inject it back.
    if (WIFSTOPPED(status)) {
        // WPTEVENT == 0 distinguishes ordinary signal stops from ptrace events.
        if (WPTEVENT(status) == 0) {
            const int sig = WSTOPSIG(status);

            // Suppress job-control signals.
            // Injecting these back would physically freeze the parent process,
            // causing the entire boot chain to hang.
            if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) {
                LOGW("suppressing stop signal %s (%d) sent to parent %d", sigabbrev_np(sig), sig,
                     pid);
            } else if (pid != 1 && sig == SIGCHLD) {
                // Protect stub_zygote from SIGCHLD.
                // When we freeze/resume its child for injection, the kernel sends SIGCHLD to the
                // stub. By remaining attached and dropping the signal here, the stub remains safely
                // ignorant.
                LOGV("shielding stub process %d from SIGCHLD to prevent native crash", pid);
            } else {
                // Pass all other signals (like SIGTERM, SIGUSR1) back to the process unaltered.
                LOGW("passing signal %s (%d) through to parent %d", sigabbrev_np(sig), sig, pid);
                ptrace(PTRACE_CONT, pid, 0, sig);
                return;
            }
        }

        // Resume the process for suppressed signals or any other benign ptrace stops.
        ptrace(PTRACE_CONT, pid, 0, 0);
    }
}

/**
 * @brief Registers and prepares a newly discovered process for execve tracking.
 */
void AppMonitor::SigChldHandler::handleNewProcess(int pid) {
    LOGV("new process %d discovered and attached", pid);
    process_.emplace(pid);

    deadlines_[pid] = std::chrono::steady_clock::now() + std::chrono::seconds(2);

    // Instruct the kernel to stop this process and notify us when it calls execve().
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC) == -1)
        PLOGE("set PTRACE_O_TRACEEXEC on new process %d", pid);

    // Always resume the process.
    ptrace(PTRACE_CONT, pid, 0, 0);
}

/**
 * @brief Evaluates the state of processes waiting to execute a program.
 *
 * This handler manages the critical race condition window between a process
 * being forked and it calling execve().
 * It also handles candidates whose observation deadline expired.
 */
void AppMonitor::SigChldHandler::handleTracedProcess(int pid, int &status) {
    if (detaching_.erase(pid) || monitor_.tracing_state_ != TRACING) {
        const bool promoted = monitor_.tracing_state_ == TRACING && handleLateExec(pid, status);
        if (!promoted && WIFSTOPPED(status)) ptrace(PTRACE_DETACH, pid, 0, 0);
        deadlines_.erase(pid);
        process_.erase(pid);
        return;
    }

    bool keep_attached = false;

    // The process has called execve(). We must now identify it.
    if (stopped_with(status, SIGTRAP, PTRACE_EVENT_EXEC)) {
        keep_attached = handleExecEvent(pid, status);
    } else if (stopped_with(status, SIGTRAP, PTRACE_EVENT_STOP)) {
        // The kernel auto-attaches the forked child and pauses it with PTRACE_EVENT_STOP.
        LOGV("process %d acknowledged auto-attach trap, configuring execve tracking", pid);

        // Safely apply the execve trap now that the process is stopped and reaped.
        if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC) == -1)
            PLOGE("set PTRACE_O_TRACEEXEC on process %d", pid);

        ptrace(PTRACE_CONT, pid, 0, 0);
        keep_attached = true;
    } else {
        // Unexpected state during the pre-exec phase.
        LOGW("traced process %d stopped with unexpected status: %s", pid,
             parse_status(status).c_str());
    }

    // Determine lifecycle routing based on the handlers above.
    if (keep_attached) {
        // If handleExecEvent promoted it to a stub or initiated injection,
        // it no longer belongs in the pre-exec candidate pool.
        if (stopped_with(status, SIGTRAP, PTRACE_EVENT_EXEC)) {
            process_.erase(pid);
            deadlines_.erase(pid);
        }
        return;
    }

    // If the process is irrelevant (e.g., a random system daemon), clean up and detach.
    process_.erase(pid);
    deadlines_.erase(pid);
    if (WIFSTOPPED(status)) {
        LOGV("detaching irrelevant process %d", pid);
        ptrace(PTRACE_DETACH, pid, 0, 0);
    }
}

/**
 * @brief Identifies the biological identity of a process post-execve.
 *
 * @return true if the process was promoted (Stub) or handled by the hand-off path.
 *         false if the caller should detach it.
 */
bool AppMonitor::SigChldHandler::handleExecEvent(int pid, int &status) {
    const auto program = get_program(pid);
    LOGV("process %d executed program: %s", pid, program.c_str());

    bool handled = false;

    do {
        // --- Intermediate Stub Identification ---
        // If this program is a stub_zygote or hyos_spawner, we must promote it to a Process
        // Factory. It remains attached so we can monitor its children and shield it from SIGCHLD.
        if (program.find("stub_zygote") != std::string::npos ||
            program.find("hyos_spawner") != std::string::npos) {
            LOGI("detected stub zygote at %d, promoting to parent monitor", pid);
            stub_processes_.insert(pid);

            // Upgrade tracing options to catch when it forks the real zygote.
            ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC);
            ptrace(PTRACE_CONT, pid, 0, 0);

            handled = true;
            break;
        }

        // --- Zygote Target Validation ---
        if (monitor_.tracing_state_ != TRACING) {
            LOGW("ignoring potential target %d, tracing state is %s", pid,
                 name_of(monitor_.tracing_state_));
            break;
        }

        if (program != monitor_.zygote_.program_path_) {
            break;  // Irrelevant program, exit block and return false.
        }

        const char *tracer = monitor_.zygote_.check_and_prepare_injection();
        if (tracer == nullptr) {
            LOGE("failed to prepare injector for target %d", pid);
            break;
        }

        // --- Zygote Handover Sequence ---
        LOGV("intercepted target zygote %d, halting for injector hand-off", pid);

        // Force the process into a standard SIGSTOP state.
        kill(pid, SIGSTOP);
        ptrace(PTRACE_CONT, pid, 0, 0);
        waitpid(pid, &status, __WALL);

        if (stopped_with(status, SIGSTOP, 0)) {
            LOGV("target %d halted, detaching monitor to allow injector seize", pid);

            // Detach, but leave the process frozen (SIGSTOP) for the injector daemon.
            if (ptrace(PTRACE_DETACH, pid, 0, SIGSTOP) == -1) {
                PLOGE("detach target %d", pid);
                break;
            }

            // Fork and execute the external injector as a child of the monitor.
            // Its exit status is needed to confirm the outcome of the injection.
            const auto injector = fork();
            if (injector == 0) {
                execl(tracer, basename(tracer), "trace", std::to_string(pid).c_str(), "--spawn",
                      nullptr);
                PLOGE("execute injector daemon");
                // The target is parked in SIGSTOP waiting for an injector that will not
                // arrive, so release it. Killing it feeds a zygote restart loop, which
                // RescueParty answers by rebooting into the "wipe data" prompt.
                kill(pid, SIGCONT);
                _exit(1);
            } else if (injector == -1) {
                PLOGE("fork injector daemon");
                kill(pid, SIGCONT);
            } else {
                injectors_[injector] = pid;
                monitor_.zygote_.begin_injection(pid);
            }

            handled = true;
        } else {
            LOGE("target %d failed to enter SIGSTOP, status: %s", pid,
                 parse_status(status).c_str());
        }

    } while (false);

    // Ensure state transitions (like ZygoteState::Injecting) are reflected in module.prop.
    monitor_.update_status();
    return handled;
}
