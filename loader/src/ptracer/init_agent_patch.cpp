#include "init_agent_patch.hpp"

#include <dirent.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <vector>

#include "elf_parser.hpp"
#include "logging.hpp"
#include "utils.hpp"
#if defined(__i386__)
#include "x86_bionic_syscall.hpp"
#endif
#if defined(__aarch64__)
#include "arm64_bionic_syscall.hpp"
#endif
#if defined(__arm__)
#include "arm32_bionic_syscall.hpp"
#endif

namespace {
bool rollback_failed = false;
struct Patch {
    uintptr_t address;
    uintptr_t symbol_start;
    size_t symbol_size = 0;
    std::array<unsigned char, 16> original{};
    std::array<unsigned char, 16> branch{};
    size_t size = 0;
};

bool read_code(int pid, uintptr_t address, void *buffer, size_t size) {
    auto *out = static_cast<unsigned char *>(buffer);
    while (size) {
        const uintptr_t base = address & ~(sizeof(long) - 1);
        const size_t offset = address - base;
        errno = 0;
        const long word = ptrace(PTRACE_PEEKTEXT, pid, base, 0);
        if (word == -1 && errno) return false;
        const size_t count = std::min(size, sizeof(word) - offset);
        memcpy(out, reinterpret_cast<const unsigned char *>(&word) + offset, count);
        address += count;
        out += count;
        size -= count;
    }
    return true;
}

bool write_code(int pid, uintptr_t address, const void *buffer, size_t size) {
    const auto *in = static_cast<const unsigned char *>(buffer);
    while (size) {
        const uintptr_t base = address & ~(sizeof(long) - 1);
        const size_t offset = address - base;
        errno = 0;
        long word = ptrace(PTRACE_PEEKTEXT, pid, base, 0);
        if (word == -1 && errno) return false;
        const size_t count = std::min(size, sizeof(word) - offset);
        memcpy(reinterpret_cast<unsigned char *>(&word) + offset, in, count);
        // POKETEXT writes existing executable text without changing its
        // protection or allocating executable memory in init.
        if (ptrace(PTRACE_POKETEXT, pid, base, word) == -1) return false;
        address += count;
        in += count;
        size -= count;
    }
    return true;
}

#if defined(__arm__)
// The checked-in LOS Bionic syscall generator and compiled libc both emit
// A32 entries for execve/wait4, even when the rest of the process uses Thumb.
// Until a Thumb libc syscall stub is observed and its complete entry pattern
// validated, refuse it instead of treating any nearby svc as sufficient.
#endif

bool prepare(int pid, Patch &patch, uintptr_t target, uintptr_t replacement, size_t symbol_size,
             [[maybe_unused]] int number, const ElfParser::ElfImage *libc = nullptr) {
    if (!target || !replacement || !symbol_size) return false;
    // The bottom bit of an AAELF32 Thumb function value is an ISA marker,
    // not an address bit in the process's mapped text.
#if defined(__arm__)
    patch.symbol_start = target & ~uintptr_t{1};
#else
    patch.symbol_start = target;
#endif
    patch.symbol_size = symbol_size;
    patch.address = patch.symbol_start;
    const auto read = [&](uintptr_t address, void *data, size_t size) {
        return libc ? libc->readExecutable(address, data, size)
                    : read_code(pid, address, data, size);
    };
    // Some generated x86 wrappers exceed 64 bytes; preserve the complete
    // known entry when validating the remote text before installation.
    std::array<unsigned char, 128> code{};
    const size_t scan_size = std::min(code.size(), symbol_size);
    if (!read(patch.address, code.data(), scan_size)) return false;
#if defined(__x86_64__)
    // Retain CET's landing pad if present.
    if (memcmp(code.data(), "\xf3\x0f\x1e\xfa", 4) == 0) patch.address += 4;
    patch.size = 14;
    patch.branch[0] = 0xff;
    patch.branch[1] = 0x25;  // jmp qword ptr [rip + 0]
    memcpy(patch.branch.data() + 6, &replacement, sizeof(replacement));
#elif defined(__i386__)
    // Replace the entire entry, never resume mid-prologue.
    const auto jump = x86_bionic_syscall::make_jump(patch.address, replacement);
    patch.size = jump.size();
    memcpy(patch.branch.data(), jump.data(), jump.size());
#elif defined(__aarch64__)
    if (scan_size < 4) return false;
    const uint32_t first = arm64_bionic_syscall::word(code.data());
    if (first == 0xd503245fU || first == 0xd50324dfU) {
        patch.address += 4;  // Preserve a call-compatible BTI c/jc landing pad.
    } else if ((first & 0xffffff3fU) == 0xd503241fU) {
        return false;  // BTI j and bare BTI are not callable entries.
    }
    patch.size = 16;
    const uint32_t instructions[] = {0x58000051U, 0xd61f0220U};  // ldr x17, #8; br x17
    memcpy(patch.branch.data(), instructions, sizeof(instructions));
    memcpy(patch.branch.data() + 8, &replacement, sizeof(replacement));
#elif defined(__arm__)
    arm32_branch::Jump branch{};
    if (!arm32_branch::make_jump(target, replacement, branch)) return false;
    patch.address = branch.address;
    patch.size = branch.size;
    memcpy(patch.branch.data(), branch.bytes.data(), branch.size);
#else
    return false;
#endif
    const uintptr_t patch_offset = patch.address - patch.symbol_start;
    if (patch_offset > symbol_size || patch.size > symbol_size - patch_offset) {
        LOGE("refusing to patch %p: branch exceeds ELF function size %zu", (void *) target,
             symbol_size);
        return false;
    }
    if (!read(patch.address, patch.original.data(), patch.size)) return false;
    // Only replace bionic's complete execve/wait4 syscall wrappers, never an
    // arbitrary short function or another hook. Validate the syscall number.
    bool wrapper = false;
#if defined(__x86_64__)
    for (size_t i = 0; i + 7 <= scan_size; ++i) {
        int encoded;
        memcpy(&encoded, code.data() + i + 1, sizeof(encoded));
        if (code[i] == 0xb8 && encoded == number && code[i + 5] == 0x0f && code[i + 6] == 0x05)
            wrapper = true;
    }
#elif defined(__aarch64__)
    wrapper = arm64_bionic_syscall::matches(code.data(), scan_size, static_cast<unsigned>(number));
#elif defined(__i386__)
    wrapper = x86_bionic_syscall::matches(code.data(), scan_size, static_cast<unsigned>(number));
#elif defined(__arm__)
    wrapper = !(target & 1U) &&
              (number == 387 ? arm32_bionic_syscall::matches_execveat(code.data(), scan_size,
                                                                      static_cast<unsigned>(number))
                             : arm32_bionic_syscall::matches_a32_complete(
                                   code.data(), scan_size, static_cast<unsigned>(number)));
#endif
    return wrapper;
}

class StoppedPeers {
    struct Peer {
        int tid;
        int signal = 0;
        bool stopped = false;
    };
    std::vector<Peer> peers_;

public:
    ~StoppedPeers() {
        for (auto &peer : peers_) {
            if (!peer.stopped) {
                if (ptrace(PTRACE_INTERRUPT, peer.tid, 0, 0) == -1 && errno == ESRCH) continue;
                for (int n = 0; n < 2000; ++n) {
                    int status = 0;
                    const pid_t result = waitpid(peer.tid, &status, __WALL | WNOHANG);
                    if (result == peer.tid) {
                        if (WIFSTOPPED(status)) {
                            peer.stopped = true;
                            if ((status >> 16) == 0) peer.signal = WSTOPSIG(status);
                        }
                        break;
                    }
                    if (result < 0 && errno != EINTR) break;
                    usleep(1000);
                }
            }
            if (peer.stopped && ptrace(PTRACE_DETACH, peer.tid, 0, peer.signal) == -1 &&
                errno != ESRCH)
                PLOGE("detach init peer %d", peer.tid);
        }
    }
    bool stop(int pid) {
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/task", pid);
        // Repeat enumeration after stopping newly found threads. Once every
        // thread is stopped, none can create another one behind our back.
        for (int pass = 0; pass < 8; ++pass) {
            DIR *dir = opendir(path);
            if (!dir) return false;
            bool added = false;
            bool ok = true;
            while (const auto *entry = readdir(dir)) {
                int tid = 0;
                if (sscanf(entry->d_name, "%d", &tid) != 1 || tid == pid) continue;
                bool known = false;
                for (const auto &peer : peers_) known |= peer.tid == tid;
                if (known) continue;
                if (ptrace(PTRACE_SEIZE, tid, 0, 0) == -1) {
                    if (errno == ESRCH) continue;
                    ok = false;
                    break;
                }
                peers_.push_back({tid});
                auto &peer = peers_.back();
                added = true;
                if (ptrace(PTRACE_INTERRUPT, tid, 0, 0) == -1) {
                    ok = false;
                    break;
                }
                for (int n = 0; n < 2000; ++n) {
                    int status;
                    const auto result = waitpid(tid, &status, __WALL | WNOHANG);
                    if (result == tid) {
                        if (!WIFSTOPPED(status)) break;
                        peer.stopped = true;
                        if ((status >> 16) == 0) peer.signal = WSTOPSIG(status);
                        break;
                    }
                    if (result == -1 && errno != EINTR) break;
                    usleep(1000);
                }
                if (!peer.stopped) {
                    ok = false;
                    break;
                }
            }
            closedir(dir);
            if (!ok) return false;
            if (!added) return true;
        }
        return false;
    }
    bool outside(const std::array<Patch, 2> &patches) const {
        for (const auto &peer : peers_) {
            user_regs_struct regs{};
            if (!get_regs(peer.tid, regs)) return false;
            for (const auto &patch : patches)
                if (static_cast<uintptr_t>(regs.REG_IP) >= patch.symbol_start &&
                    static_cast<uintptr_t>(regs.REG_IP) < patch.symbol_start + patch.symbol_size)
                    return false;
        }
        return true;
    }
};
}  // namespace

bool init_agent_rollback_failed() { return rollback_failed; }

bool verify_existing_init_agent_hooks(int pid, const ElfParser::ElfImage &libc,
                                      const BionicSyscall::Targets &targets,
                                      const std::array<uintptr_t, 2> &replacements,
                                      uintptr_t execveat_replacement) {
    std::array<Patch, 2> patches{};
    for (size_t i = 0; i < patches.size(); ++i) {
        const auto &target = targets.hooks[i];
        const uintptr_t replacement = target.entry == BionicSyscall::EntryKind::Execveat
                                          ? execveat_replacement
                                          : replacements[i];
        if (!target.reachable || !prepare(pid, patches[i], target.address, replacement, target.size,
                                          target.number, &libc))
            return false;
    }
    const auto read = [&](uintptr_t address, void *data, size_t size) {
        if (read_proc(pid, address, data, size) != static_cast<ssize_t>(size)) return false;
        for (const auto &patch : patches) {
            const uintptr_t begin = std::max(address, patch.address);
            const uintptr_t end = std::min(address + size, patch.address + patch.size);
            if (end <= begin) continue;
            auto *bytes = static_cast<unsigned char *>(data) + begin - address;
            const size_t offset = begin - patch.address;
            if (memcmp(bytes, patch.branch.data() + offset, end - begin)) return false;
            memcpy(bytes, patch.original.data() + offset, end - begin);
        }
        return true;
    };
    BionicSyscall::Resolver resolver(libc);
    for (const auto &target : targets.hooks)
        if (!resolver.verifyRuntime(target, read)) return false;
    return true;
}

bool install_init_agent_hooks(int pid, const BionicSyscall::Targets &targets,
                              const std::array<uintptr_t, 2> &replacements,
                              uintptr_t execveat_replacement, uintptr_t interrupted_pc,
                              const std::function<bool()> &revalidate) {
    rollback_failed = false;
    std::array<Patch, 2> patches{};
    for (size_t i = 0; i < patches.size(); ++i) {
        const auto &target = targets.hooks[i];
        const bool execveat = target.entry == BionicSyscall::EntryKind::Execveat;
        const uintptr_t replacement = execveat ? execveat_replacement : replacements[i];
        if (!target.reachable ||
            !prepare(pid, patches[i], target.address, replacement, target.size, target.number)) {
            LOGE("unsupported init %s syscall at %p (%s)", i ? "wait4" : "execve",
                 (void *) target.address, BionicSyscall::sourceName(target.source));
            return false;
        }
    }
    LOGI("init hooks resolved through %s / %s", BionicSyscall::sourceName(targets.hooks[0].source),
         BionicSyscall::sourceName(targets.hooks[1].source));
    for (const auto &patch : patches)
        if (interrupted_pc >= patch.symbol_start &&
            interrupted_pc < patch.symbol_start + patch.symbol_size)
            return false;

    StoppedPeers peers;
    if (!peers.stop(pid) || !peers.outside(patches)) {
        LOGE("cannot establish a quiescent init patch window");
        return false;
    }
    if (!revalidate || !revalidate()) {
        LOGE("PID1 syscall wrapper changed before hook commit");
        return false;
    }
    for (const auto &patch : patches) {
        std::array<unsigned char, 16> current{};
        if (!read_code(pid, patch.address, current.data(), patch.size) ||
            memcmp(current.data(), patch.original.data(), patch.size)) {
            LOGE("PID1 syscall entry changed before hook commit");
            return false;
        }
    }
    for (size_t i = 0; i < patches.size(); ++i) {
        auto &patch = patches[i];
        std::array<unsigned char, 16> check{};
        if (!write_code(pid, patch.address, patch.branch.data(), patch.size) ||
            !read_code(pid, patch.address, check.data(), patch.size) ||
            memcmp(check.data(), patch.branch.data(), patch.size)) {
            // Include the current patch: its write may have partially succeeded.
            for (size_t j = i + 1; j-- > 0;) {
                std::array<unsigned char, 16> restored{};
                if (!write_code(pid, patches[j].address, patches[j].original.data(),
                                patches[j].size) ||
                    !read_code(pid, patches[j].address, restored.data(), patches[j].size) ||
                    memcmp(restored.data(), patches[j].original.data(), patches[j].size)) {
                    rollback_failed = true;
                    LOGE("init hook rollback failed at %p", (void *) patches[j].address);
                }
            }
            return false;
        }
    }
    LOGI("init syscall hooks installed with peer threads stopped; text protections unchanged");
    return true;
}
