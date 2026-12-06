#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/system_properties.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "bionic_syscall_resolver.hpp"
#include "daemon.hpp"
#include "elf_parser.hpp"
#include "init_agent_patch.hpp"
#include "logging.hpp"
#include "main.hpp"
#include "misc.hpp"
#include "utils.hpp"

/**
 * @brief Shared logic to remotely load and initialize the injector library.
 */
static bool execute_remote_injection(int pid, struct user_regs_struct &regs, const char *lib_path,
                                     TraceMode mode, bool *hooked, uintptr_t interrupted_pc = 0) {
#if defined(__aarch64__)
    // Clear the BTYPE field (bits 10 and 11) in PSTATE.
    // Whatever indirect branch the tracee last took may have left BTYPE at 0b11.
    // If we jump into BTI-protected bionic libraries (like libdl.so) with BTYPE=0b11,
    // the CPU will throw a Branch Target Exception (SIGILL). The caller keeps the
    // original PSTATE in its backup, so the tracee still validates its own BTI pad
    // upon final resume.
    regs.pstate &= ~(3ULL << 10);
#endif

    auto map = MapInfo::Scan(std::to_string(pid));
    auto local_map = MapInfo::Scan();
    auto libc_return_addr = find_module_return_addr(map, "libc.so");

    std::optional<BionicSyscall::Targets> init_targets;
    std::unique_ptr<ElfParser::ElfImage> init_libc;
    if (mode == TraceMode::INIT_AGENT) {
        // Preflight is read-only and precedes any remote dlopen/agent entry.
        // Matching a syscall in the on-disk ELF does not establish that
        // init still runs those bytes: compare the actual stopped process too.
        const MapInfo *libc_map = nullptr;
        for (const auto &info : map) {
            if (info.offset != 0 || !info.path.ends_with("/libc.so") || !info.inode) continue;
            if (libc_map && (libc_map->dev != info.dev || libc_map->inode != info.inode)) {
                LOGE("ambiguous PID1 libc mappings");
                return false;
            }
            libc_map = &info;
        }
        if (!libc_map) {
            LOGE("cannot identify PID1 libc for syscall preflight");
            return false;
        }
        init_libc = std::make_unique<ElfParser::ElfImage>(libc_map->path, libc_map->start,
                                                          libc_map->dev, libc_map->inode);
        const auto &libc = *init_libc;
        if (!libc.isValid()) {
            LOGE("PID1 libc is invalid, unreadable or differs from its mapped inode");
            return false;
        }
#if defined(__aarch64__)
        if (libc.machine() != EM_AARCH64) return false;
#elif defined(__arm__)
        if (libc.machine() != EM_ARM) return false;
#elif defined(__x86_64__)
        if (libc.machine() != EM_X86_64) return false;
#elif defined(__i386__)
        if (libc.machine() != EM_386) return false;
#endif
        BionicSyscall::Resolver resolver(libc);
        auto resolved = resolver.resolve();
        if (!resolved) {
            LOGE("PID1 syscall targets are not provably reachable through Bionic wrappers");
            return false;
        }
        const auto read = [pid](uintptr_t address, void *data, size_t size) {
            return read_proc(pid, address, data, size) == static_cast<ssize_t>(size);
        };
        const auto mapped_executable = [&](uintptr_t address, size_t size) {
            for (const auto &region : map)
                if (region.dev == libc_map->dev && region.inode == libc_map->inode &&
                    (region.perms & PROT_EXEC) && address >= region.start && address < region.end &&
                    size <= region.end - address)
                    return true;
            return false;
        };
        for (const auto &target : resolved->hooks) {
            if (!mapped_executable(target.address, target.size) ||
                (target.public_address &&
                 !mapped_executable(target.public_address, target.public_size)) ||
                (target.bridge_address &&
                 !mapped_executable(target.bridge_address, target.bridge_size)) ||
                (target.veneer_address &&
                 !mapped_executable(target.veneer_address, target.veneer_size))) {
                LOGE("PID1 syscall target is outside its validated libc mapping");
                return false;
            }
        }

        // A restarted monitor adopts the branches left by the previous agent, not its
        // IPC initialization flag. Verify both branches before any remote dlopen.
        const MapInfo *agent_map = nullptr;
        bool resident = false;
        for (const auto &info : map) {
            if (!info.path.ends_with("/libinit_agent.so") &&
                !info.path.ends_with("/libinit_agent.so (deleted)"))
                continue;
            resident = true;
            if (!agent_map && info.offset == 0 && info.inode) agent_map = &info;
        }
        if (resident) {
            struct stat staged{};
            if (!agent_map || stat(lib_path, &staged) || staged.st_dev != agent_map->dev ||
                staged.st_ino != agent_map->inode)
                return false;
            ElfParser::ElfImage agent(agent_map->path, agent_map->start, agent_map->dev,
                                      agent_map->inode);
            if (!agent.isValid() || agent.machine() != libc.machine()) return false;
            std::array<uintptr_t, 2> replacements{agent.findSymbolAddress("neo_init_execve"),
                                                  agent.findSymbolAddress("neo_init_wait4")};
            const uintptr_t execveat = agent.findSymbolAddress("neo_init_execveat");
            if (!verify_existing_init_agent_hooks(pid, libc, *resolved, replacements, execveat)) {
                LOGE("resident init syscall hooks do not match the mapped agent");
                return false;
            }
            LOGI("adopted existing init agent hooks");
            if (hooked) *hooked = true;
            return true;
        }

        for (const auto &target : resolved->hooks)
            if (!resolver.verifyRuntime(target, read)) {
                LOGE("PID1 syscall code differs from its validated libc ELF");
                return false;
            }
        init_targets = *resolved;
    }

    // Remotely call dlopen(lib_path, RTLD_NOW)
    LOGV("executing remote call to dlopen(\"%s\")", lib_path);
    auto dlopen_addr = find_func_addr(local_map, map, "libdl.so", "dlopen");
    if (dlopen_addr == nullptr) {
        LOGE("could not find address of dlopen in the target process");
        return false;
    }
    std::vector<long> args;
    auto remote_lib_path = push_string(pid, regs, lib_path);
    args.push_back((long) remote_lib_path);
    args.push_back((long) RTLD_NOW);
    auto remote_handle =
        remote_call(pid, regs, (uintptr_t) dlopen_addr, (uintptr_t) libc_return_addr, args);

    if (remote_handle == 0) {
        LOGE("remote call to dlopen failed, retrieving error message with dlerror");

        auto dlerror_addr = find_func_addr(local_map, map, "libdl.so", "dlerror");
        if (dlerror_addr == nullptr) {
            LOGE("could not find address of dlerror; cannot retrieve error string");
            return false;
        }

        // Remotely call dlerror() (takes no arguments)
        args.clear();
        auto dlerror_str_addr =
            remote_call(pid, regs, (uintptr_t) dlerror_addr, (uintptr_t) libc_return_addr, args);

        if (dlerror_str_addr == 0) {
            LOGE("remote call to dlerror returned null");
            return false;
        }

        auto strlen_addr = find_func_addr(local_map, map, "libc.so", "strlen");
        if (strlen_addr == nullptr) {
            LOGE("could not find address of strlen; cannot measure error string length");
            return false;
        }

        // Remotely call strlen(dlerror_str_addr)
        args.clear();
        args.push_back(dlerror_str_addr);
        auto dlerror_len =
            remote_call(pid, regs, (uintptr_t) strlen_addr, (uintptr_t) libc_return_addr, args);

        if (dlerror_len <= 0) {
            LOGE("dlerror string length is invalid (%" PRIuPTR ")", dlerror_len);
            return false;
        }

        // Read the actual error string from system_server's memory
        std::string err;
        err.resize(dlerror_len + 1, 0);
        read_proc(pid, (uintptr_t) dlerror_str_addr, err.data(), dlerror_len);

        LOGE("dlopen error: %s", err.c_str());
        return false;
    }

    LOGI("successfully loaded library via remote dlopen, handle: 0x%" PRIxPTR, remote_handle);

    // Remotely call dlsym(handle, "entry")
    LOGV("executing remote call to dlsym to find the 'entry' symbol");
    auto dlsym_addr = find_func_addr(local_map, map, "libdl.so", "dlsym");
    if (dlsym_addr == nullptr) {
        LOGE("could not find address of dlsym in the target process");
        return false;
    }
    args.clear();
    auto remote_entry_str = push_string(pid, regs, "entry");
    args.push_back(remote_handle);
    args.push_back((long) remote_entry_str);
    auto injector_entry =
        remote_call(pid, regs, (uintptr_t) dlsym_addr, (uintptr_t) libc_return_addr, args);

    if (injector_entry == 0) {
        LOGE("dlsym failed to find the 'entry' symbol in the injected library");
        return false;
    }
    LOGI("found injector entry point at address 0x%" PRIxPTR, injector_entry);

    // Find the address range of the injected library to pass to its entry function.
    map = MapInfo::Scan(std::to_string(pid));
    void *start_addr = nullptr;
    size_t block_size = 0;
    // Use the pathname only to identify the library once, then collect its mappings by
    // device and inode. A substring test is not a safe key for the collection pass: a
    // "(deleted)" suffix on a replaced file, or any second mapping whose path merely
    // contains the same basename, would be folded into the range we later unmap.
    // dev+inode names the file itself, and it also excludes anonymous mappings, whose
    // inode is zero.
    dev_t lib_dev = 0;
    ino_t lib_inode = 0;
    const char *lib_basename = strrchr(lib_path, '/');
    lib_basename = lib_basename ? lib_basename + 1 : lib_path;
    for (const auto &info : map) {
        if (info.inode != 0 && info.path.find(lib_basename) != std::string::npos) {
            lib_dev = info.dev;
            lib_inode = info.inode;
            break;
        }
    }
    if (lib_inode != 0) {
        for (const auto &info : map) {
            if (info.dev != lib_dev || info.inode != lib_inode) continue;
            if (start_addr == nullptr) start_addr = (void *) info.start;
            block_size += (info.end - info.start);
        }
    }
    LOGV("found injected library mapped from %p with total size %zu [dev %u:%u inode %lu]",
         start_addr, block_size, major(lib_dev), minor(lib_dev), (unsigned long) lib_inode);

    // Remotely call our entry(start_addr, block_size, path) function
    LOGI("calling the injector's entry function to initialize NeoZygisk");
    args.clear();
    args.push_back((uintptr_t) start_addr);
    args.push_back(block_size);
    auto remote_tmp_path = push_string(pid, regs, zygiskd::GetTmpPath().c_str());
    args.push_back((long) remote_tmp_path);
    args.push_back(mode);
    // `ok` tells a clean return from a crash inside entry(). A crash there has already
    // damaged the target -- it ran our code on its own stack -- but reporting success would
    // hide that behind an injected process that misbehaves later.
    bool entry_returned = false;
    auto reported =
        remote_call(pid, regs, injector_entry, (uintptr_t) libc_return_addr, args, &entry_returned);
    if (!entry_returned) {
        LOGE("the injector's entry function did not return cleanly in process %d", pid);
        return false;
    }

    if (mode == TraceMode::INIT_AGENT && static_cast<uint32_t>(reported) != 0) {
        std::array<uintptr_t, 2> replacements{};
        const char *names[] = {"neo_init_execve", "neo_init_wait4"};
        for (size_t i = 0; i < replacements.size(); ++i) {
            args = {static_cast<long>(remote_handle),
                    static_cast<long>(push_string(pid, regs, names[i]))};
            bool resolved = false;
            replacements[i] = remote_call(pid, regs, (uintptr_t) dlsym_addr,
                                          (uintptr_t) libc_return_addr, args, &resolved);
            if (!resolved || !replacements[i]) return false;
        }
        uintptr_t execveat_replacement = 0;
        if (init_targets && init_targets->hooks[0].entry == BionicSyscall::EntryKind::Execveat) {
            args = {static_cast<long>(remote_handle),
                    static_cast<long>(push_string(pid, regs, "neo_init_execveat"))};
            bool resolved = false;
            execveat_replacement = remote_call(pid, regs, (uintptr_t) dlsym_addr,
                                               (uintptr_t) libc_return_addr, args, &resolved);
            if (!resolved || !execveat_replacement) return false;
        }
        const auto revalidate = [&] {
            BionicSyscall::Resolver resolver(*init_libc);
            const auto read = [pid](uintptr_t address, void *data, size_t size) {
                return read_proc(pid, address, data, size) == static_cast<ssize_t>(size);
            };
            for (const auto &target : init_targets->hooks)
                if (!resolver.verifyRuntime(target, read)) return false;
            return true;
        };
        if (!init_targets ||
            !install_init_agent_hooks(pid, *init_targets, replacements, execveat_replacement,
                                      interrupted_pc, revalidate))
            return false;
    }

    // What entry() returned: whether it installed hooks, or only mapped itself because the
    // daemon never answered its heartbeat. Only the low word is the int it wrote; the rest
    // of the return register is whatever the ABI left there.
    if (hooked != nullptr) {
        *hooked = static_cast<uint32_t>(reported) != 0;
        if (!*hooked) LOGW("pid %d has our library mapped but no hooks", pid);
    }
    return true;
}

/**
 * @brief Injects a shared library into a running process at its main entry point.
 *
 * This function orchestrates the core injection logic. It attaches to the target process,
 * intercepts its execution just before the first instruction, and uses this opportunity
 * to load a shared library (`libzygisk.so`) into the process's address space.
 *
 * The strategy is as follows:
 * 1.  **Parse Kernel Argument Block**: Read the process's stack to find the location of program
 *     arguments, environment variables, and the ELF Auxiliary Vector (auxv).
 * 2.  **Find Entry Point**: From the auxv, extract the `AT_ENTRY` value, which is the memory
 *     address of the program's first executable instruction. The dynamic linker has already
 *     run at this stage, making libraries like `libdl.so` available.
 * 3.  **Hijack Execution**: Overwrite the `AT_ENTRY` value in the process's memory with a
 *     deliberately invalid address. When the process is resumed, it will immediately trigger a
 *     segmentation fault (`SIGSEGV`), which we, as the tracer, can catch. This is a reliable
 *     way to pause the process at the perfect moment.
 * 4.  **execute_remote_injection**: Once the process is paused, we restore the original entry
 * point. We then use `ptrace` to execute functions within the target process's context.
 *     - Remotely call `dlopen()` to load our library.
 *     - Remotely call `dlsym()` to find the address of our library's `entry` function.
 *     - Remotely call our `entry` function to initialize NeoZygisk.
 * 5.  **Restore State**: After injection, restore all CPU registers, which allows the original
 *     entry point to be called when the process is fully resumed.
 *
 * @param pid The Process ID of the target (e.g., Zygote).
 * @param lib_path The absolute path to the shared library to be injected.
 * @return True on successful injection, false otherwise.
 */
bool inject_before_start(int pid, const char *lib_path, TraceMode mode, bool *hooked) {
    LOGI("starting early library injection for pid %d, library %s", pid, lib_path);

    // Backup of the target's registers, to be restored before detaching.
    struct user_regs_struct regs{}, backup{};
    auto map = MapInfo::Scan(std::to_string(pid));
    if (!get_regs(pid, regs)) {
        LOGE("failed to get registers for pid %d, injection aborted", pid);
        return false;
    }

    // --- Step 1 & 2: Parse Kernel Argument Block to Find Entry Point ---
    // The stack pointer (SP) at process startup points to the Kernel Argument Block.
    // We parse this structure to locate argc, argv, envp, and the auxiliary vector (auxv).
    // Ref:
    // https://cs.android.com/android/platform/superproject/main/+/main:bionic/libc/private/KernelArgumentBlock.h
    LOGV("reading kernel argument block from stack pointer: 0x%lx", (unsigned long) regs.REG_SP);
    auto sp = static_cast<uintptr_t>(regs.REG_SP);

    int argc;
    read_proc(pid, sp, &argc, sizeof(argc));

    auto argv = reinterpret_cast<char **>(sp + sizeof(uintptr_t));
    auto envp = argv + argc + 1;

    // Iterate past the environment variables to find the start of the auxiliary vector.
    // The end of envp is marked by a null pointer.
    auto p = envp;
    while (true) {
        uintptr_t val;
        read_proc(pid, (uintptr_t) p, &val, sizeof(val));
        if (val != 0) {
            p++;
        } else {
            break;
        }
    }
    p++;  // Skip the final null pointer to get to auxv.
    auto auxv = reinterpret_cast<ElfW(auxv_t) *>(p);
    LOGV("parsed process startup info: argc=%d, argv=%p, envp=%p, auxv=%p", argc, argv, envp, auxv);

    // Now, scan the auxiliary vector to find AT_ENTRY. This gives us the program's
    // entry address, which is where execution will begin.
    uintptr_t entry_addr = 0;
    uintptr_t addr_of_entry_addr = 0;
    auto v = auxv;
    while (true) {
        ElfW(auxv_t) buf;
        read_proc(pid, (uintptr_t) v, &buf, sizeof(buf));
        if (buf.a_type == AT_NULL) {
            break;  // End of auxiliary vector.
        }
        if (buf.a_type == AT_ENTRY) {
            entry_addr = (uintptr_t) buf.a_un.a_val;
            addr_of_entry_addr = (uintptr_t) v + offsetof(ElfW(auxv_t), a_un);
            break;
        }
        v++;
    }

    if (entry_addr == 0) {
        LOGE("failed to find AT_ENTRY in auxiliary vector for pid %d, cannot determine entry point",
             pid);
        return false;
    }
    LOGI("found program entry point at 0x%" PRIxPTR, entry_addr);

    // --- Step 3: Hijack Execution Flow ---
    // We replace the program's entry point with an invalid address. This causes a SIGSEGV
    // as soon as we resume the process, allowing us to regain control at the perfect time.
    LOGV("hijacking entry point to intercept execution");
    // For arm32 compatibility, we set the last bit to the same as the entry address.
    uintptr_t break_addr = (-0x05ec1cff & ~1) | (entry_addr & 1);  // An arbitrary invalid address.
    if (!write_proc(pid, addr_of_entry_addr, &break_addr, sizeof(break_addr))) {
        LOGE("failed to write hijack address to pid %d, injection aborted", pid);
        return false;
    }

    int status;

    while (true) {
        // Resume execution. We pass 0 to signal to suppress any pending SIGSTOPs.
        if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
            PLOGE("ptrace(PTRACE_CONT) failed");
            return false;
        }

        wait_for_trace(pid, &status, __WALL);

        // 1. Handle Process Death
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            LOGE("process died unexpectedly: %s", parse_status(status).c_str());
            return false;
        }

        // 2. Handle Stops
        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);

            if (sig == SIGSEGV) {
                // SUCCESS: We hit our trap.
                break;
            } else if (sig == SIGSTOP) {
                // NOISE: Spurious stop from PTRACE_ATTACH. Ignore and continue.
                continue;
            } else {
                // ERROR: Unexpected signal (e.g., SIGILL, SIGBUS). Abort.
                LOGE("process stopped for unexpected signal %s (%d)", sigabbrev_np(sig), sig);
                return false;
            }
        }
    }

    // Verify we are truly at the trap
    if (!get_regs(pid, regs)) {
        LOGE("failed to get registers after SIGSEGV for pid %d", pid);
        return false;
    }
    // Sanity check: ensure we stopped at our invalid address.
    if (static_cast<uintptr_t>(regs.REG_IP & ~1) != (break_addr & ~1)) {
        LOGE("process stopped at unexpected address 0x%lx, expected ~0x%" PRIxPTR, regs.REG_IP,
             break_addr);
        return false;
    }

    LOGI("successfully intercepted process %d at its entry point", pid);

    // --- Step 4: Remote Code Execution ---
    // First, restore the original entry point in memory.
    if (!write_proc(pid, addr_of_entry_addr, &entry_addr, sizeof(entry_addr))) {
        LOGE("FATAL: failed to restore original entry point, process %d will not recover", pid);
        return false;
    }

    // Backup the current registers before we start making remote calls.
    // It is vital we keep the original PSTATE intact in the backup, so
    // the original executable can securely validate its own BTI pad upon final resume.
    memcpy(&backup, &regs, sizeof(regs));

    if (!execute_remote_injection(pid, regs, lib_path, mode, hooked)) {
        return false;
    }

    // --- Step 5: Restore State ---
    // Set the instruction pointer back to the original entry address and restore all registers.
    backup.REG_IP = (long) entry_addr;
    LOGI("injection complete, restoring registers before resuming normal execution");
    if (!set_regs(pid, backup)) {
        LOGE("failed to restore original registers for pid %d", pid);
        return false;
    }

    return true;
}

bool inject_after_start(int pid, const char *lib_path, TraceMode mode, bool *hooked) {
    LOGI("starting late library injection for pid %d, library %s", pid, lib_path);

    struct user_regs_struct regs{}, backup{};
    if (!get_regs(pid, regs)) {
        LOGE("failed to get registers for pid %d, injection aborted", pid);
        return false;
    }

    // Backup current registers (this includes the current Instruction Pointer).
    memcpy(&backup, &regs, sizeof(regs));

    // The process was interrupted and is likely sleeping inside a syscall.
    // If we simply change REG_IP and continue, the kernel's syscall restart logic
    // will kick in and decrement the instruction pointer by 2 (x86) or 4 (ARM),
    // throwing execution into invalid padding bytes (SIGTRAP) before dlopen.
    // We must artificially clear the syscall state from our working registers.
#if defined(__x86_64__)
    regs.orig_rax = -1;
    regs.rax = 0;
#elif defined(__i386__)
    regs.orig_eax = -1;
    regs.eax = 0;
#elif defined(__arm__)
    regs.uregs[17] = -1;  // orig_r0
    regs.uregs[0] = 0;
#elif defined(__aarch64__)
    regs.regs[0] = 0;  // Clear x0 to prevent -ERESTARTSYS match in kernel
#endif

    // Execute the shared remote injection logic
    bool success = execute_remote_injection(pid, regs, lib_path, mode, hooked, backup.REG_IP);

    // Restore State directly, whether or not the injection worked: the target is running
    // with the registers we hijacked, and resuming it with those would send it to our fake
    // return address.
    // The instruction pointer (REG_IP) is already correct in the backup.
    LOGI("restoring registers before resuming normal execution");
    if (!set_regs(pid, backup)) {
        LOGE("failed to restore original registers for pid %d", pid);
        return false;
    }

    return success;
}

// Macro helper to check for specific ptrace stop events.
#define STOPPED_WITH(sig, event)                                                                   \
    (WIFSTOPPED(status) && WSTOPSIG(status) == (sig) && (status >> 16) == (event))

// Common wait routine to avoid repetition.
// Returns false if wait failed or process died unexpectedly.
static bool wait_for_process(int pid, int *status) {
    if (waitpid(pid, status, __WALL) < 0) {
        PLOGE("waitpid on pid %d", pid);
        return false;
    }
    return true;
}

/**
 * @brief Copies the library to a world-readable temporary file to bypass DAC restrictions.
 *
 * Kept for debugging: when the work directory is somewhere the target cannot read, point
 * perform_injection() at this instead of the packaged library to find out whether a failed
 * injection is a permission problem or something else. It is deliberately not wired into
 * the normal path -- it only relocates the library, while the control socket stays where it
 * is, so it cannot on its own make an unreachable work directory usable.
 *
 * @param src_path The original path (e.g., /data/system/neozygisk/lib64/libzygisk.so)
 * @return The path to the temporary file, or an empty string on failure.
 */
[[maybe_unused]] static std::string copy_to_temp(const std::string &src_path) {
    char tmp_path[] = "/data/local/tmp/zygisk_XXXXXX.so";

    // mkstemps securely creates the file with a random 6-character string replacing XXXXXX.
    // The '3' tells it to preserve the ".so" suffix.
    int fd_out = mkstemps(tmp_path, 3);
    if (fd_out < 0) {
        PLOGE("failed to create temporary file in /data/local/tmp");
        return "";
    }

    int fd_in = open(src_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd_in < 0) {
        PLOGE("failed to open source library: %s", src_path.c_str());
        close(fd_out);
        unlink(tmp_path);
        return "";
    }

    // Copy contents
    char buf[4096];
    ssize_t bytes_read;
    while ((bytes_read = read(fd_in, buf, sizeof(buf))) > 0) {
        if (write(fd_out, buf, bytes_read) != bytes_read) {
            PLOGE("failed to write to temporary library");
            close(fd_in);
            close(fd_out);
            unlink(tmp_path);
            return "";
        }
    }

    close(fd_in);
    close(fd_out);

    // Make the file world-readable (and executable) so UID 1000 (system_server) can load it.
    if (chmod(tmp_path, 0755) != 0) {
        PLOGE("failed to chmod temporary library %s", tmp_path);
    }

    LOGV("created temporary library copy at: %s", tmp_path);
    return std::string(tmp_path);
}

/**
 * @brief Injects the Zygisk library into the main thread.
 *
 * Shared logic between Seize and Attach methods.
 */
static bool perform_injection(int pid, TraceMode mode, bool *hooked) {
    std::string lib_path = zygiskd::GetTmpPath();
    lib_path += mode == TraceMode::INIT_AGENT ? "/lib" LP_SELECT("", "64") "/libinit_agent.so"
                                              : "/lib" LP_SELECT("", "64") "/libzygisk.so";
    bool process_started = mode == TraceMode::STANDALONE || mode == TraceMode::SYSTEM_SERVER ||
                           mode == TraceMode::INIT_AGENT;

    if (process_started) {
        return inject_after_start(pid, lib_path.c_str(), mode, hooked);
    }
    return inject_before_start(pid, lib_path.c_str(), mode, hooked);
}

// The injector scrubs task->ptrace_message with a seccomp event, which the kernel raises only
// for a tracer that asked for it: without this flag it answers -ENOSYS and skips the event.
// Kept out of the attach itself, since a kernel that refuses the flag would refuse the attach
// with it, and losing the scrub beats losing the injection.
static void arm_seccomp_events(int pid, int options) {
    if (!kernel_keeps_ptrace_message()) return;
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, options | PTRACE_O_TRACESECCOMP) == -1) {
        PLOGE("set PTRACE_O_TRACESECCOMP on pid %d", pid);
    }
}

/**
 * @brief Executes the GKI 2.0 Workaround and detaches.
 *
 * Advances the process by one syscall to clear internal kernel ptrace state
 * before finally detaching.
 */
static bool detach_with_gki_workaround(int pid, int detach_signal) {
    int status;
    LOGV("applying GKI 2.0 workaround (step syscall) before detach");

    // 1. Advance to next syscall entry/exit to clear signal-stop state
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
        PLOGE("ptrace(PTRACE_SYSCALL) on pid %d", pid);
        ptrace(PTRACE_DETACH, pid, 0, detach_signal);  // Try to detach anyway
        return false;
    }

    // 2. Wait for the syscall stop
    if (!wait_for_process(pid, &status)) {
        // If wait fails, force detach
        ptrace(PTRACE_DETACH, pid, 0, detach_signal);
        return false;
    }

    // 3. Clean detach
    if (ptrace(PTRACE_DETACH, pid, 0, detach_signal) == -1) {
        PLOGE("ptrace(PTRACE_DETACH) on pid %d", pid);
        return false;
    }
    return true;
}

// --- Strategy 1: PTRACE_SEIZE (Preferred) ---

static bool trace_with_seize(int pid, TraceMode mode, bool *hooked, bool require_idle,
                             bool *deferred) {
    LOGV("trying PTRACE_SEIZE on pid %d", pid);

    bool process_started = mode == TraceMode::STANDALONE || mode == TraceMode::SYSTEM_SERVER ||
                           mode == TraceMode::INIT_AGENT;

    int options = process_started ? 0 : PTRACE_O_EXITKILL;
    // PTRACE_O_EXITKILL ensures target dies if we crash, preventing a zombie state.
    if (ptrace(PTRACE_SEIZE, pid, 0, options) == -1) {
        // We do not return false here immediately; we let the caller handle errno.
        return false;
    }

    if (process_started) {
        // PTRACE_SEIZE does NOT stop the process. We must explicitly interrupt it.
        LOGV("late mode: sending PTRACE_INTERRUPT to pause the running process");
        if (ptrace(PTRACE_INTERRUPT, pid, 0, 0) == -1) {
            PLOGE("ptrace(PTRACE_INTERRUPT) on pid %d", pid);
            ptrace(PTRACE_DETACH, pid, 0, 0);
            return false;
        }
    }

    int status;
// Helper macro for local flow control
#define BAIL_AND_DETACH                                                                            \
    ptrace(PTRACE_DETACH, pid, 0, 0);                                                              \
    return false;

    // Wait for the initial Seize stop
    if (!wait_for_process(pid, &status)) return false;

    // Determine the expected stop signal.
    // Spawn flow (already SIGSTOPped): SIGSTOP + PTRACE_EVENT_STOP
    // Late flow (PTRACE_INTERRUPT):    SIGTRAP + PTRACE_EVENT_STOP
    bool valid_stop = process_started ? STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP)
                                      : STOPPED_WITH(SIGSTOP, PTRACE_EVENT_STOP);

    if (valid_stop) {
        if (require_idle) {
            user_regs_struct stopped{};
            if (!get_regs(pid, stopped)) {
                ptrace(PTRACE_DETACH, pid, 0, 0);
                return false;
            }
            if (!is_poll_syscall(stopped.REG_SYSNR) ||
                (static_cast<long>(stopped.REG_RET) != -EINTR &&
                 static_cast<long>(stopped.REG_RET) != -512 &&
                 static_cast<long>(stopped.REG_RET) != -513 &&
                 static_cast<long>(stopped.REG_RET) != -514 &&
                 static_cast<long>(stopped.REG_RET) != -516)) {
                LOGW("recovery target %d left its interruptible poll; skipping injection", pid);
                if (ptrace(PTRACE_DETACH, pid, 0, 0) == 0 && deferred) *deferred = true;
                return false;
            }
        }
        arm_seccomp_events(pid, options);

        // 1. Inject Payload
        if (!perform_injection(pid, mode, hooked)) {
            BAIL_AND_DETACH
        }

        if (process_started) {
            // We interrupted a thread of a live process instead of finding it parked in
            // SIGSTOP, so it needs no SIGCONT to wake up -- only a detach, which resumes it
            // exactly where it was. Detach here rather than leaving it to this process
            // exiting: the kernel would release the tracee either way, but only at a point
            // we no longer control, and a tracer that goes on to do anything else would
            // hold a live zygote or system_server stopped while it did.
            LOGV("late injection complete, detaching from pid %d", pid);
            if (ptrace(PTRACE_DETACH, pid, 0, 0) == -1) {
                // The injection itself succeeded, and the tracee is released anyway once
                // this process exits, so this is worth reporting but not failing over.
                PLOGE("ptrace(PTRACE_DETACH) on pid %d", pid);
            }
            return true;
        } else {
            LOGV("injection complete, starting signal continuation sequence");

            // 2. Send SIGCONT to the process
            if (kill(pid, SIGCONT) == -1) {
                PLOGE("kill(SIGCONT) on pid %d", pid);
                BAIL_AND_DETACH
            }

            // 3. Resume (PTRACE_CONT)
            if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
                PLOGE("ptrace(PTRACE_CONT) failed");
                BAIL_AND_DETACH
            }
            if (!wait_for_process(pid, &status)) return false;

            // 4. Expect SIGTRAP (caused by the signal interruption in Seize mode)
            if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP)) {
                if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
                    BAIL_AND_DETACH
                }
                if (!wait_for_process(pid, &status)) return false;

                // 5. Expect the actual SIGCONT delivery
                if (STOPPED_WITH(SIGCONT, 0)) {
                    LOGV("received expected SIGCONT");
                    // 6. Workaround + Detach
                    return detach_with_gki_workaround(pid, SIGCONT);
                } else {
                    LOGE("unexpected state after SIGTRAP: %s", parse_status(status).c_str());
                    BAIL_AND_DETACH
                }
            } else {
                LOGE("expected SIGTRAP after CONT, got: %s", parse_status(status).c_str());
                BAIL_AND_DETACH
            }
        }
    } else {
        LOGE("seize attached, but unexpected initial state: %s", parse_status(status).c_str());
        BAIL_AND_DETACH
    }

#undef BAIL_AND_DETACH
    return true;
}

// --- Strategy 2: PTRACE_ATTACH (Fallback) ---

static bool trace_with_attach(int pid, TraceMode mode, bool *hooked) {
    LOGV("trying PTRACE_ATTACH on pid %d", pid);

    // Classic attach. This sends SIGSTOP to the process immediately.
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) == -1) {
        PLOGE("ptrace(PTRACE_ATTACH) on pid %d", pid);
        return false;
    }

    int status;
    if (!wait_for_process(pid, &status)) {
        // If wait fails, we must try to detach or the process hangs forever
        ptrace(PTRACE_DETACH, pid, 0, 0);
        return false;
    }

    // Classic ATTACH results in a STOPPED status with SIGSTOP.
    // It does NOT use PTRACE_EVENT_STOP in the status bits usually.
    if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP) {
        int options = mode == TraceMode::SPAWN ? PTRACE_O_EXITKILL : 0;
        if (options != 0) {
            // Set EXITKILL for parity with SEIZE
            ptrace(PTRACE_SETOPTIONS, pid, 0, options);
        }
        arm_seccomp_events(pid, options);

        // 1. Inject Payload
        if (!perform_injection(pid, mode, hooked)) {
            ptrace(PTRACE_DETACH, pid, 0, 0);
            return false;
        }

        // 2. Detach
        // For classic attach, we don't need the SIGTRAP/SIGCONT dance because
        // we haven't manually sent a SIGCONT via kill().
        // The process is simply stopped by the attach.
        // We use the GKI workaround to ensure the detach is clean.
        // We pass SIGCONT to detach to ensure the process resumes.
        return detach_with_gki_workaround(pid, SIGCONT);

    } else {
        LOGE("attach succeeded but process state unexpected: %s", parse_status(status).c_str());
        ptrace(PTRACE_DETACH, pid, 0, 0);
        return false;
    }
}

/**
 * @brief Attaches to the target process and initiates the injection.
 *
 * Tries modern PTRACE_SEIZE first. If that fails with I/O error (EIO),
 * falls back to classic PTRACE_ATTACH.
 *
 * @return True on success, false on failure.
 */
bool trace_target(int pid, TraceMode mode, bool *hooked, bool require_idle, bool *deferred) {
    LOGI("attaching to pid %d in %s mode", pid, name_of(mode));
    if (hooked != nullptr) *hooked = false;
    if (deferred) *deferred = false;
    if (require_idle && !is_zygote_idle(pid)) {
        if (deferred) *deferred = true;
        return false;
    }

    // 1. Try SEIZE (Modern, robust handling of group stops)
    if (trace_with_seize(pid, mode, hooked, require_idle, deferred)) {
        LOGI("injected pid %d and detached, via PTRACE_SEIZE", pid);
        return true;
    }

    // 2. Check for fallback condition
    // PTRACE_SEIZE returns EIO if the process state prohibits seizing,
    // or sometimes if security modules interfere.
    if (!require_idle && mode != TraceMode::INIT_AGENT && errno == EIO) {
        LOGW("PTRACE_SEIZE failed with EIO, attempting fallback to PTRACE_ATTACH");

        if (trace_with_attach(pid, mode, hooked)) {
            LOGI("injected pid %d and detached, via PTRACE_ATTACH", pid);
            return true;
        }
    } else if (!deferred || !*deferred) {
        // If it wasn't EIO (e.g., EPERM, ESRCH), Attach will likely fail too,
        // or the error is fatal.
        PLOGE("PTRACE_SEIZE on pid %d", pid);
    }

    return false;
}
