#pragma once

#include <sys/types.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

struct MapInfo {
    /// \brief The start address of the memory region.
    uintptr_t start;
    /// \brief The end address of the memory region.
    uintptr_t end;
    /// \brief The permissions of the memory region. This is a bit mask of the following values:
    /// - PROT_READ
    /// - PROT_WRITE
    /// - PROT_EXEC
    uint8_t perms;
    /// \brief Whether the memory region is private.
    bool is_private;
    /// \brief The offset of the memory region.
    uintptr_t offset;
    /// \brief The device number of the memory region.
    /// Major can be obtained by #major()
    /// Minor can be obtained by #minor()
    dev_t dev;
    /// \brief The inode number of the memory region.
    ino_t inode;
    /// \brief The path of the memory region.
    std::string path;

    /// \brief Scans /proc/self/maps and returns a list of \ref MapInfo entries.
    /// This is useful to find out the inode of the library to hook.
    /// \return A list of \ref MapInfo entries.
    static std::vector<MapInfo> Scan(const std::string &pid = "self");
};

/// The executable path, or an empty string on failure.
std::string get_program(int pid);

/// Reads /proc/<pid>/comm, the thread name, without the trailing newline. Not argv[0]: a
/// zygote reports "main" here, while system_server does set its name. Empty when unreadable.
std::string get_comm(pid_t pid);

/// Reads the parent pid from /proc/<pid>/status, or -1 when unreadable.
pid_t get_ppid(pid_t pid);

/// Reads /proc/<pid>/cmdline as the argument vector it stores. Unlike comm, this sees the
/// "zygote64" a zygote writes over its own argv[0]. Empty when unreadable.
std::vector<std::string> read_cmdline(pid_t pid);

/// Finds every live process whose /proc/<pid>/exe resolves to this path, the same key the
/// monitor's spawn path matches on, so the two agree. Callers separate zygotes from
/// system_server by comm, since it is a forked zygote with the same executable.
std::vector<pid_t> find_processes_by_exe(std::string_view exe);

/// Reads the single-letter state from /proc/<pid>/status: 'T' for a process stopped by a
/// signal, 't' for one in a ptrace stop. Zero when unreadable.
char get_process_state(pid_t pid);

/// Reads the pid tracing this process from /proc/<pid>/status: its pid, 0 when untraced, or
/// -1 when unreadable. Only one process may trace init. A replacement waits for the old
/// attachment to end as well as for the ownership lock; a closed socket alone is not enough.
pid_t get_tracer_pid(pid_t pid);

/// Tests whether argv says this is a zygote, in either of the two shapes it has. The
/// executable and init parentage are not enough: anything a boot script backgrounds is
/// reparented to init, and a framework's daemon is typically app_process under a
/// --nice-name. argv settles it -- init passes --zygote, and argv[0] becomes "zygote64" --
/// while comm stays "main" through both.
bool has_zygote_cmdline(pid_t pid);

/// Finds every running zygote of this build's own ABI, the only one it can inject.
std::vector<pid_t> find_zygotes();

/// Tests whether a process already has a library whose path contains this suffix mapped.
/// How the rearm path tells a bare process from an injected one, read from the tracee
/// itself rather than from monitor state a previous instance would not have shared. It says
/// nothing about hooks: successful injector completion is needed to confirm them.
bool has_library_mapped(pid_t pid, std::string_view suffix);

// Sampling gate only. The recovery tracer also verifies the stopped syscall.
bool is_zygote_idle(pid_t pid);

/// The module directory, resolved once from /proc/self/exe. Every path the monitor and the
/// tracer need is built from this, not from the working directory, which a reinstall
/// invalidates and a root shell never sets sensibly.
const std::string &get_module_dir();

std::string get_addr_mem_region(const std::vector<MapInfo> &info, uintptr_t addr);

/// The first matching zero-offset mapping, or nullptr if none is found.
void *find_module_base(const std::vector<MapInfo> &info, std::string_view suffix);
void *find_module_return_addr(const std::vector<MapInfo> &info, std::string_view suffix);
