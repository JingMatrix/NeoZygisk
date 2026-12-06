#include "process.hpp"

#include <dirent.h>
#include <libgen.h>
#include <limits.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <array>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <sstream>

#include "daemon.hpp"
#include "logging.hpp"

/**
 * @brief Scans and parses the /proc/[pid]/maps file for a given process.
 * @param pid The process ID to scan, as a string ("self" is also valid).
 * @return A vector of MapInfo structs, each representing a memory mapping.
 */
std::vector<MapInfo> MapInfo::Scan(const std::string &pid) {
    std::vector<MapInfo> info;
    const std::string file_name = "/proc/" + pid + "/maps";
    auto maps = std::unique_ptr<FILE, decltype(&fclose)>{fopen(file_name.c_str(), "r"), &fclose};

    if (!maps) {
        PLOGE("fopen %s", file_name.c_str());
        return info;
    }

    char *line = nullptr;
    size_t len = 0;
    while (getline(&line, &len, maps.get()) > 0) {
        // Line format: start-end perms offset dev:minor inode pathname
        uintptr_t start, end, off;
        ino_t inode;
        unsigned int dev_major, dev_minor;
        std::array<char, 5> perm{};  // rwxp\0
        int path_off;

        if (sscanf(line, "%" PRIxPTR "-%" PRIxPTR " %4s %" PRIxPTR " %x:%x %lu %n", &start, &end,
                   perm.data(), &off, &dev_major, &dev_minor, &inode, &path_off) != 7)
            continue;

        // Find the start of the pathname, skipping spaces.
        while (path_off > 0 && isspace(line[path_off])) path_off++;

        // Trim trailing newline from path.
        if (auto nl = strchr(line + path_off, '\n'); nl != nullptr) *nl = '\0';

        auto &ref = info.emplace_back(MapInfo{start, end, 0, perm[3] == 'p', off,
                                              static_cast<dev_t>(makedev(dev_major, dev_minor)),
                                              inode, line + path_off});
        if (perm[0] == 'r') ref.perms |= PROT_READ;
        if (perm[1] == 'w') ref.perms |= PROT_WRITE;
        if (perm[2] == 'x') ref.perms |= PROT_EXEC;
    }
    free(line);
    return info;
}

/**
 * @brief Finds the memory region containing an address and formats its details.
 * @param info A vector of memory maps for the process. Should be const.
 * @param addr The address to look for.
 * @return A formatted string like "/path/to/lib.so r-x", or "<unknown>".
 */
std::string get_addr_mem_region(const std::vector<MapInfo> &info, uintptr_t addr) {
    for (const auto &map : info) {
        if (map.start <= addr && map.end > addr) {
            std::ostringstream ss;
            ss << map.path << " ";
            ss << ((map.perms & PROT_READ) ? 'r' : '-');
            ss << ((map.perms & PROT_WRITE) ? 'w' : '-');
            ss << ((map.perms & PROT_EXEC) ? 'x' : '-');
            return ss.str();
        }
    }
    return "<unknown>";
}

/**
 * @brief Finds a suitable address within a module to use as a return address for remote calls.
 *        This heuristic looks for the first non-executable segment of the library.
 *        Using such an address ensures that when our remote call "returns", it traps
 *        with a SIGSEGV instead of executing unknown code, allowing us to regain control.
 */
void *find_module_return_addr(const std::vector<MapInfo> &info, std::string_view suffix) {
    for (const auto &map : info)
        if ((map.perms & PROT_EXEC) == 0 && map.path.ends_with(suffix)) return (void *) map.start;
    return nullptr;
}

/**
 * @brief Finds the base address of a loaded module (the first mapping with zero offset).
 */
void *find_module_base(const std::vector<MapInfo> &info, std::string_view suffix) {
    for (const auto &map : info)
        if (map.offset == 0 && map.path.ends_with(suffix)) return (void *) map.start;
    return nullptr;
}

/**
 * @brief Gets the executable path of a process from /proc/[pid]/exe.
 * @return The path to the executable, or an empty string on failure.
 */
std::string get_program(int pid) {
    std::string path = "/proc/";
    path += std::to_string(pid);
    path += "/exe";
    constexpr const auto SIZE = 256;
    char buf[SIZE + 1];
    auto sz = readlink(path.c_str(), buf, SIZE);
    if (sz == -1) {
        PLOGE("readlink /proc/%d/exe", pid);
        return "";
    }
    buf[sz] = 0;
    return buf;
}

/**
 * @brief Returns the module directory, resolved once from /proc/self/exe
 *        ($MODDIR/bin/zygisk-ptrace64 -> $MODDIR).
 *
 * Nothing the monitor needs may be named relative to the working directory. A hot install
 * renames the live module directory into ksud's trash, so a monitor that inherited it keeps
 * resolving to the retired copy until the next boot deletes it; the late-load entry point is
 * a root shell, whose working directory is wherever the user happened to be. Pinned on first
 * use so the answer stays the path the running binary was started from.
 */
const std::string &get_module_dir() {
    static const std::string dir = [] {
        char exe_path[PATH_MAX];
        const auto len = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
        if (len == -1) {
            PLOGE("readlink /proc/self/exe");
            return std::string(".");
        }
        exe_path[len] = '\0';
        // .../bin/zygisk-ptrace64 -> .../bin -> $MODDIR. Nesting is safe: bionic's dirname()
        // returns a buffer it owns and accepts one back as input.
        return std::string(dirname(dirname(exe_path)));
    }();
    return dir;
}

/**
 * @brief Reads /proc/[pid]/comm, without the trailing newline.
 */
std::string get_comm(pid_t pid) {
    const auto path = "/proc/" + std::to_string(pid) + "/comm";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (!file) return "";

    char buf[64];
    if (!fgets(buf, sizeof(buf), file.get())) return "";

    std::string comm(buf);
    while (!comm.empty() && (comm.back() == '\n' || comm.back() == '\0')) comm.pop_back();
    return comm;
}

/**
 * @brief Reads /proc/[pid]/cmdline as the argument vector it stores.
 */
std::vector<std::string> read_cmdline(pid_t pid) {
    std::vector<std::string> argv;
    const auto path = "/proc/" + std::to_string(pid) + "/cmdline";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (!file) return argv;

    // The arguments are NUL-separated. A process that rewrote argv[0] with a shorter name
    // leaves the rest of the original block zeroed, so empty entries are dropped rather
    // than reported as arguments.
    std::string arg;
    int ch;
    while ((ch = fgetc(file.get())) != EOF) {
        if (ch == '\0') {
            if (!arg.empty()) argv.push_back(arg);
            arg.clear();
        } else
            arg.push_back(static_cast<char>(ch));
    }
    if (!arg.empty()) argv.push_back(arg);
    return argv;
}

/**
 * @brief Reads the parent pid from /proc/[pid]/status.
 *
 * Parsed from status rather than stat, whose second field is a parenthesised comm that may
 * itself contain spaces and parentheses and so cannot be field-split safely.
 */
pid_t get_ppid(pid_t pid) {
    const auto path = "/proc/" + std::to_string(pid) + "/status";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (!file) return -1;

    char line[256];
    while (fgets(line, sizeof(line), file.get())) {
        int ppid = -1;
        if (sscanf(line, "PPid: %d", &ppid) == 1) return ppid;
    }
    return -1;
}

/**
 * @brief Finds every live process whose /proc/[pid]/exe resolves to the given path.
 */
std::vector<pid_t> find_processes_by_exe(std::string_view exe) {
    std::vector<pid_t> found;

    auto dir = std::unique_ptr<DIR, decltype(&closedir)>(opendir("/proc"), &closedir);
    if (!dir) {
        PLOGE("opendir /proc");
        return found;
    }

    while (auto *entry = readdir(dir.get())) {
        char *end = nullptr;
        errno = 0;
        const long value = strtol(entry->d_name, &end, 10);
        if (*end != '\0' || errno != 0 || value <= 0) continue;

        // Read the link directly instead of going through get_program(), which logs on
        // every failure. Most /proc entries here are processes we cannot or need not
        // inspect, so a failure is the normal case and not worth reporting.
        const std::string path = "/proc/" + std::string(entry->d_name) + "/exe";
        char buf[PATH_MAX];
        const auto count = readlink(path.c_str(), buf, sizeof(buf) - 1);
        if (count == -1) continue;
        buf[count] = '\0';

        if (exe == buf) found.push_back(static_cast<pid_t>(value));
    }

    return found;
}

/**
 * @brief Tests whether a library whose path contains the given suffix is mapped into a process.
 */
bool has_library_mapped(pid_t pid, std::string_view suffix) {
    for (const auto &info : MapInfo::Scan(std::to_string(pid)))
        if (info.path.find(suffix) != std::string::npos) return true;
    return false;
}

/**
 * @brief Reads the single-letter process state from /proc/[pid]/status.
 */
char get_process_state(pid_t pid) {
    const auto path = "/proc/" + std::to_string(pid) + "/status";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (!file) return '\0';

    char line[256];
    while (fgets(line, sizeof(line), file.get())) {
        char state = '\0';
        if (sscanf(line, "State: %c", &state) == 1) return state;
    }
    return '\0';
}

/**
 * @brief Reads the tracer pid from /proc/[pid]/status.
 */
pid_t get_tracer_pid(pid_t pid) {
    const auto path = "/proc/" + std::to_string(pid) + "/status";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (!file) return -1;

    char line[256];
    while (fgets(line, sizeof(line), file.get())) {
        int tracer = -1;
        if (sscanf(line, "TracerPid: %d", &tracer) == 1) return tracer;
    }
    return -1;
}

/**
 * @brief Tests whether argv says a process is a zygote.
 */
bool has_zygote_cmdline(pid_t pid) {
    const auto argv = read_cmdline(pid);
    if (argv.empty()) return false;

    std::string_view name = argv.front();
    if (auto slash = name.rfind('/'); slash != std::string_view::npos)
        name.remove_prefix(slash + 1);
    if (name.starts_with("zygote")) return true;

    for (const auto &arg : argv)
        if (arg == "--zygote") return true;
    return false;
}

/**
 * @brief Finds every running zygote of this build's own ABI.
 */
std::vector<pid_t> find_zygotes() {
    std::vector<pid_t> found;
    for (auto pid : find_processes_by_exe(kZygoteProgram))
        if (get_ppid(pid) == 1 && has_zygote_cmdline(pid)) found.push_back(pid);
    return found;
}

bool is_zygote_idle(pid_t pid) {
    if (get_ppid(pid) != 1 || !has_zygote_cmdline(pid) || get_tracer_pid(pid) != 0 ||
        !has_library_mapped(pid, "/libart.so"))
        return false;
    char wait[80]{};
    const auto path = "/proc/" + std::to_string(pid) + "/wchan";
    FILE *file = fopen(path.c_str(), "re");
    if (!file) return false;
    const bool read = fgets(wait, sizeof(wait), file) != nullptr;
    fclose(file);
    if (!read) return false;
    wait[strcspn(wait, "\n")] = '\0';
    const bool poll = strcmp(wait, "do_sys_poll") == 0 || strcmp(wait, "do_poll") == 0 ||
                      strcmp(wait, "ep_poll") == 0 || strcmp(wait, "do_epoll_wait") == 0;
    if (!poll) return false;
    bool server_exists = false;
    for (const char *exe : {"/system/bin/app_process64", "/system/bin/app_process32"}) {
        for (auto server : find_processes_by_exe(exe)) {
            if (get_comm(server) != "system_server") continue;
            const pid_t parent = get_ppid(server);
            if (parent == pid ||
                (parent > 1 && get_ppid(parent) == 1 && has_zygote_cmdline(parent) &&
                 get_program(parent) != get_program(pid)))
                server_exists = true;
        }
    }
    return server_exists;
}
