#include "zygote_abi.hpp"

#include <libgen.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <csignal>
#include <cstring>
#include <iterator>
#include <vector>

#include "daemon.hpp"
#include "logging.hpp"
#include "main.hpp"
#include "monitor.hpp"
#include "process.hpp"
#include "utils.hpp"

namespace {

// The daemon's length counts the terminator, so the payload carries a trailing NUL. Strip
// it where both senders converge, to keep the status file plain text.
std::string_view without_trailing_nuls(std::string_view text) {
    while (!text.empty() && text.back() == '\0') text.remove_suffix(1);
    return text;
}

/// How long one injection may take: an unanswered heartbeat costs the injector about five
/// seconds of retries, from inside the remote call.
constexpr int kAttachTimeoutMs = 20 * 1000;

/// Polls rather than blocks, so a wedged tracer cannot hold the monitor's only thread for
/// good. Returns the exit status, or -1 for a child that outlasted the wait and is left to
/// the SIGCHLD handler.
int wait_bounded(pid_t pid, int timeout_ms, AppMonitor& monitor) {
    constexpr int kStepMs = 50;
    for (int waited = 0; waited < timeout_ms; waited += kStepMs) {
        monitor.drain_init_events();
        int status = 0;
        pid_t done = waitpid(pid, &status, WNOHANG | __WALL);
        if (done == pid) return status;
        if (done == -1) {
            PLOGE("waitpid on injector %d", pid);
            return -1;
        }
        usleep(kStepMs * 1000);
    }
    LOGW("the injector for pid %d has not finished after %dms, leaving it to run", pid, timeout_ms);
    return -1;
}

/// A zygote the monitor caught at exec is parked in SIGSTOP until its injector seizes it,
/// and traced by that injector while it works. A second injector would fight the first, and
/// would fail with the library not yet mapped, which reads as a zygote needing a restart.
bool injection_in_flight(pid_t pid) {
    if (get_tracer_pid(pid) > 0) return true;
    char state = get_process_state(pid);
    return state == 'T' || state == 't';
}

}  // namespace

ZygoteAbiManager::ZygoteAbiManager(AppMonitor& monitor, bool is_64bit)
    : abi_name_(is_64bit ? "64" : "32"),
      program_path_(is_64bit ? "/system/bin/app_process64" : "/system/bin/app_process32"),
      monitor_(monitor) {
    const auto& module_dir = get_module_dir();
    tracer_path_ = module_dir + (is_64bit ? "/bin/zygisk-ptrace64" : "/bin/zygisk-ptrace32");
    daemon_path_ = module_dir + (is_64bit ? "/bin/zygiskd64" : "/bin/zygiskd32");
}

const Status& ZygoteAbiManager::get_status() const { return status_; }

bool ZygoteAbiManager::can_accept_confirmation() const {
    return status_.supported && status_.daemon_running && status_.daemon_pid > 0;
}

void ZygoteAbiManager::invalidate_daemon_session(std::string_view reason) {
    status_.daemon_running = false;
    status_.daemon_info.clear();
    status_.daemon_error_info.assign(reason);
    hooked_.clear();
    pending_injections_.clear();
    if (status_.zygote == ZygoteState::Injected || status_.zygote == ZygoteState::Injecting)
        status_.zygote = ZygoteState::NeedsRestart;
}

void ZygoteAbiManager::notify_injected(pid_t pid) {
    if (pid <= 0 || !can_accept_confirmation()) {
        LOGW("ignore stale Zygote confirmation for pid %d: daemon session unavailable", pid);
        return;
    }
    hooked_.insert(pid);
    status_.zygote = ZygoteState::Injected;
}

void ZygoteAbiManager::begin_injection(pid_t pid) {
    pending_injections_[pid] = status_.daemon_pid;
    status_.zygote = ZygoteState::Injecting;
}

bool ZygoteAbiManager::is_pending_injection(pid_t pid) const {
    const auto it = pending_injections_.find(pid);
    return it != pending_injections_.end() && can_accept_confirmation() &&
           it->second == status_.daemon_pid;
}

std::vector<pid_t> ZygoteAbiManager::recovery_candidates() {
    monitor_.reap_finished_injectors();
    std::vector<pid_t> candidates;
    for (auto pid : find_processes_by_exe(program_path_)) {
        if (get_ppid(pid) != 1 || !has_zygote_cmdline(pid) || hooked_.contains(pid) ||
            is_pending_injection(pid) || has_library_mapped(pid, "libzygisk.so"))
            continue;
        candidates.push_back(pid);
    }
    return candidates;
}

void ZygoteAbiManager::finish_injection(pid_t pid, int result) {
    auto it = pending_injections_.find(pid);
    if (it == pending_injections_.end()) return;  // Already reaped or invalidated.
    const pid_t session = it->second;
    pending_injections_.erase(it);
    if (session == status_.daemon_pid && WIFEXITED(result) && WEXITSTATUS(result) == TRACE_HOOKED &&
        get_program(pid) == program_path_ && can_accept_confirmation()) {
        notify_injected(pid);
    } else {
        LOGW("zygote %d injection not confirmed: %s", pid, parse_status(result).c_str());
        status_.zygote = ZygoteState::NeedsRestart;
    }
}

void ZygoteAbiManager::notify_reaped(pid_t pid) {
    const bool pending = pending_injections_.erase(pid) != 0;
    const bool confirmed = hooked_.erase(pid) != 0;
    if ((pending || confirmed) && hooked_.empty())
        status_.zygote =
            pending_injections_.empty() ? ZygoteState::NotInjected : ZygoteState::Injecting;
}

void ZygoteAbiManager::set_daemon_info(std::string_view info) {
    if (!can_accept_confirmation()) {
        LOGW("ignore daemon info without active daemon session");
        return;
    }
    status_.daemon_info = without_trailing_nuls(info);
    status_.daemon_error_info.clear();
}

void ZygoteAbiManager::set_daemon_crashed(std::string_view error) {
    if (status_.supported && status_.daemon_pid > 0)
        invalidate_daemon_session(without_trailing_nuls(error));
}

bool ZygoteAbiManager::is_in_crash_loop() {
    struct timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec - counter.last_start_time.tv_sec < ZygoteAbiManager::CRASH_LOOP_WINDOW_SECONDS) {
        counter.count++;
    } else {
        counter.count = 1;
    }
    counter.last_start_time = now;
    return counter.count >= ZygoteAbiManager::CRASH_LOOP_RETRY_COUNT;
}

bool ZygoteAbiManager::ensure_daemon_created(bool* started) {
    if (started) *started = false;
    if (status_.daemon_pid == -1) {
        // Nothing the previous daemon confirmed carries over: its socket, companions and
        // module memfds went with it. Keep NeedsRestart until rearm examines
        // potentially mapped-but-unconfirmed processes.
        hooked_.clear();
        if (status_.zygote == ZygoteState::Injected) status_.zygote = ZygoteState::NeedsRestart;
        auto pid = fork();
        if (pid < 0) {
            PLOGE("create daemon (abi=%s)", abi_name_);
            return false;
        }
        if (pid == 0) {
            // Bind the daemon's lifetime to this monitor: a daemon whose monitor is gone
            // is unreachable, since the next one rebinds the socket name from under it, and
            // would hold a retired session's memfds and companion sockets for good. The
            // signal survives execve; re-checking the parent closes the race where the
            // monitor exits before it was armed.
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (getppid() == 1) _exit(1);

            execl(daemon_path_.c_str(), daemon_path_.c_str(), "--workdir",
                  zygiskd::GetTmpPath().c_str(), nullptr);
            PLOGE("exec daemon %s", daemon_path_.c_str());
            exit(1);
        }
        status_.supported = true;
        status_.daemon_pid = pid;
        status_.daemon_running = true;
        if (started) *started = true;
    }
    return status_.daemon_running;
}

const char* ZygoteAbiManager::check_and_prepare_injection() {
    if (is_in_crash_loop()) {
        monitor_.request_stop("zygote crashed");
        return nullptr;
    }
    if (!ensure_daemon_created()) {
        monitor_.request_stop("daemon not running");
        return nullptr;
    }
    return tracer_path_.c_str();
}

bool ZygoteAbiManager::handle_daemon_exit_if_match(int pid, int process_status) {
    if (status_.supported && pid == status_.daemon_pid) {
        auto status_str = parse_status(process_status);
        LOGW("ZygoteAbiManager: daemon%s (pid %d) exited: %s", abi_name_, pid, status_str.c_str());
        // Losing the daemon is routine under a temp root: `ksud unload` SIGKILLs every
        // holder of a [ksu_driver] fd, and zygiskd holds one for its whole life.
        // On SIGCHLD, invalidate every confirmation belonging to the old
        // daemon session. The existing explicit rearm path performs a fresh
        // process scan; a library mapping alone is insufficient.
        const std::string reason = status_.daemon_running || status_.daemon_error_info.empty()
                                       ? status_str
                                       : status_.daemon_error_info;
        invalidate_daemon_session(reason);
        // Clear the pid so ensure_daemon_created() can start a replacement.
        status_.daemon_pid = -1;
        monitor_.update_status();
        return true;
    }
    return false;
}

ZygoteAbiManager::AttachResult ZygoteAbiManager::attach_running(pid_t pid, const char* mode_flag,
                                                                const char* what) {
    LOGI("rearm: attaching to running %s (pid %d)", what, pid);
    auto child = fork();
    if (child == -1) {
        PLOGE("fork injector for %s", what);
        return AttachResult::Failed;
    }
    if (child == 0) {
        execl(tracer_path_.c_str(), basename(tracer_path_.c_str()), "trace",
              std::to_string(pid).c_str(), mode_flag, nullptr);
        PLOGE("exec injector for %s", what);
        // Never signal the target from this path: it is live and carrying the running
        // system, so losing injection for it is recoverable where killing it is not.
        _exit(TRACE_FAILED);
    }

    // Waited for, unlike the boot path, which has the event loop to get back to: the
    // heartbeat and hook installation run inside the remote call, so the exit status covers
    // both, and this is the last moment the answer can be used. In the ptrace backend, child
    // stops may wait for the event loop; in the agent backend, drain pre-exec IPC during the
    // wait so those children can be captured before their bounded handshake expires.
    int status = wait_bounded(child, kAttachTimeoutMs, monitor_);
    if (status == -1) return AttachResult::Failed;
    if (!WIFEXITED(status)) {
        LOGE("rearm: the injector for %s (pid %d) died: %s", what, pid,
             parse_status(status).c_str());
        return AttachResult::Failed;
    }
    switch (WEXITSTATUS(status)) {
    case TRACE_HOOKED:
        hooked_.insert(pid);
        return AttachResult::Injected;
    case TRACE_DEFERRED:
        return strcmp(mode_flag, "--recover") == 0 ? AttachResult::Deferred : AttachResult::Failed;
    case TRACE_MAPPED_ONLY:
        LOGE("rearm: %s (pid %d) took our library but got no hooks", what, pid);
        return AttachResult::Failed;
    default:
        LOGE("rearm: the injector for %s (pid %d) failed", what, pid);
        return AttachResult::Failed;
    }
}

RearmResult ZygoteAbiManager::rearm(bool ignore_disable, bool steady_only) {
    // epoll may dispatch REARM before SIGCHLD in the same batch. Reap only
    // owned injector children; unfinished (including detached) ones stay pending.
    monitor_.reap_finished_injectors();
    // Every app process is a forked zygote that never execs, so the whole running system
    // reports this same executable: a zygote is one that init started and that argv says is
    // one. Parentage alone would also admit a daemon that backgrounded itself out of a boot
    // script, and the zygote hooks in a process that never forks an app. system_server is
    // the only forked child that is a target of its own, and the only one that renames
    // itself; an app zygote like webview_zygote inherits the hooks it was forked with.
    //
    // comm cannot identify the zygote: it rewrites its cmdline, which is what pidof
    // matches, but never calls prctl(PR_SET_NAME), so it still reports "main".
    pid_t system_server_pid = -1;
    std::vector<pid_t> zygote_pids;
    for (auto pid : find_processes_by_exe(program_path_)) {
        if (get_ppid(pid) == 1) {
            if (has_zygote_cmdline(pid)) {
                zygote_pids.push_back(pid);
            } else {
                LOGI("rearm: %s (pid %d) is not a zygote, skipping", program_path_.c_str(), pid);
            }
        } else if (get_comm(pid) == "system_server") {
            system_server_pid = pid;
        }
    }

    if (zygote_pids.empty()) {
        // A normal boot reaches this on every service stage, long before zygote exists. The
        // monitor already receives init lifecycle events and will catch it, with the daemon
        // it forks then, which is why nothing is started above.
        LOGI("rearm: no running zygote for %s, nothing to attach", program_path_.c_str());
        return RearmResult::NoZygote;
    }

    status_.supported = true;

    bool daemon_started = false;
    if (!ensure_daemon_created(&daemon_started)) {
        LOGE("rearm: daemon%s is not running", abi_name_);
        return RearmResult::Failed;
    }

    // ReadModules hands out snapshot-relative indices and companion connections.
    // Once a zygote is injected (or its injector is running), replacing that
    // snapshot closes live companions, including a system_server still inside
    // pre-specialize. Service rearm must be a no-op for that session. A real
    // ZygoteRestart already rescans after retiring the old framework.
    const bool live_snapshot = std::any_of(zygote_pids.begin(), zygote_pids.end(), [&](pid_t pid) {
        return injection_in_flight(pid) || is_pending_injection(pid) ||
               has_library_mapped(pid, "libzygisk.so");
    });
    // With no live snapshot, a daemon that outlived a module change still holds the
    // previous snapshot, so have it rescan before injection. One just forked needs none,
    // and asking it anyway would block this thread in Connect()'s retries until it binds
    // its socket -- unless this rearm wants the disabled modules too, which its startup
    // scan knew nothing about.
    if (live_snapshot) {
        LOGI(
            "rearm: keeping live module snapshot and companion connections; changes require a zygote restart");
    } else if ((!daemon_started || ignore_disable) && !zygiskd::RefreshModules(ignore_disable)) {
        LOGW("rearm: daemon%s could not refresh its module snapshot", abi_name_);
    }

    // A pid is handed out again once the kernel wraps around, so a confirmation is kept
    // only while the process it was given for is still one of the two that can earn one.
    for (auto it = hooked_.begin(); it != hooked_.end();) {
        bool live = *it == system_server_pid ||
                    std::find(zygote_pids.begin(), zygote_pids.end(), *it) != zygote_pids.end();
        it = live ? std::next(it) : hooked_.erase(it);
    }

    // The mapping lasts a zygote's whole life, so it tells a bare zygote from an injected
    // one. What it cannot tell is whether that injection installed hooks for the current
    // daemon session -- and we do not inject over a mapping that is already there, hooks or no
    // hooks.
    bool armed_any = false, hooked_any = false, injecting_any = false, deferred_any = false;
    bool zygote_needs_restart = false;
    for (auto pid : zygote_pids) {
        if (injection_in_flight(pid) || is_pending_injection(pid)) {
            LOGI("rearm: zygote (pid %d) has an injector of its own on it, leaving it alone", pid);
            injecting_any = true;
        } else if (!has_library_mapped(pid, "libzygisk.so")) {
            if (steady_only && !is_zygote_idle(pid)) {
                deferred_any = true;
                continue;
            }
            const auto result =
                attach_running(pid, steady_only ? "--recover" : "--standalone", "zygote");
            if (result == AttachResult::Injected) {
                armed_any = true;
            } else if (result == AttachResult::Deferred) {
                deferred_any = true;
            } else {
                zygote_needs_restart = true;
            }
        } else if (hooked_.count(pid) > 0) {
            LOGI("rearm: zygote (pid %d) is hooked already, skipping", pid);
            hooked_any = true;
        } else {
            LOGW("rearm: zygote (pid %d) carries our library with no hooks to show for it", pid);
            zygote_needs_restart = true;
        }
    }

    status_.zygote = zygote_needs_restart        ? ZygoteState::NeedsRestart
                     : (armed_any || hooked_any) ? ZygoteState::Injected
                     : injecting_any             ? ZygoteState::Injecting
                                                 : ZygoteState::NotInjected;
    LOGI("rearm: zygote%s is %s", abi_name_, name_of(status_.zygote));

    // system_server is only reachable this way, being forked without an exec, where a
    // normal boot specializes it inside an already-hooked zygote. It therefore comes after
    // zygote, never before. Gate it on a zygote this rearm hooked: one hooked earlier has
    // run server_specialize already, and firing it
    // twice re-enters every module's lifecycle, while one needing a restart takes
    // system_server with it. The library cannot answer this, since a normally specialized
    // system_server unmaps it on the way out.
    bool needs_restart = zygote_needs_restart;
    if (system_server_pid == -1) {
        LOGI("rearm: no running system_server");
    } else if (!armed_any) {
        LOGI("rearm: no zygote was armed here, leaving system_server (pid %d) alone",
             system_server_pid);
    } else if (attach_running(system_server_pid, "--system_server", "system_server") !=
               AttachResult::Injected) {
        // The same bind as a zygote with no hooks, and the same way out: a zygote restart
        // takes system_server with it.
        needs_restart = true;
    }

    monitor_.update_status();

    if (needs_restart) return RearmResult::NeedsRestart;
    if (deferred_any) return RearmResult::Deferred;
    if (armed_any) return RearmResult::Injected;
    return hooked_any || !injecting_any ? RearmResult::AlreadyHooked : RearmResult::Injecting;
}
