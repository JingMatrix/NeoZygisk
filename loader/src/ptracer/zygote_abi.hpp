#pragma once

#include <sys/types.h>

#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "control_protocol.hpp"
#include "types.hpp"

class AppMonitor;

/// Holds the state of one ABI's zygote and daemon: crash-loop detection, daemon creation
/// and the pre-injection checks.
class ZygoteAbiManager {
public:
    static constexpr int CRASH_LOOP_RETRY_COUNT = 5;
    static constexpr int CRASH_LOOP_WINDOW_SECONDS = 30;

    ZygoteAbiManager(AppMonitor& monitor, bool is_64bit);

    bool handle_daemon_exit_if_match(int pid, int process_status);
    const char* check_and_prepare_injection();

    /// Live-attach to this ABI's zygote and to system_server if they are up and not yet
    /// hooked. Each attach started here is waited for, so the answer covers the heartbeat
    /// and the injector's hook installation result. The ignore_disable flag reaches the
    /// daemon's module scan when the snapshot can be refreshed safely, for the rearm that
    /// asked for it. With steady_only, an attach may instead be deferred.
    RearmResult rearm(bool ignore_disable, bool steady_only = false);

    const Status& get_status() const;

    void begin_injection(pid_t pid);
    bool is_pending_injection(pid_t pid) const;
    std::vector<pid_t> recovery_candidates();
    void finish_injection(pid_t pid, int status);
    void notify_reaped(pid_t pid);
    void set_daemon_info(std::string_view info);
    void set_daemon_crashed(std::string_view error);

    const char* const abi_name_;
    const std::string program_path_;

private:
    /// Only a completed injector can confirm hooks for the current daemon session.
    void notify_injected(pid_t pid);
    bool can_accept_confirmation() const;
    void invalidate_daemon_session(std::string_view reason);
    bool is_in_crash_loop();

    /// Starts this ABI's daemon if no live one is recorded. The started flag reports whether
    /// this call forked one, whose module snapshot is new and needs no refresh.
    bool ensure_daemon_created(bool* started = nullptr);

    enum class AttachResult { Injected, Deferred, Failed };

    /// Runs `tracer trace <pid> <mode_flag>` for one running process and waits for it.
    /// Returns whether the injector reported hooks, whether the attempt was deferred,
    /// or whether it failed. A failed attempt may leave the library mapped.
    AttachResult attach_running(pid_t pid, const char* mode_flag, const char* what);

    Status status_;
    StartCounter counter;

    /// The processes whose hooks were confirmed by an injector for the current daemon session,
    /// which is what tells a hooked zygote from one that merely has the library mapped.
    /// Dropped when the daemon session is invalidated or replaced.
    std::set<pid_t> hooked_;
    std::map<pid_t, pid_t> pending_injections_;

    /// Absolute paths, resolved once from /proc/self/exe. A hot install renames the live
    /// module directory into ksud's trash rather than deleting it, so a relative path would
    /// keep resolving and keep running the previous build until the next boot.
    std::string tracer_path_;
    std::string daemon_path_;
    AppMonitor& monitor_;
};
