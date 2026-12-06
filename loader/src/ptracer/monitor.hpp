#pragma once

#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <chrono>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "control_protocol.hpp"
#include "event_loop.hpp"
#include "types.hpp"
#include "zygote_abi.hpp"
#include "zygote_recovery.hpp"

// Helper to check ptrace status.
inline bool stopped_with(int status, int sig, int event) {
    return WIFSTOPPED(status) && (status >> 8 == (sig | (event << 8)));
}

/**
 * @brief Defines the main application class for the NeoZygisk init monitor.
 *
 * This file contains the primary architectural components of the monitor daemon.
 * The core design is a single-threaded, event-driven application encapsulated
 * within the `AppMonitor` class.
 *
 * @section Architecture Overview
 *
 * The monitor's architecture is designed for stability and clarity. It revolves
 * around a central EventLoop that dispatches events to specialized, private
 * handler classes. These handlers translate low-level system events into high-level
 * commands for the main AppMonitor to process.
 *
 *
 *                       +-----------------------------------------+
 *                       |              KERNEL SPACE               |
 *                       +-----------------------------------------+
 *                            ^               ^                ^
 *                            | (ptrace)      | (signals)      | (socket I/O)
 *                            |               |                |
 *  +---------------------------------------------------------------------------------------+
 *  |                       USER SPACE (The Monitor Process)                                |
 *  |                                                                                       |
 *  |  +---------------------------------------------------------------------------------+  |
 *  |  | AppMonitor Class                                                                |  |
 *  |  | Additional handlers: InitEventHandler, InitEventSweepHandler                    |  |
 *  |  |  +--------------------------+        +--------------------------------------+   |  |
 *  |  |  |        EventLoop         | <------|       Registers self with loop       |   |  |
 *  |  |  |--------------------------|        +--------------------------------------+   |  |
 *  |  |  |                          |                            |                      |  |
 *  |  |  | .Loop() method blocks,   |          (private members) |                      |  |
 *  |  |  |   waiting for events...  |       +--------------------+-------------------+  |  |
 *  |  |  |                          |       |                    |          (ptrace) |  |  |
 *  |  |  +-- dispatches events to --+       V                    V                   |  |  |
 *  |  |              |                +---------------+    +----------------+        |  |  |
 *  |  |              +--------->      | SocketHandler |    | SigChldHandler |<-------+  |  |
 *  |  |                               +---------------+    +----------------+           |  |
 *  |  |                                     ^                      ^                    |  |
 *  |  +-------------------------------------|----------------------|--------------------+  |
 *  |                                        | (calls public API)   | (calls public API)    |
 *  |                                        V                      V                       |
 *  |  +---------------------------------------------------------------------------------+  |
 *  |  |       AppMonitor Public Interface (request_stop(), update_status(), etc.)       |  |
 *  |  +---------------------------------------------------------------------------------+  |
 *  |                                        |                                              |
 *  |                                        | delegates ABI-specific logic to...           |
 *  |                                        V                                              |
 *  |                             +------------------------+    +------------------+        |
 *  |                             |   ZygoteAbiManager     |    |  ZygoteRecovery  |        |
 *  |                             |       (zygote_)        |    |                  |        |
 *  |                             +------------------------+    +------------------+        |
 *  |                                                                                       |
 *  +---------------------------------------------------------------------------------------+
 *                ^                           ^                              ^
 *                |                           |                              |
 *          +-----------+               +-----------+                 +--------------+
 *          | User/CLI  |               |   Zygote  |                 | File System  |
 *          | (ctl cmd) |               |(fork/exec)|                 | (module.prop)|
 *          +-----------+               +-----------+                 +--------------+
 *
 * The diagram shows the ptrace fallback; the resident agent reports through InitEventHandler.
 *
 * @section Component Roles
 *
 * 1.  **AppMonitor**: The central orchestrator and owner of all other components. It holds the
 *     application's high-level state (like `tracing_state_`) and exposes a clean public API for
 *     state transitions (e.g., `request_stop()`). It delegates ABI-specific tasks.
 *
 * 2.  **EventLoop**: A simple, generic, and passive engine. Its only job is to wait efficiently
 *     on multiple file descriptors (using `epoll`) and to wake up the correct handler when an
 *     event occurs. It is completely unaware of `ptrace`, Zygote, or sockets.
 *
 * 3.  **SocketHandler** (Private Nested Class): An internal implementation detail of AppMonitor. It
 *     owns the UNIX domain socket file descriptor. Its role is to listen for incoming user
 *     commands, parse the raw data, and translate them into clear, high-level calls to the
 *     AppMonitor's public interface (e.g., `monitor_.request_exit()`).
 *
 * 4.  **SigChldHandler** (Private Nested Class): Owns `signalfd`, traces child processes
 *     (including the ptrace fallback), and handles injector completion events.
 *
 * 5.  **ZygoteAbiManager**: A helper class that encapsulates all the state (`Status`, counters) and
 *     behavior (daemon creation, crash-loop detection) for a single architecture (64-bit or
 *     32-bit). This prevents code duplication and cleanly separates the logic for managing each
 *     Zygote type.
 *
 * 6.  **InitEventHandler** (Private Nested Class): Receives authenticated init lifecycle
 *     notifications over its socket.
 *
 * 7.  **InitEventSweepHandler** (Private Nested Class): Owns the timer for candidate expiry
 *     and bounded recovery checks.
 *
 * 8.  **ZygoteRecovery**: Tracks observation and retry windows without owning injectors
 *     or daemon confirmations.
 *
 * The ownership lock outlives the event handlers; readiness and shutdown belong to
 * AppMonitor, not to EventLoop.
 */

class AppMonitor {
public:
    static constexpr char SOCKET_NAME[] = "init_monitor";

    AppMonitor();
    ~AppMonitor();

    // Public Lifecycle Methods
    bool prepare_environment();
    void run();

    // Public Interface for state changes and notifications
    void update_status();
    void request_start();
    void request_stop(std::string reason);
    void request_exit();
    /// The result is what the caller over the control socket is answered with.
    /// Attaches to whatever is up and not yet hooked, refreshing the module snapshot when safe.
    RearmResult request_rearm(bool ignore_disable);

    // Used during a bounded synchronous attach to keep pre-exec IPC responsive.
    void drain_init_events();
    void reap_finished_injectors();

private:
    class SocketHandler : public EventHandler {
    public:
        explicit SocketHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        int GetFd() override;
        void HandleEvent(EventLoop &, uint32_t) override;
        ~SocketHandler() override;

    private:
        /// Sends a rearm verdict back to the sender of the command, when it bound an
        /// address to receive one on.
        void answer(const sockaddr_un &peer, socklen_t peerlen, RearmResult result);
        AppMonitor &monitor_;
        std::vector<uint8_t> buf_;
        int sock_fd_ = -1;
    };

    // Sole owner of injector-child routing, whether waitpid is driven by
    // SIGCHLD or by rearm's nonblocking completion check.
    class SigChldHandler : public EventHandler {
    public:
        explicit SigChldHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        bool adopt_exec_child(pid_t pid);
        void SweepCandidates();
        void ReapFinishedInjectors();
        int GetFd() override;
        void HandleEvent(EventLoop &, uint32_t) override;
        ~SigChldHandler() override;

    private:
        void handleChildEvent(int pid, int &status);
        void handleParentEvent(int pid, int &status);
        void handleNewProcess(int pid);
        void handleTracedProcess(int pid, int &status);
        bool handleLateExec(int pid, int &status);
        // returns true if the process was promoted or handled by the hand-off path,
        // false if the caller should detach it
        bool handleExecEvent(int pid, int &status);

        AppMonitor &monitor_;
        int signal_fd_ = -1;
        int status_ = 0;
        std::set<pid_t> process_;
        std::set<pid_t> stub_processes_;
        std::map<pid_t, std::chrono::steady_clock::time_point> deadlines_;
        std::set<pid_t> detaching_;
        std::map<pid_t, pid_t> injectors_;
    };

    // Credential-authenticated IPC from the resident init payload.
    class InitEventHandler : public EventHandler {
    public:
        explicit InitEventHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        void Close();
        int GetFd() override;
        void HandleEvent(EventLoop &, uint32_t) override;
        ~InitEventHandler();

    private:
        AppMonitor &monitor_;
        int sock_fd_ = -1;
        bool owns_socket_ = false;
        std::string socket_path_;
    };

    class InitEventSweepHandler : public EventHandler {
    public:
        explicit InitEventSweepHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        int GetFd() override;
        void HandleEvent(EventLoop &, uint32_t) override;
        ~InitEventSweepHandler() override;

    private:
        AppMonitor &monitor_;
        int timer_fd_ = -1;
    };

    bool acquire_lock();
    bool publish_ready();
    void finish_bootstrap(int status);
    bool load_status_metadata();
    bool enter_ptrace_fallback(std::string reason, bool attempted_agent);
    void schedule_recovery();
    void sweep_recovery();
    void write_abi_status_section(std::string &status_text, std::string &daemon_detail,
                                  const Status &daemon_status);

    struct MonitorLock {
        int fd = -1;
        ~MonitorLock();
    };
    // First declared, last released: holds ownership through handler teardown.
    MonitorLock ownership_;

    // Owned Components (Declaration order must match initializer list)
    EventLoop event_loop_;
    SocketHandler socket_handler_;
    SigChldHandler ptrace_handler_;
    InitEventHandler init_event_handler_;
    InitEventSweepHandler init_event_sweep_handler_;
    ZygoteAbiManager zygote_;
    ZygoteRecovery recovery_;

    // Private State
    TracingState tracing_state_;
    enum class InitBackend { Bootstrapping, Agent, Ptrace };
    InitBackend init_backend_ = InitBackend::Bootstrapping;
    bool ptrace_fallback_ = false;
    pid_t init_injector_ = -1;
    std::string monitor_stop_reason_;
    // The status readout, in the order it is rendered: the module's own metadata, then
    // the live state, then whatever the daemon reports, then the closing description.
    std::string prop_path_;
    std::string metadata_section_;
    std::string description_;
};
