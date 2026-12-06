#pragma once

#include "control_protocol.hpp"
#include "trace.hpp"

void init_monitor();

/// Attaches to one process, maps the selected payload into it and calls its entry point.
/// The hooked flag reports whether the injector installed hooks; a mapped-only result
/// may leave the library mapped even though hooks were not installed.
/// Deferred is set only before injection, with no mapping or register changes
/// left behind and no remaining ptrace attachment.
bool trace_target(int pid, TraceMode mode, bool *hooked = nullptr, bool require_idle = false,
                  bool *deferred = nullptr);

/// The exit status of `tracer trace`, which is how the monitor learns what it achieved.
enum TraceExit {
    TRACE_HOOKED = 0,
    TRACE_FAILED = 1,
    TRACE_MAPPED_ONLY = 2,
    TRACE_ROLLBACK_FAILED = 3,
    TRACE_DEFERRED = 4
};

/// Reports whether a monitor is currently bound to the control socket. The socket file
/// outlives whoever bound it, so its presence proves nothing; connecting to it does.
bool monitor_is_running();

/// Sends one command to the running monitor, retrying briefly. Returns false when no
/// monitor could be reached.
bool send_control_command(Command cmd);

/// Sends `rearm` and waits for the answer the monitor sends once it is done. Failed when
/// no monitor could be reached, or none answered in time.
RearmResult send_rearm_command(bool ignore_disable);
