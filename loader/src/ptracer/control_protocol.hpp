#pragma once

#include <cstdint>

enum Command {
    START = 1,
    STOP = 2,
    EXIT = 3,
    // sent from daemon
    ZYGOTE_INJECTED = 4,
    DAEMON_SET_INFO = 5,
    DAEMON_SET_ERROR_INFO = 6,
    SYSTEM_SERVER_STARTED = 7,
    // The single late-start entry point, from the service stage, a late load or a root
    // shell: refresh the module snapshot and attach whatever is up and not yet hooked.
    REARM = 8
};

/// The control socket's wire format for the commands that carry something: the ones that
/// do not are sent as a bare Command.
struct [[gnu::packed]] CtlMessage {
    Command cmd;
    int length;
    char data[0];
};

/// The name a command is logged under. Values off the socket may be none of them.
inline const char *name_of(Command cmd) {
    switch (cmd) {
    case START:
        return "start";
    case STOP:
        return "stop";
    case EXIT:
        return "exit";
    case ZYGOTE_INJECTED:
        return "zygote_injected";
    case DAEMON_SET_INFO:
        return "daemon_set_info";
    case DAEMON_SET_ERROR_INFO:
        return "daemon_set_error_info";
    case SYSTEM_SERVER_STARTED:
        return "system_server_started";
    case REARM:
        return "rearm";
    default:
        return "unknown";
    }
}

/// What a rearm achieved. Sent back over the control socket as one byte, so the values are
/// part of that protocol.
enum class RearmResult : uint8_t {
    Failed = 0,
    /// Nothing is up yet. The monitor is seized on init and will catch zygote at exec.
    NoZygote,
    /// This rearm injected a bare zygote, and the daemon answered its heartbeat.
    Injected,
    /// Every zygote already carried hooks this monitor's daemon confirmed.
    AlreadyHooked,
    /// An injection the monitor started at exec is still running, and finishes on its own.
    Injecting,
    /// A zygote carries our library with no hooks, which we answer with a restart rather
    /// than injecting over a mapping that is already there.
    NeedsRestart,
};

inline const char *name_of(RearmResult result) {
    switch (result) {
    case RearmResult::NoZygote:
        return "no zygote";
    case RearmResult::Injected:
        return "injected";
    case RearmResult::AlreadyHooked:
        return "already hooked";
    case RearmResult::Injecting:
        return "injecting";
    case RearmResult::NeedsRestart:
        return "needs restart";
    default:
        return "failed";
    }
}
