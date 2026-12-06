#pragma once

#include <sys/types.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <set>
#include <utility>

#include "control_protocol.hpp"

class ZygoteAbiManager;

// Owns the entire observation/retry window. It never owns injector children
// or daemon confirmations: those remain in the monitor and ABI manager.
class ZygoteRecovery {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;
    using Attempt = uint64_t;

    bool schedule(TimePoint now = Clock::now()) {
        if (active(now) && !attempting_) return false;
        ++generation_;
        deadline_ = now + std::chrono::seconds(20);
        idle_.clear();
        attempting_ = false;
        return true;
    }

    void cancel() {
        ++generation_;
        deadline_.reset();
        idle_.clear();
        attempting_ = false;
    }

    bool active(TimePoint now = Clock::now()) {
        if (deadline_ && now >= *deadline_) cancel();
        return deadline_.has_value();
    }

    // Two consecutive observations are required for each new attempt.
    std::optional<Attempt> observe(TimePoint now, std::set<pid_t> idle) {
        if (!active(now) || attempting_) return std::nullopt;
        bool ready = false;
        for (auto pid : idle) ready |= idle_.contains(pid);
        idle_ = std::move(idle);
        if (!ready) return std::nullopt;
        attempting_ = true;
        return generation_;
    }

    void complete(Attempt attempt, RearmResult result, TimePoint now = Clock::now()) {
        // Rearm drains IPC; a new lifecycle event may schedule a new window or
        // stop recovery before it returns. An old result cannot change that.
        if (attempt != generation_) return;
        attempting_ = false;
        idle_.clear();
        if (!active(now)) return;
        switch (result) {
        case RearmResult::Deferred:
        case RearmResult::NoZygote:
        case RearmResult::Injecting:
            return;  // Keep the original deadline; retries never extend it.
        default:
            cancel();
        }
    }

    void tick(ZygoteAbiManager &abi);

private:
    std::optional<TimePoint> deadline_;
    std::set<pid_t> idle_;
    Attempt generation_ = 0;
    bool attempting_ = false;
};
