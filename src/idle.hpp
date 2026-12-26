// SPDX-License-Identifier: BSD-3-Clause
// When to lock an encrypted vault. Only arithmetic: the window owns the timer
// and passes the time in, so that tests need not wait.
#pragma once
#include <cerrno>
#include <chrono>
#include <ctime>
#include <system_error>

namespace npw {

// Both apply only while an encrypted vault is open. A bare vault has nothing to
// lock: its file is readable anyway.
constexpr std::chrono::seconds kIdleLock{5 * 60};
constexpr std::chrono::seconds kClipboardClear{30};

// Counts while the machine sleeps, and nobody can set it back. The wall clock
// can be set; CLOCK_MONOTONIC, which std::chrono::steady_clock uses, stops in
// sleep, and a laptop closed overnight would wake up unlocked.
struct BootClock {
    using duration = std::chrono::nanoseconds;
    using rep = duration::rep;
    using period = duration::period;
    using time_point = std::chrono::time_point<BootClock>;
    static constexpr bool is_steady = true;
    static time_point now() {
        timespec t{};
        if (clock_gettime(CLOCK_BOOTTIME, &t) != 0) throw std::system_error(errno, std::generic_category(), "CLOCK_BOOTTIME");
        return time_point(std::chrono::seconds(t.tv_sec) + std::chrono::nanoseconds(t.tv_nsec));
    }
};

class IdleDeadline {
public:
    using Time = BootClock::time_point;
    explicit IdleDeadline(BootClock::duration limit, Time now = BootClock::now()) : limit_(limit), end_(now + limit) {}

    bool passed(Time now = BootClock::now()) const { return now >= end_; }

    // The user did something. False when it is already too late: the first mouse
    // movement after a night's sleep comes before the timer, and must not count.
    [[nodiscard]] bool touch(Time now = BootClock::now()) {
        if (passed(now)) return false;
        end_ = now + limit_;
        return true;
    }

    // For the next timer, rounded up: a timer that fires early would only have
    // to be set again. Timers do not run in sleep, so also check on activity.
    std::chrono::milliseconds left(Time now = BootClock::now()) const {
        return passed(now) ? std::chrono::milliseconds(0) : std::chrono::ceil<std::chrono::milliseconds>(end_ - now);
    }

private:
    BootClock::duration limit_;
    Time end_;
};

} // namespace npw
