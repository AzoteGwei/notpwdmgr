// SPDX-License-Identifier: BSD-3-Clause
// What lies between a one-time password and its window: which time counts, how a
// code is written, and the counter in the vault. No GUI code in here.
#pragma once
#include "otp.hpp"
#include "vault.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace npw {

// The time for every code. An offline machine has nothing but its board clock,
// and half a minute is enough for a wrong code. The correction is on purpose
// only in memory: tomorrow the clock may be right, or wrong by something else.
class OtpClock {
public:
    static OtpClock &get();                             // the one of the program

    static std::int64_t machine();
    std::int64_t now() const { return machine() + offset_; }
    std::int64_t offset() const { return offset_; }     // seconds to add to this machine's clock
    void set_offset(std::int64_t);                      // beyond kMostOffset it stays there

    static constexpr std::int64_t kMostOffset = 1000LL * 365 * 24 * 60 * 60;

private:
    std::int64_t offset_ = 0;
};

// Older than this program: the board's battery is empty.
bool surely_wrong(std::int64_t unix_time);

// "30", "+30" or "-5".
std::optional<std::int64_t> parse_offset(std::string_view);
std::string offset_text(std::int64_t);                  // "+0:00:30", "-12:00:05"
// "2026-12-26 16:05:12" in this machine's time zone. The seconds may be missing,
// and the date too: then it is the day of `today`.
std::optional<std::int64_t> parse_local_time(std::string_view, std::int64_t today);
std::string local_time_text(std::int64_t);              // "2026-12-26 16:05:12 (UTC+08:00)"

// "123 456", "1234 5678". The five characters of Steam stay together.
Secret grouped(const Secret &code);
// The same width with dots, for a code that nobody has asked for yet.
Secret hidden_code(int digits);

// Something with "://" in it can only be meant as an address, never as a key.
bool is_address(std::string_view);

struct TakenCode {
    Secret code;
    std::uint64_t counter = 0;                          // that it was made with
};
// The next code of a counter-based password. The new counter is stored first:
// when that fails there is no code, because one that is shown twice is refused
// the second time. A counter that is ahead by one does no harm.
//
// No version is kept in the history. The key is the same, an old counter is
// worthless, and a version for every login would bury the changes that count.
TakenCode take_next_code(Vault &, Id);

} // namespace npw
