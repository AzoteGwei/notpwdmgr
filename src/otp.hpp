// SPDX-License-Identifier: BSD-3-Clause
// One-time passwords: RFC 4226 (HOTP), RFC 6238 (TOTP) and Steam Guard.
// Knows nothing about vaults, windows, or the clock: the caller passes the time.
#pragma once
#include "secret.hpp"

#include <cstdint>
#include <exception>
#include <string>
#include <string_view>

namespace npw {

enum class OtpProblem : std::uint8_t {
    TooLong,        // the text is longer than any sensible address
    NotOtp,         // neither otpauth:// nor steam://
    BadType,        // otpauth://<something else>/, or an encoder this program does not know
    BadText,        // broken %-escape, control characters or invalid UTF-8 in a name
    Repeated,       // a parameter that decides the code is given twice
    NoSecret,
    BadSecret,      // not Base32 (nor Base64, for Steam)
    BadAlgorithm,
    BadDigits,
    BadPeriod,
    BadCounter,     // missing, not a number, or used up
    BadTime,        // before 1970: the machine's clock is wrong
    NotTimeBased,   // code_at() or seconds_left() on a counter-based password
};

// Carries no sentence on purpose: the window finds the words, in the user's language.
struct OtpError : std::exception {
    explicit OtpError(OtpProblem p) noexcept : problem(p) {}
    const char *what() const noexcept override { return "npw::OtpError"; }
    OtpProblem problem;
};

enum class OtpHash : std::uint8_t { Sha1, Sha256, Sha512 };

class Otp {
public:
    enum class Type : std::uint8_t { Totp, Hotp };
    static constexpr std::size_t kMaxText = 4096;
    static constexpr int kMaxPeriod = 24 * 60 * 60;
    static constexpr std::uint64_t kMaxCounter = INT64_MAX;

    // Reads otpauth://totp|hotp|steam/... and steam://SECRET. Never guesses: a
    // value that would lead to a wrong code is an error, not a default.
    static Otp parse(std::string_view text);
    // A bare secret as a web site shows it: TOTP, SHA-1, 6 digits, 30 seconds.
    // Steam's secrets may be Base32 or Base64, all others are Base32.
    static Otp from_secret(std::string_view text, bool steam = false);

    // What a person can change about a password whose key stays.
    struct Fields {
        Type type = Type::Totp;
        bool steam = false;             // fixes the hash, the digits and the period
        OtpHash hash = OtpHash::Sha1;
        int digits = 6;
        int period = 30;
        std::uint64_t counter = 0;
        std::string issuer, account;
        friend bool operator==(const Fields &, const Fields &) = default;
    };
    Fields fields() const;
    void change(const Fields &);                        // all or nothing; same limits as parse()
    // Settings of `other` that this program does not use, such as a picture's address.
    void keep_extras_of(const Otp &other);

    // The form to store. Every setting is written out, also the usual ones.
    // parse(to_uri()) gives the same password, and to_uri() of that the same bytes.
    Secret to_uri() const;

    Secret code_at(std::int64_t unix_time) const;
    int seconds_left(std::int64_t unix_time) const;     // 1 ... period
    Secret hotp(std::uint64_t counter) const;
    void next_counter();                                // after a HOTP code was used

    Type type() const noexcept { return type_; }
    bool steam() const noexcept { return steam_; }
    OtpHash hash() const noexcept { return hash_; }
    int digits() const noexcept { return digits_; }
    int period() const noexcept { return period_; }     // seconds
    std::uint64_t counter() const noexcept { return counter_; }
    std::string_view key() const noexcept { return key_.view(); }   // raw bytes
    Secret key_text() const;                                        // as web sites show it: Base32
    const std::string &issuer() const noexcept { return issuer_; }
    const std::string &account() const noexcept { return account_; }

private:
    Otp() = default;
    void read_label(std::string_view raw);
    void read_query(std::string_view query, bool steam_host);
    void read_key(std::string_view text);
    void check_length() const;
    void drop_extra(std::string_view name);

    Type type_ = Type::Totp;
    OtpHash hash_ = OtpHash::Sha1;
    bool steam_ = false;
    int digits_ = 6;
    int period_ = 30;
    std::uint64_t counter_ = 0;
    std::string issuer_, account_;
    Secret key_;
    Secret extra_;       // "&name=value..." that this program does not use, as it came
};

// Exposed for the tests with the published vectors.
Secret sha(OtpHash, std::string_view message);
Secret hmac(OtpHash, std::string_view key, std::string_view message);

} // namespace npw
