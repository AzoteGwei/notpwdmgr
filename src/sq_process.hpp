// SPDX-License-Identifier: BSD-3-Clause
// The offline sq command line and its limits. All user data travels in inputs.
#pragma once
#include "pipe.hpp"

namespace npw {

constexpr std::size_t kSqSmallOutput = 4u << 20u;       // for keys, also with many signatures
constexpr std::chrono::seconds kSqTimeout{120};

RunResult run_sq(const std::string &program, std::vector<std::string> args, const std::vector<std::string_view> &inputs,
                 const std::stop_token &stop, RunLimits limits = {.out = kSqSmallOutput, .time = kSqTimeout});

} // namespace npw
