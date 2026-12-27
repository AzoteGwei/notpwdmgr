// SPDX-License-Identifier: BSD-3-Clause
// Writes a file that the user asked for, outside the vault.
#pragma once
#include <stop_token>
#include <string>
#include <string_view>
#include <system_error>

namespace npw {

// Writes beside the target first, so that a failure leaves an older file of that
// name as it was. Only the user can read the new one. Besides the system's errors:
// - operation_canceled: a stop was requested
// - text_file_busy: the target is a vault that is open, here or in another window
std::error_code save_whole(const std::string &path, std::string_view data, const std::stop_token & = {});

} // namespace npw
