// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "key_change.hpp"

class wxWindow;

namespace npw {

// Stays modal until the candidate is checked and the user accepts or cancels.
bool review_key_change(wxWindow *, Vault &, KeyChange);

} // namespace npw
