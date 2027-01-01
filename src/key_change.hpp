// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "keys.hpp"

namespace npw {

// Read both copies on the vault thread. The worker checks the exact bytes to
// be saved, without an open vault or a window. Commit only after confirmation.
class KeyChange {
public:
    KeyChange(const Vault &, const Node &, Secret replacement);
    KeyChange(const Vault &, const Node &, const Version &);

    void check(const Keys &, const std::stop_token & = {});
    // False if the preview is missing, out of date or already used.
    bool commit(Vault &);

    const KeyDraft &before() const { return before_; }
    const KeyDraft &after() const { return after_; }
    bool restoring() const { return version_ != 0; }
    bool unreadable() const { return unreadable_; }
    std::string removed_reminder() const;

private:
    bool updates_expiration() const;

    Node node_;
    KeyDraft before_, after_;
    std::optional<Secret> damaged_;
    Id version_ = 0;
    bool unreadable_ = false;
    bool checked_ = false;
};

} // namespace npw
