// SPDX-License-Identifier: BSD-3-Clause
// What the program is made of, and whether its file is as it was when it was
// signed. That check finds a damaged file. It cannot tell that the program is
// genuine, and no text here may say so: see signature.hpp.
#pragma once
#include "signature.hpp"

#include <functional>
#include <optional>
#include <thread>
#include <wx/event.h>
#include <wx/timer.h>

namespace npw {

class OpenDialogs;

// Reads the program's own file, which takes a while from a disc, in another thread.
class SelfCheck {
public:
    // done runs in the main thread, by an event of "to", which has to live
    // longer than this object. It may run again, see warn().
    SelfCheck(wxEvtHandler &to, std::function<void()> done);
    ~SelfCheck() = default;
    SelfCheck(const SelfCheck &) = delete;
    SelfCheck &operator=(const SelfCheck &) = delete;
    SelfCheck(SelfCheck &&) = delete;
    SelfCheck &operator=(SelfCheck &&) = delete;

    const std::optional<SignatureResult> &result() const { return result_; }     // empty: not finished
    // If the file is not as it should be, says so and asks. True: the user wants
    // to quit. When something else closes the window, "done" runs again later.
    bool warn(wxWindow *parent, const OpenDialogs &);

private:
    std::function<void()> done_;
    std::optional<SignatureResult> result_;
    struct Timer : wxTimer {
        explicit Timer(SelfCheck &c) : check(c) {}
        void Notify() override { check.done_(); }
        SelfCheck &check;
    } again_{*this};
    std::jthread thread_;            // the last member: it ends before the others go
};

void show_about(wxWindow *parent, const std::optional<SignatureResult> &);

// --check-signature. 0: the file is as signed; 1: it is not, or there is no
// signature; 2: this build has no signature check.
int print_signature_check();

} // namespace npw
