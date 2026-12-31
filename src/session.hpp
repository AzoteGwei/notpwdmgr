// SPDX-License-Identifier: BSD-3-Clause
// Watches over the time in which an encrypted vault is open: locks it when
// nobody uses the machine, and takes its content back from the clipboard.
#pragma once
#include "idle.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>
#include <wx/event.h>
#include <wx/modalhook.h>
#include <wx/string.h>
#include <wx/timer.h>

namespace npw {

// Every window that waits for an answer. Such a window has an event loop of its
// own, and below it on the stack are functions that still use the vault. So
// nothing may close the vault before all of these have returned.
class OpenDialogs : public wxModalDialogHook {
public:
    OpenDialogs() { Register(); }
    // Ends the windows from the innermost to the outermost, as if the user had
    // cancelled them, and refuses new ones until none is left. Then runs f from
    // the main event loop.
    void close_then(std::function<void()> f);
    bool closing() const { return static_cast<bool>(then_); }
    bool any() const { return !open_.empty(); }
    wxDialog *innermost() const { return open_.empty() ? nullptr : open_.back(); }
    // Titles of those that the last close_then() ended while something could be typed into them.
    const std::vector<wxString> &interrupted() const { return interrupted_; }
    // While this says true, nothing is closed: another thread uses the vault.
    void hold(bool on) { held_ = on; }
    bool held() const { return held_; }

protected:
    int Enter(wxDialog *) override;
    void Exit(wxDialog *) override;

private:
    void step();
    std::vector<wxDialog *> open_;
    std::vector<wxString> interrupted_;
    std::function<void()> then_;
    bool held_ = false;
    struct Timer : wxTimer {
        explicit Timer(OpenDialogs &d) : dialogs(d) {}
        void Notify() override { dialogs.step(); }
        OpenDialogs &dialogs;
    } timer_{*this};
};

// A lock ends the dialogs too, and what was typed there and not saved is lost.
// Reasons: a window left open would keep readable content on the screen and in
// memory, which is what the lock is there to prevent. Saving by itself would
// store half a sentence as a password. Nothing is lost silently: the page that
// asks for the passphrase names the windows, see interrupted().
class Session {
public:
    // lock: has to destroy the vault. Called from the main event loop, with no dialog open.
    explicit Session(std::function<void()> lock);
    ~Session();
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;
    Session(Session &&) = delete;
    Session &operator=(Session &&) = delete;

    void guard(bool encrypted_vault_is_open);
    // Changes even when the same file is reopened. Deferred actions must not
    // apply an item id from the previous vault to the new one.
    std::uint64_t generation() const { return generation_; }
    void lock();                     // now
    OpenDialogs &dialogs() { return dialogs_; }

private:
    struct Gtk;                      // what GTK calls
    void tick();
    void next_tick();
    void take_back();

    std::function<void()> lock_;
    OpenDialogs dialogs_;
    std::uint64_t generation_ = 0;
    std::optional<IdleDeadline> idle_, clipboard_;      // while there is something to wait for
    double x_ = 0, y_ = 0;           // of the pointer
    unsigned long signal_;
    struct Timer : wxTimer {
        explicit Timer(Session &s) : session(s) {}
        void Notify() override { session.tick(); }
        Session &session;
    } timer_{*this};
};

} // namespace npw
