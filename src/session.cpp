// SPDX-License-Identifier: BSD-3-Clause
#include "session.hpp"
#include "ui.hpp"

#include <algorithm>
#include <gtk/gtk.h>
#include <utility>
#include <wx/textctrl.h>
#include <wx/clipbrd.h>
#include <wx/dialog.h>
#include <wx/evtloop.h>
#include <wx/filedlg.h>
#include <wx/msgdlg.h>

namespace npw {
namespace {

// wxWidgets handles some events in the middle of a function, for example when it
// waits for another program's clipboard.
bool inside_yield() {
    const wxEventLoopBase *loop = wxEventLoopBase::GetActive();
    return loop && loop->IsYielding();
}

// A menu has a loop of its own too. True when there was one.
bool close_menu() {
    GtkWidget *grab = gtk_grab_get_current();
    if (!grab || !g_type_check_instance_is_a(reinterpret_cast<GTypeInstance *>(grab), GTK_TYPE_MENU_SHELL)) return false;
    gtk_menu_shell_cancel(reinterpret_cast<GtkMenuShell *>(grab));
    return true;
}

bool from_user(const GdkEvent *e) {
    switch (gdk_event_get_event_type(e)) {
    case GDK_KEY_PRESS: case GDK_KEY_RELEASE:
    case GDK_BUTTON_PRESS: case GDK_2BUTTON_PRESS: case GDK_3BUTTON_PRESS: case GDK_BUTTON_RELEASE:
    case GDK_MOTION_NOTIFY: case GDK_SCROLL:
    case GDK_TOUCH_BEGIN: case GDK_TOUCH_UPDATE: case GDK_TOUCH_END: case GDK_TOUCH_CANCEL:
    case GDK_TOUCHPAD_SWIPE: case GDK_TOUCHPAD_PINCH:
        return true;
    default:
        return false;
    }
}

bool can_type_in(const wxWindow *w) {
    if (const auto *field = dynamic_cast<const wxTextCtrl *>(w)) return field->IsEditable();
    return std::ranges::any_of(w->GetChildren(), can_type_in);
}

GdkAtom name_of_clipboard() { return gdk_atom_intern_static_string("CLIPBOARD"); }
GtkClipboard *clipboard() { return gtk_clipboard_get(name_of_clipboard()); }

// Text that a field copied by itself counts as well. Null when it is another
// program's: GDK only knows the windows of this one.
bool clipboard_is_ours() { return gdk_selection_owner_get(name_of_clipboard()) != nullptr; }

} // namespace

// ---- dialogs ----

int OpenDialogs::Enter(wxDialog *d) {
    if (closing()) return wxID_CANCEL;
    open_.push_back(d);
    if (!dynamic_cast<wxFileDialog *>(d) && !dynamic_cast<wxMessageDialog *>(d)) allocate(d);
    return wxID_NONE;
}

void OpenDialogs::Exit(wxDialog *d) {
    // A file dialog calls both twice.
    const auto it = std::find(open_.rbegin(), open_.rend(), d);
    if (it != open_.rend()) open_.erase(std::next(it).base());
}

void OpenDialogs::close_then(std::function<void()> f) {
    if (closing()) return;
    interrupted_.clear();
    then_ = std::move(f);
    timer_.StartOnce(1);             // not now: the caller may be one of those functions
}

void OpenDialogs::step() {
    if (!then_) return;
    if (held_ || inside_yield()) { timer_.StartOnce(50); return; }
    if (close_menu()) { timer_.StartOnce(5); return; }
    if (wxDialog *d = innermost()) {
        if (d->IsModal()) {
            if (can_type_in(d)) interrupted_.push_back(d->GetTitle());
            d->EndModal(wxID_CANCEL);
        } else if (g_type_check_instance_is_a(reinterpret_cast<GTypeInstance *>(d->m_widget), GTK_TYPE_DIALOG)) {
            // A message box runs GTK's own loop.
            gtk_dialog_response(reinterpret_cast<GtkDialog *>(d->m_widget), GTK_RESPONSE_CANCEL);
        }
        timer_.StartOnce(5);
        return;
    }
    std::exchange(then_, nullptr)();
}

// ---- lock ----

struct Session::Gtk {
    // All events of the program pass here, also those of GTK's own file dialog
    // and of menus, which wxWidgets never sees.
    static void event(GdkEvent *e, void *session) {
        if (admits(*static_cast<Session *>(session), e)) gtk_main_do_event(e);
    }
    static void plain_event(GdkEvent *e, void *) { gtk_main_do_event(e); }

    // False: it came too late, and nobody may see it.
    static bool admits(Session &s, const GdkEvent *e) {
        if (!s.idle_ || !from_user(e)) return true;
        if (s.dialogs_.closing()) return false;
        if (gdk_event_get_event_type(e) == GDK_MOTION_NOTIFY) {
            // GTK invents one when something moves under a pointer that rests.
            double x = 0, y = 0;
            gdk_event_get_root_coords(e, &x, &y);
            if (x == s.x_ && y == s.y_) return true;
            s.x_ = x;
            s.y_ = y;
        }
        if (s.dialogs_.held() || s.idle_->touch()) return true;
        s.lock();
        return false;
    }

    static void new_owner(GtkClipboard *, GdkEvent *, void *session) {
        auto &s = *static_cast<Session *>(session);
        s.clipboard_.reset();
        if (s.idle_ && clipboard_is_ours()) s.clipboard_.emplace(kClipboardClear);      // from a bare vault nothing expires
        s.next_tick();
    }
};

Session::Session(std::function<void()> lock)
    : lock_(std::move(lock)),
      signal_(g_signal_connect_data(clipboard(), "owner-change", reinterpret_cast<GCallback>(&Gtk::new_owner), this, nullptr, GConnectFlags{})) {}

Session::~Session() {
    if (clipboard_) take_back();     // or a clipboard manager may keep it
    g_signal_handler_disconnect(clipboard(), signal_);
    gdk_event_handler_set(Gtk::plain_event, nullptr, nullptr);
}

void Session::guard(bool encrypted_vault_is_open) {
    ++generation_;
    if (encrypted_vault_is_open) idle_.emplace(kIdleLock);
    else idle_.reset();
    next_tick();
}

void Session::lock() {
    if (!idle_ || dialogs_.closing()) return;
    dialogs_.close_then([this, when = generation_] {
        if (when != generation_ || !idle_) return;
        guard(false);
        lock_();
    });
    take_back();                         // clearing the clipboard can yield
}

void Session::tick() {
    // Work on the vault counts as use. Its result deserves to be seen.
    if (idle_ && dialogs_.held()) idle_.emplace(kIdleLock);
    if (idle_ && idle_->passed()) lock();
    if (clipboard_ && clipboard_->passed()) take_back();
    next_tick();
}

void Session::next_tick() {
    using std::chrono::milliseconds;
    timer_.Stop();
    // wxWidgets sets GTK's own handler again after each wait inside a function.
    if (!inside_yield()) gdk_event_handler_set(idle_ ? Gtk::event : Gtk::plain_event, this, nullptr);
    if (!idle_ && !clipboard_) return;
    // At least once a second, because timers stand still while the machine sleeps.
    milliseconds wait(1000);
    for (const auto &d : {idle_, clipboard_}) if (d) wait = std::min(wait, d->left());
    timer_.StartOnce(static_cast<int>(std::max(wait, milliseconds(1)).count()));
}

// ---- clipboard ----

void Session::take_back() {
    clipboard_.reset();
    if (!clipboard_is_ours()) return;
    gtk_clipboard_clear(clipboard());            // what a field copied
    if (!clipboard_is_ours() || !wxTheClipboard->Open()) return;
    wxTheClipboard->Clear();                     // what copy_secret() copied
    wxTheClipboard->Close();
}

} // namespace npw
