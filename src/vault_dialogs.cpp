// SPDX-License-Identifier: BSD-3-Clause
#include "vault_dialogs.hpp"
#include "guard.hpp"
#include "messages.hpp"
#include "ui.hpp"

#include <array>
#include <exception>
#include <fcntl.h>
#include <thread>
#include <wx/filename.h>
#include <wx/gauge.h>
#include <wx/radiobut.h>
#include <wx/timer.h>

namespace npw {
namespace {

constexpr int kTextWidth = 460;

// The passphrase typed to change it. The words for Problem::WrongPassphrase are
// about a file that does not open.
struct WrongOld : std::exception {};

class SlowDialog : public wxDialog {
public:
    SlowDialog(wxWindow *parent, const SlowWork &);
    ~SlowDialog() override;
    SlowDialog(const SlowDialog &) = delete;
    SlowDialog &operator=(const SlowDialog &) = delete;
    SlowDialog(SlowDialog &&) = delete;
    SlowDialog &operator=(SlowDialog &&) = delete;

private:
    wxTextCtrl *field(wxSizer *, const wxString &name);
    void tell(const wxString &);     // below the fields; empty: nothing
    void start();
    void running(bool);
    void finished(const std::exception_ptr &);
    void cancel();

    const SlowWork &work_;
    wxTextCtrl *old_ = nullptr, *fresh_ = nullptr, *again_ = nullptr;
    wxCheckBox *show_ = nullptr;
    wxStaticText *message_ = nullptr;
    wxGauge *gauge_ = nullptr;
    wxButton *ok_ = nullptr, *cancel_ = nullptr;
    wxTimer pulse_;
    bool running_ = false, cancelled_ = false;
    std::jthread thread_;            // the last member: it ends before the others go
};

SlowDialog::SlowDialog(wxWindow *parent, const SlowWork &w) : wxDialog(parent, wxID_ANY, w.title), work_(w), pulse_(this) {
    using enum SlowWork::Ask;
    auto *all = new wxBoxSizer(wxVERTICAL);
    const int m = FromDIP(16);
    if (!w.text.empty()) {
        auto *t = label(this, w.text);
        wrap_secret(t, FromDIP(kTextWidth));
        all->Add(t, 0, wxLEFT | wxRIGHT | wxTOP, m);
    }
    if (w.ask == Passphrase) old_ = field(all, tr("Passphrase:"));
    if (w.ask == OldAndNew) old_ = field(all, tr("Present passphrase:"));
    if (w.ask == NewPassphrase || w.ask == OldAndNew) {
        fresh_ = field(all, tr("New passphrase:"));
        again_ = field(all, tr("The same passphrase again:"));
    }
    if (w.ask != Nothing) {
        show_ = new wxCheckBox(this, wxID_ANY, tr("Show what I type"));
        show_->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent &e) {
            for (wxTextCtrl *f : {old_, fresh_, again_}) if (f) show_letters(f, e.IsChecked());
        });
        all->Add(show_, 0, wxLEFT | wxRIGHT | wxTOP, m);
    }
    message_ = label(this, "");
    all->Add(message_, 0, wxLEFT | wxRIGHT | wxTOP, m);
    gauge_ = new wxGauge(this, wxID_ANY, 100, wxDefaultPosition, FromDIP(wxSize(kTextWidth, 6)));
    all->Add(gauge_, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, m);

    auto *row = new wxBoxSizer(wxHORIZONTAL);
    row->AddStretchSpacer();
    cancel_ = new wxButton(this, wxID_CANCEL, tr("Cancel"));
    row->Add(cancel_, 0, wxRIGHT, FromDIP(8));
    ok_ = new wxButton(this, wxID_OK, w.button);
    row->Add(ok_);
    all->Add(row, 0, wxEXPAND | wxALL, m);
    ok_->SetDefault();
    SetSizer(all);
    message_->Hide();
    gauge_->Hide();

    // When it grows, GTK first asks for a layout in the old size, and the buttons would be squeezed for a moment.
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) { if (GetClientSize().y >= GetSizer()->GetMinSize().y) e.Skip(); });
    Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { start(); }, wxID_OK);
    Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { cancel(); }, wxID_CANCEL);
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) {
        gauge_->Pulse();
        if (cancelled_ && work_.stop) work_.stop();
    }, pulse_.GetId());
    if (w.ask == Nothing) {
        ok_->Hide();
        CallAfter([this] { start(); });
    }
    Fit();
    CentreOnParent();
    if (old_ || fresh_) (old_ ? old_ : fresh_)->SetFocus();
}

SlowDialog::~SlowDialog() {
    if (thread_.joinable()) thread_.join();
    if (running_ && work_.uses_vault) work_.uses_vault->hold(false);
    for (wxTextCtrl *f : {old_, fresh_, again_}) if (f) clear_secret(f);
}

wxTextCtrl *SlowDialog::field(wxSizer *s, const wxString &name) {
    const int m = FromDIP(16);
    s->Add(label(this, name), 0, wxLEFT | wxRIGHT | wxTOP, m);
    auto *f = new wxTextCtrl(this, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(kTextWidth, -1)), wxTE_PASSWORD);
    use_mono(f);
    f->SetName(name);                // for screen readers
    s->Add(f, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, FromDIP(4));
    s->GetItem(f)->SetFlag(wxEXPAND | wxLEFT | wxRIGHT);
    s->GetItem(f)->SetBorder(m);
    return f;
}

void SlowDialog::tell(const wxString &text) {
    message_->SetLabelText(text);
    message_->Show(!text.empty());                  // first: GTK measures nothing that is hidden
    wrap_secret(message_, FromDIP(kTextWidth));     // GTK also breaks Chinese lines
    Fit();
}

void SlowDialog::running(bool on) {
    running_ = on;
    if (work_.uses_vault) work_.uses_vault->hold(on);
    for (wxWindow *w : {static_cast<wxWindow *>(old_), static_cast<wxWindow *>(fresh_), static_cast<wxWindow *>(again_),
                        static_cast<wxWindow *>(show_), static_cast<wxWindow *>(ok_)})
        if (w) w->Enable(!on);
    gauge_->Show(on);
    constexpr int kPulse = 80;       // milliseconds
    if (on) pulse_.Start(kPulse); else pulse_.Stop();
    tell(on ? work_.doing : wxString());
}

void SlowDialog::start() {
    if (running_) return;
    Secret old = old_ ? get_secret(old_) : Secret(), fresh = fresh_ ? get_secret(fresh_) : Secret();
    if (fresh_ && fresh != get_secret(again_)) {
        tell(tr("The two new passphrases are not the same. Type both again."));
        for (wxTextCtrl *f : {fresh_, again_}) clear_secret(f);
        fresh_->SetFocus();
        return;
    }
    // Known before the slow part.
    if ((old_ && old.empty()) || (fresh_ && fresh.empty())) {
        tell(tr("Type a passphrase first."));
        (old_ && old.empty() ? old_ : fresh_)->SetFocus();
        return;
    }
    cancelled_ = false;
    running(true);
    thread_ = std::jthread([this, old = std::move(old), fresh = std::move(fresh)] {
        std::exception_ptr error;
        try { work_.run(old, fresh); }
        catch (...) { error = std::current_exception(); }
        CallAfter([this, error] { finished(error); });
    });
}

void SlowDialog::finished(const std::exception_ptr &error) {
    thread_.join();
    running(false);
    if (cancelled_ && (error || !work_.stop)) { EndModal(wxID_CANCEL); return; }
    if (!error) { EndModal(wxID_OK); return; }
    if (work_.ask == SlowWork::Ask::Nothing) { ok_->Show(); ok_->SetLabel(tr("Try again")); }
    try { std::rethrow_exception(error); }
    catch (const WrongOld &) { tell(tr("The present passphrase is wrong. Check capital letters and the input method, and type it again.")); }
    catch (const Error &e) {
        tell(explain(e));
        if (e.problem != Problem::WrongPassphrase) return;
    }
    catch (const std::exception &e) { tell(explain(e)); return; }
    if (old_) { clear_secret(old_); old_->SetFocus(); }
}

void SlowDialog::cancel() {
    if (!running_) { EndModal(wxID_CANCEL); return; }
    cancelled_ = true;
    cancel_->Disable();
    tell(tr("Stopping…"));
}

wxString advice() {
    return tr("Take at least five random words, or sixteen random characters. Nobody can open the vault without the passphrase, so keep a copy of it on paper in a safe place.");
}

wxString same_name(const Vault &v, const wxString &addition) {
    return wxFileName(U(v.path())).GetName() + addition + ".npw";
}

// Where a copy goes. Empty when the user cancelled.
wxString ask_place(wxWindow *parent, const wxString &title, const Vault &v, const wxString &name) {
    FileDialog d(parent, title, wxFileName(U(v.path())).GetPath(), name, tr("notpwdmgr vaults (*.npw)|*.npw"), wxFD_SAVE);
    if (d.ShowModal() != wxID_OK) return {};
    wxString path = d.GetPath();
    if (!path.Lower().EndsWith(".npw")) path += ".npw";
    return path;
}

} // namespace

bool do_slow_work(wxWindow *parent, const SlowWork &w) { return SlowDialog(parent, w).ShowModal() == wxID_OK; }

bool may_be_encrypted(const std::string &path) {
    constexpr std::string_view kBare("SQLite format 3\0", 16);
    const Fd file(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    std::array<char, kBare.size()> head{};
    return file.open() && ::read(file.get(), head.data(), head.size()) == std::ssize(head) && std::string_view(head.data(), head.size()) != kBare;
}

std::optional<bool> ask_kind_of_vault(wxWindow *parent) {
    wxDialog d(parent, wxID_ANY, tr("New vault"));
    auto *all = new wxBoxSizer(wxVERTICAL);
    const int m = d.FromDIP(16);
    const auto choice = [&](const wxString &name, const wxString &meaning, long style) {
        auto *r = new wxRadioButton(&d, wxID_ANY, name, wxDefaultPosition, wxDefaultSize, style);
        r->SetFont(r->GetFont().Bold());
        all->Add(r, 0, wxLEFT | wxRIGHT | wxTOP, m);
        auto *t = label(&d, meaning);
        wrap_secret(t, d.FromDIP(kTextWidth));
        all->Add(t, 0, wxLEFT, m + d.FromDIP(24));
        all->GetItem(t)->SetFlag(wxLEFT | wxRIGHT);
        return r;
    };
    auto *encrypted = choice(tr("Encrypted vault"), tr("A passphrase locks the file, so you can keep it on a machine that you use every day."), wxRB_GROUP);
    choice(tr("Bare vault"), tr("The file has no lock of its own and any SQLite program can read it, so keep it in an encrypted volume and open it only on a machine without a network."), 0);
    auto *row = new wxBoxSizer(wxHORIZONTAL);
    row->AddStretchSpacer();
    row->Add(new wxButton(&d, wxID_CANCEL, tr("Cancel")), 0, wxRIGHT, d.FromDIP(8));
    auto *ok = new wxButton(&d, wxID_OK, tr("Continue"));
    row->Add(ok);
    all->Add(row, 0, wxEXPAND | wxALL, m);
    ok->SetDefault();
    encrypted->SetValue(true);
    encrypted->SetFocus();
    d.SetSizerAndFit(all);
    d.CentreOnParent();
    if (d.ShowModal() != wxID_OK) return std::nullopt;
    return encrypted->GetValue();
}

std::unique_ptr<Vault> create_encrypted(wxWindow *parent, const wxString &path) {
    std::unique_ptr<Vault> made;
    SlowWork w;
    w.title = tr("Passphrase for the new vault");
    w.text = advice();
    if (!online_interfaces().empty())
        w.text += "\n\n" + tr("This machine is online. The file is safe here, but a program on this machine could read the vault while it is open. Root keys and recovery codes belong in a bare vault on a machine without a network.");
    w.button = tr("Create vault");
    w.doing = tr("Creating the vault…");
    w.ask = SlowWork::Ask::NewPassphrase;
    w.run = [&](const Secret &, const Secret &fresh) { made = Vault::create(S(path), fresh.view()); };
    if (do_slow_work(parent, w)) return made;
    // Cancelled when the empty vault was just there.
    if (made) { made.reset(); wxRemoveFile(path); }
    return nullptr;
}

std::unique_ptr<Vault> open_encrypted(wxWindow *parent, const wxString &path) {
    try { return Vault::open(S(path)); }          // or it is no vault, and no passphrase will help
    catch (const Error &e) { if (e.problem != Problem::NeedsPassphrase) throw; }
    std::unique_ptr<Vault> opened;
    SlowWork w;
    w.title = tr("Open encrypted vault");
    w.text = wxFileName(path).GetFullName();
    w.button = tr("Open");
    w.doing = tr("Opening the vault…");
    w.ask = SlowWork::Ask::Passphrase;
    w.run = [&](const Secret &passphrase, const Secret &) { opened = Vault::open(S(path), passphrase.view()); };
    if (!do_slow_work(parent, w)) return nullptr;
    return opened;
}

std::unique_ptr<Vault> save_encrypted_copy(wxWindow *parent, const Vault &v, OpenDialogs &dialogs) {
    const wxString path = ask_place(parent, tr("Save encrypted copy"), v, same_name(v, tr("-encrypted")));
    if (path.empty()) return nullptr;
    std::unique_ptr<Vault> copy;
    SlowWork w;
    w.title = tr("Passphrase for the encrypted copy");
    w.text = advice();
    w.button = tr("Save copy");
    w.doing = tr("Saving and checking the copy…");
    w.ask = SlowWork::Ask::NewPassphrase;
    w.run = [&](const Secret &, const Secret &fresh) {
        v.save_encrypted_copy(S(path), fresh.view());
        copy = Vault::open(S(path), fresh.view());
    };
    w.stop = [&v] { v.stop_saving(); };
    w.uses_vault = &dialogs;
    if (!do_slow_work(parent, w)) return nullptr;
    say(parent, wxString::Format(tr("The encrypted copy is saved and is open now:\n%s\n\nThe old file is still there, and it is not encrypted:\n%s\n\nWhether you delete it is up to you. First make sure that you can open the encrypted copy again."),
                                 path, U(v.path())));
    return copy;
}

void save_bare_copy(wxWindow *parent, const Vault &v, OpenDialogs &dialogs) {
    if (!ask(parent, tr("The copy will not be encrypted. Everybody who gets the file can read everything in it, also what you deleted from this vault later. Save it only inside an encrypted volume, on a machine without a network."),
             tr("Continue"), true)) return;
    const wxString path = ask_place(parent, tr("Save bare copy"), v, same_name(v, tr("-bare")));
    if (path.empty()) return;
    if (locate(S(wxFileName(path).GetPath())).place() == Place::Plain &&
        !ask(parent, tr("This folder is on a disk without encryption. A file on it can often be recovered even after you delete it. Save the bare copy here anyway?"), tr("Save anyway"), true)) return;
    SlowWork w;
    w.title = tr("Save bare copy");
    w.doing = tr("Saving and checking the copy…");
    w.run = [&](const Secret &, const Secret &) { v.save_bare_copy(S(path)); };
    w.stop = [&v] { v.stop_saving(); };
    w.uses_vault = &dialogs;
    if (do_slow_work(parent, w))
        say(parent, wxString::Format(tr("The bare copy is saved:\n%s\n\nThe encrypted vault is still the one that is open. Changes in one do not reach the other."), path));
}

void change_passphrase(wxWindow *parent, Vault &v, OpenDialogs &dialogs) {
    SlowWork w;
    w.title = tr("Change passphrase");
    w.text = advice();
    w.button = tr("Change passphrase");
    w.doing = tr("Encrypting the vault again…");
    w.ask = SlowWork::Ask::OldAndNew;
    w.run = [&](const Secret &old, const Secret &fresh) {
        if (!v.passphrase_is(old.view())) throw WrongOld();
        v.change_passphrase(fresh.view());
    };
    w.uses_vault = &dialogs;
    if (do_slow_work(parent, w))
        say(parent, tr("The passphrase is changed. Copies of the file that you made before still open with the old one."));
}

} // namespace npw
