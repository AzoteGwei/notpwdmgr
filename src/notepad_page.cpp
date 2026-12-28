// SPDX-License-Identifier: BSD-3-Clause
#include "notepad_page.hpp"
#include "guard.hpp"
#include "messages.hpp"
#include "notepad_store.hpp"
#include "wiped_memory.hpp"

#include <algorithm>
#include <functional>
#include <utility>
#include <wx/filename.h>
#include <wx/gauge.h>
#include <wx/radiobut.h>
#include <wx/wrapsizer.h>
#include <wx/wupdlock.h>

#pragma GCC diagnostic error "-Wswitch"

namespace npw {
namespace {

constexpr std::size_t kMostShown = 1u << 20;         // a field gets slow with more
constexpr std::size_t kMostChips = 24;
constexpr int kTypingPause = 250;                    // milliseconds, before a text is looked at

wxString words(const NoteError &e) {
    switch (e.problem) {
    case NoteProblem::NothingToOpen: return tr("There is no encrypted message and no signature in this. Copy it again, with its first and its last line.");
    case NoteProblem::Incomplete: return tr("The end of this message is missing. Copy it again, down to the line that begins with -----END.");
    case NoteProblem::NoAgeKey: return tr("This is an age message, but there is no age key in this vault that could open it. Store the private key in the vault first.");
    case NoteProblem::NoPgpKey: return tr("This is a PGP message, but there is no private PGP key in this vault that could open it. Store the private key in the vault first.");
    case NoteProblem::KeyGone: return tr("One of the chosen keys cannot be used any more. Choose the keys again.");
    case NoteProblem::CannotRead: return tr("The file cannot be read. Check that it is still there and that you may read it.");
    case NoteProblem::OpenVault: return tr("This file is a vault that is open. Choose another name.");
    case NoteProblem::CannotWrite: return tr("The file was not saved. Check that there is enough space and that you may write there, or choose another place.");
    case NoteProblem::NotFile: return tr("This is not a file. Folders have to be packed into one file first.");
    case NoteProblem::TooBig: return wxString::Format(tr("The file is too large: %zu MB is the most. Split it first."), kMaxContent >> 20);
    case NoteProblem::Cancelled: return tr("Cancelled. Nothing was made.");
    }
    return {};
}

std::function<wxString()> current_problem() {
    return [error = std::current_exception()] {
        try { std::rethrow_exception(error); }
        catch (const std::exception &e) { return explain_note(e); }
    };
}

const char *picture_of(NoteSignature::Verdict v) {
    switch (v) {
    case NoteSignature::Verdict::Good: return "✅";
    case NoteSignature::Verdict::KeyNotValid: return "⚠️";
    case NoteSignature::Verdict::UnknownSigner: return "❓";
    case NoteSignature::Verdict::Bad: break;
    }
    return "❌";
}

wxString list_of(const std::vector<std::string> &names) {
    wxString all;
    for (const std::string &n : names) all += (all.empty() ? wxString() : wxString(", ")) + wxString::Format(tr("“%s”"), U(n));
    return all;
}

} // namespace

wxString explain_note(const std::exception &e) {
    if (const auto *n = dynamic_cast<const NoteError *>(&e)) {
        const wxString text = words(*n);
        return n->detail.empty() ? text : text + "\n" + wxString::Format(tr("Details: %s"), U(n->detail));
    }
    const auto *f = dynamic_cast<const NoteFailure *>(&e);
    if (!f) return explain(e);
    wxString text;
    try { std::rethrow_exception(f->cause); }
    catch (const std::exception &cause) { text = explain(cause); }
    return f->about.empty() ? text : wxString::Format(tr("This is about: %s."), list_of(f->about)) + "\n" + text;
}

NotepadPage::NotepadPage(wxWindow *parent, const PageLinks &links, Icons &icons) : Page(parent, links), icons_(icons) {
    accept_files(this, [this](const wxArrayString &files, wxPoint) { take_files(files); });     // in place of the page's own: nothing enters the vault
    look_.SetOwner(this, wxWindow::NewControlId());
    pulse_.SetOwner(this, wxWindow::NewControlId());
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { if (text_ && !busy_) look_at_text(true); }, look_.GetId());
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { if (gauge_) gauge_->Pulse(); }, pulse_.GetId());
    Bind(wxEVT_CHAR_HOOK, [this](wxKeyEvent &e) {
        const int key = e.GetKeyCode();
        if (key == WXK_ESCAPE && busy_) cancel();
        else if ((key == WXK_RETURN || key == WXK_NUMPAD_ENTER) && e.ControlDown() && !busy_ && !result_) soon([this] { run_main(); });
        else e.Skip();
    });
}

// ---- coming and going ----

void NotepadPage::show(Vault &v) {
    vault_ = &v;
    empty_lower();                       // the list in it refers to the keys,
    judge_.stop();                       // and so does this
    keys_ = note_keys(v);
    judge_keys();
    receivers_.keep_only(keys_);
    if (!signer()) signer_ = 0;
    if (text_) { show_lower(); return; }
    build();
    set_mode(mode_);                     // the new buttons do not know it
    set_secret(text_, draft_);
    draft_.clear();
    look_at_text(false);
    show_files();
    show_lower();
    text_->SetFocus();
}

void NotepadPage::leave() {
    if (storing_) storing_->give_up();
    look_.Stop();
    judge_.stop();
    stop_work();
    if (text_) {
        draft_ = get_secret(text_);
        clear_secret(text_);
    }
    empty_lower();
    result_.reset();
    trouble_ = {};
    remark_ = {};
    text_ = nullptr;
    input_ = files_ = lower_ = nullptr;
    modes_ = {};
    Page::leave();
    keys_.clear();
    vault_ = nullptr;
}

void NotepadPage::forget() {
    judged_.clear();
    draft_.clear();
    unsaved_ = false;
    text_empty_ = true;
    text_kind_ = file_kind_ = NoteKind::Plain;
    opened_by_itself_ = 0;
    file_.clear();
    signature_.reset();
    receivers_.clear();
    signer_ = 0;
    filter_.clear();
    set_mode(Mode::Encrypt);
    only_signature_ = false;
    name_space_ = "file";
    work_ = NoteWork();                  // it remembers the certificates that it has seen
}

void NotepadPage::start_over() {
    if (unsaved_ && !ask(this, tr("The text that you wrote is not stored anywhere."), tr("Throw the text away"), true)) return;
    if (!text_) return;                  // the vault was closed meanwhile
    clear_secret(text_);
    const std::string keep = filter_;
    forget();
    filter_ = keep;
    result_.reset();
    trouble_ = {};
    remark_ = {};
    show_files();
    show_lower();
    text_->SetFocus();
}

// ---- the upper part ----

void NotepadPage::fill(wxSizer *s) {
    const int m = FromDIP(18);
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    title_ = label(this, "", 7, true);
    h->Add(title_, 1, wxALIGN_CENTER_VERTICAL);
    s->Add(h, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, m);
    input_ = new wxPanel(this);
    auto *inner = new wxBoxSizer(wxVERTICAL);
    fill_input(inner);
    input_->SetSizer(inner);
    s->Add(input_, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, m);
    lower_ = new wxPanel(this);
    s->Add(lower_, 0, wxEXPAND | wxALL, m);
}

void NotepadPage::fill_input(wxSizer *s) {
    hint_ = label(input_, "", 0, false, true);
    s->Add(hint_);
    text_ = new wxTextCtrl(input_, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(-1, 120)), wxTE_MULTILINE);
    text_->SetMargins(8, 6);
    leave_drops_to_parent(text_);
    text_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) {
        unsaved_ = true;                 // look_at_text() knows better a moment later
        look_.StartOnce(kTypingPause);
    });
    s->Add(text_, 0, wxEXPAND | wxTOP, FromDIP(8));
    files_ = new wxPanel(input_);
    s->Add(files_, 0, wxEXPAND);

    auto *row = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    choose_ = button(input_, "");
    clean_ = button(input_, "");
    choose_->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { soon([this] { choose_file(); }); });
    clean_->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { soon([this] { start_over(); }); });
    for (wxButton *b : {choose_, clean_}) row->Add(b, 0, wxRIGHT | wxTOP, FromDIP(8));
    for (std::size_t i = 0; i < modes_.size(); ++i) {
        modes_.at(i) = new wxRadioButton(input_, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, i == 0 ? wxRB_GROUP : 0);
        modes_.at(i)->Bind(wxEVT_RADIOBUTTON, [this, i](wxCommandEvent &) {
            soon([this, i] {
                result_.reset();
                trouble_ = {};
                set_mode(static_cast<Mode>(i));
                show_lower();
            });
        });
        row->Add(modes_.at(i), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT | wxTOP, FromDIP(12));
    }
    s->Add(row, 0, wxEXPAND);
    label_input();
}

void NotepadPage::label_input() {
    title_->SetLabelText(tr("Notepad"));
    wrap(hint_, tr("Write a text, paste a message, or drop a file here. Nothing is stored until you say so."), FromDIP(40));
    text_->SetName(tr("Text or message"));
    relabel(choose_, tr("Choose a file…"));
    relabel(clean_, tr("Start over"));
    const std::array names{tr("Encrypt"), tr("Sign"), tr("Decrypt or check")};
    for (std::size_t i = 0; i < names.size(); ++i) modes_.at(i)->SetLabel(names.at(i));
}

void NotepadPage::language_changed() {
    if (!text_ || !vault_) return;
    label_input();
    show_files();
    Secret passphrase = passphrase_ ? get_secret(passphrase_) : Secret();
    show_lower();
    if (passphrase_) set_secret(passphrase_, passphrase);
}

void NotepadPage::set_mode(Mode m) {
    mode_ = m;
    if (modes_.front()) modes_.at(static_cast<std::size_t>(m))->SetValue(true);
}

void NotepadPage::enable_input(bool on) {
    if (input_) input_->Enable(on);
}

void NotepadPage::show_files() {
    clear(files_);
    auto *s = new wxBoxSizer(wxVERTICAL);
    const auto row = [&](const char *emoji, const wxString &text, const std::function<void()> &drop) {
        auto *h = new wxBoxSizer(wxHORIZONTAL);
        h->Add(new wxStaticBitmap(files_, wxID_ANY, icons_.emoji(this, emoji, FromDIP(22))), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
        auto *l = label(files_, text, 0, true);
        l->SetWindowStyle(wxST_ELLIPSIZE_MIDDLE);
        l->SetMinSize(wxSize(FromDIP(60), -1));
        h->Add(l, 1, wxALIGN_CENTER_VERTICAL);
        auto *b = button(files_, tr("Remove"));
        b->Bind(wxEVT_BUTTON, [this, drop](wxCommandEvent &) { soon([this, drop] { drop(); input_changed(false); }); });
        h->Add(b, 0, wxLEFT, FromDIP(8));
        s->Add(h, 0, wxEXPAND | wxTOP, FromDIP(8));
    };
    if (!file_.empty()) row("📄", U(source_name()) + U(" · ") + nice_size(file_size_), [this] { file_.clear(); file_kind_ = NoteKind::Plain; });
    if (signature_) {
        const wxString name = signature_->path.empty() ? tr("The signature that you pasted") : wxString::Format(tr("Signature: %s"), wxFileName(U(signature_->path)).GetFullName());
        row("🖋️", name, [this] { signature_.reset(); });
    }
    if (!file_.empty() && !signature_ && file_kind_ == NoteKind::Plain) {
        auto *l = label(files_, tr("To check a signature of this file, drop the signature as well or paste it above."), 0, false, true);
        wrap(l, l->GetLabelText(), FromDIP(40));
        s->Add(l, 0, wxTOP, FromDIP(4));
    }
    files_->SetSizer(s);
    renew_tab_order(files_);
    text_->SetMinSize(FromDIP(wxSize(-1, file_.empty() ? 120 : 60)));
    wrap_all();
}

// ---- what goes in ----

NoteInput NotepadPage::input() const { return file_.empty() ? NoteInput{get_secret(text_), {}} : NoteInput{Secret(), file_}; }
std::string NotepadPage::source_name() const { return S(wxFileName(U(file_)).GetFullName()); }

void NotepadPage::choose_file() {
    FileDialog d(this, tr("Choose a file for the Notepad"), "", "", "*", wxFD_OPEN | wxFD_FILE_MUST_EXIST | wxFD_MULTIPLE);
    if (d.ShowModal() != wxID_OK) return;
    wxArrayString paths;
    d.GetPaths(paths);
    take_files(paths);
}

void NotepadPage::take_files(const wxArrayString &paths) {
    if (!text_ || busy_ || paths.empty()) return;
    struct Found { std::string path; NoteKind kind; std::int64_t size; };
    std::vector<Found> data, signatures;
    try {
        for (const wxString &p : paths) {
            const Secret head = read_head(S(p));
            const NoteKind kind = recognise(head.view()).kind;
            (is_signature(kind) ? signatures : data).push_back({S(p), kind, wxFileName::GetSize(p).GetValue() > 0 ? static_cast<std::int64_t>(wxFileName::GetSize(p).GetValue()) : 0});
        }
    } catch (const std::exception &e) {
        say(this, explain_note(e), wxICON_ERROR);
        return;
    }
    if (data.size() > 1 || signatures.size() > 1) {
        say(this, tr("The Notepad works on one file at a time, together with a signature of that file. Drop one file, or pack them into one first."));
        return;
    }
    if (!data.empty()) {
        // The field can hold a signature of the file, and nothing else.
        if (!text_empty_ && !is_signature(text_kind_)) {
            if (unsaved_ && !ask(this, tr("The file takes the place of the text that you wrote. The text is not stored anywhere."), tr("Throw the text away"), true)) return;
            if (!text_) return;
            clear_secret(text_);
        }
        file_ = data.front().path;
        file_kind_ = data.front().kind;
        file_size_ = data.front().size;
    }
    if (!signatures.empty()) signature_ = NoteInput{Secret(), signatures.front().path};
    input_changed(true);
}

// Something else is in the input now: the old result does not belong to it.
void NotepadPage::input_changed(bool may_start) {
    result_.reset();
    trouble_ = {};
    remark_ = {};
    look_at_text(may_start);
    show_files();
}

void NotepadPage::look_at_text(bool may_start) {
    look_.Stop();
    std::size_t hash = 0;
    bool complete = true;
    const bool had = has_subject();
    const NoteKind before = subject();
    const bool had_signature = has_signature();
    {
        const TraceWipe after;
        const Secret text = get_secret(text_);
        const Recognised r = recognise(text.view());
        text_empty_ = text.empty();
        text_kind_ = r.kind;
        complete = r.complete;
        if (text_empty_ || r.kind != NoteKind::Plain) unsaved_ = false;
        if (r.kind != NoteKind::Plain) hash = std::hash<std::string_view>()(r.body);
    }
    const bool ready = has_signature() ? has_subject() : opens(subject()) && (complete || !file_.empty());
    if (opens(subject()) || is_signature(subject()) || has_signature()) set_mode(Mode::Open);
    else if (mode_ == Mode::Open && (opens(before) || is_signature(before) || had_signature)) set_mode(Mode::Encrypt);
    if (may_start && ready) {
        hash ^= std::hash<std::string>()(file_ + '\n' + (signature_ ? signature_->path : std::string()));
        if (hash != std::exchange(opened_by_itself_, hash) || result_ == nullptr) { open(); return; }
    }
    // Typing in a plain text changes nothing below, so the marked row and the focus stay.
    if (result_ || trouble_ || !had || subject() != before || had_signature != has_signature() || text_empty_) {
        result_.reset();
        trouble_ = {};
        remark_ = {};
        show_lower();
    }
}

// ---- the lower part ----

// What f() asks in a dialog has to be answered first: the second of two quick
// clicks would otherwise open the same dialog inside the first one.
void NotepadPage::soon(const std::function<void()> &f) {
    CallAfter([this, f] {
        if (!text_ || !vault_ || asking_) return;
        asking_ = true;
        attempt(this, f);
        asking_ = false;
    });
}

void NotepadPage::lower_later() { CallAfter([this] { if (text_ && vault_) show_lower(); }); }

void NotepadPage::empty_lower() {
    if (shown_) clear_secret(shown_);
    if (passphrase_) clear_secret(passphrase_);          // asked for at every signature
    shown_ = passphrase_ = nullptr;
    chosen_ = signing_ = nullptr;
    people_ = nullptr;
    gauge_ = nullptr;
    if (lower_) clear(lower_);
}

void NotepadPage::show_lower() {
    empty_lower();
    // Until the fields get their text, see set_secret().
    std::optional<wxWindowUpdateLocker> still(this);
    auto *s = new wxBoxSizer(wxVERTICAL);
    if (busy_) fill_busy(s);
    else {
        if (trouble_) {
            if (result_) picture_line(s, "❗", tr("Couldn’t save the file."), trouble_());
            else picture_line(s, "❗", trouble_(), {});
        }
        if (!result_ && remark_) line(s, remark_());
        if (result_) fill_result(s);
        else switch (mode_) {
            case Mode::Encrypt: fill_encrypt(s); break;
            case Mode::Sign: fill_sign(s); break;
            case Mode::Open: fill_open(s); break;
        }
    }
    lower_->SetSizer(s);
    renew_tab_order(lower_);
    wrap_all();
    still.reset();
    if (shown_) set_secret(shown_, result_->result.data);
}

void NotepadPage::line(wxSizer *s, const wxString &text, bool dim) {
    auto *l = label(lower_, text, 0, false, dim);
    wrap(l, text, FromDIP(40));
    s->Add(l, 0, wxTOP, FromDIP(8));
}

void NotepadPage::picture_line(wxSizer *s, const char *emoji, const wxString &title, const wxString &more) {
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    h->Add(new wxStaticBitmap(lower_, wxID_ANY, icons_.emoji(this, emoji, FromDIP(28))), 0, wxRIGHT | wxTOP, FromDIP(4));
    auto *v = new wxBoxSizer(wxVERTICAL);
    auto *t = label(lower_, title, 1, true);
    wrap(t, title, FromDIP(90));
    v->Add(t);
    if (!more.empty()) {
        auto *l = label(lower_, more);
        wrap(l, more, FromDIP(90));
        v->Add(l, 0, wxTOP, FromDIP(2));
    }
    h->Add(v, 1, wxLEFT, FromDIP(8));
    s->Add(h, 0, wxEXPAND | wxTOP, FromDIP(10));
}

void NotepadPage::fill_encrypt(wxSizer *s) {
    const int gap = FromDIP(8);
    if (subject() == NoteKind::PublicKey)
        line(s, tr("This is a public key, not a message. To write to its owner, add it to the tree as a node for a public key. You can still encrypt it like any other text."));
    if (subject() == NoteKind::PrivateKey)
        line(s, tr("This is a private key. Keep it in a node of the vault. Encrypt it only if you mean to give the key itself to somebody."));
    if (std::ranges::all_of(keys_, &NoteKey::only_signs)) {
        line(s, tr("There are no keys in this vault yet. Add somebody's public key as a node, or make a key of your own. Then you can encrypt to it here."));
        return;
    }
    chosen_ = new wxPanel(lower_);
    s->Add(chosen_, 0, wxEXPAND | wxTOP, gap);
    auto *filter = new wxTextCtrl(lower_, wxID_ANY, U(filter_));
    filter->SetHint(tr("Filter by name, place or tag"));
    filter->Bind(wxEVT_TEXT, [this, filter](wxCommandEvent &) {
        filter_ = S(filter->GetValue());
        if (people_) people_->set_filter(filter_);
    });
    s->Add(filter, 0, wxEXPAND | wxTOP, gap);
    people_ = new PeopleList(lower_, icons_, keys_, receivers_, [this] { fill_receivers(); }, [this] { wrap_all(); });
    people_->set_filter(filter_);
    s->Add(people_, 0, wxEXPAND | wxTOP, gap);
    signing_ = new wxPanel(lower_);
    s->Add(signing_, 0, wxEXPAND);
    auto *go = button(lower_, tr("Encrypt"));
    go->SetToolTip(tr("Ctrl+Enter"));
    go->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { soon([this] { run_main(); }); });
    s->Add(go, 0, wxTOP, FromDIP(12));
    fill_receivers();
}

void NotepadPage::fill_receivers() {
    if (!chosen_ || !signing_) return;
    const wxWindowUpdateLocker still(this);
    clear(chosen_);
    clear(signing_);
    auto *s = new wxBoxSizer(wxVERTICAL);
    auto *chips = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    const wxString title = receivers_.empty() ? tr("Who should be able to read it? Choose from the list.") : tr("Can be read by:");
    chips->Add(label(chosen_, title, 0, true), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
    std::size_t shown = 0;
    bool others = false;
    for (const NoteKey &k : keys_) {
        others |= k.can_receive() && !receivers_.accepts(k.family);
        if (!receivers_.has(k.id) || ++shown > kMostChips) continue;
        chips->Add(chip(chosen_, U(k.name) + U("  ✕"), [this, id = k.id] {
            if (!people_) return;
            receivers_.remove(id);
            people_->refresh();
            fill_receivers();
        }), 0, wxRIGHT | wxBOTTOM, FromDIP(6));
    }
    if (shown > kMostChips) chips->Add(label(chosen_, wxString::Format(tr("and %zu more"), shown - kMostChips)));
    s->Add(chips, 0, wxEXPAND);
    if (others) {
        wxString why;
        switch (receivers_.family()) {
        case KeyFamily::Pgp: why = tr("One message is either for age or for PGP, so the age keys are greyed out. Make a second message for them."); break;
        case KeyFamily::Age: why = tr("One message is either for age or for PGP, and post-quantum keys cannot be mixed with others. Those keys are greyed out. Make a second message for them."); break;
        case KeyFamily::AgePostQuantum: why = tr("A post-quantum key only protects a message when all of its keys are post-quantum, so the others are greyed out. Make a second message for them."); break;
        case KeyFamily::None: break;
        }
        auto *l = label(chosen_, why, 0, false, true);
        wrap(l, why, FromDIP(40));
        s->Add(l, 0, wxTOP, FromDIP(4));
    }
    chosen_->SetSizer(s);

    auto *below = new wxBoxSizer(wxVERTICAL);
    if (receivers_.family() == KeyFamily::Pgp) add_signers(below, tr("Sign it with:"), true);
    signing_->SetSizer(below);
    renew_tab_order(signing_);
    wrap_all();
}

// The keys that can sign, in signing_.
void NotepadPage::add_signers(wxSizer *s, const wxString &title, bool or_nobody) {
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    h->Add(label(signing_, title), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
    auto *field = new wxChoice(signing_, wxID_ANY);
    std::vector<Id> ids;
    if (or_nobody) {
        field->Append(tr("Do not sign"));
        ids.push_back(0);
    }
    for (const NoteKey &k : keys_) {
        // A PGP message can only carry a signature of PGP.
        if (k.signs_with() == SignMethod::None || (or_nobody && k.signs_with() != SignMethod::Pgp)) continue;
        field->Append(U(k.name) + U(" · ") + key_words(k));
        ids.push_back(k.id);
    }
    if (ids.empty()) return;
    const auto now = std::ranges::find(ids, signer_);
    if (now == ids.end()) signer_ = ids.front();
    field->SetSelection(now == ids.end() ? 0 : static_cast<int>(now - ids.begin()));
    field->Bind(wxEVT_CHOICE, [this, ids, or_nobody](wxCommandEvent &e) {
        signer_ = ids.at(static_cast<std::size_t>(e.GetSelection()));
        if (or_nobody) return;
        soon([this] {               // another method has other options
            if (busy_) return;
            show_lower();
            // The field that had the focus is gone, and the keyboard with it.
            if (passphrase_) passphrase_->SetFocus();
            else if (signing_) signing_->SetFocus();
        });
    });
    h->Add(field, 1, wxALIGN_CENTER_VERTICAL);
    s->Add(h, 0, wxEXPAND | wxTOP, FromDIP(10));
}

void NotepadPage::fill_sign(wxSizer *s) {
    if (std::ranges::none_of(keys_, [](const NoteKey &k) { return k.signs_with() != SignMethod::None; })) {
        line(s, tr("There is no private PGP or SSH key in this vault that can sign. Make a key or store one first."));
        return;
    }
    signing_ = new wxPanel(lower_);
    auto *inner = new wxBoxSizer(wxVERTICAL);
    add_signers(inner, tr("Sign with:"), false);
    signing_->SetSizer(inner);
    s->Add(signing_, 0, wxEXPAND);
    std::vector<std::string> useless;
    for (const NoteKey &k : keys_) if (k.only_signs() && k.signs_with() == SignMethod::None) useless.push_back(k.name);
    if (!useless.empty()) line(s, wxString::Format(tr("These SSH keys cannot sign here: %s. They are damaged, of an old type, or inside a security key."), list_of(useless)), true);
    // What each method can make. A new one gets its own fields here.
    switch (signer() ? signer()->signs_with() : SignMethod::None) {
    case SignMethod::Pgp:
        if (!file_.empty()) {
            line(s, tr("The signature becomes a small file of its own. The file itself does not change, and you have to give away both."), true);
        } else {
            auto *only = new wxCheckBox(lower_, wxID_ANY, tr("Only the signature, without the text"));
            only->SetValue(only_signature_);
            only->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent &e) { only_signature_ = e.IsChecked(); });
            s->Add(only, 0, wxTOP, FromDIP(10));
        }
        break;
    case SignMethod::Ssh: fill_ssh(s); break;
    case SignMethod::None: break;
    }
    line(s, tr("A signature does not hide anything: everybody can read what you sign."), true);
    auto *go = button(lower_, tr("Sign"));
    go->SetToolTip(tr("Ctrl+Enter"));
    go->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { soon([this] { run_main(); }); });
    s->Add(go, 0, wxTOP, FromDIP(12));
}

void NotepadPage::fill_ssh(wxSizer *s) {
    line(s, file_.empty() ? tr("The signature becomes a small file of its own. The text does not change, and you have to give away both.")
                          : tr("The signature becomes a small file of its own. The file itself does not change, and you have to give away both."), true);
    auto *grid = new wxFlexGridSizer(2, FromDIP(8), FromDIP(8));
    grid->AddGrowableCol(1);
    const auto field = [&](const wxString &name, long style) {
        grid->Add(label(lower_, name), 0, wxALIGN_CENTER_VERTICAL);
        auto *f = new wxTextCtrl(lower_, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, style | wxTE_PROCESS_ENTER);
        f->SetName(name);
        f->Bind(wxEVT_TEXT_ENTER, [this](wxCommandEvent &) { soon([this] { run_main(); }); });
        grid->Add(f, 1, wxEXPAND);
        return f;
    };
    auto *purpose = field(tr("Purpose:"), 0);
    purpose->ChangeValue(U(name_space_));
    purpose->Bind(wxEVT_TEXT, [this, purpose](wxCommandEvent &) { name_space_ = S(purpose->GetValue()); });
    if (signer()->locked) passphrase_ = field(tr("Passphrase of the key:"), wxTE_PASSWORD);
    s->Add(grid, 0, wxEXPAND | wxTOP, FromDIP(10));
    line(s, tr("The purpose is a part of the signature, and everybody can read it. Leave “file” unless the other side asks for something else, such as “git”."), true);
}

void NotepadPage::fill_open(wxSizer *s) {
    const auto action = [&](const wxString &text, const std::function<void()> &f) {
        auto *b = button(lower_, text);
        b->Bind(wxEVT_BUTTON, [this, f](wxCommandEvent &) { soon(f); });
        s->Add(b, 0, wxTOP, FromDIP(12));
    };
    if (has_signature() && has_subject()) {
        line(s, tr("There is a signature together with what it should belong to."));
        action(tr("Check the signature"), [this] { run_main(); });
    } else if (has_signature() || is_signature(subject())) {
        line(s, tr("This is a signature alone. It can only be checked together with the text or the file that was signed."));
        action(tr("Choose the signed file…"), [this] { choose_file(); });
        if (!signature_) action(tr("Paste the signed text next"), [this] {
            signature_ = NoteInput{get_secret(text_), {}};
            clear_secret(text_);
            input_changed(false);
            text_->SetFocus();
        });
    } else if (opens(subject())) {
        line(s, subject() == NoteKind::AgeMessage ? tr("This is an age message.") : tr("This is a PGP message."));
        action(tr("Decrypt or check"), [this] { run_main(); });
    } else {
        line(s, tr("Paste a message above, or drop a file. The program finds out what it is and looks for the right key by itself."));
    }
}

void NotepadPage::fill_busy(wxSizer *s) {
    wxString what;
    switch (operation_) {
    case Operation::Encrypt: what = tr("Encrypting…"); break;
    case Operation::Sign: what = tr("Signing…"); break;
    case Operation::Open: what = tr("Looking for the key and opening the message…"); break;
    case Operation::Check: what = tr("Checking the signature…"); break;
    case Operation::Save: what = tr("Saving…"); break;
    }
    auto *l = label(lower_, what, 1, true);
    s->Add(l, 0, wxTOP, FromDIP(8));
    gauge_ = new wxGauge(lower_, wxID_ANY, 100, wxDefaultPosition, FromDIP(wxSize(-1, 10)), wxGA_HORIZONTAL | wxGA_SMOOTH);
    gauge_->Pulse();
    s->Add(gauge_, 0, wxEXPAND | wxTOP, FromDIP(10));
    auto *stop = button(lower_, tr("Cancel"));
    stop->SetToolTip(tr("Esc"));
    stop->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { cancel(); });
    s->Add(stop, 0, wxTOP, FromDIP(12));
    stop->SetFocus();
}

void NotepadPage::fill_signature(wxSizer *s, const NoteSignature &n) {
    const wxString who = !n.name.empty() ? wxString::Format(tr("“%s”"), U(n.name)) : U(n.fingerprint);
    wxString title, more;
    switch (n.verdict) {
    case NoteSignature::Verdict::Good:
        title = n.own ? wxString::Format(tr("Good signature, made with your own key %s"), who) : wxString::Format(tr("Good signature by %s"), who);
        more = tr("The content is exactly what was signed.");
        break;
    case NoteSignature::Verdict::KeyNotValid:
        title = wxString::Format(tr("Not checked: the key of %s was not valid"), who);
        more = tr("The key has expired, was revoked or is too weak, so nobody has checked whether the signature fits the content. Anybody could have written this. Ask the owner of the key in another way before you rely on it.");
        break;
    case NoteSignature::Verdict::UnknownSigner:
        title = tr("Signed with a key that is not in this vault");
        more = tr("Anybody can make such a signature, so it proves nothing yet. Get the signer's public key from a source that you trust, store it in the vault and check again.");
        if (!n.fingerprint.empty()) more += "\n" + wxString::Format(tr("The signature names this key: %s"), U(n.fingerprint));
        break;
    case NoteSignature::Verdict::Bad:
        title = tr("Bad signature: do not trust this content");
        more = tr("The content or the signature was changed, or they do not belong together.");
        if (!result_->result.has_data && file_.empty()) more += " " + tr("If you pasted the text, try the original file: one missing line end is enough.");
        if (!who.empty()) more += "\n" + wxString::Format(tr("The signature names this key: %s"), who);
        break;
    }
    if (!n.name_space.empty()) more += "\n" + wxString::Format(tr("The signer made it for this purpose: “%s”. Check that this is what you expect."), U(n.name_space));
    picture_line(s, picture_of(n.verdict), title, more);
}

void NotepadPage::fill_result(wxSizer *s) {
    const NoteResult &r = result_->result;
    if (r.opened && r.key) picture_line(s, "🔓", wxString::Format(tr("Opened with your key “%s”"), U(r.key_name)), {});
    if (r.opened && !r.key && r.signatures.empty()) picture_line(s, "🔓", tr("Opened"), {});
    if (!r.opened && r.has_data) picture_line(s, "✅", result_type_ == NoteResultType::Encrypted ? tr("Encrypted") : tr("Signed"), {});
    for (const NoteSignature &n : r.signatures) fill_signature(s, n);
    if (r.opened && r.signatures.empty()) line(s, tr("The message is not signed: it could have been written by anybody who has your public key."), true);
    if (r.more_around)
        line(s, r.signatures.empty() ? tr("There was other text around the message. It is not a part of it.")
                                     : tr("There was other text around the signed part. It is not signed, and it is not shown below."));
    if (!r.skipped.empty()) line(s, wxString::Format(tr("These keys could not be read and were not tried: %s."), list_of(r.skipped)));
    if (remark_) line(s, remark_());

    auto *row = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    wxButton *first = nullptr;
    const auto action = [&](const wxString &text, const std::function<void(wxButton *)> &f) {
        auto *b = button(lower_, text);
        b->Bind(wxEVT_BUTTON, [this, b, f](wxCommandEvent &) { attempt(this, [&] { f(b); }); });
        row->Add(b, 0, wxRIGHT | wxTOP, FromDIP(8));
        if (!first) first = b;
        return b;
    };
    if (r.has_data) {
        if (result_->readable) {
            shown_ = new wxTextCtrl(lower_, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(-1, 180)), wxTE_MULTILINE | wxTE_READONLY);
            shown_->SetMargins(8, 6);
            shown_->SetName(tr("Result"));
            s->Add(shown_, 0, wxEXPAND | wxTOP, FromDIP(10));
            action(tr("Copy"), [this](wxButton *b) { copy_result(b); });
        } else {
            line(s, wxString::Format(tr("The result is a file of %s. It is not shown here."), nice_size(static_cast<std::int64_t>(r.data.size()))));
        }
        action(tr("Save as…"), [this](wxButton *) { soon([this] { save_result(); }); });
        action(tr("Store in the vault…"), [this](wxButton *) { soon([this] { store_result(); }); })->Enable(!vault_->read_only());
    }
    if (mode_ != Mode::Open)
        action(tr("Back"), [this](wxButton *) {
            soon([this] {
                result_.reset();
                remark_ = {};
                show_lower();
            });
        });
    s->Add(row, 0, wxEXPAND | wxTOP, FromDIP(4));
    if (first) first->SetFocus();
}

// ---- the work ----

const NoteKey *NotepadPage::signer() const {
    const auto k = std::ranges::find(keys_, signer_, &NoteKey::id);
    return k == keys_.end() || k->signs_with() == SignMethod::None ? nullptr : &*k;
}

KeyText NotepadPage::signer_text() const {
    const NoteKey *k = signer();
    if (!k) throw NoteError(NoteProblem::KeyGone);
    const Secret content = vault_->content(k->id);
    return {k->id, k->name, k->signs_with() == SignMethod::Pgp ? Secret(split_pgp(content.view()).key) : content.clone()};
}

void NotepadPage::run_main() {
    if (busy_ || !vault_ || !lower_) return;
    const TraceWipe after;
    try {
        if (mode_ != Mode::Open && !has_subject()) throw Complaint(tr("There is nothing here yet. Write a text above, or choose a file."));
        Secret passphrase = passphrase_ ? get_secret(passphrase_) : Secret();         // now: the next line may make the fields anew
        look_at_text(false);             // the user may be faster than the pause
        if (!file_.empty() && !text_empty_ && !is_signature(text_kind_))
            throw Complaint(tr("There is a file and a text, and only one of them can be used. Remove the file or empty the text field."));
        switch (mode_) {
        case Mode::Encrypt: encrypt(); break;
        case Mode::Sign: sign(std::move(passphrase)); break;
        case Mode::Open: open(); break;
        }
    } catch (const std::exception &e) {
        say(this, explain_note(e));
    }
}

void NotepadPage::encrypt() {
    if (receivers_.empty()) throw Complaint(tr("Choose at least one person or tag in the list first. Only they will be able to read the message."));
    struct All { NoteInput in; std::vector<KeyText> to; std::optional<KeyText> signer; };
    auto all = std::make_shared<All>(All{input(), collect_receivers(*vault_, keys_, receivers_), {}});
    if (receivers_.family() == KeyFamily::Pgp && signer()) all->signer = signer_text();
    start(Operation::Encrypt, NoteResultType::Encrypted, [this, all, family = receivers_.family(), armored = file_.empty()](const std::stop_token &stop) {
        return work_.encrypt(std::move(all->in), family, all->to, all->signer ? &*all->signer : nullptr, armored, stop);
    });
}

void NotepadPage::sign(Secret passphrase) {
    struct All { NoteInput in; KeyText signer; Secret passphrase; };
    auto all = std::make_shared<All>(All{input(), signer_text(), std::move(passphrase)});
    if (signer()->signs_with() == SignMethod::Ssh) {
        if (passphrase_ && all->passphrase.empty()) {
            passphrase_->SetFocus();
            throw Complaint(explain(SshError(SshProblem::LockedKey)));
        }
        start(Operation::Sign, NoteResultType::Signature,
              [this, all, purpose = name_space_](const std::stop_token &stop) { return work_.sign_ssh(std::move(all->in), all->signer, purpose, all->passphrase, stop); });
        return;
    }
    const bool cleartext = file_.empty() && !only_signature_;
    start(Operation::Sign, cleartext ? NoteResultType::Cleartext : NoteResultType::Signature,
          [this, all, cleartext](const std::stop_token &stop) { return work_.sign(std::move(all->in), all->signer, cleartext, stop); });
}

void NotepadPage::open() {
    struct All { NoteInput in, signature; KeyBunch keys; };
    if (has_signature() && !has_subject()) {
        trouble_ = [] { return tr("The text or the file that was signed is missing. Paste the text, or choose the file."); };
        lower_later();
        return;
    }
    try {
        auto all = std::make_shared<All>(All{input(), {}, collect_keys(*vault_, keys_)});
        if (has_signature()) {
            all->signature = signature_ ? signature_->clone() : NoteInput{get_secret(text_), {}};
            start(Operation::Check, NoteResultType::Opened, [this, all](const std::stop_token &stop) {
                return work_.check(std::move(all->in), std::move(all->signature), all->keys, stop);
            });
            return;
        }
        start(Operation::Open, NoteResultType::Opened,
              [this, all](const std::stop_token &stop) { return work_.open(std::move(all->in), all->keys, stop); });
    } catch (const std::exception &) {
        trouble_ = current_problem();
        lower_later();
    }
}

template <class Job> void NotepadPage::start(Operation what, NoteResultType type, Job job) {
    result_.reset();
    result_type_ = type;
    begin(what, [job = std::move(job)](const std::stop_token &stop, Outcome &out) {
        out.result = job(stop);
        out.readable = out.result.has_data && out.result.data.size() <= kMostShown && is_text(out.result.data);
    }, [this](Outcome out) {
        if (out.result.has_data && !out.result.opened) unsaved_ = false;
        result_ = std::make_shared<Outcome>(std::move(out));
    });
}

// Runs the work on another thread. After it, done is called here, unless the
// page was left or something else was begun in the meantime.
template <class Work, class Done> void NotepadPage::begin(Operation what, Work work, Done done) {
    stop_work();
    trouble_ = {};
    remark_ = {};
    operation_ = what;
    busy_ = true;
    cancelled_ = false;
    enable_input(false);
    show_lower();
    constexpr int kPulse = 120;
    pulse_.Start(kPulse);
    worker_.run([work = std::move(work)](const std::stop_token &stop) {
        Outcome out;
        work(stop, out);
        return out;
    }, [this, done = std::move(done)](Outcome out) {
        done(std::move(out));
        finished();
    }, [this](const std::exception &) {
        if (cancelled_) remark_ = [] { return explain_note(NoteError(NoteProblem::Cancelled)); };
        else trouble_ = current_problem();
        finished();
    });
}

void NotepadPage::finished() {
    busy_ = false;
    pulse_.Stop();
    enable_input(true);
    show_lower();
    if (!result_) (passphrase_ ? passphrase_ : text_)->SetFocus();
    // The result may be below the edge of the window.
    int unit = 0;
    GetScrollPixelsPerUnit(nullptr, &unit);
    if (unit > 0 && lower_->GetPosition().y + lower_->GetSize().y > GetClientSize().y)
        Scroll(0, (CalcUnscrolledPosition(lower_->GetPosition()).y - FromDIP(8)) / unit);
}

void NotepadPage::cancel() {
    cancelled_ = true;
    worker_.cancel();
}

void NotepadPage::stop_work() {
    pulse_.Stop();
    worker_.stop();
    if (std::exchange(busy_, false)) enable_input(true);
}

void NotepadPage::judge_keys() {
    struct Content { Id id; Kind kind; Secret text; };
    auto all = std::make_shared<std::vector<Content>>();
    for (const NoteKey &k : keys_) {
        if (k.family != KeyFamily::Pgp) continue;
        all->push_back({k.id, k.kind, k.own() ? Secret(split_pgp(vault_->content(k.id).view()).key) : Secret(k.certificate)});
    }
    // What was true a moment ago, so that the list does not flicker.
    for (NoteKey &k : keys_) if (const auto j = judged_.find(k.id); j != judged_.end()) judge(k, j->second);
    if (all->empty()) return;
    judge_.run([all](const std::stop_token &stop) {
        const Keys keys;
        std::map<Id, KeyInfo> known;
        for (const Content &c : *all) {
            if (stop.stop_requested()) break;
            try { known.emplace(c.id, keys.describe(c.kind, c.text.view(), stop)); }
            catch (const std::exception &) { continue; }         // whoever chooses it is told why it does not work
        }
        return known;
    }, [this](std::map<Id, KeyInfo> known) {
        judged_ = std::move(known);
        for (NoteKey &k : keys_) {
            const auto j = judged_.find(k.id);
            if (j == judged_.end()) continue;
            if (k.trouble == KeyTrouble::CannotEncrypt) { k.trouble = KeyTrouble::None; k.family = KeyFamily::Pgp; }
            judge(k, j->second);
        }
        receivers_.keep_only(keys_);
        if (!people_) return;
        people_->reload();
        fill_receivers();
    }, [](const std::exception &) {});
}

// ---- what becomes of the result ----

wxString NotepadPage::result_file() const {
    return U(result_name(file_.empty() ? std::string() : source_name(), result_type_, result_->result.family, result_->readable));
}

void NotepadPage::copy_result(wxButton *b) {
    if (copy_secret(result_->result.data)) {
        relabel(b, tr("Copied"));
        lower_->Layout();
    } else say(this, tr("The clipboard is in use by another program. Try again in a moment."), wxICON_WARNING);
}

void NotepadPage::save_result() {
    if (!result_ || busy_) return;
    wxString name = result_file();
    name.Replace("/", U("／"));
    FileDialog d(this, tr("Save the result as"), "", name, "*", wxFD_SAVE | wxFD_OVERWRITE_PROMPT);
    if (d.ShowModal() != wxID_OK || !result_) return;
    const std::string path = S(d.GetPath());
    if (result_->result.opened && locate(S(wxFileName(d.GetPath()).GetPath())).place() == Place::Plain &&
        !ask(this, tr("This place is on a disk without encryption. Whoever gets the disk can read the file, even after it was deleted."), tr("Save it there"), true))
        return;
    if (!result_) return;
    // The result stays where it is; the worker only reads it.
    begin(Operation::Save, [kept = result_, path](const std::stop_token &stop, Outcome &) { write_whole(path, kept->result.data.view(), stop); },
          [this, name = d.GetFilename()](const Outcome &) { remark_ = [name] { return wxString::Format(tr("Saved as “%s”."), name); }; });
}

void NotepadPage::store_result() {
    if (!result_ || busy_ || !vault_) return;
    const bool memo = result_->readable && file_.empty();
    const wxString name = memo ? wxString::Format(tr("Message of %s"), wxDateTime::Now().Format("%Y-%m-%d %H:%M")) : result_file();
    NoteStoreDialog d(this, *vault_, icons_, name, memo ? Kind::Memo : Kind::File, std::shared_ptr<const Secret>(result_, &result_->result.data));
    storing_ = &d;
    const bool stored = d.ShowModal() == wxID_OK;
    storing_ = nullptr;
    if (!stored || !vault_) return;
    remark_ = [name = d.name()] { return wxString::Format(tr("Stored in the vault as “%s”."), U(name)); };
    links().changed();
}

} // namespace npw
