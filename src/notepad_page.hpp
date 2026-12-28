// SPDX-License-Identifier: BSD-3-Clause
// The Notepad: a text or a file goes in at the top; below it is encrypted,
// signed, opened or checked with the keys of the vault. The result stays here
// until the user copies, saves or stores it.
#pragma once
#include "background.hpp"
#include "notepad_people.hpp"
#include "notepad_work.hpp"
#include "page.hpp"

#include <array>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <wx/timer.h>

class wxGauge;
class wxRadioButton;

namespace npw {

class NoteStoreDialog;

// What went wrong on this page, with the names of the keys it is about.
wxString explain_note(const std::exception &);

class NotepadPage : public Page {
public:
    NotepadPage(wxWindow *parent, const PageLinks &, Icons &);
    // Also after the vault has changed: what the user has typed stays.
    void show(Vault &);
    // Ends the work that is going on and drops the result. The user's own text
    // waits in a Secret: a look at a node must not cost it.
    void leave() override;
    void language_changed() override;
    // The vault is closing: everything goes.
    void forget();
    // The user has written something that has not been encrypted or signed yet.
    bool unsaved() const { return unsaved_; }

private:
    enum class Mode : std::uint8_t { Encrypt, Sign, Open };
    enum class Operation : std::uint8_t { Encrypt, Sign, Check, Open, Save };
    struct Outcome {
        NoteResult result;
        bool readable = false;           // a text that is short enough for a field
    };

    // the parts of the page
    void fill(wxSizer *) override;
    void fill_input(wxSizer *);
    void show_files();                   // the line that names the files
    void empty_lower();
    void show_lower();                   // whatever belongs below the input now
    void soon(const std::function<void()> &);        // after this event, unless the page was left by then
    void lower_later();                  // the same, after the event that asks for it
    void set_mode(Mode);
    void label_input();                  // in the current language
    void fill_encrypt(wxSizer *);
    void fill_receivers();
    void fill_sign(wxSizer *);
    void fill_open(wxSizer *);
    void fill_busy(wxSizer *);
    void fill_result(wxSizer *);
    void fill_signature(wxSizer *, const NoteSignature &);
    void line(wxSizer *, const wxString &, bool dim = false);
    void picture_line(wxSizer *, const char *emoji, const wxString &title, const wxString &more);
    void add_signers(wxSizer *, const wxString &title, bool or_nobody);
    void enable_input(bool);

    // the input
    void take_files(const wxArrayString &);
    void choose_file();
    void look_at_text(bool may_start);
    void input_changed(bool may_start);
    void start_over();
    NoteKind subject() const { return file_.empty() ? text_kind_ : file_kind_; }
    bool has_subject() const { return !file_.empty() || !text_empty_; }
    bool has_signature() const { return signature_.has_value() || (!file_.empty() && is_signature(text_kind_)); }
    NoteInput input() const;             // the text or the file
    std::string source_name() const;     // of the file, without its folder

    // the work
    void run_main();                     // the button of the current mode
    void encrypt();
    void sign(Secret passphrase);
    void open();
    const NoteKey *signer() const;
    KeyText signer_text() const;
    void fill_ssh(wxSizer *);
    // job(stop_token) gives a NoteResult; work(stop_token, Outcome &) fills an Outcome, and done(Outcome) gets it.
    template <class Job> void start(Operation, NoteResultType, Job job);
    template <class Work, class Done> void begin(Operation, Work work, Done done);
    void finished();
    void cancel();
    void stop_work();
    void keep_choices();
    void judge_keys();                   // finds out which PGP keys can receive
    void copy_result(wxButton *);
    void save_result();
    void store_result();
    wxString result_file() const;        // a name for it

    Icons &icons_;
    Vault *vault_ = nullptr;             // while the page is visible
    std::vector<NoteKey> keys_;
    // A node can hold a different key next time. Retain public identities only.
    std::map<Id, std::vector<std::string>> identities_;
    bool checking_ = false;
    Receivers receivers_;
    Id signer_ = 0;
    std::string filter_;
    Mode mode_ = Mode::Encrypt;
    bool only_signature_ = false;
    std::string name_space_ = "file";    // what an SSH signature is for

    Secret draft_;                       // the text while the page is hidden
    bool unsaved_ = false, text_empty_ = true;
    NoteKind text_kind_ = NoteKind::Plain, file_kind_ = NoteKind::Plain;
    std::size_t opened_by_itself_ = 0;   // a hash of the message, so that it happens once
    std::string file_;
    std::int64_t file_size_ = 0;
    std::optional<NoteInput> signature_; // apart from the text or the file

    std::shared_ptr<Outcome> result_;    // may be gone after every dialog: see leave()
    bool asking_ = false;                // something from soon() is running, perhaps in a dialog
    NoteStoreDialog *storing_ = nullptr; // while it is open
    NoteResultType result_type_ = NoteResultType::Encrypted;
    // Render on demand so switching languages never needs to repeat an operation.
    std::function<wxString()> trouble_, remark_;

    Operation operation_ = Operation::Encrypt;
    bool busy_ = false, cancelled_ = false;
    wxTimer look_, pulse_;

    wxTextCtrl *text_ = nullptr, *shown_ = nullptr, *passphrase_ = nullptr;      // all may hold secrets
    wxPanel *input_ = nullptr, *files_ = nullptr, *lower_ = nullptr, *chosen_ = nullptr, *signing_ = nullptr;
    PeopleList *people_ = nullptr;
    wxGauge *gauge_ = nullptr;
    wxStaticText *title_ = nullptr, *hint_ = nullptr;
    wxButton *choose_ = nullptr, *clean_ = nullptr;
    std::array<wxRadioButton *, 3> modes_{};              // in the order of Mode

    NoteWork work_;                      // only the worker touches it
    Background judge_, worker_;          // the last members: they end before the others go
};

} // namespace npw
