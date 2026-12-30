// SPDX-License-Identifier: BSD-3-Clause
// The windows that make, read and change keys. None of them touches the vault:
// they give back what to store.
#pragma once
#include "background.hpp"
#include "key_words.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <wx/timer.h>

class wxCheckListBox;
class wxGauge;

namespace npw {

// A day that may be left out, with quick choices.
class DayField : public wxPanel {
public:
    DayField(wxWindow *parent, const std::string &day);      // empty: never
    std::optional<PgpTime> value() const;                    // throws Complaint

private:
    wxCheckBox *ends_ = nullptr;
    wxTextCtrl *day_ = nullptr;
};

// What the windows below have in common: a part that is off while something
// runs, a line that says so, and Cancel, which also stops it.
class KeyDialog : public wxDialog {
public:
    ~KeyDialog() override = default;
    KeyDialog(const KeyDialog &) = delete;
    KeyDialog &operator=(const KeyDialog &) = delete;
    KeyDialog(KeyDialog &&) = delete;
    KeyDialog &operator=(KeyDialog &&) = delete;

    // Runs when everything is ready. If it throws, the window shows why and stays.
    void before_ok(std::function<void()> f) { before_ok_ = std::move(f); }
    void EndModal(int answer) override;

protected:
    KeyDialog(wxWindow *parent, const wxString &title);
    void finish(const wxString &yes, bool can_cancel = true);        // after the form has been filled
    wxStaticText *text(const wxString &, bool dim = false);          // on the form, broken to its width
    void set_text(wxStaticText *, const wxString &);
    void lay_out();
    void working(const wxString &what);
    void idle();
    virtual void accept() = 0;           // OK. What it throws is shown
    void failed(const std::exception &);

    wxPanel *form() const { return form_; }
    wxBoxSizer *rows() const { return rows_; }
    wxButton *yes() const { return yes_; }
    const Keys &keys() const { return keys_; }
    Background &job() { return job_; }

private:
    const Keys keys_;
    wxPanel *form_ = nullptr;
    wxBoxSizer *rows_ = nullptr;
    wxStaticText *status_ = nullptr;
    wxGauge *gauge_ = nullptr;
    wxButton *yes_ = nullptr;
    std::vector<wxStaticText *> texts_;
    wxTimer pulse_;
    std::function<void()> before_ok_;
    Background job_;
};

// `place` is where the node will be, in the words of the tree.
class NewKeyDialog : public KeyDialog {
public:
    NewKeyDialog(wxWindow *parent, const wxString &place);
    KeyDraft take() { return std::move(made_); }

private:
    enum Choice : std::uint8_t { Hybrid, X25519, V4, V6, Ssh };
    Choice chosen() const;
    void chose();
    void accept() override;

    std::vector<wxRadioButton *> choices_;
    std::vector<wxStaticText *> details_;
    std::vector<wxWindow *> for_pgp_, for_ssh_;
    wxTextCtrl *name_ = nullptr, *owner_ = nullptr, *mail_ = nullptr, *remark_ = nullptr;
    DayField *day_ = nullptr;
    bool name_typed_ = false;
    KeyDraft made_;
};

class ImportKeyDialog : public KeyDialog {
public:
    ImportKeyDialog(wxWindow *parent, Icons &, const wxString &place, KeyPurpose, bool encrypted);
    // Another copy for a node that exists: name and icon stay.
    ImportKeyDialog(wxWindow *parent, Icons &, const Node &replaced, bool encrypted);
    ~ImportKeyDialog() override { job().stop(); forget(); }
    ImportKeyDialog(const ImportKeyDialog &) = delete;
    ImportKeyDialog &operator=(const ImportKeyDialog &) = delete;
    ImportKeyDialog(ImportKeyDialog &&) = delete;
    ImportKeyDialog &operator=(ImportKeyDialog &&) = delete;
    std::vector<KeyDraft> take() { return std::move(found_); }

private:
    ImportKeyDialog(wxWindow *parent, Icons &, const wxString &title, KeyPurpose, std::optional<Kind> replaced, bool encrypted);
    void build(const wxString &intro);
    void choose_file();
    void load(const wxString &path);
    void look();                         // at what is there now, in the background
    void show_found();
    wxString bare_warning() const;
    void show_problem(const std::exception &);
    void show_icon();
    void pick_icon();
    void accept() override;
    void forget();                       // empties every field with a secret

    Icons &icons_;
    const KeyPurpose purpose_;
    const std::optional<Kind> replaced_;
    const bool encrypted_;
    wxTextCtrl *paste_ = nullptr, *passphrase_ = nullptr, *name_ = nullptr;
    wxStaticText *file_ = nullptr, *result_ = nullptr, *locked_ = nullptr;
    wxPanel *unlock_ = nullptr, *node_ = nullptr;
    wxButton *icon_ = nullptr;
    wxTimer wait_;                       // until the user has stopped typing
    Secret from_file_;                   // instead of the field: it need not be text
    wxString file_name_;
    std::vector<KeyDraft> found_;
};

class ExtendDialog : public KeyDialog {
public:
    ExtendDialog(wxWindow *parent, const Node &, Secret content, std::string selected = {});
    KeyDraft take() { return std::move(made_); }

private:
    void show_keys(const KeyInfo &);
    bool confirm(const PgpIdentity &after, const std::vector<std::string> &selected);
    PgpIdentity before_;
    const std::string selected_;
    void accept() override;

    std::shared_ptr<Secret> content_;    // shared with the job
    wxRadioButton *all_ = nullptr, *some_ = nullptr;
    wxCheckListBox *list_ = nullptr;
    std::vector<std::string> fingerprints_;
    DayField *day_ = nullptr;
    KeyDraft made_;
};

class HotPackageDialog : public KeyDialog {
public:
    HotPackageDialog(wxWindow *parent, const Node &, Secret content, const PgpIdentity *selection);
    ~HotPackageDialog() override { job().stop(); forget(); }
    HotPackageDialog(const HotPackageDialog &) = delete;
    HotPackageDialog &operator=(const HotPackageDialog &) = delete;
    HotPackageDialog(HotPackageDialog &&) = delete;
    HotPackageDialog &operator=(HotPackageDialog &&) = delete;
    Secret take() { return std::move(made_); }
    bool open() const { return open_; }  // it has no passphrase

private:
    void accept() override;
    void forget();                       // empties every field with a secret

    std::shared_ptr<Secret> content_;
    wxTextCtrl *first_ = nullptr, *second_ = nullptr;
    Secret made_;
    wxCheckListBox *list_ = nullptr;
    std::vector<std::string> fingerprints_;
    bool open_ = false;
};

// Something to take away: to copy or to save.
class KeyTextDialog : public KeyDialog {
public:
    KeyTextDialog(wxWindow *parent, const wxString &title, const wxString &explanation, Secret text, const wxString &file_name);
    ~KeyTextDialog() override { job().stop(); forget(); }
    KeyTextDialog(const KeyTextDialog &) = delete;
    KeyTextDialog &operator=(const KeyTextDialog &) = delete;
    KeyTextDialog(KeyTextDialog &&) = delete;
    KeyTextDialog &operator=(KeyTextDialog &&) = delete;

private:
    void accept() override { EndModal(wxID_OK); }
    void forget();                       // empties every field with a secret

    Secret text_;
    wxTextCtrl *field_ = nullptr;
};

} // namespace npw
