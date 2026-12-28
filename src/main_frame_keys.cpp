// SPDX-License-Identifier: BSD-3-Clause
// What the main window does with keys. The dialogs get copies: none of them
// touches the vault, which stays open as long as one of them is there.
#include "key_dialogs.hpp"
#include "main_frame.hpp"
#include "messages.hpp"

namespace npw {

wxString MainFrame::place_of(Id parent) const {
    wxString where = tr("Vault");
    for (const Node &n : vault_->path_to(parent)) where += U(" › ") + U(n.name);
    return where;
}

void MainFrame::new_key(Id parent) {
    if (!vault_) return;
    NewKeyDialog d(this, place_of(parent));
    d.before_ok([this] { vault_->check_in_place(); });
    if (d.ShowModal() != wxID_OK || !vault_) return;
    std::vector<KeyDraft> one;
    one.push_back(d.take());
    store_keys(one, parent);
}

void MainFrame::import_key(Id parent, KeyPurpose purpose) {
    if (!vault_) return;
    ImportKeyDialog d(this, icons_, place_of(parent), purpose, vault_->encrypted());
    d.before_ok([this] { vault_->check_in_place(); });
    if (d.ShowModal() != wxID_OK || !vault_) return;
    store_keys(d.take(), parent);
}

void MainFrame::store_keys(const std::vector<KeyDraft> &keys, Id parent) {
    Id last = parent;
    for (const KeyDraft &k : keys) {
        Fields f;
        f.name = k.name;
        f.icon = k.icon;
        f.expires = k.info.expires;
        last = vault_->add(parent, f, k.kind, k.content.view());
    }
    clear_search();
    selected_ = keys.size() == 1 ? last : parent;
    refresh_all();
    if (parent != kRoot) tree_->expand(parent);
}

void MainFrame::key_task(Id id, KeyTask task) {
    if (!vault_ || !vault_->exists(id)) return;
    const Node n = vault_->get(id);
    switch (task) {
    case KeyTask::Extend: extend_key(n); break;
    case KeyTask::Replace: replace_key(n); break;
    case KeyTask::Revocation: show_revocation(n); break;
    case KeyTask::HotPackage: make_hot_package(n); break;
    }
}

void MainFrame::extend_key(const Node &n) {
    KeyDraft longer;
    {
        ExtendDialog d(this, n, vault_->content(n.id));
        d.before_ok([this] { vault_->check_in_place(); });
        if (d.ShowModal() != wxID_OK || !vault_) return;
        longer = d.take();
    }
    vault_->set_content(n.id, Kind::Pgp, longer.content.view(), longer.info.expires);
    std::string certificate;
    {
        const wxBusyCursor busy;
        const Secret whole = std::move(longer.content);     // not kept while the question waits
        certificate = Pgp().public_certificate(split_pgp(whole.view()).key);
    }
    refresh_all();
    const wxString now = longer.info.expires.empty() ? tr("The change was saved. There is no expiration reminder.") : wxString::Format(tr("The change was saved. The expiration reminder is %s."), U(longer.info.expires));
    if (!ask(this, now + "\n\n" + tr("Send the updated public key to everyone who has a copy and to your other devices."), tr("Copy public key"))) return;
    copy_secret(Secret(certificate));
}

void MainFrame::replace_key(const Node &n) {
    std::vector<KeyDraft> found;
    {
        ImportKeyDialog d(this, icons_, n, vault_->encrypted());
        d.before_ok([this] { vault_->check_in_place(); });
        if (d.ShowModal() != wxID_OK || !vault_) return;
        found = d.take();
    }
    const KeyDraft &fresh = found.front();
    std::string before;
    try {
        const wxBusyCursor busy;
        before = Keys().describe(n.kind, vault_->content(n.id).view()).id();
    } catch (const std::exception &) { before.clear(); }      // the present one is damaged: any key is better
    if (!before.empty() && before != fresh.info.id() &&
        !ask(this, tr("This is a different key, not a newer copy of the same one. If somebody sent it to you, check its fingerprint with them first, by phone or in person.\n\nReplace the key in the node?"), tr("Replace"), true))
        return;
    if (!vault_) return;
    vault_->set_content(n.id, n.kind, fresh.content.view(), fresh.info.pgp ? std::optional(fresh.info.expires) : std::nullopt);
    refresh_all();
}

void MainFrame::show_revocation(const Node &n) {
    // The private key is not kept while the question waits: the vault may close meanwhile.
    if (split_pgp(vault_->content(n.id).view()).revocation.empty())
        throw Complaint(tr("There is no revocation certificate in this node. If you have the complete private key, import it again: a certificate will be made."));
    if (!ask(this, tr("Anyone with this certificate can publish it to revoke the entire key, including all subkeys. You can’t undo a revocation.\n\nKeep a copy in a separate, safe place. Only publish it if you need to revoke the key, for example if the private key is lost or stolen."), tr("Show revocation certificate"), true))
        return;
    if (!vault_) return;
    Secret certificate = join_pgp(split_pgp(vault_->content(n.id).view()).revocation, {});
    KeyTextDialog(this, tr("Revocation certificate"), wxString::Format(tr("This ends the key in “%s” when it is published. Keep it in a safe place."), U(n.name)),
                  std::move(certificate), U(n.name) + "-revocation.asc").ShowModal();
}

void MainFrame::make_hot_package(const Node &n) {
    Secret package;
    bool open = false;
    {
        HotPackageDialog d(this, n, vault_->content(n.id));
        if (d.ShowModal() != wxID_OK || !vault_) return;
        package = d.take();
        open = d.open();
    }
    wxString text = tr("The package has the subkeys only: the primary secret stays here in the vault. On the other computer, import it with “gpg --import”.");
    text += "\n" + (open ? tr("It has no passphrase, so whoever finds it can use it. Delete the file when you have imported it.")
                         : tr("GnuPG will ask for the passphrase that you have chosen. Delete the file when you have imported it."));
    KeyTextDialog(this, tr("Hot package"), text, std::move(package), U(n.name) + "-hot.asc").ShowModal();
}

void MainFrame::key_expires(Id id, const std::string &day) {
    if (!vault_ || vault_->read_only() || !vault_->exists(id) || vault_->get(id).expires == day) return;
    vault_->set_expires(id, day);
    refresh_all();
}

void MainFrame::show_keys() {
    if (!vault_) return;
    clear_search();
    at_notepad_ = false;
    all_keys_ = true;
    selected_ = kRoot;
    tree_->select(kRoot);
    show_page();
}

} // namespace npw
