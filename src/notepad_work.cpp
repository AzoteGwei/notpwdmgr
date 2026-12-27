// SPDX-License-Identifier: BSD-3-Clause
#include "notepad_work.hpp"
#include "fd.hpp"
#include "wiped_memory.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <iterator>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace npw {
namespace {

constexpr std::size_t kPiece = 1u << 20;             // a cancel is noticed after each of them
// An armored file of the largest plain text, with line ends and headers.
constexpr std::size_t kMostSealed = kMaxContent / 2 * 3;

std::string system_words(int error) { return std::generic_category().message(error); }

Fd open_file(const std::string &path, std::size_t &size) {
    // O_NONBLOCK: a pipe with that name must not hold us up before it is refused.
    Fd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK));
    struct stat s{};
    if (!fd.open() || ::fstat(fd.get(), &s) != 0) throw NoteError(NoteProblem::CannotRead, system_words(errno));
    if (!S_ISREG(s.st_mode)) throw NoteError(NoteProblem::NotFile);
    size = static_cast<std::size_t>(s.st_size);
    return fd;
}

Secret read_some(const Fd &fd, std::size_t size, const std::stop_token &stop) {
    Secret data(size);
    std::size_t at = 0;
    while (at < size) {
        if (stop.stop_requested()) throw NoteError(NoteProblem::Cancelled);
        const ssize_t n = ::read(fd.get(), data.data() + at, std::min(kPiece, size - at));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) throw NoteError(NoteProblem::CannotRead, system_words(errno));
        if (n == 0) throw NoteError(NoteProblem::CannotRead, "the file became shorter");
        at += static_cast<std::size_t>(n);
    }
    return data;
}

// Moves the bytes of a file into memory, once.
void load(NoteInput &in, std::size_t most, const std::stop_token &stop) {
    if (in.path.empty()) return;
    in.text = read_whole(in.path, most, stop);
}

const std::string &name_at(const std::vector<KeyText> &keys, std::size_t i) { return keys.at(i).name; }

// Runs one call of age, sq or ssh-keygen, and puts names to the positions that
// its error gives.
template <class E, class F> auto with_names(const std::vector<KeyText> &keys, const F &f) {
    try {
        return f();
    } catch (const E &e) {
        std::vector<std::string> names;
        for (const std::size_t i : e.which) if (i < keys.size()) names.push_back(name_at(keys, i));
        throw NoteFailure(std::current_exception(), std::move(names));
    }
}

std::vector<std::string_view> views_of(const std::vector<KeyText> &keys) {
    std::vector<std::string_view> v;
    v.reserve(keys.size());
    for (const KeyText &k : keys) v.push_back(k.text.view());
    return v;
}

NoteSignature::Verdict verdict_of(PgpVerdict v) {
    switch (v) {
    case PgpVerdict::Good: return NoteSignature::Verdict::Good;
    case PgpVerdict::KeyNotValid: return NoteSignature::Verdict::KeyNotValid;
    case PgpVerdict::UnknownSigner: return NoteSignature::Verdict::UnknownSigner;
    case PgpVerdict::Bad: break;
    }
    return NoteSignature::Verdict::Bad;
}

// A key can fail as a key to open with and again as one that may have signed.
void once_each(std::vector<std::string> &names) {
    std::ranges::sort(names);
    names.erase(std::ranges::unique(names).begin(), names.end());
}

bool is_private(std::string_view certificate) { return pgp_armor(certificate) == PgpArmor::PrivateKey; }

} // namespace

// ---- from the vault ----

KeyBunch collect_keys(const Vault &vault, const std::vector<NoteKey> &keys) {
    KeyBunch all;
    for (const NoteKey &k : keys) {
        for (const std::string &line : k.lines)
            if (k.ssh && parse_ssh_key(line)) all.ssh.push_back({k.id, k.name, Secret(line), k.only_signs()});
        if (!k.certificate.empty()) all.certificates.push_back({k.id, k.name, Secret(k.certificate)});
        if (!k.own() || k.only_signs() || k.trouble == KeyTrouble::Unreadable || k.trouble == KeyTrouble::NotKey) continue;
        Secret content = vault.content(k.id);
        if (k.kind == Kind::Age) all.age.push_back({k.id, k.name, std::move(content)});
        else all.pgp.push_back({k.id, k.name, Secret(split_pgp(content.view()).key)});
    }
    // The same key may also be there as somebody's public one.
    std::ranges::stable_partition(all.ssh, &KeyText::own);
    return all;
}

std::vector<KeyText> collect_receivers(const Vault &vault, const std::vector<NoteKey> &keys, const Receivers &chosen) {
    std::vector<KeyText> all;
    for (const NoteKey &k : keys) {
        if (!chosen.has(k.id)) continue;
        if (k.family != chosen.family()) throw NoteError(NoteProblem::KeyGone, k.name);
        if (k.kind == Kind::Age) all.push_back({k.id, k.name, vault.content(k.id)});
        else if (k.kind == Kind::Pgp) all.push_back({k.id, k.name, Secret(split_pgp(vault.content(k.id).view()).key)});
        else if (k.family == KeyFamily::Pgp) all.push_back({k.id, k.name, Secret(k.certificate)});
        else for (const std::string &line : k.lines) all.push_back({k.id, k.name, Secret(line)});
    }
    // Somebody who was chosen and is not in the list could not read the message.
    for (const Id id : chosen.ids()) if (std::ranges::find(all, id, &KeyText::id) == all.end()) throw NoteError(NoteProblem::KeyGone);
    return all;
}

// ---- making messages ----

NoteResult NoteWork::encrypt(NoteInput in, KeyFamily family, const std::vector<KeyText> &receivers, const KeyText *signer, bool armored, const std::stop_token &stop) {
    const TraceWipe after;
    NoteResult r;
    r.family = family;
    r.has_data = true;
    if (receivers.empty()) throw NoteError(NoteProblem::KeyGone);
    if (family == KeyFamily::Pgp) {
        std::vector<Secret> made;        // only the public parts leave for the program that encrypts
        std::vector<std::string_view> to;
        made.reserve(receivers.size());
        for (const KeyText &k : receivers) {
            try {
                made.emplace_back(is_private(k.text.view()) ? Secret(std::string_view(pgp_.public_certificate(k.text.view(), stop))) : k.text.clone());
            } catch (const PgpError &) {
                throw NoteFailure(std::current_exception(), {k.name});
            }
            to.push_back(made.back().view());
        }
        load(in, kMaxPgpPlain, stop);
        try {
            r.data = pgp_.encrypt(in.text.view(), to, signer ? signer->text.view() : std::string_view(), armored, stop);
        } catch (const PgpError &e) {
            std::vector<std::string> names(e.which.size());
            std::ranges::transform(e.which, names.begin(), [&](std::size_t i) { return name_at(receivers, i); });
            const bool by_signer = e.problem == PgpProblem::CannotSign || e.problem == PgpProblem::LockedKey;
            if (names.empty() && signer && by_signer) names.push_back(signer->name);
            throw NoteFailure(std::current_exception(), std::move(names));
        }
        return r;
    }
    std::vector<std::string> lines;
    std::vector<std::size_t> from;       // which receiver a line belongs to
    for (std::size_t i = 0; i < receivers.size(); ++i) {
        const std::string_view text = receivers[i].text.view();
        // An own key may be stored without the comment that usually comes first.
        if (const RecipientType t = classify_recipient(text); t != RecipientType::Unknown && t != RecipientType::PrivateKey) {
            lines.emplace_back(text);
        } else {
            try {
                for (std::string &line : age_.public_keys(text, stop)) lines.push_back(std::move(line));
            } catch (const AgeError &) {
                throw NoteFailure(std::current_exception(), {receivers[i].name});
            }
        }
        from.resize(lines.size(), i);
    }
    load(in, kMaxAgePlain, stop);
    try {
        r.data = age_.encrypt(in.text.view(), lines, armored ? AgeFormat::Armor : AgeFormat::Binary, stop);
    } catch (const AgeError &e) {
        std::vector<std::string> names;
        for (const std::size_t i : e.which) if (i < from.size()) names.push_back(name_at(receivers, from[i]));
        throw NoteFailure(std::current_exception(), std::move(names));
    }
    return r;
}

NoteResult NoteWork::sign(NoteInput in, const KeyText &signer, bool cleartext, const std::stop_token &stop) {
    const TraceWipe after;
    load(in, kMaxPgpPlain, stop);
    NoteResult r;
    r.family = KeyFamily::Pgp;
    r.has_data = true;
    try {
        r.data = cleartext ? pgp_.sign_cleartext(in.text.view(), signer.text.view(), stop) : pgp_.sign_detached(in.text.view(), signer.text.view(), true, stop);
    } catch (const PgpError &) {
        throw NoteFailure(std::current_exception(), {signer.name});
    }
    return r;
}

NoteResult NoteWork::sign_ssh(NoteInput in, const KeyText &signer, const std::string &name_space, const Secret &passphrase, const std::stop_token &stop) {
    const TraceWipe after;
    load(in, kMaxSshData, stop);
    NoteResult r;
    r.has_data = true;
    try {
        r.data = Secret(std::string_view(ssh_.sign(in.text.view(), signer.text.view(), name_space, passphrase.view(), stop)));
    } catch (const SshError &) {
        throw NoteFailure(std::current_exception(), {signer.name});
    }
    return r;
}

// ---- who signed ----

std::vector<std::string_view> NoteWork::Signers::views() const {
    std::vector<std::string_view> v;
    v.reserve(texts.size());
    for (const Secret &s : texts) v.push_back(s.view());
    return v;
}

NoteWork::Signers NoteWork::signers(const KeyBunch &keys, NoteResult &r, const std::stop_token &stop) {
    Signers s;
    // Own keys first: the same key may also be there as somebody's public one.
    for (const KeyText &k : keys.pgp) {
        try {
            s.texts.emplace_back(std::string_view(pgp_.public_certificate(k.text.view(), stop)));
            s.who.push_back(&k);
            s.own.push_back(true);
        } catch (const PgpError &e) {
            if (e.problem == PgpProblem::Cancelled || e.problem == PgpProblem::ProgramMissing) throw;
            r.skipped.push_back(k.name);
        }
    }
    for (const KeyText &k : keys.certificates) {
        s.texts.push_back(k.text.clone());
        s.who.push_back(&k);
        s.own.push_back(false);
    }
    return s;
}

void NoteWork::drop_broken(Signers &s, NoteResult &r, const std::stop_token &stop) {
    Signers kept;
    for (std::size_t i = 0; i < s.texts.size(); ++i) {
        try {
            fingerprints(s.texts[i].view(), stop);
        } catch (const PgpError &e) {
            if (e.problem != PgpProblem::BadKey && e.problem != PgpProblem::Failed) throw;
            r.skipped.push_back(s.who[i]->name);
            continue;
        }
        kept.texts.push_back(std::move(s.texts[i]));
        kept.who.push_back(s.who[i]);
        kept.own.push_back(s.own[i]);
    }
    s = std::move(kept);
}

const std::vector<std::string> &NoteWork::fingerprints(std::string_view certificate, const std::stop_token &stop) {
    if (const auto it = known_.find(certificate); it != known_.end()) return it->second;
    std::vector<std::string> all;
    for (PgpKey &k : pgp_.inspect(certificate, stop).keys) all.push_back(std::move(k.fingerprint));
    return known_.emplace(std::string(certificate), std::move(all)).first->second;
}

void NoteWork::name(std::vector<PgpSignature> found, const Signers &s, NoteResult &r, const std::stop_token &stop) {
    for (PgpSignature &one : found) {
        NoteSignature n{.verdict = verdict_of(one.verdict), .node = {}, .name = {}, .own = false, .fingerprint = std::move(one.signer), .name_space = {}};
        for (std::size_t i = 0; i < s.texts.size() && !n.node && !n.fingerprint.empty() && one.verdict != PgpVerdict::UnknownSigner; ++i) {
            try {
                // sq names a bad signature by the key in it, which may be a subkey. In all
                // other cases it names the certificate, and then only the primary key
                // counts: anybody can add the key of somebody else to their own as a subkey.
                const std::vector<std::string> &has = fingerprints(s.texts[i].view(), stop);
                const auto last = one.verdict == PgpVerdict::Bad ? has.end() : has.begin() + 1;
                if (std::find(has.begin(), last, n.fingerprint) == last) continue;
            } catch (const PgpError &e) {
                if (e.problem == PgpProblem::Cancelled) throw;
                continue;
            }
            n.node = s.who[i]->id;
            n.name = s.who[i]->name;
            n.own = s.own[i];
        }
        r.signatures.push_back(std::move(n));
    }
}

// ---- opening ----

void NoteWork::open_age(std::string_view message, const KeyBunch &keys, NoteResult &r, const std::stop_token &stop) {
    r.family = KeyFamily::Age;
    if (keys.age.empty()) throw NoteError(NoteProblem::NoAgeKey);
    AgeOpened opened = with_names<AgeError>(keys.age, [&] { return age_.decrypt(message, views_of(keys.age), stop); });
    r.data = std::move(opened.plain);
    for (const std::size_t i : opened.unusable) r.skipped.push_back(name_at(keys.age, i));
    if (!opened.identity) return;
    r.key = keys.age.at(*opened.identity).id;
    r.key_name = name_at(keys.age, *opened.identity);
}

void NoteWork::open_pgp(const Recognised &what, const KeyBunch &keys, NoteResult &r, const std::stop_token &stop) {
    r.family = KeyFamily::Pgp;
    Signers known = signers(keys, r, stop);
    const auto attempt = [&]() -> std::vector<PgpSignature> {
        if (what.kind == NoteKind::PgpCleartext) {
            PgpVerified v = pgp_.verify(what.body, known.views(), stop);
            r.data = std::move(v.text);
            return std::move(v.signatures);
        }
        PgpOpened opened = pgp_.decrypt(what.body, views_of(keys.pgp), known.views(), stop);
        r.data = std::move(opened.plain);
        r.key_fingerprint = std::move(opened.key);
        for (const std::size_t i : opened.unusable) r.skipped.push_back(name_at(keys.pgp, i));
        return std::move(opened.signatures);
    };
    std::vector<PgpSignature> found;
    try {
        try {
            found = attempt();
        } catch (const PgpError &e) {
            // One broken certificate among many makes sq refuse them all.
            if (e.problem != PgpProblem::BadKey) throw;
            drop_broken(known, r, stop);
            found = attempt();
        }
    } catch (const PgpError &e) {
        if (e.problem == PgpProblem::WrongKey && keys.pgp.empty()) throw NoteError(NoteProblem::NoPgpKey);
        std::vector<std::string> names;
        if (e.problem == PgpProblem::LockedKey) for (const std::size_t i : e.which) names.push_back(name_at(keys.pgp, i));
        throw NoteFailure(std::current_exception(), std::move(names));
    }
    for (std::size_t i = 0; i < known.texts.size() && known.own[i] && !r.key && !r.key_fingerprint.empty(); ++i) {
        const std::vector<std::string> &has = fingerprints(known.texts[i].view(), stop);
        if (std::ranges::find(has, r.key_fingerprint) == has.end()) continue;
        r.key = known.who[i]->id;
        r.key_name = known.who[i]->name;
    }
    name(std::move(found), known, r, stop);
}

NoteResult NoteWork::open(NoteInput in, const KeyBunch &keys, const std::stop_token &stop) {
    const TraceWipe after;
    load(in, kMostSealed, stop);
    const Recognised what = recognise(in.text.view());
    if (!opens(what.kind)) throw NoteError(NoteProblem::NothingToOpen);
    if (!what.complete) throw NoteError(NoteProblem::Incomplete);
    NoteResult r;
    r.has_data = r.opened = true;
    r.more_around = what.more_around;
    if (what.kind == NoteKind::AgeMessage) open_age(what.body, keys, r, stop);
    else open_pgp(what, keys, r, stop);
    once_each(r.skipped);
    return r;
}

NoteResult NoteWork::check(NoteInput signed_data, NoteInput signature, const KeyBunch &keys, const std::stop_token &stop) {
    const TraceWipe after;
    constexpr std::size_t large = 1u << 20;          // for a signature
    load(signature, large, stop);
    const Recognised what = recognise(signature.text.view());
    if (!is_signature(what.kind)) throw NoteError(NoteProblem::NothingToOpen);
    if (!what.complete) throw NoteError(NoteProblem::Incomplete);
    load(signed_data, kMaxContent, stop);
    NoteResult r;
    if (what.kind == NoteKind::SshSignature) {
        const SshVerified v = with_names<SshError>(keys.ssh, [&] { return ssh_.verify(signed_data.text.view(), what.body, views_of(keys.ssh), stop); });
        NoteSignature n;
        n.verdict = v.verdict == SshVerdict::Good ? NoteSignature::Verdict::Good : v.verdict == SshVerdict::UnknownSigner ? NoteSignature::Verdict::UnknownSigner : NoteSignature::Verdict::Bad;
        n.name_space = v.name_space;
        if (v.signer) {
            n.node = keys.ssh.at(*v.signer).id;
            n.name = name_at(keys.ssh, *v.signer);
            n.own = keys.ssh.at(*v.signer).own;
        }
        r.signatures.push_back(std::move(n));
        return r;
    }
    r.family = KeyFamily::Pgp;
    Signers known = signers(keys, r, stop);
    PgpVerified v;
    try {
        v = pgp_.verify_detached(signed_data.text.view(), what.body, known.views(), stop);
    } catch (const PgpError &e) {
        if (e.problem != PgpProblem::BadKey) throw;
        drop_broken(known, r, stop);
        v = pgp_.verify_detached(signed_data.text.view(), what.body, known.views(), stop);
    }
    name(std::move(v.signatures), known, r, stop);
    once_each(r.skipped);
    return r;
}

// ---- files ----

Secret read_whole(const std::string &path, std::size_t most, const std::stop_token &stop) {
    std::size_t size = 0;
    const Fd fd = open_file(path, size);
    if (size > most) throw NoteError(NoteProblem::TooBig);
    return read_some(fd, size, stop);
}

Secret read_head(const std::string &path) {
    std::size_t size = 0;
    const Fd fd = open_file(path, size);
    return read_some(fd, std::min(size, kNoteHead), {});
}

void write_whole(const std::string &path, std::string_view data, const std::stop_token &stop) {
    const std::string part = path + ".part";
    Fd fd(::open(part.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!fd.open()) throw NoteError(NoteProblem::CannotWrite, part + ": " + system_words(errno));
    int error = 0;
    bool stopped = false;
    for (std::size_t at = 0; at < data.size() && !error && !stopped;) {
        const ssize_t n = ::write(fd.get(), data.data() + at, std::min(kPiece, data.size() - at));
        if (n > 0) at += static_cast<std::size_t>(n);
        else if (n == 0 || errno != EINTR) error = n == 0 ? EIO : errno;
        stopped = stop.stop_requested();
    }
    if (!error && !stopped && ::fsync(fd.get()) != 0 && errno != EINVAL) error = errno;
    if (!fd.reset() && !error) error = errno;        // a network file system may tell only now that it is full
    if (!error && !stopped && std::rename(part.c_str(), path.c_str()) != 0) error = errno;
    if (!error && !stopped) return;
    ::unlink(part.c_str());
    if (error) throw NoteError(NoteProblem::CannotWrite, system_words(error));
    throw NoteError(NoteProblem::Cancelled);
}

} // namespace npw
