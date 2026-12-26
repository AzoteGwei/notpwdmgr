// SPDX-License-Identifier: BSD-3-Clause
#include "messages.hpp"

#include <new>
#include <wx/datetime.h>

// No switch in this file has a default: a new code without a sentence must not compile.
#pragma GCC diagnostic error "-Wswitch"

namespace npw {
namespace {

// What the system or another program said. It stays in its own language, so it
// is kept apart from our sentence.
wxString with_detail(const wxString &sentence, const std::string &detail) {
    return detail.empty() ? sentence : sentence + "\n\n" + wxString::Format(tr("技術細節：%s"), U(detail));
}

wxString node_name(const Error &e) { return e.name.empty() ? tr("這個節點") : wxString::Format(tr("「%s」"), U(e.name)); }

wxString sentence(const Error &e) {
    switch (e.problem) {
    case Problem::NameEmpty: return tr("名稱不能爲空。請寫一個名稱。");
    case Problem::NameTooLong: return wxString::Format(tr("名稱太長：最多 %zu 字節，約 %zu 個漢字。長的說明可以寫在描述裏。"), kMaxNameBytes, kMaxNameBytes / 3);
    case Problem::NameLineBreak: return tr("名稱不能換行。長的說明可以寫在描述裏。");
    case Problem::BadDay: return tr("看不懂這個到期日。請寫成 2027-03-01 這樣。");
    case Problem::ContentTooBig: return wxString::Format(tr("內容太大：一份最多 %zu MB。請先把文件分開，或者存在別處。"), kMaxContent >> 20);
    case Problem::TooDeep: return wxString::Format(tr("最多嵌套 %d 層，再往下放不了。請放到淺一點的地方。"), kMaxDepth);
    case Problem::IntoItself: return tr("不能把節點移到它自己裏面。請選別的位置。");
    case Problem::NoSuchNode: return tr("這個節點已經不存在。請在左邊的樹裏重新選一個。");
    case Problem::NoSuchVersion: return tr("這個舊版本已經不存在，它可能剛被清除。");
    case Problem::FileExists: return tr("同名文件已存在，不會覆蓋它。請換一個文件名。");
    case Problem::CannotCreate: return tr("不能建立這個文件。請確認文件夾可以寫入，或者換一個位置。");
    case Problem::CannotOpen: return tr("不能打開這個文件。請確認加密卷還掛載着，而且你有權限讀它。");
    case Problem::NotVault: return tr("這不是 notpwdmgr 的庫。可能選錯了文件，或者文件已損壞。");
    case Problem::NeedsPassphrase: return tr("這個文件不是裸庫。如果它是加密庫，請輸入口令。");
    case Problem::WrongPassphrase: return tr("打不開：口令不對，或者這個文件不是加密庫，或者它的開頭已損壞。加密之後這三種情況分不出來。請檢查大小寫和輸入法，再試一次。");
    case Problem::BadPassphrase: return wxString::Format(tr("口令不能爲空，也不能超過 %zu 字節。"), kMaxPassphrase);
    case Problem::NotEncrypted: return tr("這個庫沒有加密，沒有口令。如果你記得它是加密的，那麼文件已經被換掉了，請不要使用它。");
    case Problem::OtherDatabase: return tr("這是 SQLite 文件，但不是 notpwdmgr 的庫。請選別的文件。");
    case Problem::OtherVersion:
        return wxString::Format(tr("庫的格式版本是 %lld，這個程序不認識。請用新版的 notpwdmgr 打開它。"), static_cast<long long>(e.number));
    case Problem::OtherSchema: return tr("庫的結構不對，可能已損壞，或者被別的程序改過。爲了安全沒有打開它，請用備份。");
    case Problem::UnfinishedChanges:
        return tr("庫旁邊的 -wal 文件裏還有沒寫完的修改，而庫是只讀的，沒法補上。請把這兩個文件一起複製到可以寫入的位置，再打開。");
    case Problem::AlreadyOpen: return tr("這個庫已經在另一個窗口裏打開。請用那個窗口，或者先把它關掉。");
    case Problem::ReadOnly: return tr("庫是只讀的，不能修改。要修改，請把它複製到可以寫入的位置，再打開複製的那一份。");
    case Problem::UnknownKind: return wxString::Format(tr("%s的內容類型不認識。它可能由新版本寫入，請用新版的 notpwdmgr 打開；否則就是庫已損壞，請用備份。"), node_name(e));
    case Problem::DamagedContent: return wxString::Format(tr("%s的內容已損壞，讀不出來。請從備份取回這一份。"), node_name(e));
    case Problem::DamagedOldVersion: return wxString::Format(tr("%s有一份舊版本已損壞，讀不出來。現在的內容不受影響，可以在歷史裏清除壞的那一份。"), node_name(e));
    case Problem::DamagedTree: return tr("庫裏的樹結構已損壞：有節點的上級不對。請用備份。");
    case Problem::DamagedFile: return tr("庫文件已損壞。請不要再往裏面寫東西，改用備份。");
    case Problem::DiskFull: return tr("磁盤滿了，這次修改沒有存進去。請騰出空間再試。");
    case Problem::Disk: return tr("讀寫磁盤時出錯，這次操作沒有完成。請確認加密卷還掛載着、介質沒有壞，再試一次。");
    case Problem::Busy: return tr("別的程序正在使用這個庫文件，這次操作沒有完成。請關掉那個程序再試。");
    case Problem::Database: return tr("數據庫出錯，這次操作沒有完成。請用「檢查庫是否完好」看看。");
    case Problem::NoRandom: return tr("系統的隨機數不可用，所以沒有繼續。請重新啓動這台機器再試。");
    case Problem::NoMemory: return tr("內存不夠，這次操作沒有完成。請關掉別的程序再試。");
    }
    return {};
}

wxString sentence(const PgpError &e) {
    switch (e.problem) {
    case PgpProblem::WrongKey: return tr("手上的 PGP 私鑰都解不開它：它是加密給別人的。請確認對方用的是你的哪一把公鑰。");
    case PgpProblem::PassphraseNeeded: return tr("它是用口令加密的，不是加密給公鑰的。這裏只能用私鑰解密，請對方改用你的公鑰。");
    case PgpProblem::NotPgp: return tr("這裏面沒有要找的 PGP 內容。請確認複製時從頭到尾都選上了。");
    case PgpProblem::Damaged: return tr("PGP 內容被改動過，或者不完整，所以沒有給出任何內容。請重新取一份。");
    case PgpProblem::TooBig: return wxString::Format(tr("內容太大：PGP 一次最多處理 %zu MB。請先分成幾份。"), kMaxPgpPlain >> 20);
    case PgpProblem::BadKey: return tr("這不是能用的 PGP 密鑰，可能不完整。請重新導出或重新複製一份。");
    case PgpProblem::CannotEncrypt: return tr("不能加密給這把密鑰：它過期了、被吊銷了，或者沒有加密用的子鑰。請向對方要一份新的公鑰。");
    case PgpProblem::CannotSign: return tr("不能用這把密鑰簽名：它過期了、被吊銷了，或者沒有簽名用的私鑰。請先延長有效期，或者換一把。");
    case PgpProblem::LockedKey: return tr("這把私鑰有口令保護。請先用口令解鎖它。");
    case PgpProblem::WrongPassphrase: return tr("私鑰的口令不對。請再試一次，留意大小寫和輸入法。");
    case PgpProblem::NoPrimarySecret: return tr("這件事要用主鑰的私鑰來做，而這裏只有子鑰。請用完整的那一份私鑰。");
    case PgpProblem::Unsupported: return tr("這把密鑰的版本或算法不支持這個操作。請換一把密鑰。");
    case PgpProblem::BadUserId: return tr("用戶標識不能用：它是空的、太長，或者含有控制字符。請改短一點，例如「名字 <郵箱>」。");
    case PgpProblem::BadDate: return tr("這個到期日不能用：它已經過去，或者早於密鑰的建立時間。請選以後的日子，並檢查這台電腦的時鐘。");
    case PgpProblem::ProgramMissing: return tr("找不到隨包附帶的 sq 程序。請重新取一份完整的 notpwdmgr。");
    case PgpProblem::TimedOut: return tr("sq 太久沒有回應，已經停下。請再試一次。");
    case PgpProblem::Cancelled: return tr("已經取消。");
    case PgpProblem::Killed: return tr("sq 程序中途被系統終止，可能是內存不夠。請關掉別的程序再試。");
    case PgpProblem::Failed: return tr("sq 沒有成功。請看下面的技術細節。");
    }
    return {};
}

wxString sentence(const SshError &e) {
    switch (e.problem) {
    case SshProblem::NotSignature: return tr("這不是 SSH 簽名。簽名以 -----BEGIN SSH SIGNATURE----- 開頭，請連同首尾兩行一起複製。");
    case SshProblem::BadKey: return tr("這不是能用的 SSH 公鑰。公鑰是 .pub 文件裏的一整行，請重新複製。");
    case SshProblem::ProgramMissing: return tr("這台電腦沒有 ssh-keygen，所以檢查不了 SSH 簽名。請先安裝 OpenSSH。");
    case SshProblem::TimedOut: return tr("ssh-keygen 太久沒有回應，已經停下。請再試一次。");
    case SshProblem::Cancelled: return tr("已經取消。");
    case SshProblem::BadPrivateKey: return tr("This is not a working SSH private key. Copy it again, with its first and last lines.");
    case SshProblem::UnsupportedKey: return tr("This type or format of SSH private key is not supported. Make a new Ed25519 key, or convert a copy of this one with ssh-keygen -p.");
    case SshProblem::HardwareKey: return tr("This SSH key is inside a hardware security key, which cannot be used here. Choose another key.");
    case SshProblem::LockedKey: return tr("This SSH private key is protected by a passphrase. Enter it to sign. The key in the vault stays protected.");
    case SshProblem::WrongPassphrase: return tr("The passphrase of the SSH private key is wrong. Check upper and lower case and the input method, then try again.");
    case SshProblem::BadNamespace: return tr("The purpose of the signature is empty, too long, or has control characters. For a file, write: file");
    case SshProblem::BadComment: return tr("The comment of the SSH key is too long or has control characters. Write a short one, or leave it empty.");
    case SshProblem::TooBig: return wxString::Format(tr("This is too big to sign: the limit is %zu MB. Sign a checksum of it instead."), kMaxSshData >> 20);
    case SshProblem::Failed: return tr("ssh-keygen 沒有成功。請看下面的技術細節。");
    }
    return {};
}

wxString sentence(const AgeError &e) {
    switch (e.problem) {
    case AgeProblem::WrongKey: return tr("手上的私鑰都解不開它：它是加密給別人的，或者開頭已損壞。請確認對方用的是你的哪一把公鑰。");
    case AgeProblem::PassphraseNeeded: return tr("它是用口令加密的，不是加密給公鑰的。這裏只能用私鑰解密，請用命令行的 age 打開，或者請對方改用你的公鑰。");
    case AgeProblem::NotAge: return tr("這不是 age 加密的內容。請確認複製時從頭到尾都選上了。");
    case AgeProblem::Damaged: return tr("密文被改動過，或者不完整，所以沒有給出任何內容。請重新取一份。");
    case AgeProblem::TooBig: return wxString::Format(tr("內容太大：最多 %zu MB。請先分成幾份。"), kMaxAgePlain >> 20);
    case AgeProblem::BadIdentity: return tr("這不是能用的 age 私鑰。私鑰是 AGE-SECRET-KEY- 開頭的一整行，請重新複製。");
    case AgeProblem::BadRecipient: return tr("這不是能用的公鑰，可能抄錯了字。age 的公鑰是 age1 開頭的一整行，請重新複製。");
    case AgeProblem::PrivateKeyAsRecipient: return tr("這是私鑰，不是公鑰，不能當收件人。如果是別人發給你的，請告訴對方這把私鑰已經洩露，要換一把。");
    case AgeProblem::HardwareKey: return tr("這是硬件密鑰裏的 SSH 密鑰，它只能簽名，沒法解密。請對方給你一把 age 公鑰。");
    case AgeProblem::UnsupportedKey: return tr("不支持這種公鑰。請對方給你一把 age 公鑰，或者 ssh-ed25519、ssh-rsa 公鑰。");
    case AgeProblem::MixedRecipients: return tr("抗量子的收件人不能和普通的混在一起，否則普通的那一把會拖垮整份密文。請分兩次加密。");
    case AgeProblem::ProgramMissing: return tr("找不到隨包附帶的 age 程序。請重新取一份完整的 notpwdmgr。");
    case AgeProblem::TimedOut: return tr("age 太久沒有回應，已經停下。請再試一次。");
    case AgeProblem::Cancelled: return tr("已經取消。");
    case AgeProblem::Killed: return tr("age 程序中途被系統終止，可能是內存不夠。請關掉別的程序再試。");
    case AgeProblem::Failed: return tr("age 沒有成功。請看下面的技術細節。");
    }
    return {};
}

wxString broken_signature(SignatureReason why) {
    switch (why) {
    case SignatureReason::None: return tr("原因不明。");
    case SignatureReason::NotAppImage: return tr("程序不是從 AppImage 啓動的，沒有可以核對的文件。");
    case SignatureReason::NoBundle: return tr("在程序旁邊找不到 .sigstore.json 簽名文件。請把它和 AppImage 放在同一個文件夾。");
    case SignatureReason::FileUnreadable: return tr("程序的文件讀不完整，介質可能壞了。");
    case SignatureReason::BundleUnreadable: return tr("簽名文件讀不出來，或者內容已損壞。");
    case SignatureReason::UnsupportedFormat: return tr("簽名文件的格式比這個程序新，它不認識。");
    case SignatureReason::Digest: return tr("程序的文件和簽名時的不一樣，多半是下載或燒錄時損壞了。");
    case SignatureReason::Signature: return tr("簽名不對。");
    case SignatureReason::Certificate: return tr("簽名用的證書不對，或者簽名時已經過期。");
    case SignatureReason::CertificateLog: return tr("簽名用的證書沒有公開日誌的憑據。");
    case SignatureReason::Identity: return tr("簽名的是別人，不是這個程序的發佈者。");
    case SignatureReason::Issuer: return tr("簽名者的身份由另一個機構擔保，不是預期的那一個。");
    case SignatureReason::LogEntry: return tr("公開日誌裏的記錄說的不是這個文件。");
    case SignatureReason::LogProof: return tr("公開日誌的證明不對。");
    case SignatureReason::Timestamp: return tr("簽名沒有可信的時間。");
    case SignatureReason::TrustedRoot: return tr("程序內置的信任根用不了，請換一個新版本。");
    case SignatureReason::Internal: return tr("檢查本身出錯了。");
    }
    return {};
}

} // namespace

wxString explain(KeyProblem p) {
    switch (p) {
    case KeyProblem::Nothing: return tr("There is no key yet. Please paste one, or choose a file.");
    case KeyProblem::Unknown: return tr("This is not a key that the program knows. It reads age keys, OpenPGP keys and SSH keys. Please copy the whole key, with its first and last line.");
    case KeyProblem::PrivateNotPublic: return tr("This is a private key, and nothing was stored. A recipient needs the public key only. If somebody sent you this, tell them that their private key is no longer secret and must be replaced. If it is your own, use “Import private key…” instead.");
    case KeyProblem::EncryptedIdentity: return tr("This age file is encrypted, so the key in it cannot be read. Please decrypt it first with “age --decrypt”, and import the result.");
    case KeyProblem::SeveralKeys: return tr("There are several OpenPGP keys in it. Please import one private key at a time, without the public keys of other people.");
    case KeyProblem::NotItsRevocation: return tr("Below the private key is something that is not its revocation certificate. Please paste the private key alone: a new revocation certificate will be made.");
    case KeyProblem::OutlivesPrimary: return tr("A subkey cannot end after its primary key. Please choose an earlier day, or extend the primary key as well.");
    case KeyProblem::TooBig: return wxString::Format(tr("This is too large to be a key: at most %zu MB. Please choose another file."), kMaxKeyText >> 20);
    }
    return {};
}

wxString explain(OtpProblem p) {
    switch (p) {
    case OtpProblem::TooLong: return tr("這段文字太長，不是一次性密碼的網址。請只貼上 otpauth:// 開頭的那一行，或者只貼密鑰。");
    case OtpProblem::NotOtp: return tr("這不是一次性密碼的網址。它應該以 otpauth:// 或 steam:// 開頭；如果只有密鑰，請用輸入密鑰的方式。");
    case OtpProblem::BadType: return tr("不支持這一種一次性密碼。能用的是 TOTP、HOTP 和 Steam。");
    case OtpProblem::BadText: return tr("網址裏的名稱讀不懂。請重新複製整個網址。");
    case OtpProblem::Repeated: return tr("網址裏同一項寫了兩次，不知道該用哪一個。請向網站重新取一個。");
    case OtpProblem::NoSecret: return tr("裏面沒有密鑰。請重新複製整個網址。");
    case OtpProblem::BadSecret: return tr("密鑰不對，可能抄錯了字。密鑰只有字母 A 到 Z 和數字 2 到 7；Steam 的也可以是 Base64。");
    case OtpProblem::BadAlgorithm: return tr("不支持這種算法。能用的是 SHA-1、SHA-256 和 SHA-512。");
    case OtpProblem::BadDigits: return tr("位數不對。一次性密碼是 6 到 8 位。");
    case OtpProblem::BadPeriod: return tr("更新週期不對。請填秒數，一般是 30。");
    case OtpProblem::BadCounter: return tr("計數器的數值不對，或者已經用完。請向網站重新取一個密鑰。");
    case OtpProblem::BadTime: return tr("這台機器的時間不對，算出來的代碼不能用。請先校正時間。");
    case OtpProblem::NotTimeBased: return tr("這是按次數計算的一次性密碼（HOTP），沒有倒計時。請按一次取一個代碼。");
    }
    return {};
}

wxString explain(const Error &e) { return with_detail(sentence(e), e.detail); }
wxString explain(const AgeError &e) { return with_detail(sentence(e), e.detail); }
wxString explain(const PgpError &e) { return with_detail(sentence(e), e.detail); }
wxString explain(const SshError &e) { return with_detail(sentence(e), e.detail); }

wxString explain(PackProblem p) {
    switch (p) {
    case PackProblem::TooLarge: return tr("圖標包太大。請選別的圖標包。");
    case PackProblem::TooManyEntries: return tr("圖標包裏的文件太多。請選別的圖標包。");
    case PackProblem::NotZip: return tr("這不是完整的 zip 文件。請重新下載圖標包，不要解壓，直接選 zip。");
    case PackProblem::Zip64: return tr("這個 zip 用了給超大文件的 Zip64 格式，圖標包不需要它。請用普通格式重新壓縮。");
    case PackProblem::Encrypted: return tr("這個 zip 有密碼。請解壓後重新壓縮成沒有密碼的 zip。");
    case PackProblem::Unsupported: return tr("這個 zip 用了不支持的壓縮方法。請用普通的 deflate 重新壓縮。");
    case PackProblem::BadName: return tr("圖標包裏有不安全的文件名，可能是有人動過手腳，所以沒有載入。請從原來的項目重新下載。");
    case PackProblem::DuplicateName: return tr("圖標包裏有兩個同名的文件，不知道該用哪一個。請從原來的項目重新下載。");
    case PackProblem::Overlap: return tr("圖標包裏的文件互相重疊，可能是惡意文件，所以沒有載入。請從原來的項目重新下載。");
    case PackProblem::Damaged: return tr("圖標包已損壞。請重新下載。");
    case PackProblem::SuspiciousRatio: return tr("圖標包解壓後會大得離譜，可能是惡意文件，所以沒有載入。請從原來的項目重新下載。");
    case PackProblem::NoPackJson: return tr("這個 zip 裏沒有 pack.json，不是 Aegis 圖標包。請選別的文件。");
    case PackProblem::BadPackJson: return tr("圖標包的 pack.json 讀不懂。請重新下載，或者選別的圖標包。");
    case PackProblem::NoIcons: return tr("圖標包裏沒有能用的圖標。請選別的圖標包。");
    case PackProblem::BadSvg: return tr("這個圖標不能用：它的 SVG 不完整或不安全。請選別的圖標。");
    }
    return {};
}

wxString explain(SvgProblem p) {
    switch (p) {
    case SvgProblem::None: return tr("這個 SVG 可以用。");
    case SvgProblem::TooLarge: return wxString::Format(tr("SVG 太大：最多 %zu KB。請選簡單一點的圖標。"), kMaxSvg >> 10);
    case SvgProblem::NotText: return tr("這不是文字格式的 SVG。如果是 .svgz，請先解壓。");
    case SvgProblem::NotSvg: return tr("這個文件不是 SVG 圖片。請選別的文件。");
    case SvgProblem::Malformed: return tr("這個 SVG 的格式有錯。請重新下載，或者選別的圖標。");
    case SvgProblem::Doctype: return tr("這個 SVG 帶有 DOCTYPE 或實體定義，爲了安全沒有載入。請在繪圖程序裏另存爲純 SVG。");
    case SvgProblem::Script: return tr("這個 SVG 裏有腳本或動畫，爲了安全沒有載入。請在繪圖程序裏另存爲純 SVG。");
    case SvgProblem::Image: return tr("這個 SVG 裏嵌了另一張圖片，不能用。請選純線條和色塊的圖標。");
    case SvgProblem::ExternalReference: return tr("這個 SVG 要引用外面的文件，爲了安全沒有載入。請選別的圖標。");
    case SvgProblem::TooComplex: return tr("這個 SVG 太複雜。請選簡單一點的圖標。");
    case SvgProblem::BadSize: return tr("這個 SVG 沒有寫明能用的尺寸。請選別的圖標。");
    case SvgProblem::WildNumber: return tr("這個 SVG 裏的座標大得離譜，沒法畫。請選別的圖標。");
    }
    return {};
}

// Never says that the program is genuine: whoever can replace it can also
// remove this check. See signature.hpp.
wxString explain(const SignatureResult &r) {
    switch (r.state) {
    case SignatureState::NotConfigured: return tr("這個構建沒有設定簽名驗證。");
    case SignatureState::Valid:
        return wxString::Format(tr("文件完好，和簽名時的一樣。\n簽名者：%s\n簽名時間：%s"), U(r.identity),
                                wxDateTime(static_cast<time_t>(r.signed_at)).Format("%Y-%m-%d %H:%M"));
    case SignatureState::Missing:
        return tr("沒有檢查程序是否完好。") + "\n" + broken_signature(r.reason);
    case SignatureState::Invalid:
        return tr("這個程序可能已損壞，或者不是正式發佈的版本。請在聯網的機器上重新下載，並用 cosign 驗證。") + "\n" + broken_signature(r.reason);
    }
    return {};
}

wxString describe(const Location &l) {
    switch (l.medium) {
    case Medium::VeraCrypt: return tr("在 VeraCrypt 卷內");
    case Medium::Luks: return tr("在 LUKS 加密卷內");
    case Medium::OtherCrypt: return tr("在加密卷內");
    case Medium::Memory: return tr("在內存盤上，關機就會消失");
    case Medium::PlainDisk: return tr("在未加密的磁盤上");
    case Medium::FileSystem: return wxString::Format(tr("在 %s 上，看不出是否加密"), U(l.type));
    case Medium::UnknownDisk: return tr("看不出磁盤是否加密");
    case Medium::NotFound: return tr("看不出文件所在位置");
    }
    return {};
}

wxString explain(const std::exception &e) {
    if (const auto *known = dynamic_cast<const Complaint *>(&e)) return known->sentence;
    if (const auto *known = dynamic_cast<const Error *>(&e)) return explain(*known);
    if (const auto *known = dynamic_cast<const AgeError *>(&e)) return explain(*known);
    if (const auto *known = dynamic_cast<const PgpError *>(&e)) return explain(*known);
    if (const auto *known = dynamic_cast<const SshError *>(&e)) return explain(*known);
    if (const auto *known = dynamic_cast<const KeyError *>(&e)) return explain(known->problem);
    if (const auto *known = dynamic_cast<const OtpError *>(&e)) return explain(known->problem);
    if (const auto *known = dynamic_cast<const PackError *>(&e)) return explain(known->problem);
    if (dynamic_cast<const std::bad_alloc *>(&e)) return explain(Error(Problem::NoMemory));
    return with_detail(tr("程序出錯，這次操作沒有完成。請再試一次。"), e.what());
}

} // namespace npw
