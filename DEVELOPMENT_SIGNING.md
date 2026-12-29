# 簽名和驗證

發佈的 AppImage 由 GitHub Actions 用 [cosign](https://github.com/sigstore/cosign) 簽名，不用長期私鑰。簽名證明的是：這個文件由某個倉庫、某個標籤的 `release.yml` 產生。它不證明代碼沒有問題。

下面的 `<帳號>/<倉庫>` 換成你信任的那個倉庫，`<版本>` 換成版本號，例如 `0.2.0`。

## 先分清兩件事

| | 真正的驗證 | 程序的自檢 |
|---|---|---|
| 誰做 | 你，用 cosign | 程序自己，啓動時 |
| 在哪裏 | 聯網的機器，燒進光盤之前 | 斷網的機器，每次打開 |
| 能發現 | 文件被人換過、不是這個倉庫發佈的 | 文件損壞、燒錄出錯、拿錯版本 |
| 不能發現 | 倉庫本身被人控制 | **有人故意換掉程序** |

能換掉程序的人，也能把自檢刪掉，或者讓它永遠說「通過」。所以自檢通過，不代表程序可信。**只有你自己跑的 `cosign verify-blob` 算驗證。**

## 我只是自己構建

什麼都不用配。沒有設定身份的構建不檢查簽名，也不會警告；「關於」裏寫着這一點。

## 下載之後怎麼驗證

在聯網的機器上做。先裝好 cosign 3（從你的發行版，或者從它的官方發佈頁），再下載兩個文件，放在同一個文件夾：

```
notpwdmgr-<版本>-x86_64.AppImage
notpwdmgr-<版本>-x86_64.AppImage.sigstore.json
```

```sh
f=notpwdmgr-<版本>-x86_64.AppImage
cosign verify-blob --bundle "$f.sigstore.json" \
  --certificate-identity "https://github.com/<帳號>/<倉庫>/.github/workflows/release.yml@refs/tags/v<版本>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$f"
```

看到 `Verified OK` 才繼續。看到別的，就不要用這個文件。

- 身份要自己填，不要從下載頁的說明裏複製。換掉文件的人也能換掉說明。
- 不要用 `--certificate-identity-regexp`，也不要省略版本。寫全了才能發現有人拿舊版本冒充新版本。
- 旁邊的 `.sha256` 只能查下載有沒有壞，不能當作驗證。

然後把**兩個文件一起**燒進光盤，不要改名。少了 `.sigstore.json`，程序會說找不到簽名。

## 在斷網的機器上驗證

想在斷網的機器上再驗一次，要多帶兩樣：cosign，和 Sigstore 的公鑰 `trusted_root.json`。在聯網的機器上取得：

```sh
cosign initialize
cp ~/.sigstore/root/*/targets/trusted_root.json .
```

cosign 會從它內置的根開始檢查這個文件，所以不要用別處下載的。在斷網的機器上，上面的命令多加一個參數，其餘不變：

```sh
cosign verify-blob --trusted-root trusted_root.json --bundle …
```

帶過去的 cosign 和 `trusted_root.json` 也要可信：它們和程序來自同一張可能有問題的光盤時，這次驗證沒有增加什麼。

## 自檢做什麼

每次啓動時在後台跑，不擋住窗口。通過的話什麼都不彈，「關於」裏有簽名者和時間。找不到簽名或者檢查失敗，會彈窗說程序可能已損壞或者不是正式發佈的版本，讓你選退出（默認）或繼續。

也可以只跑這個檢查，不開窗口：

```sh
./notpwdmgr-<版本>-x86_64.AppImage --check-signature
```

退出碼：0 是文件和簽名時一樣，1 是不一樣或者找不到簽名，2 是這個構建沒有設定身份。它和啓動時的自檢是同一個東西，**不能代替 `cosign verify-blob`**。

只有設定了身份的構建才有。它讀 `$APPIMAGE` 指的文件和旁邊的 `.sigstore.json`，用內嵌的 `src/trusted_root.json` 檢查，不聯網，也不看這台機器的時鐘。查的內容：

- 文件的 SHA-256 和簽名；
- 證書：在簽名的時刻有效、由 Fulcio 簽發、用途是代碼簽名、身份和簽發者逐字相同、CT 日誌的時間戳（SCT）；
- Rekor 日誌（v1 和 v2）：這個條目說的就是這個文件、這個簽名、這個證書；inclusion proof、checkpoint，以及 v1 的 SET；
- RFC 3161 時間戳；
- 以上每一把公鑰當時都在有效期內。

它比 cosign 嚴：只接受 cosign 默認的格式（SHA-256、ECDSA P-256、一條日誌記錄），不認識的字段一律算失敗。不支持 DSSE（attestation）和普通公鑰。

## 分叉之後，用自己的身份發佈

`release.yml` 從倉庫名和標籤得出身份，不用改代碼，也不用存任何密鑰。

1. 在倉庫的設置裏打開 Actions。
2. 保護標籤：Settings → Rules → Rulesets，新建一個 tag ruleset，對象是 `v*`，限制誰能建立、更新和刪除。**能推 `v*` 標籤的人，就能用這個倉庫的身份簽名。**
3. 打開不可變 release：Settings → General → Releases → Enable release immutability。它打開之後，發佈了的文件和標籤都不能再改。
4. 改 `meson.build` 的 `version`，提交，推標籤：

```sh
git tag v<版本> && git push origin v<版本>
```

工作流依次做這些，任何一步失敗就停：

1. 標籤和 `meson.build` 的版本相同；
2. 兩台不同的機器各構建一次，`reproduce.yml` 核對兩份 AppImage 的 SHA-256。標籤發佈傳入 `release_bundle: true`，把已核對的 AppImage、sq 源碼和兩份校驗檔交給後續任務。
3. 用 cosign 簽這些字節，再驗證一次；
4. 在沒有網絡的容器裏跑 `--check-signature`，確認用戶打開時不會看到警告；
5. 建草稿，傳完所有文件，最後才發佈。

沒有 `sq` 的話，第 2 步就會失敗。草稿裏還有 `sq-<版本>-source.tar.xz`，這是 `sq` 的源碼，LGPL 要求它和 AppImage 放在一起。

失敗的話，修好了用新的版本號重來，不要移動標籤。

第一次發佈之後，按上面「下載之後怎麼驗證」走一遍，再打開程序看「關於」。

## 構建參數

| Meson 選項 | 值 |
|---|---|
| `signing_identity` | `https://github.com/<帳號>/<倉庫>/.github/workflows/release.yml@refs/tags/v<版本>` |
| `signing_issuer` | `https://token.actions.githubusercontent.com` |

兩個都填或者都不填，只填一個會報錯。它們是公開的。想在自己電腦上得到和正式發佈相同的字節，就填正式發佈的值：

```sh
export NPW_SIGNING_IDENTITY=https://github.com/<帳號>/<倉庫>/.github/workflows/release.yml@refs/tags/v<版本>
export NPW_SIGNING_ISSUER=https://token.actions.githubusercontent.com
packaging/reproduce.sh
```

不用 GitHub 也可以，例如用郵箱帳號在本機跑 `cosign sign-blob --bundle`：身份填證書裏的郵箱，簽發者填登錄用的那個，例如 `https://github.com/login/oauth`。

靜態構建（`-Dstatic_deps=true`）需要靜態的 libcrypto，不設定身份時也要，因為加密庫也用它：`DEPS=~/npw-deps tools/build-openssl.sh`。普通的開發構建用系統的 `libssl-dev`。

## 更新 Sigstore 的公鑰

程序內嵌的 `src/trusted_root.json` 是構建時的樣子。Sigstore 換了公鑰而這裏沒更新，新發佈的簽名就驗不過，正常的程序也會警告。所以每次發佈之前先看看有沒有新的：

```sh
tools/update_trusted_root.sh <sigstore/root-signing 的提交 ID>
```

它要求 cosign 經 TUF 取得的文件和那個提交裏的相同，再把雜湊寫進 `tools/trusted_root.lock`。雜湊對不上，Meson 會拒絕配置。

已經發佈的版本不受影響：它們的簽名是用當時的公鑰做的。

## 測試

```sh
meson test -C build signature signature_off
tools/sigstore_conformance.py build      # 官方的全部測試，要聯網取一次
```

後一個列出每個和官方不同的結果和理由。不同只能是「官方接受而我們拒絕」，不能反過來。
