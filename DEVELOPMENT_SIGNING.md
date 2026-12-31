# 驗證 AppImage 與簽署發行版本

## 下載之後怎麼驗證

**第一次執行 AppImage 前，請先用 cosign 驗證下載來源。** 在連網的電腦上，從 Linux 發行版的套件庫或 [cosign 官方發行頁](https://github.com/sigstore/cosign/releases) 安裝 cosign 3。下載同一版本的兩個檔案，放在同一個資料夾。

```text
notpwdmgr-<版本>-x86_64.AppImage
notpwdmgr-<版本>-x86_64.AppImage.sigstore.json
```

請從下載頁以外的可信來源確認 GitHub 帳號、儲存庫名稱和版本。能替換下載檔案的人也可能改寫頁面上的驗證指令。在檔案所在的資料夾執行下列指令，先把 `<帳號>/<儲存庫>` 換成你信任的儲存庫，把兩處 `<版本>` 換成不含開頭 `v` 的版本號，例如 `0.2.0`。

```sh
f='notpwdmgr-<版本>-x86_64.AppImage'
cosign verify-blob --bundle "$f.sigstore.json" \
  --certificate-identity "https://github.com/<帳號>/<儲存庫>/.github/workflows/release.yml@refs/tags/v<版本>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$f"
```

**看到 `Verified OK` 才繼續。** 如果驗證失敗，請勿執行 AppImage。核對檔名、儲存庫和版本，必要時重新下載兩個檔案。

若要在離線電腦使用，請將兩個檔案一起複製過去，例如燒錄到同一張光碟。請保留原檔名，並放在同一個資料夾，否則程式可能找不到簽章檔。

### 驗證結果代表什麼

GitHub Actions 使用 [cosign](https://github.com/sigstore/cosign) 簽署 AppImage，無須保存長期私鑰。驗證通過表示這份 AppImage 由指定儲存庫和版本標籤的 `release.yml` 工作流程簽署。驗證無法排除儲存庫遭入侵或程式碼本身有問題。

- 請保留完整的版本標籤，避免誤用舊版本。不要改用 `--certificate-identity-regexp` 比對部分身分。
- 同一下載頁的 `.sha256` 檔案可用來檢查下載是否損毀，單靠它無法確認發行者身分。
- 啟動時的完整性檢查無法取代 `cosign verify-blob`。能替換程式的人也能移除這項檢查。

## 在離線電腦上再次驗證

若要在離線電腦上另行驗證，還需要可信任的 cosign 3 和 Sigstore 的信任根檔案 `trusted_root.json`。先在連網的電腦上執行下列指令。cosign 會從內建的信任根開始，透過 TUF 驗證下載的資料。

```sh
cosign initialize
cp ~/.sigstore/root/*/targets/trusted_root.json .
```

請透過可信任的管道把 cosign 和這份 `trusted_root.json` 帶到離線電腦。如果工具、信任根和 AppImage 都來自同一張可能遭竄改的光碟，這次驗證就無法獨立確認來源。

在離線電腦上，將 `trusted_root.json` 放在 AppImage 和簽章檔旁，填入先前確認的儲存庫和版本，再執行以下指令。同樣要看到 `Verified OK` 才繼續。

```sh
f='notpwdmgr-<版本>-x86_64.AppImage'
cosign verify-blob --trusted-root trusted_root.json --bundle "$f.sigstore.json" \
  --certificate-identity "https://github.com/<帳號>/<儲存庫>/.github/workflows/release.yml@refs/tags/v<版本>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$f"
```

## 啟動時檢查檔案完整性

正式發行的 AppImage 每次啟動時都會在背景檢查檔案，不必連網，也不會延遲開啟視窗。檢查通過時，程式不會顯示通知。你可以在「關於」查看簽署者和簽署時間。

如果找不到簽章檔或檢查失敗，程式會顯示警告，提供「結束」（預設）和「仍要繼續」。建議選擇「結束」，確認兩個檔案的名稱和位置，再用 cosign 驗證。若仍有疑慮，請重新下載並驗證。

若只想檢查完整性，不開啟視窗，可在驗證下載來源後執行下列指令。請先填入版本號。

```sh
f='notpwdmgr-<版本>-x86_64.AppImage'
chmod +x "$f"
"./$f" --check-signature
```

| 結束狀態碼 | 意義 |
|---|---|
| `0` | 檔案與簽署時相符。 |
| `1` | 找不到簽章檔，或檢查失敗。 |
| `2` | 編譯時未設定簽署者身分。 |

### 完整性檢查的技術細節

程式讀取 `$APPIMAGE` 指向的檔案和旁邊的 `.sigstore.json`，使用編譯時內嵌的 `src/trusted_root.json`，不依賴電腦目前的時間。程式會核對下列資訊。

- AppImage 的 SHA-256 和簽章。
- Fulcio 簽發的憑證在簽署時是否有效、用途是否為程式碼簽署、身分及 OIDC 簽發者是否與設定完全相符，以及憑證透明度日誌的簽署時間戳記（SCT）。
- Rekor 日誌的記錄是否對應同一份檔案、簽章和憑證，並核對收錄證明（inclusion proof）和檢查點（checkpoint）。Rekor v1 另檢查簽署的記錄時間戳記（SET）。
- 簽章檔中的 RFC 3161 時間戳記。Rekor v2 沒有 SET，必須有 RFC 3161 時間戳記才能確認簽署時間。
- 各把公鑰在對應時間是否仍然有效。

程式只接受發行流程所用的格式（SHA-256、ECDSA P-256、單筆日誌記錄）。遇到無法辨識的簽章檔欄位，檢查就會失敗。程式不支援 DSSE 證明文件（attestation）或僅使用一般公鑰驗證的簽章。

## 自行編譯

自行編譯時可以不設定簽署者身分。程式會略過啟動時的完整性檢查，不會顯示警告。「關於」會顯示「此版本不含簽章驗證功能。」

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
