# 驗證 AppImage 與簽署發行版本

[English](DEVELOPMENT_SIGNING.en.md) · 繁體中文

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

無論是否啟用簽章驗證，SQLCipher 都會用到 libcrypto。一般開發環境可使用系統的 OpenSSL 開發套件，例如 Debian 的 `libssl-dev`。

製作 AppImage 時，[打包腳本](packaging/build-appimage.sh)會設定 `-Dstatic_deps=true`，並透過 `PKG_CONFIG_PATH` 選用靜態 libcrypto。[容器建置腳本](packaging/container-build.sh)會自動準備這個程式庫。若要在容器外自行準備，請執行 `DEPS=~/npw-deps tools/build-openssl.sh`，並在打包時使用相同的 `DEPS` 目錄。

### 重現已簽署的 AppImage

請使用發行標籤對應的提交，並設定相同的兩個公開參數。這兩個 Meson 選項必須一起設定或一起留空，只填一個會出錯。

| Meson 選項 | GitHub Actions 發行版本的值 |
|---|---|
| `signing_identity` | `https://github.com/<帳號>/<儲存庫>/.github/workflows/release.yml@refs/tags/v<版本>` |
| `signing_issuer` | `https://token.actions.githubusercontent.com` |

將帳號、儲存庫和版本換成對應的值，再執行下列指令。`packaging/reproduce.sh` 使用目前的 Git 提交，不包含尚未提交的修改。

```sh
export NPW_SIGNING_IDENTITY='https://github.com/<帳號>/<儲存庫>/.github/workflows/release.yml@refs/tags/v<版本>'
export NPW_SIGNING_ISSUER=https://token.actions.githubusercontent.com
packaging/reproduce.sh
```

請比對 `dist/` 中 AppImage 和正式發行檔案的 SHA-256。上述設定只決定程式啟動時要核對的簽署者，不會產生簽章檔。

若改在本機以電子郵件帳號執行 `cosign sign-blob --bundle`，請在編譯前把 `signing_identity` 設為憑證中的電子郵件地址，`signing_issuer` 設為登入時使用的 OIDC 簽發者，例如 `https://github.com/login/oauth`。

## 維護者如何從自己的儲存庫發行

[release.yml](.github/workflows/release.yml) 依 GitHub 儲存庫名稱和版本標籤決定簽署者身分。建立分支儲存庫（fork）後，可以直接沿用這個工作流程，無須修改程式碼或保存簽署用的私鑰。

### 第一次發行前

1. 在儲存庫設定中啟用 GitHub Actions。
2. 前往 **Settings → Rules → Rulesets**，為 `v*` 建立標籤規則，限制誰能建立、更新或刪除這些標籤。**有權推送版本標籤的人就能以這個儲存庫的身分簽署發行檔案。**
3. 前往 **Settings → General → Releases**，勾選 **Enable release immutability**，防止發行後的檔案和標籤被修改。

### 每次發行前更新 Sigstore 公鑰

AppImage 內嵌編譯時的 `src/trusted_root.json`。若 Sigstore 已更換公鑰，舊檔案可能使新版本啟動時顯示警告。請在連網的電腦上確認是否有更新。將下列參數替換成 `sigstore/root-signing` 的完整提交 ID（40 個十六進位字元）。

```sh
tools/update_trusted_root.sh '<提交 ID>'
```

指令碼會比對指定提交的檔案和 cosign 經 TUF 取得的檔案。兩者相同才會更新 `src/trusted_root.json`，並把來源和 SHA-256 寫入 `tools/trusted_root.lock`。若檔案雜湊值與鎖定值不符，Meson 會停止設定。已發行的 AppImage 仍使用當時內嵌的公鑰。

### 更新 Ubuntu 套件快照

[reproduce 工作流程](.github/workflows/reproduce.yml)的兩台機器都使用 [Containerfile](packaging/Containerfile) 固定的 Ubuntu 24.04 容器。基礎映像由 `FROM` 的摘要固定，`SOURCE_DATE_EPOCH` 控制輸出檔案的時間戳記。更新套件快照時，請依序完成以下步驟。

1. 修改 `ARG SNAPSHOT`，使用 UTC 時間，格式為 `YYYYMMDDThhmmssZ`。
2. 在新快照的 `Packages` 索引中核對 `ca-certificates` 的 `Filename` 與 `SHA256`，同步更新 Containerfile 開頭的下載路徑和校驗值。
3. 提交變更後，重新執行 CI 和雙機建置，核對兩份 AppImage 的雜湊值。

### 測試簽章檢查

```sh
meson test -C build signature signature_off
tools/sigstore_conformance.py build
```

第二個指令首次執行時需要連網下載指定版本的 Sigstore 測試案例。指令碼會列出程式與官方預期結果的差異及理由。程式可以拒絕部分官方接受的格式，但不得接受官方判定無效的簽章。

### 發行新版本

更新 `meson.build` 的 `version`，確認並提交所有發行變更。將下方的 `<版本>` 換成與 `version` 相同的版本號，再建立並推送標籤。**推送標籤就會觸發發行。**

```sh
git tag 'v<版本>' && git push origin 'v<版本>'
```

工作流程依序執行以下任務。任一步驟失敗，後續發行步驟就會停止。

1. **核對版本。** `check` 確認標籤是 `v` 加上 `meson.build` 中的版本號。
2. **重現 AppImage。** `build` 呼叫 [reproduce.yml](.github/workflows/reproduce.yml)，在兩台機器上分別建立 AppImage 並核對 SHA-256。缺少 `sq` 時打包會失敗。一般 CI 只提供一份 AppImage。標籤發行會傳入 `release_bundle: true`，讓下一步取得已比對的 AppImage、`sq` 原始碼壓縮檔和兩份 `.sha256` 檔案。
3. **簽署 AppImage。** 只有 `sign` 可以要求 OIDC 權杖。它不執行儲存庫內的程式碼，先核對 AppImage 的 SHA-256，再用 cosign 簽署 AppImage 並驗證簽章。簽章存入獨立的 `.sigstore.json` 檔案。
4. **檢查啟動時的行為。** `start` 在停用網路的容器中執行 AppImage 的 `--check-signature`，確認完整性檢查通過。
5. **上傳並發行。** 只有 `publish` 能寫入儲存庫。它會核對兩份雜湊值，將上述五個檔案上傳至發行草稿，再公開發行。標籤含有 `-` 時會標為預發行版本。

AppImage 隨附的 `sq` 是採用 LGPL 的獨立程式。請保留發行頁上的 `sq-<sq 版本>-source.tar.xz`，讓下載者能取得對應的原始碼。

發行失敗時，請修正問題後改用新的版本號，不要移動原有標籤。首次發行成功後，請依照[下載之後怎麼驗證](#下載之後怎麼驗證)的步驟核對下載檔案，再啟動程式並在「關於」確認簽署者和簽署時間。
