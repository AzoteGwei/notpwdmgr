# notpwdmgr 重構提案

2026-12-28，基於 `25ede45`。本輪做了三組交叉審查、源碼核對和小型實驗。OpenPGP 後端已選定方案 A，方案 B 留作按需擴充。五批改動的本地實作與驗收進度見 [GOALS.md 的記錄](GOALS.md#記錄)。0.2.0 的發佈清單仍以 [GOALS.md](GOALS.md) 為準。

建議先處理會讓人誤判的提示和密鑰狀態，再沿用現有續期流程，逐步加入子密鑰操作。保留樹、密鑰卡片、Ctrl+K 總覽、便箋和 wxWidgets。沿用一個身份一個節點，v4 和 v6 各有自己的主密鑰。不改庫格式、`files` 視圖、斷網限制、授權方式或隨包程序清單。

## 一、哪裏值得先拆

掃描 `src/*.[ch]pp` 的本地引號 include，共 99 個文件，沒有環。在 50 個翻譯單元中，直接或間接包含 `vault.hpp`、`pgp.hpp`、`keys.hpp` 的分別有 32、28、25 個。這是編譯依賴，不代表每個文件都在操作密鑰。優先處理會改變結果的耦合。

| 優先 | 現有行為和證據 | 最小改動和驗收 |
|---|---|---|
| 高 | [導入](src/key_dialogs.cpp#L292)和 [SSH 卡片](src/key_panel.cpp#L131)都說保險庫會保護私鑰。裸庫存的是明文。[PGP 導入](src/keys.cpp#L305)還會去掉私鑰原有的口令。 | 對話框只接收庫是否加密的狀態。分開說明 PGP 副本、帶口令 SSH、無口令 SSH。裸庫確認前明示後果。 |
| 高 | [總覽日期](src/pgp.cpp#L330)、[是否能加密](src/keys.cpp#L145)和[卡片警告](src/key_words.cpp#L54)對「過期」的理解不同。 | 從同一份 `PgpIdentity`、同一個時刻算出主鑰狀態、各用途、私密部分和提醒日。總覽、卡片、導入和便箋共用。 |
| 高 | [恢復歷史](src/edit_dialog.cpp#L482)經 [Vault::restore](src/vault.cpp#L731) 只換類型、內容和大小。日期等到[打開卡片](src/key_panel.cpp#L96)才異步修補。[替換](src/main_frame_keys.cpp#L89)只比較主指紋，讀舊鑰出錯時略過比較。 | PGP 私鑰和 PGP 收件人先檢查歷史副本，顯示變更，與日期一起提交。關庫重開後直接看樹即可驗證。解析失敗時保留原內容和舊版取出途徑。 |
| 高 | [續期](src/main_frame_keys.cpp#L68)寫庫後才同步導出公鑰。導出失敗時可能已保存，但未刷新。 | 完成提交就刷新並使舊狀態失效。把可重試的公鑰導出和複製分開報告。注入導出失敗，歷史只能增加一份。 |
| 中 | [切換語言](src/main_frame.cpp#L305)先通知頁面，再 `refresh_all()`。[密鑰總覽](src/keys_page.hpp#L22)會兩次進入 [show](src/keys_page.cpp#L16)，取消前一次作業並重讀內容。便箋會[清掉舊提示](src/notepad_page.cpp#L228)，還會[按節點 ID 重用結果](src/notepad_page.cpp#L860)。 | 切語言只重譯可見欄位、狀態和錯誤。總覽切語言新增的密鑰讀取、`sq` 調用均為 0。改鑰、恢復、換庫時丟棄舊判斷，主指紋變動時重選收件人和簽名鑰。 |
| 中 | [pgp.cpp](src/pgp.cpp#L97)把進程、固定列英文輸出解析、操作和校驗放在一起。[日常 CI](packaging/ci.sh#L11)排除 programs 後只補 age，缺 sq 時 [pgp](tests/test_pgp.cpp#L549)、[keys](tests/test_keys.cpp#L365)、[notepad](tests/test_notepad.cpp#L536) 會跳過全部或部分檢查。 | 先為解析器和能力判斷建立不需要 sq 的測試，再抽出進程適配和解析。加一個使用鎖定版 sq、age 的集成任務，必要套件跳過要報失敗。 |
| 低 | [messages.hpp](src/messages.hpp#L6) 和 [page.hpp](src/page.hpp#L9) 傳播大量依賴。[Meson](meson.build#L81) 把管道放在 age，SSH 放在 PGP。[生成 SSH 密鑰](src/ssh_key.cpp#L195)確實用到 sq 的 v4 路徑。 | 按需要前置聲明錯誤類型，讓使用方直接包含所需頭文件。改構建時把通用管道獨立出來，保留 SSH 對 v4 的顯式依賴並回歸測試。 |

保留現有的 `Vault`、`Session`、`Background`、`NoteWork` 邊界。OTP、圖標、Sigstore 和發佈構建本輪只做相關回歸。不要為了縮短文件而改動獨立的安全模塊。

### 可重現的狀態分歧

用臨時 C++23 程序直接編譯 `src/keys.cpp` 和 `src/pgp.cpp`，構造兩組假 `PgpIdentity`。主鑰只做密鑰認證（`certifies`）且不過期，另有一把有效的傳統加密子鑰。沒有運行 sq。

| 另加一把子鑰 | 當前輸出 | 希望人看到的結果 |
|---|---|---|
| 已過期的唯一簽名子鑰 | `expired=true can_encrypt=true` | 簽名用途已過期，仍可加密。 |
| 已過期的唯一後量子加密子鑰 | `post_quantum=true active_pq=false can_encrypt=true` | 可用的加密子鑰只有傳統算法。 |

把這兩例轉成固定時鐘測試。保留 `Node::expires` 現有提醒語義，即主鑰到期和各用途最後一把未吊銷密鑰到期之中的最早日期。單獨列出受影響的用途、主鑰限制和可用私密部分。只剩已吊銷子鑰的用途也要顯示原因。判斷使用精確時間，日期顯示沿用 `last_day`。舊密文能否解開、舊簽名能否驗證，交給後端針對該份資料判定。

## 二、三語文案

採用 Apple [編寫](https://developer.apple.com/cn/design/human-interface-guidelines/writing)和[提醒](https://developer.apple.com/cn/design/human-interface-guidelines/alerts)的原則。先說發生的事與影響，再給能執行的下一步。按鈕點出動作和對象。保留 GTK 快捷鍵、危險操作默認取消、裸庫警告和鎖定時丟棄未保存內容的規則。成功複製等短反饋留在原處。

下表保留 2026-12-28 的首批文案草案，方便回顧當時的問題。現行英文以原始碼中的 `tr()` 和 `trn()` 為準，翻譯見[繁中](po/zh_TW.po)及[簡中](po/zh_CN.po)。後續決定與驗收結果見 [GOALS 的記錄](GOALS.md#記錄)。

| 現有文字或場景 | English | zh_CN | zh_TW |
|---|---|---|---|
| Just trying it out, continue，打開裸庫 | Open unencrypted vault | 打开未加密的保险库 | 開啟未加密的保險庫 |
| 同上，建立裸庫 | Create unencrypted vault | 创建未加密的保险库 | 建立未加密的保險庫 |
| PGP 私鑰導入前 | Enter the passphrase to unlock the key. The imported copy won’t keep this passphrase. | 输入口令以解锁私钥。导入的副本将不再受此口令保护。 | 輸入口令以解鎖私鑰。匯入的副本將不再受此口令保護。 |
| 上一項在裸庫中加一行 | This vault is unencrypted. Anyone with the file can read the private key. | 此保险库未加密。拿到文件的人都能读取私钥。 | 此保險庫未加密。取得檔案的人都能讀取私鑰。 |
| Throw it away，放棄便箋 | Discard unsaved text | 放弃未保存的文字 | 捨棄未儲存的文字 |
| Extend…，也能縮短或取消期限 | Change expiration date… | 更改到期日… | 變更到期日… |
| No subkey is chosen，主鑰也可選 | Select at least one key. | 请至少选择一把密钥。 | 請至少選取一把金鑰。 |
| 缺主私鑰的節點 | To change expiration dates, use a copy that includes the primary private key. | 请使用含主私钥的副本更改到期日。 | 請使用含主私鑰的副本變更到期日。 |
| Good signature by %s | Signature verified with key %s | 已用密钥 %s 验证签名 | 已使用金鑰 %s 驗證簽章 |
| It did not work.，保存失敗時 | Couldn’t save the file. | 无法保存文件。 | 無法儲存檔案。 |
| Show it，涉及整鑰吊銷證書 | Show revocation certificate | 显示吊销证书 | 顯示撤銷憑證 |

解鎖成功後說明原文件不變，並區分 PGP 副本去掉口令和 SSH 副本保留口令。缺主私鑰時，簽名和解密能力仍要看實際子鑰。驗簽中的名稱來自[本地節點](src/notepad_work.cpp#L284)，不能據此確認真人身份。分別呈現「已驗證」「密鑰無效，未檢查內容」「缺少公鑰」「簽名不符」，失敗或未驗證時保留相應補救方式。

審校時按操作流程核對建立和鎖定保險庫、匯入和匯出、便箋與驗簽、歷史紀錄與刪除，再看選單、圖示和一次性密碼。介面與使用說明統稱「項目」或「项目」（英文 Item），程式碼和資料庫仍用 `Node` 與 `node`。知道對象時，直接寫「金鑰」「收件人」或「儲存位置」。用「匯出所有子私鑰…」和「匯出選取的子私鑰…」區分操作範圍。[語言測試](tests/test_language.cpp)核對兩種中文慣用詞與項目數量。

沿用 gettext、`tr/trn` 和 `wxTranslations`。按操作保存可重譯的狀態碼和必要參數，讓 UI 層在顯示時組成完整句子。補 [NoteProblem](src/notepad_work.hpp#L26) 的三語錯誤測試。保留佔位符、複數、快捷鍵、文件篩選器和譯者註釋。不要把 sq 的英文解析樣本當作可翻譯資源。

## 三、OpenPGP 子密鑰管理

### 入口與操作範圍

現有[卡片](src/key_panel.cpp#L134)已列出子密鑰，[更改日期](src/key_dialogs.cpp#L473)已能按完整指紋多選，[測試](tests/test_keys.cpp#L200)也覆蓋 v4 和 v6。借鑑 [Kleopatra 對主鑰和子鑰分別改期的設計](https://dev.gnupg.org/T4717.html)，在卡片加一個「管理子密鑰…」入口。保留舊的改期捷徑，兩個入口共用選擇和提交邏輯。

由主窗口打開模態對話框。頂部列主鑰、完整指紋、版本和狀態。下方每行一把子鑰，常顯用途、有效期和狀態。選中後顯示完整指紋和複製按鈕、算法、建立時間、有效期是否受主鑰限制、私密部分是否存在、已鎖或留在別處。窄窗口把次要資料放到行下方，鍵盤可選取和操作。沒有可靠資料時顯示「未知」，不從佔位符猜測硬件型號。

| 條件 | 可用操作 |
|---|---|
| 收件人公鑰 | 查看、複製指紋和導出公鑰。可寫庫可替換收到的公鑰副本。 |
| 只讀庫 | 保留查看和原有導出操作，停用所有寫庫動作。此限制適用於所有密鑰。 |
| 主私鑰缺失或不可用 | 查看現有子鑰。列出缺少的條件，保留現有可行的簽名、解密及更新副本途徑。 |
| 本地完整私鑰，可寫 | 可按完整指紋更改日期、新增、輪換和吊銷。按具體操作檢查主鑰狀態，主鑰過期仍要允許後端支持的續期。 |
| 子鑰已吊銷 | 顯示記錄，禁止用於新的簽名或加密。保留舊私密部分供歷史資料使用。 |

1. **更改到期日**。單行入口只選中該行。批量時明列主鑰和所有選中子鑰，空選拒絕提交，避免現有 API 把空列表解作全部。預覽各行生效前後的日期，包括主鑰縮短帶來的連帶影響。把「整鑰吊銷證書」和「子鑰已吊銷」分開。
2. **新增與輪換**。先提供簽名、加密、身份驗證三種單用途預設，進階加密再區分傳輸和存儲。現有 [解析器](src/pgp.cpp#L226)只識別一種加密旗標，能可靠讀回細項後才開放細分。輪換先新增並驗證可用性，提示把更新後的公鑰交給對方，之後另行決定舊子鑰到期或吊銷。保留舊解密私鑰。新增不保證每個發件工具會立即改用新子鑰。
3. **吊銷**。先展示用途、完整指紋、原因及是否失去該用途的最後一把鑰匙。原因區分洩露、被取代及停用，解釋公開後的影響。默認取消。提交後提供複製或保存更新後公鑰，清楚說明程序不會自動分發。歷史恢復不能撤回已發出的吊銷。
4. **選擇性匯出**。明列要匯出的子私鑰，至少選取一把。檔案保留主金鑰的公開部分，排除主私鑰、整把金鑰的撤銷憑證和未選取的子私鑰。v4 仍可一次匯出所有子私鑰供 GnuPG 使用。v6 支援匯出公鑰，子私鑰匯出須另行驗證。便箋的手動指定簽章子金鑰也獨立排期，只有能核對實際使用的指紋才提供。

### 已實作的演算法選擇（2026-12-29）

新增和輪替從同一份 [套件表](src/keys.cpp) 取得選項。[使用說明](README.md#管理-openpgp-子金鑰)列出每種用途的演算法。v4 保留 cv25519 預設。v6 優先選擇與已知主鑰演算法相符的套件，程式產生的 v6 預設為 mldsa65-ed25519。簽章和身分驗證採用同一種演算法，各自只簽發對應用途。加密同時適用於傳輸和儲存。

鎖定版 sq 拒絕在 v4 上新增兩種 ML 套件。本機 GnuPG 匯入含 cv448 的 v4 金鑰後找不到該子鑰。這三種組合不開放。每次提交前核對新子鑰實際演算法、版本、用途、私密部分和到期日。[測試](tests/test_keys.cpp)先撤銷原來同用途的子鑰，逐一驗證 33 種可選組合。v4 的選擇性匯出只開放已檢查公開封包邊界的兩種 cv25519 編碼。

### 後端決策

| 方案 | 適用範圍 | 代價與決策 |
|---|---|---|
| A，已選定 | 沿用隨包 sq 的命令行，完成查看、改期、新增、輪換及吊銷後合併 | 保留現有離線補丁。用鎖定版本的輸出樣本做測試，無法識別輸出時禁止保存。 |
| B，按需擴充 | 例如按白名單導出子私鑰，或提供帶版本的機器可讀元資料 | 只有 A 無法可靠完成或驗證某項操作時，才針對該操作擴充獨立的 sq。 |

兩條路都保留 `--home=none --key-store=none --cert-store=none --batch`、管道、超時和取消。動態參數如指紋、日期和吊銷訊息也沿用 [@ 管道參數](src/pgp.cpp#L97)。不添加常駐服務、聯網、公鑰服務器、外部鑰匙圈或鏈接 LGPL 庫。SSH 的 memfd 例外不延伸到 PGP。

#### 方案 B 的版本鎖定與補丁發佈

1. 沿用[構建腳本](tools/build-sq.sh#L23)鎖定上游版本和源碼包 SHA-256，依賴按 `Cargo.lock` 和 `--locked` 構建。當前基線為 sq 1.5.1、sqz 0.2.0 和 sequoia-openpgp 2.5.0。
2. 對鎖定的源碼生成 Git patch，連同適用版本、修改者、日期和變更說明提交到倉庫。沿用 [tools/sq.patch](tools/sq.patch#L1) 的 **LGPL-2.0-or-later** 許可證公開補丁源碼。notpwdmgr 主程序繼續採用 BSD-3-Clause。
3. 升級時從乾淨的上游源碼重新驗證補丁能完整套用，重跑離線和互操作測試，更新組件版本與許可證清單。若拆成多份補丁，同步更新構建腳本的套用順序和源碼打包清單。
4. 用 [tools/build-sq.sh source](tools/build-sq.sh#L51) 將對應的上游源碼、依賴、全部補丁和構建腳本打入 `sq-<版本>-source.tar.xz`，按[發佈流程](.github/workflows/release.yml#L163)與 AppImage 一同公開。

#### 源碼核對

已按構建腳本和 sq 的 Cargo.lock 核對下列三份源碼包的 SHA-256。以下是提案階段的源碼查證。補丁版的本地測試結果見 [GOALS.md](GOALS.md#記錄)。

- [RFC 9580 §10.1](https://www.rfc-editor.org/rfc/rfc9580.html#section-10.1) 要求 v4 主鑰配 v4 子鑰，v6 主鑰配 v6 子鑰。[簽名子鑰的反向綁定](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.1.8)交由 Sequoia 生成和驗證。版本和[後量子算法](https://www.rfc-editor.org/rfc/rfc9980.html)分開顯示。保持現有 v4 相容方案和 v6 混合算法方案，導入的傳統 v6 不能自動標成後量子。混合收件人也不能僅憑其中一把支援後量子就給整份訊息加保證。
- [新增子鑰](https://sequoia-pgp.gitlab.io/sequoia-sq/man/sq-key-subkey-add.1.html)要顯式選套件，避免默認 `cv25519` 套用到後量子身份。[sqz 0.2.0](https://crates.io/crates/sqz/0.2.0) 的 `src/key/subkey/add.rs:277–287` 返回帶新子鑰的完整私鑰。[sequoia-openpgp 2.5.0](https://crates.io/crates/sequoia-openpgp/2.5.0) 的 `src/cert/builder/key.rs:146–156` 按主鑰版本選格式。只開放經測試的版本、用途和套件組合。
- [吊銷子鑰](https://sequoia-pgp.gitlab.io/sequoia-sq/man/sq-key-subkey-revoke.1.html)的輸出是精簡的吊銷證書。見 sqz 的 `src/key/subkey/revoke.rs:80–89,241`。用 [keyring merge](https://sequoia-pgp.gitlab.io/sequoia-sq/man/sq-keyring-merge.1.html) 和原私鑰合併，核對唯一主指紋及私密部分。見 [sq 1.5.1](https://crates.io/crates/sequoia-sq/1.5.1) 的 `src/commands/keyring.rs:414–424,514–531`。禁止用吊銷輸出直接覆蓋節點，也不能把它附在整鑰吊銷證書後面。
- `sq key subkey export` 在 `src/commands/key/subkey/export.rs:18` 要求外部密鑰存儲。若選擇性導出需要啟用 B，可用 Sequoia `src/serialize/cert.rs:424,503` 的 `TSK::set_filter` 按指紋白名單篩選，v4 按相容性需要生成佔位符。不要將現有 [v4 封包處理](src/pgp_packet.cpp)直接套到 v6。獨立回讀所有私鑰封包，不能只看 [inspect](src/pgp.cpp#L385) 能配對的子鑰。集合不完全相等或有未知封包時拒絕交付。

### 一次變更只寫一次庫

1. 主線程讀取節點，將 `Secret` 副本交給後台。按[窗口生命週期](src/main_frame.hpp#L89)處理鎖定、關閉和文件消失。後台不持有 Vault 或窗口。
2. `Keys` 先用 `split_pgp()` 分離整鑰吊銷證書。將原私鑰交給 `Pgp` 和 sq，取得候選結果。回讀並核對主指紋、版本、用戶 ID、目標與非目標子鑰、私密部分、用途、吊銷和時間。容許預覽過的主鑰有效期連帶影響。經 `join_pgp()` 原樣接回整鑰吊銷證書，生成 `KeyDraft`。
3. 替換和恢復另外比較當前副本。即使主指紋相同，也列出會丟失的子鑰、私密部分和吊銷記錄。整鑰吊銷證書不可跨身份沿用。遇到超時、取消、缺程序時停止，不能把它們當成原鑰損壞。
4. 主線程確認庫、節點、內容版本和可寫性仍符合預覽，再經 [set_content(..., expires)](src/vault.cpp#L608) 一次提交內容、日期和歷史。可用當前會話內的變更序號識別過時結果，無須新增欄位。公鑰收件人保留純公鑰格式。舊庫日期不一致時保留修復途徑，驗證遷移後才移除卡片的回寫。

## 四、建議交付順序

| 批次 | 可獨立合併的範圍 | 驗收 |
|---|---|---|
| 1 | 優先改裸庫、私鑰導入、放棄輸入、改期及驗簽文案。另開測試改動收錄上面兩個狀態案例。 | 三語文案、危險默認取消、裸庫和加密庫的對照截圖。 |
| 2 | 統一能力、提醒日和可翻譯的狀態。分離切語言與刷新資料。 | 固定時間測主鑰過期、同用途多子鑰、混合算法、只含公鑰。切語言保持草稿、選擇、進度與結果。 |
| 3 | 補鎖定版 sq 集成任務，分離解析和調用，先用原有改期、替換和歷史恢復驗證寫入流程。 | 同秒自簽名、舊輸出、缺欄、取消、鎖定、移除卷、只讀和導出失敗。提交前失敗不改庫，提交後狀態一致。 |
| 4 | 上線管理窗口、逐行改期、添加和輪換，吊銷單獨合併。 | v4 與 GnuPG 雙向、v6 與隨包 sq 往返。驗新舊密文、簽名、吊銷後重新導入公鑰、未選子鑰與原吊銷證書。 |
| 5 | 按白名單導出，先 v4。其餘按互操作證據開放。 | 導出後只能用選中私鑰，不能用主私鑰或未選私鑰。原節點、日期、歷史不變。實機 YubiKey 另驗。 |

每批只用假資料。文案改動跑 `tools/po.sh merge`、補齊翻譯、`tools/po.sh check`，用 `tools/ui.sh` 查看英、簡、繁的常規與窄窗口截圖，特別看 420×300、長指紋和 1.5 倍縮放。代碼改動跑 `meson compile -C build`、`meson test -C build --print-errorlogs` 和 `tools/tidy.sh`。密鑰路徑加查 `build/notpwdmgr --network-test`、管道、無落盤和內存清除。改了界面祕密或鎖定就跑 `tools/scan_gui.sh`。按倉庫規則，若改到 vault.cpp 另跑 sanitizer，改到讀寫另跑模糊測試。
