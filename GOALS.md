# GOALS

這份文件交給 LLM 逐步推進 notpwdmgr。每次會話都從這裏開始，在這裏結束。

## 每次會話怎麼做

1. 讀 `AGENTS.md` 和本文件。看 `git status`，如果代碼和下面「現在」一節對不上，先報告。
2. 從「現在」指的那個里程碑裏，取第一個沒打勾的任務。一次做完一個，不要拆小了只做一半。
3. 完成的標準寫在每個里程碑的「驗收」裏。每一條都要真的跑過。
4. 結束前更新「現在」和「記錄」：做完什麼、證據（命令和輸出）、沒做完什麼、下一步。

普通問題自己決定，把決定寫進「記錄」。遇到下面這些就停下來問用戶：

- 要改 `AGENTS.md`「不能破壞的」任何一條，或者要改變庫的格式。
- 要新增一個鏈接進程序的依賴，或者一個隨包發佈的程序。
- 兩個目標互相矛盾，或者驗收條件做不到。
- 需要真實的密鑰、帳號或設備。測試一律用當場生成的假密鑰。

## 現在

- 里程碑：M0 到 M7 的代碼都寫完了，倉庫的 `v*` 標籤保護、不可變發行與依賴鏡像（`build-deps`／`NPW_MIRROR`）均已設定完成。次要的 deb/rpm 延後。
- 下一步：正式發佈 `v0.2.0`，後續視實機驗收結果進入 `0.3.0-dev`。
- 版本：0.2.0
- 英文、繁中和簡中介面已採用 Item、項目和项目。中英文 `README` 與下載驗證文件已齊備，並完成高 DPI、窄視窗、中文換行、唯讀詳細資料及多輪代碼與實機測試收尾。
- [重構、三語文案和 OpenPGP 子密鑰管理](REFACTORING.md)五批的核心改動已在本地合併。沿用隨包 sq 命令行，發佈清單不變。

**要用戶做的**（沒有做之前都是「未驗證」）：

- 在自己的電腦上跑 `packaging/reproduce.sh`，和遠端 `reproduce.yml`／發行頁的 SHA-256 比對。
- 用一份**副本**試打開真的 0.1.0 庫，並將假資料副本加入 `tests/data/`。測試裏的舊庫是按 0.1.0 的表結構造的，不是 0.1.0 寫出來的。
- 用真實 Steam 帳號核對驗證碼，載入 Aegis 發佈頁的圖示包，測試硬體安全金鑰的 SSH 公鑰（`sk`）。另用測試金鑰驗證 OpenPGP v4 子私鑰能否經 GnuPG 轉移到 YubiKey。
- 在具權限環境重跑 `tools/scan_gui.sh`，確認重構後的記憶體掃描維持零殘留。
- 請台灣和大陸的母語者各看一遍 `po/zh_TW.po` 和 `po/zh_CN.po`。繁中介面採用台灣慣用的「圖示」，語言切換測試也用「圖示」區分繁中與簡中的「图标」。
- 每次發佈前確認 `tools/update_trusted_root.sh`（2027-01-02 已核對與 Sigstore TUF 信任根一致），並把 `sq` 的源碼包（約 122 MB）放在 AppImage 旁邊；`release.yml` 會自動放。

## 已經查明的事

這些實測或查證過（2026-12-26），不用重做。

| 事 | 結果 |
|---|---|
| 分配器 | 用戶決定默認用 mimalloc 3.7.3（`MI_SECURE=2`），hardened_malloc 可選。祕密由程序自己用 `explicit_bzero` 清零（`src/secret.hpp`），不依賴分配器；墊在 mimalloc 上的一層（`src/alloc_wipe.cpp`）再清掉 GTK 等庫釋放的副本。2 萬節點時速度在誤差內，峰值內存多約 10% |
| 真實效果 | 關庫後掃描進程內存，口令／備忘的完整副本：mimalloc 加清零層 0/0，hardened_malloc 0/0，mimalloc 不加清零層 0/3，系統 malloc 0/1–2，舊代碼配系統 malloc 1/5–7 |
| 內存掃描的陷阱 | 動態鏈接器首次調用庫函數時，會把向量寄存器存到棧上，留下 32 字節的內容碎片，由 `TraceWipe` 清掉。掃描時遇到保護頁要跳過繼續，不能停 |
| 崩潰轉儲 | `core_pattern` 是管道時（systemd-coredump、apport），內核不理會大小為 0 的限制，只有 1 才擋得住。依據是內核源碼，沒有用真的轉儲試過 |
| age | 1.4.0 官方包在 seccomp 下可用，Sigsum 證明已驗，用 go1.27.0 重建逐字節相同。1.4 起默認抗量子。它不說用了哪把私鑰，所以我們自己找 |
| sq | 1.5.1，靜態 OpenSSL 4.1.1，補丁在 `tools/sq.patch`：去掉聯網代碼，不把管道的輸出先寫進臨時文件，v4 新鑰只聲明 GnuPG 讀得懂的格式。RustCrypto 不是密碼後端，但 argon2、blake2、sha2 仍鏈接在裏面。私鑰過期、撤銷或太弱時，它不看內容就停，所以不能說「簽名符合」 |
| ssh-keygen | 簽名時把私鑰打開三次，管道不行，所以用 memfd（AGENTS 第 2 條）。要 Linux 5.1 以上 |
| SQLCipher | 4.22.0（SQLite 3.55.0），標準格式，和官方命令行互相能打開。開庫約 0.2 秒 |
| SVG 的風險 | nanosvg 讀沒有右括號的 `url(#a` 會越界，由 `check_svg()` 先擋掉。它不理會 `<style>`，Dreamhost、Turso、eBay 畫得不同多半是因為這個 |
| Simple Icons | 發佈 3424 個，54 個因許可證不發佈，名單在 `licenses/SimpleIcons.txt` |
| C++ 版本 | 用 C++23。C++26 在 2026 年 3 月定稿，GCC 16 的支持仍標為實驗性；GCC 16 自己的默認是 C++20 |
| CJK 字體 | 用 `NotoSansCJK-VF.ttc`，壓縮後 18 MB，含繁簡日韓和全部字重。只留 TC+SC 是 16 MB，不值得裁 |
| Twemoji | `twitter/twemoji` 停在 14.0.3；用社區分支 `jdecked/twemoji` 17.0.3。圖標用 SVG，文字裏的 emoji 用 Mozilla 的字體，缺的 320 個（34 個單字，其餘是組合）由 `tools/emoji_font.py` 從 17.0.3 的 SVG 補上 |
| 離線驗 cosign | 可行。cosign v3.1.7 的官方簽名，在切斷網絡的命名空間裏，用 cosign 和我們的代碼都驗過；八種篡改或不匹配都判失敗，其中有刪掉 inclusion proof |
| 簽名包 | v0.3 格式自帶 inclusion proof；用舊 Rekor（v1）時還帶 SET。離線驗證必須要有這些，cosign 默認就會寫進去 |
| Aegis 圖標包 | `aegis-simple-icons` 是 CC0，源頭是 Simple Icons。`aegis-icons` 混有 GPL-3 來源和商標圖案，不能隨包發佈，只能讓用戶自己載入 |
| SVG 渲染 | wx 自帶的 nanosvg 畫 `aegis-icons` 858 個主圖標，855 個和 librsvg 幾乎相同；明顯不同的是 Dreamhost、Turso、eBay |
| 可復現 | 同一台機器，容器構建換目錄、用戶、umask、語言、docker/podman，AppImage 逐字節相同。換一台機器還沒試 |
| wxWidgets | 3.4.0 剛發佈，是新的穩定系列。目前用 3.2.12 |

**還沒驗證，需要用戶的設備**：在 Tails 上啓動；Tails 的 IBus 輸入中文；VeraCrypt 卷能不能被認出來；Wayland 上的拖放；CD-R。

---

## M0 倉庫和 CI

先做它，因為後面每一步都靠它把關。

- [x] `git init`，首次提交。用戶決定：版權人寫「notpwdmgr contributors」，倉庫地址先空着。
- [x] 鎖住剩下的依賴。wrap 都做了（SQLite 換成了 SQLCipher）；已於不可變預發佈標籤 `build-deps` 託管通過 SHA-256 核對的 `wx.tar.bz2`、`appimagetool`、`runtime-x86_64` 與 `openssl.tar.gz`，並設定倉庫變量 `NPW_MIRROR`。
- [x] 構建容器：`packaging/Containerfile`，基於 Ubuntu 24.04，用摘要（`@sha256:`）固定，apt 指向 `snapshot.ubuntu.com` 的某一天。選 24.04 是因為 glibc 2.39 夠舊，GCC 14 也有。
- [x] `ci.yml` 已在 GitHub 通過（[CI 53165081180](https://github.com/AzoteGwei/notpwdmgr/actions/runs/53165081180)）：`test`、`sanitize`、`tidy`（LLVM 18.1.3 零警告）與 `integration`（含 PGP/SSH/Notepad ASan+UBSan）全數通過。
- [x] `reproduce.yml` 在不同的 runner（`ubuntu-26.04` 與 `ubuntu-24.04`）和路徑用同一容器獨立構建並命中 `NPW_MIRROR`，核對雙機 SHA-256 一致後提供單一 AppImage（[reproduce 53165081156](https://github.com/AzoteGwei/notpwdmgr/actions/runs/53165081156)）。
- [x] 所有 action 用完整的提交 SHA 固定；`permissions` 默認是空的。

驗收：兩個 job 的 SHA-256 相同，並且等於用戶在自己電腦上用同一個容器構建的結果。

## M1 整理代碼

- [x] 清掉 `.clang-tidy` 報的約 54 條（含頭文件重複計數），再逐條打開關掉的檢查。確實不適用的，在 `.clang-tidy` 裏寫原因。
- [x] C 句柄都包起來：`sqlite3*`、文件描述符。`Vault` 的析構函數不再手動關閉。
- [x] `vault.cpp` 拋出錯誤代碼，不拋中文句子。句子由界面決定，這是 M2 的前提。
- [x] `main_frame.cpp` 有七百多行，把頁面和樹分成兩個 class。
- [x] 給庫文件加模糊測試：損壞或惡意的 `.npw` 不能讓程序崩潰。
- [x] 試 wxWidgets 3.4：能編譯，截圖腳本全程正常，拖放正常，只有圓角、縮進和幾個圖標有小差別。決定留在 3.2.12：沒有需要的新功能，而且這裏沒有輸入法可試。源碼兩邊都能用。
- [ ] deb 和 rpm：Meson 沒有 CPack。用 `meson dist` 加各自的打包文件，或者先不做。它們是次要的。**先不做。**

驗收：clang-tidy 零警告；測試和 sanitizer 通過；界面行為不變；模糊測試連續跑一小時沒有崩潰。

## M2 多語言

在寫 Notepad 之前做。現在約有 240 行帶中文的字符串，做完 Notepad 會翻倍。

- [x] 用 gettext 和 `wxTranslations`。源碼裏的句子改成英文，`po/zh_TW.po` 和 `po/zh_CN.po` 是翻譯。Meson 的 `i18n` 模塊負責編譯，`.mo` 放進 `share/notpwdmgr/locale`。
- [x] 默認英文，不跟隨系統。「檢視 → 語言」可選 English、繁體中文、简体中文，寫進庫的 `setting` 表，因為 Tails 重啓後什麼都不留。沒有打開庫時用英文，也可以用 `--lang zh_TW` 指定。
- [x] 加一種語言只需要一個 `.po` 文件，不改代碼。菜單的列表從現有的 `.mo` 得出。
- [x] 字體跟語言走：繁中 `Noto Sans CJK TC` 在前，簡中 `SC` 在前。現在寫死是 TC，見 `src/gtk.cpp`。
- [x] 兩種中文分別選用當地慣用詞，例如「資料夾／文件夹」、「備忘錄／备注」、「匯出／导出」。
- [x] 演示庫也按語言出三份。

驗收：三種語言各截一套圖，沒有截斷，沒有漏翻；`grep` 不到源碼裏有中文句子；切換語言不用重開程序。

## M3 Notepad 和 age

優先驗證離線電腦上的 age 操作。

- [x] 隨包帶官方的 `age` 1.3 以上（BSD-3，獨立程序），版本和雜湊寫進鎖文件。先確認它在 seccomp 限制下能運行。
- [x] 每個 `age` 項目一起儲存私鑰和公鑰。可在程式中建立金鑰，包括後量子混合類型。
- [x] 每個收件人項目儲存一把公鑰及其名稱、圖示和描述。便箋中可按圖示和名稱選取收件人，也能按標籤選取一組人。
- [x] Notepad 頁：貼上文字或拖入文件；選收件人就加密；貼上密文就自動找能解的私鑰。結果不自動入樹，用戶確認才存。
- [x] 密鑰總覽頁：一眼看到所有密鑰，包括類型、到期日、在樹裏的位置。
- [x] 私鑰和明文只走管道，不進參數、環境變量和臨時文件。
- [x] 不支持 ed25519-sk：硬件私鑰沒法解密，界面要說明原因。

驗收：和命令行 `age` 互相加解密；strace 裏看不到明文落盤或出現在參數裏；多個收件人、錯誤私鑰、損壞密文、500 MB 文件都有明確結果。

## M4 一次性密碼和品牌圖標

- [x] 內容類型 `otp`，存 `otpauth://` 網址。支持 TOTP 和 HOTP，SHA-1/256/512，6 到 8 位，任意週期。
- [x] Steam：同樣的 HMAC-SHA1 和 30 秒，但輸出 5 個字符，字母表 `23456789BCDFGHJKMNPQRTVWXY`，從低位開始取。接受 `otpauth://…encoder=steam`、`steam://密鑰`，以及 Base32 和 Base64 的密鑰。
- [x] 顯示代碼、倒計時和**這台機器的時間**。斷網的 Tails 只有主板時鐘，差了半分鐘代碼就不對；允許臨時設一個偏移，並說明原因。
- [x] 內嵌 Simple Icons（CC0，約 3,500 個，壓縮後 1.9 MB 以下），鎖版本。它沒有 Microsoft 和 Amazon。
- [x] 載入 Aegis 圖標包：讀用戶給的 zip（`pack.json` 加 SVG），兩個項目的包都是這個格式。只把用到的圖標轉成 PNG 存進庫，不存整包。zip 和 SVG 是外來數據：限制大小和數量，拒絕帶 `..` 的路徑。
- [x] 新增項目時，依名稱或 `issuer` 建議圖示，使用者可以自行選擇。
- [x] 圖標頁加搜尋，能選全部 Lucide、Twemoji 和 Simple Icons。

測試值（密鑰是 ASCII 的 `12345678901234567890`）：RFC 6238 在 t=59、8 位時是 `94287082`；Steam 在 t=59、1111111109、1234567890 時是 `PV9M4`、`PY4YB`、`VHHQY`。Steam 這三個是用獨立的 Python 腳本算的，沒有和真的 Steam 比對過。

驗收：RFC 4226 和 6238 的全部向量；上面的 Steam 向量；用戶用一個真的 Steam 帳號核對一次（**還沒做**）。

## M5 PGP

- [x] 隨包帶 `sq`（LGPL，獨立程序，不用它的 C 接口）。密碼後端必須是 OpenSSL 4。RustCrypto 後端不是常數時間的，不要用。
- [x] 每個 `pgp` 項目儲存一個身分的金鑰資料，可附上整把金鑰的撤銷憑證。匯入的副本可能只有子私鑰和公開資料。
- [x] 可建立金鑰、變更到期日並儲存更新。兩個版本可分開管理，例如將 v6 金鑰離線保存，並使用 v4 子私鑰搭配 GnuPG。
- [x] OpenPGP v4 支援「匯出所有子私鑰…」。主金鑰與所有子金鑰均使用 cv25519、私鑰齊全且已解鎖時，也能在「管理子金鑰…」中選擇要匯出的子私鑰。v6 目前不提供子私鑰匯出。
- [x] Notepad 和密鑰總覽接上 PGP：加密、解密、簽名、驗證。
- [x] SSH：主要存公鑰；驗證和生成 `ssh-keygen -Y` 簽名。SSH 簽名總是單獨的文件，並寫明用途。

驗收時用 `sq` 和 GnuPG 檢查 v4 匯出檔。主金鑰的公開部分和指紋應與原檔一致，檔案不得含有主私鑰、整把金鑰的撤銷憑證或未選取的子私鑰。匯入後按用途測試簽署和解密，確認無法使用主私鑰變更到期日。另核對金鑰到期提醒與左側清單一致。YubiKey 實機測試仍待驗證。

## M6 簽名發佈

只用 cosign keyless。不做 minisign、PGP 或 SSH 簽名。

**下載驗證與啟動檢查。** 在能連網的電腦上以 `cosign verify-blob` 核對來源和版本，驗證通過再將 AppImage 和簽章檔一起移到離線電腦。啟動時的完整性檢查有助於發現檔案損毀、複製出錯或版本不符。能替換程式的人也能移除檢查，因此文件和介面必須說明這項檢查無法證明來源。

- [x] Meson 選項 `signing_identity` 和 `signing_issuer`，默認都是空的。只填一個就報錯。這兩個值是公開的，填同樣的值就得到同樣的字節，所以簽名發佈照樣可以復現。
- [x] 簽名放在旁邊的 `<文件名>.AppImage.sigstore.json`，不嵌進去，因為嵌進去會改變被簽名的字節。文件路徑取自環境變量 `APPIMAGE`。
- [x] 沒有設定（自己構建的）：「關於」寫「這個構建沒有設定簽名驗證」，不警告。
- [x] 有設定：在後台線程驗證。通過就在「關於」寫明身份；**找不到簽名或驗證失敗**才彈窗，說明程序可能已損壞或不是正式發佈，讓用戶選退出或繼續。
- [x] 把 `trusted_root.json` 內嵌進去，來源和雜湊寫進鎖文件。
- [x] 用正式代碼（`src/signature_verify.cpp`）檢查 Sigstore 簽名，包括實驗版沒查的：證書裏的 SCT、RFC 3161 時間戳、Rekor v2（Ed25519 檢查點，沒有 `integratedTime`）。靜態鏈接 libcrypto 會多約 5 MB。這裏解析 X.509 只是為了驗簽，不是 X.509 功能。
- [x] `release.yml`：由標籤觸發，先等 `reproduce.yml` 的兩份結果相同，再用 `id-token: write` 簽名。身份是 `https://github.com/<帳號>/<倉庫>/.github/workflows/release.yml@refs/tags/v<版本>`。先建草稿、傳完文件再發佈，並打開不可變 release。已於 `v0.2.0-rc.2`（[53183419634](https://github.com/AzoteGwei/notpwdmgr/actions/runs/53183419634)）完成 GitHub 全流程、`v*` 標籤保護、不可變發行與線上／離線 `cosign verify-blob` 驗收。
- [x] [簽章文件](DEVELOPMENT_SIGNING.md)說明如何驗證下載、在離線電腦上以 `trusted_root.json` 再次驗證，以及如何自行編譯或從自己的儲存庫簽署發佈。
- [x] 「關於」列出所有組件的版本和許可證。

驗收：正式包啓動時不警告；改一個字節、刪掉簽名、換成別人的簽名，三種都警告；沒設定的構建從不警告；在斷網的機器上結果相同；別人用同樣的參數能構建出相同的字節。

## M7 保險庫加密與自動鎖定

- [x] SQLCipher 4 的庫，標準格式，沒有自定義的頭尾，官方 `sqlcipher` 命令能打開。
- [x] 已加密的保險庫閒置 5 分鐘後鎖定，複製後 30 秒清除仍由程式管理的剪貼簿內容。未加密的保險庫沒有這兩項保護。
- [x] 另存加密或未加密的副本時，原始檔案保持不變。另存未加密的副本前必須警告使用者。

驗收：官方 `sqlcipher` 能打開；錯誤口令有明確提示；鎖上之後在進程內存裏搜不到口令。

## 小事

不屬於任何里程碑，順手做。

- [x] 口令和恢復密鑰用 Noto Sans Mono 顯示，分清 `0/O`、`1/l/I`。字體已經在包裏。
- [x] 系統裝了 Noto Color Emoji 時，文字裏的 emoji（例如 ⏰）仍用系統的，沒用自帶的 Twemoji。給本進程單獨一份 fontconfig 設定。
- [x] 文字裏的 Twemoji 字體缺 34 個新 emoji，用 17.0.3 的 SVG 自己生成一份。
- [x] GTK 的「Negative content width」警告，來源是工具欄。
- [x] 完整許可證清單可以在「關於」裏直接看。

## 記錄

新的寫在最上面：日期、做了什麼、證據、下一步。

### 2027-01-02 — 發佈 0.2.0

預發行版 `v0.2.0-rc.2`（`2ed437a`）已完成遠端全流程驗證：[CI 53183212673](https://github.com/AzoteGwei/notpwdmgr/actions/runs/53183212673) 4/4 通過，[release 53183419634](https://github.com/AzoteGwei/notpwdmgr/actions/runs/53183419634) 全程通過（雙機簽章 AppImage 逐位元組一致、Sigstore 簽章、無網路容器自檢與不可變預發佈，AppImage SHA-256 `5d80b968665ae559e354d9fb09ba5b3739b3a5884b4053c23c5b198303c535c7`）。下載後於本機通過 `sha256sum -c`、線上與離線 `cosign verify-blob`、`--version`、`--network-test`、`--check-signature` 以及缺少 `.sigstore.json` 的拒絕測試。將版本號更新為 `0.2.0` 並推送標籤 `v0.2.0` 正式發佈。

### 2027-01-02 — 準備 0.2.0-rc.2 與發行流程收斂

`v0.2.0-rc.1`（`463ca4c`）遠端 `ci.yml` 與未簽章 `reproduce.yml` 均通過；帶簽章身分的 `release.yml`（[53173738621](https://github.com/AzoteGwei/notpwdmgr/actions/runs/53173738621)）在雙機比對階段由 `diffoscope` 檢出唯一差異：`src/signature_verify.cpp` 的 `OPENSSL_free` 展開了相對於 `$work/build` 的原始碼路徑（`../../../...`），未被 `-ffile-prefix-map=$PWD=.` 覆蓋。已於 `packaging/build-appimage.sh` 補上相對於 `$work/build` 的 `-ffile-prefix-map` 映射與安裝後二進位檔原始碼路徑檢查，並以雙目錄帶簽章身分的編譯實測確認輸出逐位元組一致。

同步收斂 GitHub Actions 重複構建：`reproduce.yml` 改為僅於標籤發行（`workflow_call`）與手動觸發（`workflow_dispatch`，可選簽章身分）時執行；`ci.yml` 改為僅在分支非純 Markdown 變更時執行並自動取消同分支舊任務，不再於標籤推送時重複執行；`packaging/ci.sh` 的 `integration` 移除多餘的全量 ASan 編譯，僅編譯 5 項整合測試目標。原 `v0.2.0-rc.1` 標籤依規範保留不動，版本更新為 `0.2.0-rc.2` 並推送標籤 `v0.2.0-rc.2` 進行完整發行與 `cosign verify-blob` 驗收。

### 2027-01-02 — 準備 0.2.0-rc.1 與遠端驗證

完成預發佈前收斂修復並於遠端完成全套檢查：拒絕還原未知類型的歷史版本（介面同步標示為「無法識別」並停用還原）、支援損毀或超長金鑰節點經預覽核對後取代／還原並維持工具失敗阻斷與過時覆寫保護、補齊唯讀已加密 WAL 偵測與非 root 唯讀測試、以 `Session::generation()`／`wxWeakRef`／`Defer` 強化延遲回呼與鎖定生命週期、修正 200% DPI 按鈕高度與窄視窗標籤捲動及中文折行、唯讀保險庫改為「詳細資料」檢視、補齊英文版 `README.en.md` 與 `DEVELOPMENT_SIGNING.en.md` 並將維護者快照步驟移出使用者說明、補齊 `licenses/AppImage-runtime.txt` 完整授權條款、補上子私鑰空密碼匯出確認與後端檢查，以及將 `--network-test` 納入測試與 `release.yml` 並在 CI `integration` 補跑 PGP/SSH/Notepad 的 ASan+UBSan。

倉庫已完成 `v*` 標籤保護規則、啟用不可變發行、建立不可變 `build-deps` 依賴鏡像並設定 `NPW_MIRROR`。核對 `src/trusted_root.json` 與目前 Sigstore TUF 信任根逐位元組一致，`tools/sigstore_conformance.py` 通過（16 accepted、64 refused、0 wrong）。[CI 53165081180](https://github.com/AzoteGwei/notpwdmgr/actions/runs/53165081180)（`test`、`sanitize`、`tidy`、`integration`）全數通過；[reproduce 53165081156](https://github.com/AzoteGwei/notpwdmgr/actions/runs/53165081156) 雙機建置均命中 `NPW_MIRROR`，產出逐位元組一致的 AppImage（SHA-256 `5d38e0c8a0f45ddbe03ae07a72c3191e254d17ff6fc40806235d5c9226b5bba4`）。下一步將版本號更新為 `0.2.0-rc.1` 並推送標籤 `v0.2.0-rc.1` 實測 `release.yml` 與 `cosign verify-blob`。

### 2026-12-31 — 項目、首次使用與下載驗證

依使用者選定的「項目」更新三語選單、編輯視窗、搜尋結果和刪除提示。原本的語言測試仍要求顯示「節點」，因此改為檢查「項目」的計數和選單助記鍵。中文保留 Alt+N，英文 Item 使用 Alt+T，因為 View 已用 Alt+I。子私鑰匯出的建議檔名會標明內容，英文未加密副本改用 `-unencrypted`。既有檔案、資料表和保險庫格式不變。

README 分開說明整庫還原、匯出明文檔案、分享公鑰和轉移子私鑰。下載頁說明和簽章文件列出啟動前的驗證步驟。以假資料核對 SQLite 和 SQLCipher 匯出的檔案與原始內容相同，並以本機測試簽章核對 cosign 驗證步驟。兩份指南的 shell 範例通過 `bash -n`，發行流程通過 `actionlint`。

以 `tools/ui.sh` 在 Xvfb 查看三語選單、編輯、刪除、搜尋、金鑰和便箋。放大至 150% 並縮至 740×510 時，兩種中文的空白保險庫提示原本會截斷，改用 Pango 換行後可完整閱讀。唯讀狀態不再提示新增。窄視窗的搜尋提示和狀態列仍可能顯示省略號。

`tools/po.sh merge`、`tools/po.sh check`、`meson compile -C build`、`build/notpwdmgr --network-test` 通過。CI 容器的 clang-tidy 18.1.3 檢查所有修改的 C++ 檔案通過。`meson test -C build -j 3 --print-errorlogs` 24 組成功，0 失敗。下一步請母語者試用。GitHub 上的實際發行流程尚未驗證。

### 2026-12-31 — 三語介面文案和放大字體

英文改寫了保險庫、金鑰、便箋和驗證碼的操作說明與錯誤提示。以英文定稿 `cfcb01e` 為基準，保留的 846 條訊息中，繁中改了 591 條，簡中改了 580 條。台灣介面用「圖示」，原本測試要求的「圖標」不符合該地區慣用詞，已同步更正語言切換測試。兩種中文都會在未加密副本的建議檔名加上 `-未加密`，既有檔案不變。

用假資料在 Xvfb 執行 `tools/ui.sh`，設定 `GDK_DPI_SCALE=1.5`，逐一切換三種語言的五個金鑰選項。新增金鑰只展開所選類型的說明，到期日改用勾選框作標籤。1300×860 螢幕能看到日期選單和確認按鈕。首頁縮至 420×300 時仍能看到新增和開啟保險庫的按鈕及拖放提示，恢復至 1180×760 時兩個按鈕回到同一行。窄視窗的狀態列和放大後的搜尋提示仍可能顯示省略號。

`tools/po.sh merge`、`tools/po.sh check`、`meson compile -C build` 和 `build/notpwdmgr --network-test` 通過。使用系統 SQLite 執行 `meson test -C build -j 3 --print-errorlogs`，24 組成功，0 失敗。CI 容器的 clang-tidy 18.1.3 檢查 `page.cpp`、`key_dialogs.cpp` 和 `test_language.cpp` 通過。本機 LLVM 19 另指出 `NewKeyDialog::accept()` 既有的 `make` 參數按值傳遞，這次未改。下一步請兩地母語者試用，留意錯誤提示能否引導下一步操作。

### 2026-12-29 — CI 檢查和單一 AppImage 下載

[CI 52470487140](https://github.com/AzoteGwei/notpwdmgr/actions/runs/52470487140) 的 clang-tidy 18.1.3 報兩個錯誤。`NotepadPage` 保留的口令改為常量，`KeysPage` 讀不到資料時明確返回空值，仍顯示該行無法讀取。本機 `meson compile -C build`、`build/notpwdmgr --network-test` 和 `meson test -C build -j 3 --print-errorlogs` 通過，24 組成功，0 失敗。修改的兩個檔案通過本機 LLVM 19 和鎖定容器 LLVM 18 的 `tools/tidy.sh`。用 Podman 構建 `packaging/Containerfile` 的 `ci` 目標，確認 GCC 14.2、clang-tidy 18.1.3，在離線容器執行完整 `JOBS=4 packaging/ci.sh tidy`，退出碼 0。

[reproduce 52470487200](https://github.com/AzoteGwei/notpwdmgr/actions/runs/52470487200) 的兩個 AppImage 逐位元組相同。先前每份 ZIP 約 160.49 MiB，其中 AppImage 43.46 MiB，sq 源碼 117.52 MiB。一般流程改為兩台依序構建，第一台只傳 SHA-256，第二台核對通過才直接上傳單一 AppImage。若不符則失敗，僅在第二台能重建出第一台的雜湊值時提供 diffoscope 報告。標籤發佈用 `release_bundle` 保留 sq 源碼和校驗檔。本機打包預設不變。Ubuntu 套件快照仍固定在 `20261220T000000Z`，更新方法見 [README.md](README.md#可重現構建與-ubuntu-快照)。

`actionlint` 和 `shellcheck packaging/container-build.sh` 通過。用假產物驗證普通執行、標籤發佈、本機打包的輸出，另測缺檔、空檔、重複檔、雜湊值不符、缺少參考值、源碼包損壞和差異診斷條件。新流程的 GitHub 雙機構建、下載及正式發佈未驗證。

### 2026-12-29 — 三語提示、密鑰狀態和子金鑰管理

三個分支 `refactor/import`、`refactor/status`、`refactor/wording` 已合併。裸庫與加密庫的私鑰提示分開，總覽和便箋切換語言時保留狀態。密鑰能力和提醒日共用固定時間可測的判斷。sq 的輸出解析和程序調用分開，CI 加入指定版 sq 的整合任務。替換和歷史恢復會檢查身份、遺失項和日期。管理視窗支援改期、選演算法新增或輪替、撤銷，以及對完整且未鎖的 v4 cv25519 金鑰選擇性匯出子私鑰。保留原有熱包。庫格式和隨包依賴不變。

- 用假金鑰在 sq 1.5.1、sequoia-openpgp 2.5.0、OpenSSL 4.1.1 下試驗 42 種版本、套件、用途組合。v4 加測 GnuPG 2.4.9 匯入、簽章和加解密，排除 cv448 和兩個 ML 套件。v6 只按隨包 sq 判定。開放的 33 種組合加入 `test_keys`。新增後回讀演算法和有效期，核對舊私鑰和整鑰吊銷證書。身份驗證只查用途和公開後的可用狀態。
- 原便箋互操作測試假設 age 成功時沒有輸出。鎖定的 age 1.4 對傳統 X25519 收件人會輸出固定的量子風險警告，故另接受這一條完整警告，仍檢查退出狀態和解密內容。sq 補丁只展開末尾的 `@` 參數，已把日期管道放在最後。
- `meson compile -C build`、`build/notpwdmgr --network-test` 和 `meson test -C build -j 3 --print-errorlogs` 通過，24 組成功，0 失敗。密鑰測試 350 項，age 和 PGP 殘留副本各 0。strace 覆蓋 97 次 sq 調用，含新增、撤銷和匯出，私密資料經管道傳遞，未寫檔。`tools/po.sh merge` 和 `tools/po.sh check` 通過，851 條含表頭。gettext 仍提示範例郵件地址。
- `tools/ui.sh` 和 `tools/scan_gui.sh` 強制 GTK 使用測試 X 顯示器，避免沿用桌面的 Wayland。用假資料看過英、簡、繁畫面、裸庫與加密庫的私鑰提示、420×300 和 1.5 倍字體的管理視窗。核對 v4 RSA 輪替、v6 ML-KEM-1024+X448 新增、最後一把簽章子鑰撤銷的取消和確認，以及 v4 勾選匯出確認。長指紋可換行。
- 待驗收。系統拒絕 `tools/scan_gui.sh` 讀取測試程序的 `/proc/<pid>/mem`，需在具備權限的隔離環境重跑。LLVM 23 的 `tools/tidy.sh` 在既有程式和 wx 樣式旗標報錯，包含有號位元運算和未檢查的索引。改用 LLVM 19 複查 `keys.cpp`、`subkey_dialog.cpp`、`key_panel.cpp`、`key_words.cpp`，這四個檔案通過。完整零警告、遠端 CI、真機登入與 YubiKey、所有語言與縮放組合、操作中鎖庫及移除卷的 UI 驗收未完成。保留 v6 子私鑰匯出及手動指定便箋簽章子鑰為後續工作。

### 2026-12-28 — 重構調研

用戶選定方案 A。若個別功能需要方案 B，鎖定上游版本和源碼校驗值，以 Git patch 維護改動。補丁按 LGPL-2.0-or-later 開源，與對應的 sq 源碼一同發佈。詳見[後端決策](REFACTORING.md#後端決策)。

三組交叉審查，結論和驗收方案見 [REFACTORING.md](REFACTORING.md)。只改文檔。用假資料編譯運行現有 C++ 判斷，復現 `expired=true can_encrypt=true` 和 `post_quantum=true active_pq=false can_encrypt=true`。核對 sq 1.5.1、sqz 0.2.0、sequoia-openpgp 2.5.0 源碼包，三個 SHA-256 均匹配。

`tools/po.sh check` 通過，輸出 `777 sentences, languages: zh_CN zh_TW`（含表頭）。`src/key_dialogs.cpp:252` 的示例郵件地址有 gettext 警告。此輪完整構建、界面和補丁版 sq 互操作未驗證。建議先改裸庫和導入私鑰的提示，並把兩個假資料案例加入測試。

### 2026-12-27 — 空白的數字、英文下卡死、樹的拖動

用戶試用後報告。前兩個都在 Debian sid 容器加 sway 裏重現。

- **數字空白**：Twemoji Mozilla 裏 0–9、`#`、`*` 是空字形，只用來拼鍵帽 emoji。系統的 fontconfig 規則把「emoji」加到每段文字時，我們的規則就讓這個字體排第一，數字和口令的圓點都看不見。改法有兩層：規則放在系統規則之前，只看第一個字體名；`emoji_font.py` 從字體的字符表刪掉這 12 個字符，並檢查再沒有看不見的字符。代價：文字裏的鍵帽 emoji 沒有顏色，圖標不受影響。
- **英文下卡死**：圖標頁的商標說明按自己的寬度換行，換行又改變寬度，兩者互相觸發，停不下來。改成按頁面的寬度。
- **樹**：空白處也有右鍵菜單。拖到一行的中間是放進去，上下邊緣是排在前後（`Vault::place()`，不改格式）；Esc 取消。
- 按鈕「Add child」「Add node」都改成「Add…」。

證據：`build` 22/22，`build-asan` 21/21，改過的文件 clang-tidy rc 0，`po.sh check` 777 句。用一份把 emoji 加到每段文字的 fontconfig 規則，中英文的編輯窗口都顯示數字和圓點，CPU 不再跑滿。拖動：之前、裏面、空白處、窗口外、Esc 都按預期。AppImage（提交 9b853a3）構建兩次，逐字節相同，SHA-256 `506c3526764adcf97cd3575a8434a88128b62f3566ac47bf26495bcaf8fff1b9`，也通過以上操作。

### 2026-12-27 — Wayland 平鋪環境的崩潰和窗口尺寸

用戶在 Hyprland 上點 New 或全屏就崩潰，而且窗口要設成浮動才能操作。不是 glibc，也不是 wxWidgets。

- **崩潰**：新版 gdk-pixbuf（Arch、Debian sid）用 glycin 解碼圖標，glycin 在 `bwrap` 沙箱裏啟動解碼器。`bwrap` 要一個 netlink 套接字，被我們的 seccomp 拒絕；GTK 連「圖片缺失」圖標也讀不出，斷言失敗，進程中止。改法：`forbid_network()` 也禁止新建命名空間，回 `EPERM`，glycin 認得這個回答，就不經 `bwrap` 直接啟動解碼器。解碼器繼承同一個過濾器，仍然不能聯網。`tests/test_age.cpp` 檢查這個回答。
- **窗口尺寸**：最小寬度寫死 720，平鋪管理器不理會它，超出格子的部分被切掉，點不到。現在最小 420×300，樹和搜尋欄跟着變窄。
- 終端會出現一行 `Glycin running without sandbox`，是預期的。

證據：Debian sid 容器（glibc 2.44、GTK 3.24.52、gdk-pixbuf 2.44.8）加 sway 1.12。舊 AppImage 啟動即中止（rc 134）；新程序啟動、New、文件對話框、全屏、連續 40 次改尺寸、切換浮動都正常，縮放 1 和 1.5、半屏格子也正常。`build` 22/22，`build-asan` 21/21。AppImage（提交 158448f）在容器裏構建兩次，逐字節相同，SHA-256 `8ab7dd71f46b7d80bb8c5ae8d983e86ab39eb3a1ff1676e2095b63b79abd21d1`，在同一個環境裏也通過以上操作。Hyprland 本身需要顯卡，這裏沒有，未驗證；只用中間層模擬了它第一次就給出尺寸的行為。

### 2026-12-27 — 0.2.0-dev，M0 到 M7

分四輪做，每個子任務一個分支，合併前都讀過差異。最後一輪是審查。

審查發現並修好的問題，每個都先用測試或實驗證明，或者對照源碼確認：

- 崩潰轉儲可能把庫的內容交給 systemd-coredump 或 apport。
- 「另存為」可以蓋掉正在打開的庫。現在先寫到旁邊再替換，並拒絕打開中的庫。
- 磁盤寫滿時，已經完成的刪除被說成沒有保存；建庫失敗會留下半個文件。
- 經符號鏈接打開只讀庫時，看不到旁邊沒寫完的 `-wal`，會少顯示節點而不警告。
- 卷同時在加密和未加密的磁盤上時，被說成已加密。
- 簽名用的密鑰過期或撤銷時，便箋說「簽名符合內容」，其實 `sq` 沒有檢查內容。
- 別人把 Alice 的公鑰加成自己的子鑰，Alice 的簽名就會顯示成別人的名字。
- 庫在對話框開着時關閉（例如卷被卸載），程序會用到已釋放的內存。
- 快速按兩次刪除會問兩次，第二次可能刪掉上一層的節點和它下面的一切。
- 顯示過的私鑰，換到別的節點之後還留在內存裏。
- 恢復歷史版本、便箋的「重新開始」，會不問就丟掉輸入。

改過的測試期望，和原因：

- `test_vault`、`test_hostile`：由中文句子改成錯誤碼，因為 `vault.*` 不再寫句子。
- `test_vault` 的「寫到一半被殺」：等第一次寫入之後才計時，因為機器忙時子進程還沒建好庫。
- `test_pgp`：不再假設 Ed25519 私鑰一定是 32 字節。v4 格式會去掉開頭的零，約 256 把裏有一把較短。
- `test_keys`：續期前等到下一秒，因為同一秒的兩個自簽名，沒有程序能分出先後。

自己做的決定：

- 語言：庫裏記着的優先，其次是 `--lang` 或菜單，都沒有就用英文。從不看系統的語言。
- HOTP 取一個代碼只改計數器，不留歷史版本：密鑰沒有變，舊計數沒有用。
- 存進庫的圖標畫成 PNG，不加新的前綴，這樣舊版也看得到。
- 閒置鎖定不詢問，沒保存的文字會丟掉，解鎖頁會說明。留着它就等於把內容留在內存裏，自動保存則可能存進半個口令。
- 帶口令的 SSH 私鑰保持鎖定，每次簽名都要輸入口令。帶口令的 PGP 私鑰導入時解鎖。

已知的限制：

- 存 500 MB 進庫時窗口不能操作。
- 空的口令也顯示成一排圓點，看不出是空的。
- 窗口窄於約 500 時，工具欄裏的搜尋欄會不見。
- 便箋裏的文字加密過一次就算存過了，關閉庫時不再問。
- 用官方 `sqlite3` 導出時，少見的重名（同層兩個 `a`，加上名字剛好是 `a #<編號>` 的節點）會得到同一個路徑；含大量斜線的名字會太長。修正要改 `files` 視圖，屬於庫的格式，等用戶決定。
- GTK 自己的文字（文件對話框的一部分）跟系統的翻譯走。
- 節點的名稱、描述和搜尋的文字不由我們清零。
- 未驗證：GitHub 上的一切、第二台機器、輸入法、Tails、VeraCrypt、Windows、深色主題、讀屏軟件、OpenSSH 9.6 以外的版本、Linux 6.3 以前的內核。

證據（提交 518b4af；模糊測試是 931c0be，之後沒有改過庫的代碼）：

| 檢查 | 結果 |
|---|---|
| `meson test -C build`（mimalloc） | 22 通過，0 失敗 |
| `meson test -C build-hard`（hardened_malloc，931c0be） | 22 通過，0 失敗 |
| `meson test -C build-asan`（ASan+UBSan） | 21 通過，0 失敗（`alloc` 測試不在這個構建裏） |
| `tools/tidy.sh` 全部文件 | rc 0 |
| `tools/po.sh check` | 778 句，zh_CN 和 zh_TW 齊全 |
| `tools/scan_gui.sh` | rc 0；鎖上之後 16 種標記找到 0 種，每次約 8 頁內存讀不到 |
| `fuzz_vault` 連續 3601 秒 | 129,957 個文件，65,663 個能打開，沒有崩潰，rc 0 |
| `packaging/reproduce.sh` 兩次（不同目錄、主機名、時區、語言） | SHA-256 都是 `9a9750735ef99d39bf1c61ee9a7a8bf9d838d3d0712dcbe01c30b1a5c70f7665` |
| AppImage | 界面、演示庫、「關於」正常；`--network-test` 通過 |

下一步：推上 GitHub，跑 `ci.yml` 和 `reproduce.yml`。

### 2026-12-26 — 0.2.0-dev

- CMake 換成 Meson，C++20 換成 C++23（GCC 14）。`vault` 測試通過，普通構建和 ASan+UBSan 都是。
- 加了自帶字體、Twemoji 和 Lucide、hardened_malloc。AppImage 27 MB，glibc 2.38。
- 0.1.0 的 AppImage 裏，Noto Color Emoji 的許可證文件漏了正文。新版不再帶那個字體。0.1.0 不要再散發。
- 下一步：M0。
