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

- 里程碑：M0
- 下一步：M0 的第一項
- 版本：0.2.0-dev

已經有的：裸庫、樹（≤16 層）、圖標、描述、標籤、到期日、拖動、口令、備忘、附件、歷史；Meson + C++23；自帶字體；Twemoji / Lucide / 系統三種圖標；hardened_malloc；AppImage。

## 已經查明的事

這些實測或查證過（2026-12-26），不用重做。

| 事 | 結果 |
|---|---|
| 分配器 | 選 hardened_malloc 的 light 配置。釋放 800 塊帶標記的內存後，殘留標記：glibc 58 萬，mimalloc 安全模式 54 萬，hardened_malloc 0。2 萬節點時速度和 glibc 一樣，內存略少。`experiments/leftover_memory.cpp` 可重現 |
| 真實效果 | 顯示口令再關庫，掃描進程內存：0.1.0 剩 1 份，0.2.0-dev 剩 0 份 |
| C++ 版本 | 用 C++23。C++26 在 2026 年 3 月定稿，GCC 16 的支持仍標為實驗性；GCC 16 自己的默認是 C++20 |
| CJK 字體 | 用 `NotoSansCJK-VF.ttc`，壓縮後 18 MB，含繁簡日韓和全部字重。只留 TC+SC 是 16 MB，不值得裁 |
| Twemoji | `twitter/twemoji` 停在 14.0.3；用社區分支 `jdecked/twemoji` 17.0.3。圖標用 SVG，文字裏的 emoji 用 Mozilla 的字體（缺 34 個較新的） |
| 離線驗 cosign | 可行。cosign v3.1.7 的官方簽名，在切斷網絡的命名空間裏，用 cosign 和 `experiments/sigstore_verify.cpp` 都驗過；八種篡改或不匹配都判失敗，其中有刪掉 inclusion proof |
| 簽名包 | v0.3 格式自帶 inclusion proof；用舊 Rekor（v1）時還帶 SET。離線驗證必須要有這些，cosign 默認就會寫進去 |
| Aegis 圖標包 | `aegis-simple-icons` 是 CC0，源頭是 Simple Icons。`aegis-icons` 混有 GPL-3 來源和商標圖案，不能隨包發佈，只能讓用戶自己載入 |
| SVG 渲染 | wx 自帶的 nanosvg 畫 `aegis-icons` 858 個主圖標，855 個和 librsvg 幾乎相同；明顯不同的是 Dreamhost、Turso、eBay |
| 可復現 | 同一台機器、兩個不同目錄，AppImage 逐字節相同。換一台機器還沒試 |
| wxWidgets | 3.4.0 剛發佈，是新的穩定系列。目前用 3.2.12 |

**還沒驗證，需要用戶的設備**：在 Tails 上啓動；Tails 的 IBus 輸入中文；VeraCrypt 卷能不能被認出來；Wayland 上的拖放；CD-R。

---

## M0 倉庫和 CI

先做它，因為後面每一步都靠它把關。

- [ ] `git init`，首次提交。問用戶：倉庫地址、版權人寫誰（`LICENSE` 現在是「the notpwdmgr authors」）。
- [ ] 鎖住剩下的依賴。SQLite 和 zlib 現在用發行版的 `.a`，改成 Meson wrap（`meson wrap install sqlite3 zlib`），帶 `source_hash`。`appimagetool` 和 `runtime-x86_64` 的上游只有會變的 `continuous` 版本，把現在這兩個文件放到本倉庫的 release 裏，並改 `tools/build-deps.sh` 的地址。
- [ ] 構建容器：`packaging/Containerfile`，基於 Ubuntu 24.04，用摘要（`@sha256:`）固定，apt 指向 `snapshot.ubuntu.com` 的某一天。選 24.04 是因為 glibc 2.39 夠舊，GCC 14 也有。
- [ ] `ci.yml`：每次提交跑測試、sanitizer、clang-tidy。
- [ ] `reproduce.yml`：兩個獨立的 job，在不同的 runner 鏡像上、用同一個容器、在不同的目錄裏構建，比較 SHA-256，不同就失敗，並用 diffoscope 輸出差異。
- [ ] 所有 action 用完整的提交 SHA 固定；`permissions` 默認是空的。

驗收：兩個 job 的 SHA-256 相同，並且等於用戶在自己電腦上用同一個容器構建的結果。

## M1 整理代碼

- [ ] 清掉 `.clang-tidy` 報的約 54 條（含頭文件重複計數），再逐條打開關掉的檢查。確實不適用的，在 `.clang-tidy` 裏寫原因。
- [ ] C 句柄都包起來：`sqlite3*`、文件描述符。`Vault` 的析構函數不再手動關閉。
- [ ] `vault.cpp` 拋出錯誤代碼，不拋中文句子。句子由界面決定，這是 M2 的前提。
- [ ] `main_frame.cpp` 有七百多行，把頁面和樹分成兩個 class。
- [ ] 給庫文件加模糊測試：損壞或惡意的 `.npw` 不能讓程序崩潰。
- [ ] 試 wxWidgets 3.4：界面逐頁截圖比對，拖放和輸入法正常就升級。它剛發佈，有問題就等 3.4.1。
- [ ] deb 和 rpm：Meson 沒有 CPack。用 `meson dist` 加各自的打包文件，或者先不做。它們是次要的。

驗收：clang-tidy 零警告；測試和 sanitizer 通過；界面行為不變；模糊測試連續跑一小時沒有崩潰。

## M2 多語言

在寫 Notepad 之前做。現在約有 240 行帶中文的字符串，做完 Notepad 會翻倍。

- [ ] 用 gettext 和 `wxTranslations`。源碼裏的句子改成英文，`po/zh_TW.po` 和 `po/zh_CN.po` 是翻譯。Meson 的 `i18n` 模塊負責編譯，`.mo` 放進 `share/notpwdmgr/locale`。
- [ ] 默認英文，不跟隨系統。「檢視 → 語言」可選 English、繁體中文、简体中文，寫進庫的 `setting` 表，因為 Tails 重啓後什麼都不留。沒有打開庫時用英文，也可以用 `--lang zh_TW` 指定。
- [ ] 加一種語言只需要一個 `.po` 文件，不改代碼。菜單的列表從現有的 `.mo` 得出。
- [ ] 字體跟語言走：繁中 `Noto Sans CJK TC` 在前，簡中 `SC` 在前。現在寫死是 TC，見 `src/gtk.cpp`。
- [ ] 簡體不能只做字形轉換，用詞也要對：文件夾、口令、備注、導出。
- [ ] 演示庫也按語言出三份。

驗收：三種語言各截一套圖，沒有截斷，沒有漏翻；`grep` 不到源碼裏有中文句子；切換語言不用重開程序。

## M3 Notepad 和 age

用戶說過這是最重要的。先冷環境，先 age。

- [ ] 隨包帶官方的 `age` 1.3 以上（BSD-3，獨立程序），版本和雜湊寫進鎖文件。先確認它在 seccomp 限制下能運行。
- [ ] 內容類型 `age`：私鑰和公鑰在同一個節點裏。能在程序裏新建，包括抗量子的混合類型。
- [ ] 收件人：一個節點存一個公鑰，名稱、圖標、描述照舊。Notepad 選人時按圖標和名稱找，也能選標籤代表一組人。
- [ ] Notepad 頁：貼上文字或拖入文件；選收件人就加密；貼上密文就自動找能解的私鑰。結果不自動入樹，用戶確認才存。
- [ ] 密鑰總覽頁：一眼看到所有密鑰，包括類型、到期日、在樹裏的位置。
- [ ] 私鑰和明文只走管道，不進參數、環境變量和臨時文件。
- [ ] 不支持 ed25519-sk：硬件私鑰沒法解密，界面要說明原因。

驗收：和命令行 `age` 互相加解密；strace 裏看不到明文落盤或出現在參數裏；多個收件人、錯誤私鑰、損壞密文、500 MB 文件都有明確結果。

## M4 一次性密碼和品牌圖標

- [ ] 內容類型 `otp`，存 `otpauth://` 網址。支持 TOTP 和 HOTP，SHA-1/256/512，6 到 8 位，任意週期。
- [ ] Steam：同樣的 HMAC-SHA1 和 30 秒，但輸出 5 個字符，字母表 `23456789BCDFGHJKMNPQRTVWXY`，從低位開始取。接受 `otpauth://…encoder=steam`、`steam://密鑰`，以及 Base32 和 Base64 的密鑰。
- [ ] 顯示代碼、倒計時和**這台機器的時間**。斷網的 Tails 只有主板時鐘，差了半分鐘代碼就不對；允許臨時設一個偏移，並說明原因。
- [ ] 內嵌 Simple Icons（CC0，約 3,500 個，壓縮後 1.9 MB 以下），鎖版本。它沒有 Microsoft 和 Amazon。
- [ ] 載入 Aegis 圖標包：讀用戶給的 zip（`pack.json` 加 SVG），兩個項目的包都是這個格式。只把用到的圖標轉成 PNG 存進庫，不存整包。zip 和 SVG 是外來數據：限制大小和數量，拒絕帶 `..` 的路徑。
- [ ] 新建節點時按名稱或 `issuer` 自動建議圖標，用戶可以不要。
- [ ] 圖標頁加搜尋，能選全部 Lucide、Twemoji 和 Simple Icons。

測試值（密鑰是 ASCII 的 `12345678901234567890`）：RFC 6238 在 t=59、8 位時是 `94287082`；Steam 在 t=59、1111111109、1234567890 時是 `PV9M4`、`PY4YB`、`VHHQY`。Steam 這三個是用獨立的 Python 腳本算的，沒有和真的 Steam 比對過。

驗收：RFC 4226 和 6238 的全部向量；上面的 Steam 向量；用戶用一個真的 Steam 帳號核對一次。

## M5 PGP

- [ ] 隨包帶 `sq`（LGPL，獨立程序，不用它的 C 接口）。密碼後端必須是 OpenSSL 4。RustCrypto 後端不是常數時間的，不要用。
- [ ] 內容類型 `pgp`：一個身份的全部私鑰在一個節點裏，附上吊銷證書。
- [ ] 新建、續期、寫回。支持兩把並行的主鑰：v4 給 YubiKey 和 GnuPG，v6 抗量子的留在冷庫。
- [ ] 導出「熱包」：只含子鑰，不含主鑰。這一步和 v4 建鑰可以調用系統的 `gpg`。
- [ ] Notepad 和密鑰總覽接上 PGP：加密、解密、簽名、驗證。
- [ ] SSH：主要存公鑰；驗證和生成 `ssh-keygen -Y` 簽名。

驗收：和 GnuPG、`sq` 互相操作；熱包裏查不到主鑰；到期日和樹裏顯示的一致。

## M6 簽名發佈

只用 cosign keyless。不做 minisign、PGP 或 SSH 簽名。

**先分清兩件事。** 真正的驗證由用戶做：在熱機上對下載的文件跑 `cosign verify-blob`，通過了才燒進光盤。程序啓動時的自檢只能發現文件損壞、燒錄出錯或拿錯版本；能替換程序的人，也能刪掉自檢。文檔和界面都不能把後者說成前者。

- [ ] Meson 選項 `signing_identity` 和 `signing_issuer`，默認都是空的。只填一個就報錯。這兩個值是公開的，填同樣的值就得到同樣的字節，所以簽名發佈照樣可以復現。
- [ ] 簽名放在旁邊的 `<文件名>.AppImage.sigstore.json`，不嵌進去，因為嵌進去會改變被簽名的字節。文件路徑取自環境變量 `APPIMAGE`。
- [ ] 沒有設定（自己構建的）：「關於」寫「這個構建沒有設定簽名驗證」，不警告。
- [ ] 有設定：在後台線程驗證。通過就在「關於」寫明身份；**找不到簽名或驗證失敗**才彈窗，說明程序可能已損壞或不是正式發佈，讓用戶選退出或繼續。
- [ ] 把 `trusted_root.json` 內嵌進去，來源和雜湊寫進鎖文件。
- [ ] 把 `experiments/sigstore_verify.cpp` 改成正式代碼，補上它沒查的：證書裏的 SCT、RFC 3161 時間戳、Rekor v2（Ed25519 檢查點，沒有 `integratedTime`）。靜態鏈接 libcrypto 會多約 5 MB。這裏解析 X.509 只是為了驗簽，不是 X.509 功能。
- [ ] `release.yml`：由標籤觸發，先等 `reproduce.yml` 的兩份結果相同，再用 `id-token: write` 簽名。身份是 `https://github.com/<帳號>/<倉庫>/.github/workflows/release.yml@refs/tags/v<版本>`。先建草稿、傳完文件再發佈，並打開不可變 release。
- [ ] `DEVELOPMENT_SIGNING.md`：分叉的人怎麼用自己的身份簽名；怎麼在熱機上驗證；怎麼在斷網的機器上驗證（帶上 `trusted_root.json`）；自己構建時什麼都不用配。
- [ ] 「關於」列出所有組件的版本和許可證。

驗收：正式包啓動時不警告；改一個字節、刪掉簽名、換成別人的簽名，三種都警告；沒設定的構建從不警告；在斷網的機器上結果相同；別人用同樣的參數能構建出相同的字節。

## M7 加密庫（溫環境）

- [ ] SQLCipher 4 的庫，標準格式，沒有自定義的頭尾，官方 `sqlcipher` 命令能打開。
- [ ] 5 分鐘不用就鎖上，剪貼板 30 秒後清除。只對加密庫生效，裸庫不變。
- [ ] 裸庫和加密庫可以互相轉換，轉成裸庫前要警告。

驗收：官方 `sqlcipher` 能打開；錯誤口令有明確提示；鎖上之後在進程內存裏搜不到口令。

## 小事

不屬於任何里程碑，順手做。

- [ ] 口令和恢復密鑰用 Noto Sans Mono 顯示，分清 `0/O`、`1/l/I`。字體已經在包裏。
- [ ] 系統裝了 Noto Color Emoji 時，文字裏的 emoji（例如 ⏰）仍用系統的，沒用自帶的 Twemoji。給本進程單獨一份 fontconfig 設定。
- [ ] 文字裏的 Twemoji 字體缺 34 個新 emoji，用 17.0.3 的 SVG 自己生成一份。
- [ ] GTK 的「Negative content width」警告，來源是工具欄。
- [ ] 完整許可證清單可以在「關於」裏直接看。

## 記錄

新的寫在最上面：日期、做了什麼、證據、下一步。

### 2026-12-26 — 0.2.0-dev

- CMake 換成 Meson，C++20 換成 C++23（GCC 14）。`vault` 測試通過，普通構建和 ASan+UBSan 都是。
- 加了自帶字體、Twemoji 和 Lucide、hardened_malloc。AppImage 27 MB，glibc 2.38。
- 0.1.0 的 AppImage 裏，Noto Color Emoji 的許可證文件漏了正文。新版不再帶那個字體。0.1.0 不要再散發。
- 下一步：M0。
