# notpwdmgr

離線管理密碼、金鑰和檔案。每個保險庫儲存為一個 `.npw` 檔案，預設使用 SQLCipher 4 加密。未加密的保險庫使用 SQLite，應放在加密磁碟區中，僅在離線電腦上開啟。介面和使用說明稱樹中的資料為「項目」，程式碼和資料庫沿用 `Node` 和 `node`。C++23、wxWidgets（GTK 3）、Meson，發佈成 AppImage。

進度和發佈清單看 [GOALS.md](GOALS.md)。重構、三語文案和 OpenPGP 子密鑰管理的提案與驗收方法看 [REFACTORING.md](REFACTORING.md)。面向用戶的說明在 `README.md`。

## 命令

```sh
python3 tools/fetch_assets.py                 # 字體和圖標，只需一次
python3 tools/fetch_programs.py               # age，只需一次
export DEPS=~/npw-sq; tools/build-sq.sh fetch && tools/build-sq.sh      # sq，只需一次，要一二十分鐘；沒有它就跳過 PGP 的測試
CC=gcc-14 CXX=g++-14 meson setup build
meson compile -C build && meson test -C build

# 改了 vault.cpp 之後必跑（sanitizer 只能配 allocator=system；另有 mimalloc（默認）和 hardened_malloc）
CC=gcc-14 CXX=g++-14 meson setup build-asan -Dallocator=system -Db_sanitize=address,undefined -Db_lundef=false
meson test -C build-asan

tools/tidy.sh [詞…]                           # clang-tidy，必須零警告；CI 也跑它
tools/po.sh merge && tools/po.sh check        # 改了界面的句子之後：合併，補翻譯，再檢查
tools/scan_gui.sh                             # 改了界面裏的祕密或鎖定之後：掃描真實程序的內存（要 root）
meson test -C build --benchmark               # age、sq 和便箋處理 500 MB

tools/ui.sh start && tools/ui.sh shot /tmp/a.png && tools/ui.sh stop      # 看真實界面
packaging/reproduce.sh                        # 發佈用的 AppImage，在容器裏構建，輸出到 dist/
```

改了 `vault.cpp` 的讀寫，按 `tests/fuzz/fuzz_vault.cpp` 開頭的命令跑幾分鐘模糊測試（需要 clang 和 libclang-rt）。改了 Sigstore 的檢查，跑 `tools/sigstore_conformance.py`。

升級外部的東西：

- age：照 `tools/programs.lock` 開頭的步驟做。錯誤分類靠它的英文訊息。
- sq：跑 `tools/build-sq.sh`、`tools/sq_licenses.py` 和 `test_pgp`。它沒有 JSON 輸出，我們解析的是文字。
- 任何組件：同時改 `src/components.hpp.in`，「關於」和測試都用它。

## 不能破壞的

每條都有原因。要改它，先問用戶。

1. **程序不聯網。** `main()` 先裝 seccomp，再做別的；子進程會繼承。不加任何需要套接字的功能，更新檢查也不加。驗證：`build/notpwdmgr --network-test`。新命名空間也必須禁止，並且回 `EPERM`：否則新版 gdk-pixbuf 的 `bwrap` 會失敗，GTK 隨即中止。
2. **不往庫以外的地方寫用戶的內容。** 包括設置文件、日誌、臨時文件、命令行參數和環境變量。交給子進程的祕密走管道。唯一的例外（用戶 2026-12-26 同意）：用 SSH 私鑰簽名時，私鑰以內存文件（memfd，權限 0600、已封印、子進程結束後立即覆寫）交給 `ssh-keygen`，因為它要把私鑰打開三次，而管道只能讀一次。只能經 `run_with_ssh_key()`，不得用於別的程序或別的祕密。文件對話框一律用 `FileDialog`，因為 GTK 自己的會把文件名記進主目錄。
3. **一個節點最多一份內容。** 沒有自定義欄位和附加屬性；要更多東西就加子節點。最多 16 層。
4. **庫要能用官方 `sqlite3` 解開。** `files` 視圖的輸出必須和存進去的逐字節相同，測試會查。加密庫對應的是官方 `sqlcipher`。
5. **庫的格式只往前加。** 0.1.0 的庫必須能打開。改表結構要升 `user_version`，並附上舊庫的測試文件。打開庫時會核對表結構：觸發器和視圖不生效；虛擬表、生成列、表達式索引會被拒絕。加列時要同時改 `kSchema`，並讓 `check_schema` 也接受舊的列。
6. **本倉庫的代碼是 BSD-3-Clause。** GPL/LGPL 的東西只能當獨立程序調用，不能鏈接（wxWidgets 有例外條款，可以靜態鏈接）。新增依賴要把許可證全文放進 `licenses/`。
7. **不做**：導入別的密碼管理器、瀏覽器擴展、自動填充、同步、服務器、X.509 管理。

## 代碼約定

- 遵守 [C++ Core Guidelines](https://isocpp.github.io/CppCoreGuidelines/CppCoreGuidelines)，由 `.clang-tidy` 檢查；關掉的檢查和理由寫在那個文件裏。接受一條警告，要在那一行寫 `NOLINT(檢查名)` 和理由。
- 不手動釋放內存。wxWidgets 的窗口用 `new` 建立、由父窗口刪除，這是唯一例外；C 庫的句柄包進 class 或 `unique_ptr`。
- `vault.*`、`guard.*`、`assets.*`、`icon_pack.*`、`icon_name.*`、`svg_check.*`，以及密鑰、一次性密碼和 `notepad_work.*` 這些模塊不能 include wx。界面不寫 SQL。
- 這些模塊只給錯誤碼，不寫句子。句子在界面和 `src/messages.cpp` 裏，用英文寫成整句的字面量，包在 `tr()` 或 `trn()` 裏，不拼接半句。翻譯只在 `po/`。源碼裏屬於數據的中文，那一行加 `/*data*/`。
- 內容、口令、私鑰和管道緩衝一律放 `npw::Secret`，不進 `std::string` 或 `wxString`；C 接口的緩衝用 `secure_zero`，不用 `memset`。經過 SQLite、zlib 或別的共享庫處理內容的函數，第一行聲明 `TraceWipe`。分配器的清零只是第二層，不能依賴它。
- 界面用 `set_secret`／`get_secret`／`clear_secret` 讀寫祕密，用 `use_mono()` 顯示。多行輸入框凍結時不能做這三件事，因為 wxGTK 會換掉緩衝。
- PGP 私鑰後方可附上整把金鑰的撤銷憑證，用 `split_pgp()` 讀。密鑰的內容只經 `Keys` 和 `set_content(..., expires)` 修改，否則樹裏的到期日會不對。
- 外來的 SVG 先過 `check_svg()` 才能交給 wx。
- 事件處理函數裏的錯誤用 `attempt()` 接住；拋出的異常不能穿過 wx 的事件循環。
- 打開窗口之前先離開當前的拖放或樹事件，用 `CallAfter`。
- 模態對話框開着時庫不會關閉，規則寫在 `main_frame.hpp` 裏 `vault_` 的註釋。非模態窗口不能引用庫。對話框的父窗口用主窗口，不用頁面，因為頁面隨時會清空重建。
- 頁面離開時（`Page::leave()`）丟掉內容。有輸入框的頁面要重寫 `language_changed()`，只換文字，不重建。
- 註釋和標識符用英文，註釋寫原因，不寫代碼在做什麼。
- 提示要說清楚發生了什麼、接下來怎麼辦。危險操作的默認按鈕是「取消」。

## 測試時容易踩的

- 只用假數據。`build/make_demo` 會寫一個演示庫。
- `meson test` 需要 `sqlite3` 命令；有 `sqlcipher`、`gpg`、`ssh-keygen` 和 `strace` 時測得更多，沒有會跳過。
- 掃描內存的測試要設 `MALLOC_PERTURB_=0`，否則 Meson 會讓 glibc 覆蓋釋放的內存，漏擦也測不出來。
- 幾個界面測試同時跑時，各用自己的 `NPW_DISPLAY`。
- 在 AppImage 裏進程名是 `AppRun`，不是 `notpwdmgr`。
- 在聯網的機器上打開庫一定會彈警告，`tools/ui.sh start` 會替你點過去。

## 提交（Google Small CL）

- 一次提交只做一件能獨立審查和驗證的事。修復和相應的回歸測試一起提交。能單獨做的重構、格式整理另交。
- 先看 `git log -10`。標題用英文祈使句，一行說清改了什麼，不加類型前綴，句末不加句號。
- 標題已說清的就不用正文。需要交代原因時，空一行再寫原來有什麼問題、為什麼這樣改。

## 什麼算完成

測試通過；改了界面就看過截圖；能說出證據（命令和它的輸出）。測試失敗時改實現，不改測試的期望值；確實是期望錯了，在 `GOALS.md` 的記錄裏寫明原因。沒驗證的就寫「未驗證」。
