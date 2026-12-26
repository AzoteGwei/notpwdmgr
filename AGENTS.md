# notpwdmgr

離線的「密碼」管理器：一棵樹、一個 SQLite 文件，放在加密卷裏，在斷網的機器上打開。C++23、wxWidgets（GTK 3）、Meson，發佈成 AppImage。

要做什麼、做到哪裏，看 `GOALS.md`。面向用戶的說明在 `README.md`。

## 命令

```sh
python3 tools/fetch_assets.py                 # 字體和圖標，只需一次
CC=gcc-14 CXX=g++-14 meson setup build
meson compile -C build && meson test -C build

# 改了 vault.cpp 之後必跑（sanitizer 不能和 hardened_malloc 一起用）
CC=gcc-14 CXX=g++-14 meson setup build-asan -Dallocator=system -Db_sanitize=address,undefined -Db_lundef=false
meson test -C build-asan

tools/ui.sh start && tools/ui.sh shot /tmp/a.png && tools/ui.sh stop      # 看真實界面
DEPS=~/npw-deps tools/build-deps.sh           # 靜態 wxWidgets 等，只需一次，要十幾分鐘
DEPS=~/npw-deps packaging/build-appimage.sh   # 輸出到 dist/
```

## 不能破壞的

每條都有原因。要改它，先問用戶。

1. **程序不聯網。** `main()` 先裝 seccomp，再做別的；子進程會繼承。不加任何需要套接字的功能，更新檢查也不加。驗證：`build/notpwdmgr --network-test`。
2. **不往庫以外的地方寫用戶的內容。** 包括設置文件、日誌、臨時文件、命令行參數和環境變量。交給子進程的祕密走管道。唯一的例外（用戶 2026-12-26 同意）：用 SSH 私鑰簽名時，私鑰以內存文件（memfd，權限 0600、已封印、子進程結束後立即覆寫）交給 `ssh-keygen`，因為它要把私鑰打開三次，而管道只能讀一次。只能經 `run_with_ssh_key()`，不得用於別的程序或別的祕密。文件對話框一律用 `FileDialog`，因為 GTK 自己的會把文件名記進主目錄。
3. **一個節點最多一份內容。** 沒有自定義欄位和附加屬性；要更多東西就加子節點。最多 16 層。
4. **庫要能用官方 `sqlite3` 解開。** `files` 視圖的輸出必須和存進去的逐字節相同，測試會查。
5. **庫的格式只往前加。** 0.1.0 的庫必須能打開。改表結構要升 `user_version`，並附上舊庫的測試文件。
6. **本倉庫的代碼是 BSD-3-Clause。** GPL/LGPL 的東西只能當獨立程序調用，不能鏈接（wxWidgets 有例外條款，可以靜態鏈接）。新增依賴要把許可證全文放進 `licenses/`。
7. **不做**：導入別的密碼管理器、瀏覽器擴展、自動填充、同步、服務器、X.509 管理。

## 代碼約定

- 遵守 [C++ Core Guidelines](https://isocpp.github.io/CppCoreGuidelines/CppCoreGuidelines)，由 `.clang-tidy` 檢查；關掉的檢查和理由寫在那個文件裏。
- 不手動釋放內存。wxWidgets 的窗口用 `new` 建立、由父窗口刪除，這是唯一例外；C 庫的句柄包進 class 或 `unique_ptr`。
- `vault.*` 和 `guard.*` 不能 include wx。界面不寫 SQL。
- 事件處理函數裏的錯誤用 `attempt()` 接住；拋出的異常不能穿過 wx 的事件循環。
- 打開窗口之前先離開當前的拖放或樹事件，用 `CallAfter`。
- 註釋和標識符用英文，註釋寫原因，不寫代碼在做什麼。
- 提示要說清楚發生了什麼、接下來怎麼辦。危險操作的默認按鈕是「取消」。

## 測試時容易踩的

- 只用假數據。`build/make_demo` 會寫一個演示庫。
- `meson test` 需要 `sqlite3` 命令。
- 在 AppImage 裏進程名是 `AppRun`，不是 `notpwdmgr`。
- 在聯網的機器上打開庫一定會彈警告，`tools/ui.sh start` 會替你點過去。

## 什麼算完成

測試通過；改了界面就看過截圖；能說出證據（命令和它的輸出）。測試失敗時改實現，不改測試的期望值；確實是期望錯了，在 `GOALS.md` 的記錄裏寫明原因。沒驗證的就寫「未驗證」。
