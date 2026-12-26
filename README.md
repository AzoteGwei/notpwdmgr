# notpwdmgr

一個從不聯網的「密碼」管理器：把私鑰、口令、恢復密鑰和附件放進一棵樹，存成一個文件。

庫本身**不加密**。它應該放在 VeraCrypt 之類的加密卷裏，在斷網的機器上打開。

## 使用

```
chmod +x notpwdmgr-*-x86_64.AppImage
./notpwdmgr-*-x86_64.AppImage [庫.npw]
```

- 需要 glibc 2.38 以上和 GTK 3。按版本號推算，Debian 13（Tails 7 的底）、Ubuntu 24.04 和之後的版本都夠。
- 沒有 FUSE 時加參數 `--appimage-extract-and-run`，它會先解壓到 `/tmp`。
- `--network-test` 檢查斷網限制在這台機器上是否生效。
- 卸載加密卷之前先關閉庫（Ctrl+W），否則卷會顯示正在使用。

每個節點有名稱、圖標、描述、標籤、到期日，和最多一份內容（口令、備忘或附件）。最多嵌套 16 層。內容改動後，舊的一份留在「歷史」裏，直到你徹底清除它。

字體和圖標都是自帶的。「檢視 → 圖標樣式」可以換成 Twemoji、Lucide 或系統的 emoji，選擇跟着庫走。

## 沒有 notpwdmgr 也能取出一切

庫是普通的 SQLite 文件。用官方的 `sqlite3` 命令，在一個空文件夾裏運行（這會寫出明文）：

```
mkdir out && cd out
sqlite3 ../庫.npw "SELECT writefile(path, sqlar_uncompress(content, sz)) FROM files"
```

## 它保證什麼，不保證什麼

- 程序啓動時先用 seccomp 禁止一切網絡套接字，只留本機的 Unix 套接字（顯示和輸入法要用）。這限制的是本程序和它的子進程，不是整台機器。
- 庫是明文。拿到庫文件的人，或者同一用戶下的其他程序，都讀得到。
- 刪除和「徹底清除」會覆寫並重建庫文件。閃存自己留下的舊塊，它管不到；那要靠加密卷。
- 內存釋放時清零（hardened_malloc）。正在顯示的內容，和已經交給剪貼板、桌面的內容，不在此列。
- 複製到剪貼板的內容不會自動清除。

## 編譯

需要 Meson 1.3 以上、GCC 14、wxWidgets 3.2（GTK 3）、SQLite、zlib。

```
python3 tools/fetch_assets.py
CC=gcc-14 CXX=g++-14 meson setup build
meson compile -C build && meson test -C build
```

做 AppImage：

```
DEPS=~/npw-deps tools/build-deps.sh
DEPS=~/npw-deps packaging/build-appimage.sh
```

下載的東西都對照寫死的 SHA-256。同一台機器、同一份 `DEPS`，在不同目錄裏構建，得到的 AppImage 逐字節相同。

## 許可證

BSD-3-Clause，見 `LICENSE`。AppImage 裏的其他部分見 `licenses/`。圖標和 emoji 來自 [Twemoji](https://github.com/jdecked/twemoji)（CC-BY 4.0）和 [Lucide](https://lucide.dev)（ISC），字體是 [Noto](https://notofonts.github.io)（OFL 1.1）。
