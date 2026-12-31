# notpwdmgr

notpwdmgr 是 Linux 上的離線密碼管理器。你可以把同一個帳號的密碼、一次性密碼、復原碼和附件放在一起，分別查看和更新。每個保險庫都存成一個 `.npw` 檔案。

<a name="使用"></a>

## 第一次使用

Linux 版 AppImage 適用於 x86-64 電腦，需要 glibc 2.38 以上和 GTK 3。按套件版本推算，Debian 13（Tails 7 的基礎）、Ubuntu 24.04 和更新版本都符合需求。

### 下載之後先驗證

下載 AppImage 和同名的 `.AppImage.sigstore.json` 簽章檔，放在同一個資料夾。**執行前**，請先在能連網的電腦上依照[下載驗證步驟](DEVELOPMENT_SIGNING.md#下載之後怎麼驗證)使用 `cosign verify-blob` 核對檔案來源和版本。驗證失敗就先別執行。要移到離線電腦時，請一起複製這兩個檔案。

程式啟動時也會檢查檔案是否損毀。這項自我檢查無法證明檔案來源，因為能替換程式的人也能移除檢查。

### 啟動程式

在只放這一版 AppImage 的資料夾開啟終端機，執行下列指令啟動繁體中文版。

```sh
chmod +x notpwdmgr-*-x86_64.AppImage
./notpwdmgr-*-x86_64.AppImage --lang zh_TW
```

- 若系統沒有 FUSE，在 `--lang` 前加上 `--appimage-extract-and-run`。AppImage 會先解壓縮到 `/tmp`。
- 不指定語言時，程式以英文啟動。可從 **View → Language** 切換語言，或用 `--lang zh_CN` 啟動簡體中文版。開啟保險庫後，會優先使用其中儲存的語言設定。部分檔案對話框使用 GTK 的系統翻譯，缺少翻譯時會顯示英文。

### 建立或開啟保險庫

已有保險庫時，按「開啟保險庫…」（Ctrl+O），或把一個 `.npw` 檔案拖到首頁。也可以在啟動指令末尾加上現有保險庫的路徑，例如 `./vault.npw`。

第一次建立保險庫時，請按下列步驟操作。

1. 按「新增保險庫…」（Ctrl+N）。日常使用建議保留預設的「已加密的保險庫」，按「繼續」。
2. 選擇儲存位置和檔名。程式會自動補上 `.npw` 副檔名。
3. 輸入並確認保險庫密碼，按「建立保險庫」。**忘記密碼就無法重新開啟保險庫。**

已加密的保險庫閒置 5 分鐘後會自動鎖定，未儲存的輸入會遺失。也可以按 Ctrl+L 立即鎖定。複製資料 30 秒後，程式會清除仍由它管理的剪貼簿內容。

### 什麼時候才選「未加密的保險庫」？

只有在離線電腦上，且檔案存放於 VeraCrypt 或 LUKS 等加密磁碟區時，才考慮這個選項。任何取得檔案的人都能讀取其中的資料。從加密磁碟區複製出去的檔案仍未加密。這類保險庫不會自動鎖定或清除剪貼簿。

卸載磁碟區前，先按 Ctrl+W 關閉保險庫，否則系統可能顯示磁碟區仍在使用中。

## 整理資料

每個節點有名稱、圖標、描述、標籤、到期日，和最多一份內容。最多嵌套 16 層。內容改動後，舊的一份留在「歷史」裏，直到你徹底清除它。

- **圖標**：可以搜尋 Twemoji、Lucide 和 Simple Icons，或者載入自己的 PNG 和 Aegis 圖標包。「檢視 → 圖標樣式」換的是整個程序的樣式。
- **一次性密碼**：TOTP、HOTP 和 Steam。代碼由這台機器的時鐘算出，斷網的機器時鐘可能不準：和手機對照，差了就按「校正…」。校正只在內存裏，關掉程序就失效。
- **密鑰**：新建、導入、續期和替換 age、OpenPGP 和 SSH 密鑰。Ctrl+K 列出所有密鑰和收件人，以及它們的到期日。
- **便箋**（Ctrl+E）：用庫裏的密鑰加密、解密、簽名和驗證文字或文件。結果只在你按下複製、保存或存進庫之後才會留下。SSH 的部分要用系統的 `ssh-keygen`。

新版寫進去的密鑰、收件人和一次性密碼，0.1.0 不認識，會打不開它們所在的那一層。

### 管理 OpenPGP 子金鑰

在 Ctrl+K 雙擊一把 OpenPGP 金鑰，在卡片上按「管理子金鑰…」。可以核對完整指紋、用途和有效期。要新增、輪替或撤銷，需要可寫的保險庫和有效、可簽發憑證的主私鑰。

新增時先選用途，再選演算法。輪替時沿用舊子金鑰的用途，演算法仍可選。括號內是交給隨包 sq 的套件名稱。

| 主金鑰版本 | 套件 | 簽章或身分驗證 | 加密 |
|---|---|---|---|
| v4 | cv25519 | EdDSA Ed25519 | ECDH Curve25519 |
| v6 | mldsa65-ed25519 | ML-DSA-65+Ed25519 | ML-KEM-768+X25519 |
| v6 | mldsa87-ed448 | ML-DSA-87+Ed448 | ML-KEM-1024+X448 |
| v6 | cv25519 | Ed25519 | X25519 |
| v6 | cv448 | Ed448 | X448 |
| v4、v6 | rsa2k、rsa3k、rsa4k | RSA 2048、3072、4096 位元 | RSA 2048、3072、4096 位元 |

輪替會保留舊子金鑰，方便解開舊訊息。另行決定何時讓舊子金鑰到期或撤銷。儲存後請在卡片複製或儲存更新的公鑰，交給持有舊副本的人。程式不會自動分發，對方也可能繼續選用舊子金鑰。已公開的撤銷無法用歷史版本收回。

v4 可用熱包匯出全部子私鑰。當主鑰和所有子鑰都使用 cv25519 且私鑰齊全、已解鎖時，還可逐把勾選匯出。兩種匯出都會留下主私鑰和整把金鑰的撤銷憑證。v6 暫不提供子私鑰匯出。

## 沒有 notpwdmgr 也能取出一切

裸庫是普通的 SQLite 文件。用官方的 `sqlite3` 命令，在一個空文件夾裏運行（這會寫出明文）：

```
mkdir out && cd out
sqlite3 ../庫.npw "SELECT writefile(path, sqlar_uncompress(content, sz)) FROM files"
```

加密庫用官方的 `sqlcipher` 命令打開。先輸入 `PRAGMA key='口令';`，之後和裸庫一樣，是同一個 `files` 視圖。

## 它保證什麼，不保證什麼

執行 `./notpwdmgr-*-x86_64.AppImage --network-test` 可檢查網路限制是否生效。

- 程序啓動時先用 seccomp 禁止一切網絡套接字，只留本機的 Unix 套接字（顯示和輸入法要用）。這限制的是本程序和它的子進程，不是整台機器。新命名空間也一併禁止，所以在新的發行版上，終端可能出現一行 `Glycin running without sandbox`：系統的圖標解碼器不再套自己的沙箱，但仍受本程序的限制。
- 裸庫是明文。拿到庫文件的人，或者同一用戶下的其他程序，都讀得到。加密庫打開之後，同一用戶下的惡意程序也可能讀到它。
- 刪除和「徹底清除」會覆寫並重建庫文件。閃存自己留下的舊塊，它管不到；那要靠加密卷。
- 口令、備忘、私鑰和附件用完就由程序自己清零（`explicit_bzero`），不依賴內存分配器。GTK 等庫釋放的副本，由墊在 mimalloc 上的一層清零；用 `-Dallocator=system` 編譯就沒有這一層。庫打開時的緩存、正在顯示的內容，和已經交給剪貼板、桌面的內容，不在此列。
- 從裸庫複製到剪貼板的內容不會自動清除。
- 私鑰和明文經管道交給 `age` 和 `sq`。用 SSH 私鑰簽名時，私鑰以內存文件交給 `ssh-keygen`，不會寫到磁盤（要 Linux 5.1 以上）；簽名的用途會出現在它的命令行裏，同一台機器上的其他用戶看得到。

## 編譯

需要 Meson 1.3 以上、GCC 14、gettext、wxWidgets 3.2（GTK 3）和 OpenSSL。SQLCipher、zlib 和 mimalloc 由 Meson 下載。

```
python3 tools/fetch_assets.py
python3 tools/fetch_programs.py
CC=gcc-14 CXX=g++-14 meson setup build
meson compile -C build && meson test -C build
```

想用 hardened_malloc 就加 `-Dallocator=hardened_malloc`。PGP 需要 `sq`，用 `tools/build-sq.sh` 構建；沒有它，其他部分照常。

做 AppImage（需要 docker 或 podman）：

```
packaging/reproduce.sh
```

它在固定的容器裏構建最後一次提交，輸出到 `dist/` 並印出 SHA-256。同一個提交，結果應該和發佈的逐字節相同。下載的東西都對照寫死的 SHA-256。

### 可重現構建與 Ubuntu 快照

GitHub Actions 的 `reproduce` 先在 Ubuntu 26.04 上構建，只把 AppImage 的 SHA-256 傳給 Ubuntu 24.04。第二台在不同目錄獨立構建，核對成功後直接提供一個 `.AppImage`。兩個雜湊值都在執行摘要裏。如果不同，工作流會失敗，並嘗試在第二台重建第一台的結果。重建出相同的參考雜湊值時，才用 diffoscope 產生差異報告。

兩台機器都使用 [Containerfile](packaging/Containerfile) 固定的 Ubuntu 24.04 容器。要更新套件快照，手動修改 `ARG SNAPSHOT`，格式為 UTC 的 `YYYYMMDDThhmmssZ`。在新快照的 `Packages` 索引核對 `ca-certificates` 的 `Filename` 和 `SHA256`，同步更新容器開頭的下載路徑和校驗值。提交後再跑 CI 和兩台機器的重現測試。基礎映像由 `FROM` 的摘要另行固定，`SOURCE_DATE_EPOCH` 控制輸出檔案的時間戳。

## 許可證

BSD-3-Clause，見 `LICENSE`。其他部分的許可證全文在 `licenses/`，也可以在「關於」裏看。

圖標和 emoji 來自 [Twemoji](https://github.com/jdecked/twemoji)（CC-BY 4.0）、[Lucide](https://lucide.dev)（ISC）和 [Simple Icons](https://simpleicons.org)（CC0），字體是 [Noto](https://notofonts.github.io)（OFL 1.1）。品牌標誌是各自所有者的商標，出現在這裏不代表有任何關係。

AppImage 裏有兩個獨立的程序：`age`（BSD-3-Clause）和 Sequoia 的 `sq`（LGPL）。`sq` 有改動，它的源碼和改動放在每次發佈旁邊。
