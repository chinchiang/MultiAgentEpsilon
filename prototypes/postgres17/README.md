[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# PostgreSQL 17 最小化基底原型

僅用於 Linux amd64 的一次性合成資料庫。從儲存庫根目錄執行，需有已驗證的本機執行映像、鎖定的 PostgreSQL 來源映像、Docker、專案虛擬環境與 48 小時內的 Trivy 弱點庫。

```sh
.venv/bin/python -m pytest -q prototypes/postgres17/test_prototype.py
.venv/bin/python -BI prototypes/postgres17/prototype.py artifacts/pg17-cache --fetch
.venv/bin/python -BI prototypes/postgres17/prototype.py artifacts/pg17-cache
```

第二行只下載缺少的 Alpine 3.25 索引與 APK。已有快取時直接用第三行，將路徑換成快取目錄。上游索引會變動，請保存對應的快照。若與 [inputs.json](inputs.json) 的 SHA-256 不符，程式會停止，更新前須另行審查。

使用只有自己可寫入的快取。建置器以已驗證的映像 ID 啟動，使用受限的 root 權限在暫存檔案系統安裝套件。[install.sh](install.sh) 移除安裝日誌並固定檔案時間。重建時請比較 `inputs`、`builder` 和 `layer`。Docker 建立時間可能使完整映像 ID 不同。

建置階段停用網路與套件安裝指令稿，驗證簽章，再將新根檔案系統複製到 `scratch`。最後一層只使用 UID/GID 70。驗收涵蓋無網路的 Unix 通訊端與主機回送位址的隨機連接埠。開發模式的橋接網路仍可對外連線。容器只接受新資料目錄與合成密碼，Docker 管理者可讀取容器環境變數。

每次執行都會印出新的證據目錄，建置成功後印出本機映像 ID。只有 `acceptance.json` 的 `status` 為 `PASS` 才代表完成驗收。失敗時記錄 `BLOCK`、階段及例外型別。請同時檢查 `inventory.json`、`comparison.json` 與 `acceptance.json`。驗收結束會移除測試容器與橋接網路，保留未標記的映像。正式 G1、映像鎖定及發布流程維持原狀。

<a id="en"></a>

# PostgreSQL 17 minimal base prototype

This disposable synthetic database targets Linux amd64. Run the commands above from the repository root with Docker, the project virtual environment, the verified local runtime, the pinned PostgreSQL source image and a Trivy database updated within 48 hours.

The second command fetches missing Alpine 3.25 indexes and APKs. For an existing cache, substitute its path in the third command. Preserve the snapshot because upstream indexes change. A SHA-256 mismatch against the input lock stops the run. Review any lock refresh separately.

Use a private writable cache. The builder runs by verified image ID with restricted root privileges on temporary storage. The installation script removes the package log and normalizes file timestamps. Compare `inputs`, `builder` and `layer` across builds. Docker creation times can change the full image ID.

The offline build verifies signatures, disables package scripts and copies a fresh filesystem into `scratch`. The final image runs as UID/GID 70. Checks cover a networkless Unix socket and an ephemeral loopback port. The development bridge permits outbound traffic. Use a fresh data directory and synthetic passwords only. Docker administrators can read container environment variables.

Each run prints a new evidence directory and, after a successful build, the local image ID. Only `PASS` in the `status` field of `acceptance.json` confirms completion. Failures record `BLOCK`, the stage and the exception type. Check `inventory.json`, `comparison.json` and `acceptance.json` together. Cleanup removes the test containers and bridge and keeps the untagged image. Production G1, image pins and publication remain unchanged.
