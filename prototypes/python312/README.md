[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# Python 3.12 最小化基底原型

本實驗僅供 Linux amd64 的一次性合成資料驗收。正式 G1、映像鎖定與發布流程維持原狀。需備妥專案虛擬環境、已驗證的本機建置器、兩個原始映像、鎖定的 wheels、Docker、48 小時內的 Trivy 弱點庫，以及通過[資料庫原型](../postgres17/README.md)驗收的本機映像。

在儲存庫根目錄執行。將 `SIGSTORE_PYTHON` 設為可信任且已安裝 Sigstore 4.6.0 的 Python 路徑，將 `PG_ACCEPTANCE` 設為上次資料庫原型產生的 `acceptance.json` 路徑。

```sh
.venv/bin/python -m pytest -q prototypes/python312/test_python312.py
.venv/bin/python -BI prototypes/python312/fetch.py artifacts/py312-prototype/cache
.venv/bin/python -BI prototypes/python312/prototype.py artifacts/py312-prototype/cache \
    --verifier "$SIGSTORE_PYTHON" --postgres "$PG_ACCEPTANCE"
```

- 下載步驟只補齊缺檔，依 [inputs.json](inputs.json) 核對大小與 SHA-256。請保留私有快取，Alpine 3.25 索引與舊套件可能會被替換。
- 離線驗證 [CPython 3.12.16](https://www.python.org/downloads/release/python-31216/) 與 [Sigstore 身分](https://www.python.org/downloads/metadata/sigstore/)，使用本機信任根。以固定映像 ID 安裝已簽章的 APK，停用套件指令稿。編譯及執行採 UID/GID 10001，最終映像保留 23 個 APK、18 個應用套件與自行編譯的直譯器。
- `comparison.json` 和 `postgres/comparison.json` 各自比較原始映像與原型。Trivy 的 APK 和 Python 套件比對未涵蓋自行編譯的 CPython。[advisories.json](advisories.json) 依 [PSF 公告快照](https://github.com/psf/advisory-database/tree/2e9d87b76b0be1f6e987d8e4ac6c4bd852689957/advisories/python) 選取自 2026-10-25 發布的 11 筆公告，記錄 CVE 官方資料第一段版本範圍及原始 JSON 摘要。此篩選僅供 3.12.16 使用，未評估所有歷史公告、平台限制或可觸及性。
- `acceptance.json` 的功能驗收通過表示兩種 AUTH 案例均符合預期。原型固定保留 `BLOCK`，完成時退出碼為 2，過程失敗為 1，參數錯誤為 64（不建立報告）。驗收會核對 PostgreSQL 建置器、映像 ID、單一映像層與執行身分。測試容器會自動移除，未標記的本機映像及 Docker 建置快取會保留。

<a id="en"></a>

# Python 3.12 minimal base prototype

Use only for disposable Linux amd64 synthetic fixtures. Production G1, pins and publication stay unchanged. Prepare the project virtual environment, verified local builder, both pinned sources, locked wheels, Docker, a Trivy database under 48 hours old and the accepted local PostgreSQL prototype.

Run the commands above from the repository root. Set `SIGSTORE_PYTHON` to a trusted interpreter with Sigstore 4.6.0 and `PG_ACCEPTANCE` to the database prototype's acceptance report.

- Fetch fills missing files and checks sizes and SHA-256 pins. Preserve the private cache because the Alpine 3.25 index and older packages may change.
- Offline verification uses local trust roots and checks the CPython 3.12.16 release and Sigstore identity. A builder selected by image ID installs signed APKs with scripts disabled. Compilation and execution use UID/GID 10001. The final image contains 23 APKs, 18 application packages and the compiled interpreter.
- The two comparison files cover each source and prototype. Trivy package coverage excludes the compiled interpreter. The advisory snapshot records the first official CVE version interval and JSON digest for 11 PSF advisories published from 2026-10-25. This 3.12.16 screen does not cover all historical issues, platform constraints or reachability.
- Functional success in the acceptance report means both AUTH variants matched expectations. This experiment always retains `BLOCK`, returning 2 on completion and 1 on failure. Invalid arguments exit with 64 before report creation. Validation checks the PostgreSQL builder, image ID, single layer and runtime user. Test containers are removed. Untagged images and Docker build cache remain local.
