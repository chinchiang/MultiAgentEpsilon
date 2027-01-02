[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# 安全驗收追蹤（2026-12-30）

基準為 main `43fc9a4`。[排程證據](https://github.com/chinchiang/MultiAgentEpsilon/actions/runs/52648172989) 顯示兩個映像掃描錯誤，AUTH 未執行。依下列順序處理，各項以實測結果結案。

- **1 G1**　核對映像身分、掃描涵蓋範圍與套件發現。兩個映像均須完成查詢，指定缺陷版須只攔截指定缺陷，修正版須通過。
- **3 供應鏈**　驗證工具雜湊、測試套件與最終映像的物料清單，確認相依套件警報已開啟。
- **4 治理**　依 [#147](https://github.com/chinchiang/MultiAgentEpsilon/issues/147) 驗證監看成功，依 [發布指南](trusted-check-publisher.zh-TW.md) 完成 #134、#135 的來源驗收。
- **5 維護**　統一下載驗證與期限，執行回歸、文件檢查及程式碼檢查。

## 本機驗證與待辦

| 項目 | 觀察與結案條件 |
|---|---|
| 1 部分完成 | 原 Bookworm 基準 PostgreSQL 17.12、Python 3.12.16 的兩份實測報告均成功解析。Trivy 0.77.0 在 Python 映像列出 427 筆、PostgreSQL 映像列出 699 筆套件發現。所有嚴重度均阻擋，兩版 AUTH 均未執行。維護者須更新受影響套件並重測。 |
| 3 部分完成 | GitHub CLI 2.108.0 封存檔與執行檔已核對。測試工具安裝前原有 OSV 查核。舊版 Bookworm 執行映像盤點到 125 個項目。Dependabot alerts 已啟用。後續追蹤工具及技能來源更新。 |
| 4 待擁有者 | [監看重跑](https://github.com/chinchiang/MultiAgentEpsilon/actions/runs/52657708381/attempts/2) 無法讀取例外名單。擁有者須設定僅本儲存庫的唯讀 RULESET_READ_TOKEN，再重跑並確認 OK。先審查[核准順序](approval-gate-design.zh-TW.md)，專用 App 安裝及規則切換另需明確核准。 |
| 5 本機完成 | 下載與雜湊比對共用實作。先更新弱點庫（90 秒），掃描前及每次掃描後核對版本與更新時間（每次 15 秒）。單次掃描 105 秒，程序另留 15 秒，每輪安全評估 600 秒，CI 兩輪另留 25 分鐘。合併後須重驗排程。 |

映像證據第 2 版以目標摘要、套件、版本與公告區分發現。每個映像上限 4,096 筆、32 MiB，超限阻擋。弱點庫更新時間須在掃描前 48 小時內。沿用既有發布基準下限，等 main 完整通過後再更新。操作依 [README](../README.md#開始執行)。

## 建置清冊與容器身分

1. CI 必須依序完成建置、`--verify-inventory`、啟動回歸資料庫。各步驟只出現一次。使用同一次工作流程執行嘗試的建置報告。每次建置會產生新的建置識別碼。舊版建置需重建。
2. 依 `artifacts/runtime-build-latest.txt` 與 `.state/runtime-image.json` 的建置識別碼定位清冊。核對建置輸入、成功狀態、兩個相異的映像 ID、各自的清冊 SHA-256、容器身分、作業系統與 Python 執行套件。新容器先建立再檢查，以通過核對的容器 ID 啟動。既有回歸資料庫的映像不符時禁止重用，不自動刪除。
3. 以已核對的容器 ID 檢查回歸資料庫是否就緒。再次確認容器 ID、映像 ID、執行狀態和本機連接埠對應後，才寫入 `database-start.json`，只保留建置報告摘要與映像 ID。CI 自檢和發布器從同一證據包的 `trusted/artifacts/<build-id>/` 讀取這份紀錄、`report.json`、`sbom-runtime.cdx.json` 與 `sbom-database.cdx.json`。核對兩輪 AUTH 的建置報告摘要、應用與資料庫映像 ID，任一缺件、錯置、摘要不符或超限均阻擋。保留單檔 8 MiB、壓縮 16 MiB、展開 32 MiB 與 1,000 個項目的上限。
4. 本機報告未簽章，無法單獨證明發布來源。清冊驗證與成品弱點掃描分開。保留所有來源映像阻擋條件。
5. 清冊核驗後、資料庫啟動前，CI 以 `scripts/scan_runtime.py` 掃描本機兩個成品 ID，限時 7 分鐘。兩份報告都須涵蓋 Alpine，Python 另須涵蓋 Python 套件。弱點庫更新時間須在 48 小時內，掃描前後的版本與更新時間須一致。發現弱點或掃描不完整時顯示警告，僅此觀察步驟允許繼續。
6. `artifacts/runtime-observation.json` 每次覆寫，記錄建置報告摘要及各嚴重度筆數（含未知），每個映像最多列出 100 個不同弱點編號，超出數量見 `omitted_ids`。缺檔、建置識別碼不符或 `INCOMPLETE` 都不能解讀為零筆。此檔不參與發布判定。
7. 建置與核驗都比對 Alpine 3.25 及鎖定的修補套件版本。Python 需要五項，PostgreSQL 排除 sqlite-libs 後需要四項。成品弱點報告必須逐項符合清冊的套件來源、名稱與版本。遺漏、重複或多出的套件均視為掃描未完成。Trivy 執行時排除 `TRIVY_*` 環境變數，停用預設設定檔與忽略清單。
8. AUTH 工作程序接收 `GITHUB_ACTIONS`、`GITHUB_RUN_ID` 與 `GITHUB_RUN_ATTEMPT`，啟動容器前核對建置所屬的執行與嘗試次數。發布器與 CI 自檢從各自的可信評估程式目錄重算 `runtime_images.INPUTS` 七項摘要。部署時須保留同版完整目錄，缺檔或不符就拒絕發布。
9. 發布器從可信鎖定檔解析套件名稱、版本、核准的 SHA-256 清單與映像來源，逐一核對兩輪 G1 的內容。Python 成品清冊也以可信鎖定檔為準，排除測試專用套件。
10. 成品掃描要求 Linux/amd64，Trivy 回報的 Alpine 版本須與清冊相符。每個 APK 的套件網址（PURL）須標明相同發行版與 `x86_64` 或 `noarch`，並符合掃描器回報的套件架構。弱點的套件名稱和安裝版本必須同時出現在同一掃描目標。掃描資料缺漏或矛盾時記為 `INCOMPLETE`。

## 完整 lock、執行清單與重跑條件

- 完整的 `requirements.lock` 包含測試工具。G1 的 `sca.lock_sha256`、AUTH 的 `candidate_lock_sha256` 與 `runtime_lock_sha256` 都指向完整檔案。AUTH 完成時，三者須相等。CI 自檢與發布端再比對修正版和指定缺陷版的完整摘要。若出現 `FULL_LOCK_MISMATCH`，先核對可信基準與候選檔案。相依變更須先經審查並重建映像。
- 建置報告分列 `full_lock_sha256`、`runtime_subset_sha256` 與 `excluded_test_packages`。建置時從完整清單排除五個測試套件，核對其餘項目的名稱、版本及允許的 SHA-256 集合。成品 SBOM 的 Python 套件只與此執行清單逐項比對名稱及版本。兩份清單的摘要用途不同。
- 掃描中換庫會在 G1 查詢記錄留下 `ImageDatabaseChanged` 並阻擋。兩版各自驗證後，CI 自檢與發布端另核對掃描器版本、弱點庫格式及更新時間。任一不同即拒絕並回報 `IMAGE_DATABASE_CHANGED`。此比對涵蓋中繼資料，未驗證資料庫檔案的逐位元組一致性。
- 換庫後等待更新完成，確認已清理，再以新的工作流程執行嘗試重跑**全部工作**（`gh run rerun <run-id>`）。不得只重跑失敗工作、沿用舊報告或延長單輪 600 秒上限。沒有自動重試。本機驗收須重新執行兩版，單獨執行任一版無法驗證跨版一致性。

## 映像修補與驗收

同一份 Trivy 弱點庫（2026-12-30 UTC）查詢 Linux x86_64。表內為各套件的發現筆數，跨發行版的公告涵蓋範圍不同。完整清冊與報告僅留在本機及受控 CI 產物。

| 映像 / Image | Bookworm | Trixie | Alpine 3.25.1 | Alpine Critical / High |
|---|---:|---:|---:|---:|
| Python 3.12.16 | 427 | 243 | 20 | 0 / 4 |
| PostgreSQL 17.12 | 699 | 519 | 79 | 1 / 32 |

- 選用官方 Alpine 映像並鎖定 digest。資料庫的非 root 使用者與暫存檔案系統改用 70:70。Trivy 0.77.0 能查到套件公告，但尚無 Alpine 3.25 的生命週期資料，[上游](https://alpinelinux.org/releases/)列出的支援期限為 2028-11-01。
- 兩個來源映像共 99 筆、78 個公告。優先追蹤 PostgreSQL 所附 gosu 的 [Go 公告](https://pkg.go.dev/vuln/GO-2026-4337)，等待含修補版的官方映像。元件版本相符，尚未判定程式會使用公告所述的 TLS 功能。保留阻擋。
- 其餘修補工作按來源追蹤。兩個映像均需更新 BusyBox 相關套件與 krb5-libs；Python 另需更新 sqlite-libs 與內建 pip。以新版官方 digest 重掃，不加入忽略清單。
- 建置時先安裝經 PyPI 雜湊、冷卻期及 OSV 驗證的 pip 26.3.1，安裝後移除工具。首次建置共 57 個 SBOM 項目，Python 套件與執行用 lock 相符。獨立 Trivy 掃描顯示 14 筆系統套件發現，Python 0 筆。此數字與來源映像分開計算。G1 自動掃描兩個來源映像，當時另以人工方式重掃成品。
- 後續以鎖定 SHA-256 並驗證簽章的 Alpine APK 離線更新 busybox、busybox-binsh、ssl_client 1.38.0-r13、krb5-libs 1.22.5-r0，Python 另更新 sqlite-libs 3.54.1-r1。PostgreSQL 固定以非 root 身分執行，移除 gosu。Trivy 0.77.0 以同一弱點庫重掃兩個成品，各 0 筆。這只涵蓋成品可見檔案，來源層仍在且 G1 仍阻擋。若上游撤下 APK，須重新審查版本、簽章與雜湊，禁止自動改抓最新版。
- 以維護者身分唯讀查核規則集通過，排程專用權杖與專用 App 維持待辦。驗收必須分別取得監看成功、獨立核准及專用來源的證據。


## 3.14 相容性來源的 95 筆發現（2026-12-30）

**維持 BLOCK**。正式 3.12 的來源仍有 99 筆。對照組採 Python 3.14.11 Alpine 和 PostgreSQL 17.12 Alpine，官方標籤仍指向原摘要。Trivy 0.77.0 使用同一份 2026-12-30 01:16:59 UTC 弱點庫，兩個來源各有 16、79 筆，共 75 個不同公告識別碼。依套件、版本及掃描目標分別計數，含 CRITICAL 1、HIGH 37、MEDIUM 45、LOW 11、UNKNOWN 1。

| 來源套件 | 筆數 | [最小化原型](../prototypes/python314/README.md)的處理方式 |
|---|---:|---|
| PostgreSQL 的 gosu | 66 | Go 標準函式庫 65 筆、x/sys 1 筆。直接以 70:70 啟動，不納入 gosu。唯一 CRITICAL 為 [CVE-2025-68121](https://pkg.go.dev/vuln/GO-2026-4337)，未判定 gosu 會使用受影響的 TLS 功能。 |
| 兩個來源的 busybox、busybox-binsh、ssl_client | 24 | 兩邊均由 1.38.0-r9 更新為 1.38.0-r13。 |
| Python 的 sqlite-libs | 1 | 由 3.54.1-r0 更新為 3.54.1-r1。 |
| Python 的 setuptools | 3 | 最終基底不含此套件。 |
| PostgreSQL 的 krb5-libs | 1 | 合成資料庫不含該套件，不宣稱支援 Kerberos 驗證。 |

兩次離線建置的 Python 檔案系統層摘要相同。基底 28 個 APK，加入 18 個執行用 Python 套件後共 46 個，資料庫 31 個 APK。三者分別核對清冊及掃描，均為 0 筆。兩輪各通過修正版 62 項，缺陷版均命中預期 9 項。原型使用現有建置器，沒有繼承原官方映像的檔案系統層。尚未發布、簽署或納入正式來源驗證。

**P2 內嵌函式庫仍待審查**。上述 0 筆只涵蓋套件掃描。Python 行程實際載入 `psycopg-binary` 3.3.6 的 12 個原生函式庫，包含資料庫映像已移除的 Kerberos 程式碼。以 Alpine 3.25 推估其中 11 個檔案，`krb5-libs` 有 29 筆，`libcrypto3` 與 `libssl3` 各 22 筆，合計 73 筆、51 個不同公告識別碼。供應商的發行分支和回補狀況未確認。請依[內嵌清冊流程](../prototypes/python314/README.md#zh-tw)核對來源、[OpenSSL 公告](https://openssl-library.org/news/vulnerabilities-3.5/)及另列的 [libpq 18.6 公告適用性](https://www.postgresql.org/support/security/18/)。此數量與原始 95 筆分開追蹤。

**系統 libpq 對照實驗**。以 [系統版命令](../prototypes/python314/README.md#zh-tw) 在成品移除 `psycopg-binary`，新增 `libpq` 19.0-r1。兩次系統版建置的映像層摘要一致。實測純 Python 驅動搭配 PostgreSQL 17.12，修正版 62 項通過，缺陷版命中預期 9 項。載入的 libpq 與 OpenSSL 檔案摘要符合鎖定 APK，掃描來源分別為 postgresql19 和 openssl。基底 29 個 APK，成品再加 17 個 Python 套件，兩者在同一弱點庫均為 0 筆。成品由 77,998,230 降為 61,266,373 位元組。前述 73 筆推估僅適用內嵌版。尚未驗證負載效能、其他資料庫連線模式或全面公告涵蓋率，維持正式阻擋。

**原生檔案追蹤**。[ELF 盤點](../prototypes/python314/README.md#zh-tw) 在系統版成品核對 101 個檔案（APK 99、wheel 2），在內嵌版核對 114 個（APK 98、wheel 16）。系統版移除 psycopg 的 12 個相依函式庫和 2 個擴充模組。兩版仍載入 pydantic-core 的擴充模組和 `pydantic_core.libs/libgcc_s-f685abf1.so.1`。其 [PyPI wheel](https://pypi.org/project/pydantic-core/2.46.5/#files) 的 SHA-256 與鎖定檔一致。內嵌 libgcc_s 的 SHA-256 為 `91a43de5877248a317d14faa35490ef474a1b33a83e235b52fb1eabf7108108e`，與系統檔案不同。ELF 註記 GCC 12.4.0 僅為編譯器線索。缺少該函式庫的獨立版本及修補證據，兩版均保留 `elf.status=REVIEW_REQUIRED`。

**原始碼建置實驗（修補前）**。[系統 libgcc 原型](../prototypes/python314/README.md#zh-tw) 以鎖定的 pydantic-core 2.46.5 原始碼和 103 份 Rust 相依套件編譯。兩次隔離編譯的 wheel 摘要相同。成品 100 個 ELF 中，99 個來自 APK，wheel 只提供 pydantic-core 擴充模組。行程載入系統 libgcc 15.2.0-r9。此結果只適用原型，未變更正式鎖定檔。

Trivy 0.77.0 的 Rust 鎖定檔掃描涵蓋根套件和全部相依套件。PyO3 0.28.3 命中 [GHSA-36hh-v3qg-5jq4](https://github.com/advisories/GHSA-36hh-v3qg-5jq4)（迭代器越界讀取）與 [GHSA-chgr-c6px-7xpp](https://github.com/advisories/GHSA-chgr-c6px-7xpp)（閉包缺少執行緒安全限制）。兩者修補版本為 0.29.0，仍須核對上游相容版本、建置特性與可觸及性。成品套件掃描為 0 筆不涵蓋這兩項。保留 `BLOCK`。

**PyO3 修補驗證（僅限原型）**。`--source-core` 改用 [Pydantic 2.14.4](https://pypi.org/project/pydantic/2.14.4/) 與 [pydantic-core 2.50.5](https://pypi.org/project/pydantic-core/2.50.5/)。新 Cargo.lock 及編譯後 wheel 的 CycloneDX 清冊均列出 PyO3 0.30.1。用同一份 Trivy 0.77.0 弱點庫重掃，舊版 104 個項目命中上述兩份公告，新版 102 個項目均無發現。兩版均逐項核對掃描涵蓋，未使用忽略清單。另掃描 maturin 1.17.3 及其相依套件共 325 個項目。正式 Python 3.12 鎖定檔、其他原型分支與正式發布判定維持原狀。

**CPython 3.14.11 回補核實（2026-12-30）**。已鎖定的 Alpine python3 3.14.11-r0 來自 [aports 30e4c1c](https://github.com/alpinelinux/aports/blob/30e4c1c626052d2b05c8db4e5f6b56cb00a5bcd3/main/python3/APKBUILD)。以下三個模組的檔案摘要均與上游 v3.14.11 相同，該 APK 未包含三項回補。依 [3.14 發布時程](https://peps.python.org/pep-0745/)，3.14.12 預定於 2027-02-02 發布。已在[獨立原型](../prototypes/python314/README.md#zh-tw)套用下列 3.14 分支修補。

| 公告 | 模組 | 上游修補 |
|---|---|---|
| CVE-2026-147483 | `http.client` | [拒絕互相衝突的回應長度](https://github.com/python/cpython/commit/03cc8bb1ea4d62d069124cebba437e2c7145021c) |
| CVE-2026-159501 | `asyncio.base_events` | [處理 TLS 升級前的緩衝資料](https://github.com/python/cpython/commit/1fa498fa7875639083e94ca7cb6975b298c0f994) |
| CVE-2026-19552 | `ssl` | [指定 CA 時檢查主機名稱](https://github.com/python/cpython/commit/e71fc0b3e4b3c65630396a0dab7ca347ccb6ef62) |

此回補只改標準函式庫，未重新編譯直譯器或發布 APK。原始碼摘要及載入核對見[回補清冊](../prototypes/python314/stdlib-fixes.json)與各次驗收的 `stdlib` 欄位。正式環境仍維持 `BLOCK`。

<a id="en"></a>

# Security acceptance tracking (2026-12-30)

Baseline main `43fc9a4`. The [scheduled evidence](https://github.com/chinchiang/MultiAgentEpsilon/actions/runs/52648172989) shows both image scans failed and AUTH did not run. Follow this order and close each item on observed results.

- **1 G1** Verify image identity, coverage and package findings. Both scans must complete, the seeded run must block only the expected defects and the fixed run must pass.
- **3 Supply chain** Verify tool hashes, test dependency and final image inventories, and dependency alerts.
- **4 Governance** Verify a successful monitor for [#147](https://github.com/chinchiang/MultiAgentEpsilon/issues/147) and complete source acceptance for #134 and #135 using the [publisher guide](trusted-check-publisher.zh-TW.md#en).
- **5 Maintenance** Consolidate download verification and deadlines. Run regression, documentation and lint checks.

## Local verification and remaining work

| Item | Observation and exit criteria |
|---|---|
| 1 Partial | Original Bookworm reports for PostgreSQL 17.12 and Python 3.12.16 parsed successfully. Trivy 0.77.0 reported 427 package occurrences for Python and 699 for PostgreSQL. All severities block. AUTH did not run for either variant. Maintainers must update affected packages and retest. |
| 3 Partial | GitHub CLI 2.108.0 archive and binary verified. Test tools already had pre-install OSV checks. The earlier Bookworm runtime inventory contained 125 components. Dependabot alerts enabled. Track tool and skill source updates. |
| 4 Owner needed | The [monitor rerun](https://github.com/chinchiang/MultiAgentEpsilon/actions/runs/52657708381/attempts/2) could not read bypass actors. The owner must configure read-only RULESET_READ_TOKEN for this repository only and verify OK on rerun. Review [approval order](approval-gate-design.zh-TW.md#en) first. App installation and ruleset changes require separate approval. |
| 5 Local completion | Shared download and digest checks. Allow 90 seconds for database refresh and 15 seconds per identity check before scanning and after each image. Allow 105 seconds per scan plus 15 seconds for the process, 600 seconds per security run, and 25 extra minutes across both runs in CI. Recheck the schedule after merge. |

Image evidence v2 distinguishes findings by target hash, package, version and advisory. Exceeding 4,096 occurrences or 32 MiB per image blocks. The vulnerability database must have updated in the 48 hours preceding the scan. Keep the approved publisher floor until main passes in full. Follow the [README](../README.md#run-the-pilot).

## Build inventories and container identity

1. CI requires one successful build, one `--verify-inventory` step and one regression database startup in that order. Use the build report from the same workflow attempt. Every build gets a fresh identifier. Rebuild older images.
2. Resolve the inventories using the build ID from `artifacts/runtime-build-latest.txt` and `.state/runtime-image.json`. Check build inputs, successful completion, distinct image IDs, inventory SHA-256 digests, container identity, operating system and Python runtime packages. Create containers first, inspect them and start the verified container IDs. Reject reuse of a mismatched regression database without deleting it automatically.
3. Check regression database readiness by verified container ID. Recheck the container ID, image ID, running state and loopback port mapping before writing only the build report digest and image ID to `database-start.json`. CI self-check and publication read this receipt, `report.json`, `sbom-runtime.cdx.json` and `sbom-database.cdx.json` under `trusted/artifacts/<build-id>/` in the same evidence archive. Both AUTH variants must match the build report digest and the application and database image IDs. Reject missing, misplaced, mismatched or oversized evidence. Retain the 8 MiB entry, 16 MiB compressed, 32 MiB expanded and 1,000 entry limits.
4. Unsigned local reports alone cannot establish publication provenance. Inventory verification remains separate from final image vulnerability scanning. Keep all source image blocking rules.
5. After inventory verification and before database startup, CI runs `scripts/scan_runtime.py` against both local image IDs with a seven-minute limit. Both reports must cover Alpine and the Python report must also cover Python packages. The database must be at most 48 hours old with consistent version and update time throughout. Findings and incomplete scans emit warnings. Only this observation may fail within the build sequence.
6. Each run replaces `artifacts/runtime-observation.json` with the build report digest and counts by severity including unknown. Each image lists up to 100 distinct vulnerability IDs with the excess count in `omitted_ids`. A missing report, mismatched build ID or `INCOMPLETE` cannot establish zero findings. Publication decisions ignore this file.
7. Build and verification check Alpine 3.25 and the pinned fixes. Python requires five packages and PostgreSQL requires four, excluding sqlite-libs. Built image reports must match the inventory by ecosystem, name and version. Missing, duplicate or additional packages make the observation incomplete. Trivy runs without `TRIVY_*` environment variables, default configuration files or ignore lists.
8. The AUTH worker receives `GITHUB_ACTIONS`, `GITHUB_RUN_ID` and `GITHUB_RUN_ATTEMPT` to check the build's run and attempt before container startup. The publisher and CI self-check recompute all seven `runtime_images.INPUTS` digests from their trusted evaluator trees. Deploy the full matching tree. Missing or mismatched files prevent publication.
9. The publisher checks both G1 runs against the package names, versions, approved SHA-256 lists and image references parsed from trusted locks. The Python image inventory also uses the trusted lock, excluding test-only packages.
10. Built image scans require Linux/amd64 and an Alpine version matching the inventory. Each APK package URL (PURL) must specify that distribution version and either `x86_64` or `noarch`, matching the scanned package architecture. Each finding must identify a package and installed version present together in the same scan target. Missing or contradictory scan data yields `INCOMPLETE`.

## Full lock, runtime subset and reruns

- The full `requirements.lock` includes test tools. G1's `sca.lock_sha256` and AUTH's `candidate_lock_sha256` and `runtime_lock_sha256` refer to the full file. All three must agree when AUTH completes. CI self-check and publication also compare full lock digests between the fixed and seeded variants. On `FULL_LOCK_MISMATCH`, check the trusted baseline and candidate files. Dependency changes require review and an image rebuild.
- The build report separates `full_lock_sha256`, `runtime_subset_sha256` and `excluded_test_packages`. Exclude the five test packages and check the remaining names, versions and allowed SHA-256 sets. Compare the final Python SBOM names and versions only with this runtime subset. The two digests serve different purposes.
- A database change during scanning blocks G1 and records `ImageDatabaseChanged` in the query. After validating both variants, CI self-check and publication compare scanner version, database schema and update timestamp. A mismatch fails with `IMAGE_DATABASE_CHANGED`. This verifies metadata only. It does not establish byte identity of the database file.
- After an update settles and cleanup completes, rerun **all jobs** in a fresh workflow attempt with `gh run rerun <run-id>`. Never rerun only failed jobs, reuse earlier reports or extend the 600-second per-run limit. There is no automatic retry. Repeat both variants locally. A standalone run cannot verify consistency across variants.

## Image remediation and acceptance

The shared table above counts package observations using the same Trivy database (2026-12-30 UTC) on Linux x86_64. Advisory coverage differs across distributions. Keep full reports in local or controlled CI artifacts.

- Pin official Alpine images by digest. Use the database's non-root identity 70:70 for the process and temporary filesystems. Trivy 0.77.0 finds packages but lacks Alpine 3.25 lifecycle data. [Upstream](https://alpinelinux.org/releases/) lists 2028-11-01 as the support end date.
- The two source images have 99 observations across 78 advisories. Prioritize the [Go advisory](https://pkg.go.dev/vuln/GO-2026-4337) in the PostgreSQL image's gosu. Await an updated official image. Version matching does not establish use of the affected TLS feature. Keep the block.
- Both images need refreshed BusyBox packages and krb5-libs. Python also needs sqlite-libs and bundled pip updates. Rescan updated official digests without ignore entries.
- The build installs pip 26.3.1 after PyPI hash, cooling-period and OSV checks, then removes the tools. The initial SBOM contained 57 components and the Python inventory matches the runtime lock. An independent Trivy scan found 14 OS package occurrences and zero Python occurrences. Count these separately from the two source images scanned automatically in G1. At that time, final images were rescanned manually.
- A subsequent offline build used signed Alpine APKs pinned by SHA-256 to refresh busybox, busybox-binsh and ssl_client to 1.38.0-r13 and krb5-libs to 1.22.5-r0. Python also received sqlite-libs 3.54.1-r1. PostgreSQL runs as non-root without gosu. Trivy 0.77.0 found zero observations in each final filesystem using the same database. Source layers remain and G1 still blocks. If upstream removes an APK, review the replacement version, signature and hash before updating the lock. Never fall back to latest.
- Maintainer read-only ruleset checks passed. The scheduled credential and dedicated App remain pending. Require separate evidence for monitor success, independent approval and dedicated check origin.

## 95 findings in the 3.14 compatibility sources (2026-12-30)

**Keep BLOCK**. The formal 3.12 sources still have 99 findings. The comparison uses Python 3.14.11 Alpine and PostgreSQL 17.12 Alpine. Official tags still resolve to the pinned digests. Trivy 0.77.0 with the same 2026-12-30 01:16:59 UTC database reported 16 and 79 findings across 75 distinct advisory IDs. Counting packages, versions and scan targets separately gives 1 CRITICAL, 37 HIGH, 45 MEDIUM, 11 LOW and 1 UNKNOWN.

| Source package | Findings | [Minimal prototype](../prototypes/python314/README.md#en) treatment |
|---|---:|---|
| PostgreSQL gosu | 66 | 65 Go standard library and 1 x/sys findings. Start as 70:70 and omit gosu. The only CRITICAL is [CVE-2025-68121](https://pkg.go.dev/vuln/GO-2026-4337). Use of the affected TLS functionality by gosu was not established. |
| busybox, busybox-binsh and ssl_client in both sources | 24 | Update 1.38.0-r9 to 1.38.0-r13 in both. |
| Python sqlite-libs | 1 | Update 3.54.1-r0 to 3.54.1-r1. |
| Python setuptools | 3 | Omit the package from the final base. |
| PostgreSQL krb5-libs | 1 | Omit it from the synthetic database. No claim of Kerberos authentication support. |

Two offline builds produced matching Python filesystem layer digests. The base has 28 APKs, the runtime adds 18 Python packages for 46 total, and the database has 31 APKs. All three inventory checks passed with zero scan findings. Each run passed all 62 fixed cases and detected the expected nine seeded defects. The prototype uses the existing builder without inheriting the original official image layers. Publication, signing and formal source verification remain pending.

**P2 bundled libraries require review**. The zero counts above apply to package scans only. The Python process loaded 12 native libraries from psycopg-binary 3.3.6, including Kerberos code omitted from the database image. Projecting 11 files onto Alpine 3.25 produced 29 matches for krb5-libs and 22 each for libcrypto3 and libssl3, totaling 73 pairs and 51 distinct advisory IDs. The vendor branch and backports remain unverified. Use the [inventory procedure](../prototypes/python314/README.md#en) to review provenance, [OpenSSL advisories](https://openssl-library.org/news/vulnerabilities-3.5/) and [libpq 18.6 applicability](https://www.postgresql.org/support/security/18/) separately. Track these counts independently of the original 95.

**System libpq comparison**. The [system variant](../prototypes/python314/README.md#en) removes psycopg-binary and adds libpq 19.0-r1 to the runtime. Both system builds produced identical layer digests. With PostgreSQL 17.12 the pure Python driver passed 62 fixed cases and identified all nine expected rejections in the vulnerable variant. Loaded libpq and OpenSSL hashes matched the pinned APKs, with postgresql19 and openssl as scanned sources. Both the 29-APK base and the runtime with 17 additional Python packages had zero findings against the same database. Runtime size fell from 77,998,230 to 61,266,373 bytes. The 73 projections apply only to the bundled variant. Load performance, other connection modes and comprehensive advisory coverage remain unverified. Keep the formal gate blocked.

**Native file tracking**. The [ELF inventory](../prototypes/python314/README.md#en) reconciled 101 files in the system runtime (99 APK, 2 wheel) and 114 in the bundled runtime (98 APK, 16 wheel). The system variant drops 12 psycopg dependencies and two extensions. Both probes still loaded the pydantic-core extension and `pydantic_core.libs/libgcc_s-f685abf1.so.1`. Its [PyPI wheel](https://pypi.org/project/pydantic-core/2.46.5/#files) matches the lock SHA-256. The bundled libgcc_s SHA-256 is `91a43de5877248a317d14faa35490ef474a1b33a83e235b52fb1eabf7108108e`, distinct from the system file. The GCC 12.4.0 ELF comment is only a compiler hint. Independent version and patch evidence is missing for this library. Both variants retain `elf.status=REVIEW_REQUIRED`.

**Source build experiment (before remediation)**. The [system libgcc prototype](../prototypes/python314/README.md#en) compiles the pinned pydantic-core 2.46.5 source with 103 Rust dependencies. Two isolated compilations produced matching wheel digests. Of 100 runtime ELF files, 99 are APK files. The wheel contributes only the pydantic-core extension. The process loads system libgcc 15.2.0-r9. These results apply to the prototype only. Formal locks are unchanged.

Trivy 0.77.0 scanned the Rust lock including the root and every dependency. PyO3 0.28.3 matches [GHSA-36hh-v3qg-5jq4](https://github.com/advisories/GHSA-36hh-v3qg-5jq4) (iterator out-of-bounds read) and [GHSA-chgr-c6px-7xpp](https://github.com/advisories/GHSA-chgr-c6px-7xpp) (missing thread-safety bound for closures). Both are fixed in 0.29.0. Upstream compatibility, build features and reachability remain open. The zero runtime package count for findings excludes these two matches. Retain `BLOCK`.

**PyO3 remediation (prototype only)**. The `--source-core` variant now uses [Pydantic 2.14.4](https://pypi.org/project/pydantic/2.14.4/) and [pydantic-core 2.50.5](https://pypi.org/project/pydantic-core/2.50.5/). Both the new Cargo.lock and the compiled wheel's CycloneDX inventory list PyO3 0.30.1. Rescanning with the same Trivy 0.77.0 database reproduced both advisories among 104 original entries and returned no findings among 102 updated entries. Both scans checked every package without an ignore list. A separate scan covered maturin 1.17.3 and its dependencies, 325 entries in all. Formal Python 3.12 locks, other prototype modes and the release decision remain unchanged.

**CPython 3.14.11 backport verification (2026-12-30)**. The pinned Alpine python3 3.14.11-r0 comes from [aports 30e4c1c](https://github.com/alpinelinux/aports/blob/30e4c1c626052d2b05c8db4e5f6b56cb00a5bcd3/main/python3/APKBUILD). All three module digests match upstream v3.14.11. This APK lacks the three fixes. The [3.14 release schedule](https://peps.python.org/pep-0745/) targets 2027-02-02 for 3.14.12. The [isolated prototype](../prototypes/python314/README.md#en) applies the following 3.14 branch fixes.

| Advisory | Module | Upstream fix |
|---|---|---|
| CVE-2026-147483 | `http.client` | [Reject conflicting response lengths](https://github.com/python/cpython/commit/03cc8bb1ea4d62d069124cebba437e2c7145021c) |
| CVE-2026-159501 | `asyncio.base_events` | [Handle buffered data during TLS upgrades](https://github.com/python/cpython/commit/1fa498fa7875639083e94ca7cb6975b298c0f994) |
| CVE-2026-19552 | `ssl` | [Check hostname when a CA is provided](https://github.com/python/cpython/commit/e71fc0b3e4b3c65630396a0dab7ca347ccb6ef62) |

The backport changes only the standard library. No interpreter recompilation or APK publication took place. See the [backport inventory](../prototypes/python314/stdlib-fixes.json) and each acceptance record's `stdlib` field for source and import checks. The formal gate remains `BLOCK`.
