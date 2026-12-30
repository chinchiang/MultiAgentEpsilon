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
- 建置時先安裝經 PyPI 雜湊、冷卻期及 OSV 驗證的 pip 26.3.1，安裝後移除工具。首次建置共 57 個 SBOM 項目，Python 套件與執行用 lock 相符。獨立 Trivy 掃描顯示 14 筆系統套件發現，Python 0 筆。此數字與來源映像分開計算。G1 自動掃描兩個來源映像，最終映像的弱點重掃仍為人工步驟。
- 後續以鎖定 SHA-256 並驗證簽章的 Alpine APK 離線更新 busybox、busybox-binsh、ssl_client 1.38.0-r13、krb5-libs 1.22.5-r0，Python 另更新 sqlite-libs 3.54.1-r1。PostgreSQL 固定以非 root 身分執行，移除 gosu。Trivy 0.77.0 以同一弱點庫重掃兩個成品，各 0 筆。這只涵蓋成品可見檔案，來源層仍在且 G1 仍阻擋。若上游撤下 APK，須重新審查版本、簽章與雜湊，禁止自動改抓最新版。
- 以維護者身分唯讀查核規則集通過，排程專用權杖與專用 App 維持待辦。驗收必須分別取得監看成功、獨立核准及專用來源的證據。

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
- The build installs pip 26.3.1 after PyPI hash, cooling-period and OSV checks, then removes the tools. The initial SBOM contained 57 components and the Python inventory matches the runtime lock. An independent Trivy scan found 14 OS package occurrences and zero Python occurrences. Count these separately from the two source images scanned automatically in G1. Final image vulnerability rescanning remains manual.
- A subsequent offline build used signed Alpine APKs pinned by SHA-256 to refresh busybox, busybox-binsh and ssl_client to 1.38.0-r13 and krb5-libs to 1.22.5-r0. Python also received sqlite-libs 3.54.1-r1. PostgreSQL runs as non-root without gosu. Trivy 0.77.0 found zero observations in each final filesystem using the same database. Source layers remain and G1 still blocks. If upstream removes an APK, review the replacement version, signature and hash before updating the lock. Never fall back to latest.
- Maintainer read-only ruleset checks passed. The scheduled credential and dedicated App remain pending. Require separate evidence for monitor success, independent approval and dedicated check origin.
