[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# Python 3.14 與 PostgreSQL 17 最小化來源驗收

這是 Linux amd64 的獨立實驗。正式 G1 仍查核原始登錄站摘要。從專案根目錄執行，需有可信的完整 Git 歷史、已驗證的正式建置器、本機固定的兩個 3.14 流程來源映像、Docker 與 48 小時內的 Trivy 弱點庫。

1. 完成 [PostgreSQL 原型驗收](../postgres17/README.md)，將成功的 `acceptance.json` 路徑指定給 `PG_ACCEPTANCE`。
2. 執行 [3.14 整合驗證](../../README.md#開始執行) 的 `bash prototypes/python314/run.sh integration`，將開頭印出的暫存副本路徑指定給 `COMPAT_REPO`。只從該副本讀取 wheels，重新依正式鎖定檔核對雜湊。
3. 使用私有快取。首次下載加上 `--fetch`，後續可省略。若 Alpine 替換索引，必須保留原快照或獨立審查新摘要，不能跳過驗證。

```bash
.venv/bin/python -BI prototypes/python314/minimal.py artifacts/py314-cache \
  --fetch --wheels "$COMPAT_REPO/.state/runtime-wheels" --postgres "$PG_ACCEPTANCE"
```

建置器在無網路的受限容器中核對 APK 簽章，停用安裝指令稿，將套件安裝到新的根檔案系統。從 `scratch` 建置基底，只把已驗證的應用套件和橋接程式加入最終映像。非 root 驗收同時測試修正版和缺陷版的授權案例。容器結束後保留未標記映像。

[來源基準](source-baseline.json) 固定 PostgreSQL 79 筆、Python 16 筆發現與各 49 筆套件清冊的雜湊。驗收會核對 PostgreSQL 驗收紀錄的建置器、映像 ID、單一映像層和執行身分。掃描器版本、雜湊與弱點庫結構須一致。弱點庫可以更新，若來源清冊或發現有增減、替換或修補版本等欄位異動，須檢查 `source_checks` 並獨立審查基準更新。驗收不會自動覆寫基準。

參數錯誤會以 64 退出，不建立報告。退出碼 1 表示未完成，2 表示原型通過但正式判定仍為 `BLOCK`。判讀 2 時，須同時確認本次報告的 `prototype=PASS`、`stage=complete` 和 `decision=BLOCK`。請查看輸出目錄的 `acceptance.json`、`trace.json`、兩份 Python 清冊與 `postgres/comparison.json`。`changed` 表示版本不同，`absent` 表示候選清冊沒有該套件。兩者均需搭配成品重掃結果判讀。此流程不判定可觸及性，也不保證涵蓋直譯器、內嵌程式庫或所有建置工具。登錄站來源、簽章和正式發布仍需獨立驗證。詳見[追蹤紀錄](../../docs/security-recovery.zh-TW.md#zh-tw)。

## 兩種驅動共用的 ELF 盤點

上述命令及下方系統版命令皆自動執行 [ELF 盤點](elf_inventory.py)。查閱本次輸出目錄的 `elf-inventory.json`，以 `sha256sum elf-inventory.json` 比對 `acceptance.json` 的 `elf.inventory_sha256`。

- 掃描本次建置實際準備的所有 wheel（含建置工具）及執行用 APK。依檔案開頭的 ELF 識別碼辨識一般檔案。每筆記錄來源套件、套件版本、封裝摘要、檔案路徑及 SHA-256。套件版本只代表封裝版本。
- 自容器外讀取成品的 Docker 匯出資料，核對映像 ID、基底及成品兩層的未壓縮摘要。第一層的 ELF 必須完全對應 APK，第二層必須完全對應執行用 wheel。來源不明、遺漏、替換、基底檔案被遮蔽、建置工具含 ELF 或不支援的配置均會中止驗收。
- 另在隔離行程匯入 `probe_imports` 所列模組，從 `/proc/self/maps` 取可執行的檔案映射。這是單次觀測，`loaded=false` 不代表永遠不會載入。載入狀態來自容器內，檔案雜湊由容器外獨立核對。
- `APK_PACKAGE` 表示由 APK 套件層級掃描涵蓋。wheel 中的 ELF 一律列為 `REVIEW_REQUIRED`。即使 `native.status=SYSTEM_VERIFIED`，仍應檢查 `elf.status`。編譯器註記 `gcc_comment_versions` 不能用來判定內嵌函式庫版本或修補狀態。

目前限此 Linux x86_64 雙層原型，不遞迴解開檔案內的其他封裝，也不拆解靜態連結的程式碼。未選入建置的快取檔案、測試工具與 PostgreSQL 伺服器映像不在此清冊內。

## CPython 3.14.11 本機安全回補

`--stdlib-fixes CACHE` 可搭配任一驅動。以下命令同時啟用修補 PyO3 的原始碼建置及系統 libpq。從專案根目錄執行，首次以 `--fetch` 建立私有快取，後續離線驗收省略該旗標。前置條件及資源需求見下節。

```bash
.venv/bin/python -BI prototypes/python314/minimal.py artifacts/py314-system-cache \
  --source-core artifacts/py314-core-cache --stdlib-fixes artifacts/py314-stdlib-cache \
  --fetch --wheels "$COMPAT_REPO/.state/runtime-wheels" --postgres "$PG_ACCEPTANCE"
```

[回補清冊](stdlib-fixes.json) 記錄公告、CPython 3.14 分支提交、原始檔案、下載檔案及回補結果的 SHA-256。建置在 APK 驗章後、基底封裝前替換三個純 Python 模組，移除三個舊快取。`asyncio/base_events.py` 只取指定提交的安全修補區段。任何輸入或輸出摘要不符、模組缺漏或出現其他同名位元組碼都會中止建置。

主機需有支援 `req -addext` 的 OpenSSL。驗收建立未回補的對照成品，以暫時憑證、容器內迴路介面及記憶體資料檢查 IP 與憑證不符、HTTP 回應長度衝突及 TLS 切換時的緩衝資料移交。`stdlib-behavior.json` 中對照組三項都須為 `false`，所有回補映像都須為 `true`。工具鏈須先通過檢查才編譯。

`stdlib-comparison.json` 記錄一般檔案與連結清冊的前後摘要、數量及異動路徑。核對鎖定 APK 時，僅允許移除 7 個 ensurepip 檔案、產生 6 個 APK 資料庫與設定檔，以及工具鏈的 307 個固定 BusyBox 連結。主機從 Docker 匯出資料核對檔案內容或連結目標、類型、權限及擁有者。回補只允許替換三個模組並移除三個快取，應用層摘要須與對照組一致。兩份報告的 SHA-256 記錄於 `stdlib.reports`，驗收結束前再核對。

核對 `artifacts/stdlib314-*/acceptance.json` 的 `stdlib.status=LOCAL_BACKPORT`。基底、成品和啟用原始碼建置時的工具鏈須分別核對三個模組的檔案摘要，實際匯入函式的程式碼物件須與現場編譯的原始碼相符。原始 APK 與套件清冊仍顯示 3.14.11-r0。這是專案本機變更，會使 APK 所記錄的部分檔案與磁碟內容不同，不能據此宣稱發行版已修補。更新已簽署的 APK 後，須重新審查清冊與移除已上游修補的項目。

## 從原始碼建置 pydantic-core

沿用前置條件，使用兩份私有快取。首次執行以 `--fetch` 補齊缺少的輸入。準備完成後移除此旗標，從本機快取離線建置。需能使用 6 個 CPU、6 GiB 容器記憶體限額與 3 GiB 暫存檔案系統。

```bash
.venv/bin/python -BI prototypes/python314/minimal.py artifacts/py314-system-cache \
  --source-core artifacts/py314-core-cache --fetch \
  --wheels "$COMPAT_REPO/.state/runtime-wheels" --postgres "$PG_ACCEPTANCE"
```

`--source-core` 自動啟用系統 libpq。以[原型建置清冊](core-inputs.json)核對 Pydantic 2.14.4、pydantic-core 2.50.5 原始碼及 maturin 1.17.3 的 PyPI 摘要。只在暫存執行用鎖定檔替換 Pydantic 配對，正式鎖定檔維持原狀。依原始碼內的 `Cargo.lock` 驗證 101 份 crates.io 封裝，要求 PyO3 系列一律為 0.30.1。

工具鏈映像使用 55 個離線驗章的 Alpine APK。另核對 maturin wheel 內附的 CycloneDX 清冊，掃描工具及其 324 個相依套件。只有編譯容器掛載這個工具。編譯使用隔離的無網路、非 root 容器，根檔案系統唯讀，暫存區允許執行 Rust 建置程式。成品使用的 pydantic-core wheel 須符合[預期雜湊](core_build.py)，內附清冊須與 Cargo.lock 的相依名稱、版本及雜湊完全一致。更新時須重新審查並重建。保留無標籤的本機映像。

核對 `artifacts/core314-*/acceptance.json` 的 `core`、`elf` 和 `native`，以及 `compiler-findings.json`、`maturin-findings.json`、`cargo-findings.json` 和 `runtime-findings.json`。若兩份 PyO3 公告再次出現便中止驗收。其他工具鏈與 Rust 鎖定檔的發現獨立列管。任何缺漏的套件涵蓋、非預期 wheel、額外的 wheel ELF 或未載入預期的系統 libgcc 都會中止驗收。鎖定檔包含未必會編入成品的相依套件，無法據此確認程式碼可觸及性。即使功能通過，正式決策仍為 `BLOCK`。

## 系統 libpq 替代原型

沿用上述前置條件，使用獨立快取。首次補齊缺少的 APK 時加上 `--fetch`，備妥快取後省略。預設流程保留內嵌版供對照。

```bash
.venv/bin/python -BI prototypes/python314/minimal.py artifacts/py314-system-cache \
  --system-libpq --fetch --wheels "$COMPAT_REPO/.state/runtime-wheels" --postgres "$PG_ACCEPTANCE"
```

`--system-libpq` 只從暫存執行用鎖定檔排除 `psycopg-binary`，保留 `psycopg` 3.3.6 與其餘版本和雜湊。從 [PostgreSQL 原型鎖定檔](../postgres17/inputs.json) 引用同一份 Alpine main 索引的 `libpq` 19.0-r1。伺服器仍是 PostgreSQL 17。主機驗收工具及正式 3.12 鎖定檔維持原狀。

在 `artifacts/system314-*/acceptance.json` 核對 `driver=system`、`native.status=SYSTEM_VERIFIED`、`native.implementation=python`、兩份函式庫來源紀錄及授權案例。驗收檢查執行環境沒有 psycopg 二進位套件，並將載入的 libpq、libcrypto、libssl 路徑與 SHA-256 對照鎖定 APK。更新 APK 時需重新核對 [system_libpq.py](system_libpq.py) 中的來源版本及檔案摘要。此路徑使用實際 APK 清冊和掃描結果，省略內嵌版的推估報告。功能通過仍回傳 2 且正式判定維持 `BLOCK`。

## 內嵌函式庫（預設）

同一命令會核對已鎖定的 x86_64 musllinux `psycopg-binary` 3.3.6 wheel。變更 wheel 時須重新審查 [native.py](native.py) 中的摘要、auditwheel 名稱拆分與版本對照。缺少、增加或替換函式庫、載入清單不符、掃描套件不全均會中止驗收。

- `native.cdx.json` 包含 12 個檔案的 SHA-256。隔離容器匯入 psycopg 後，核對 `/proc/self/maps` 中的路徑與安裝檔案，逐檔與 wheel 比對。這只證明該次載入，無法判定特定函式可觸及性。
- `native-projection.cdx.json` 將 auditwheel 的 11 筆宣告依檔名與數量推估為 7 個 Alpine 套件。來源分支不明，暫用執行環境的 3.25 分支查詢，不能當成實際安裝清冊。另由 `psycopg.pq.version()` 確認 libpq 18.6，因缺少封裝資訊，未納入 APK 比對。
- `native-matches.json` 記錄同一份 Trivy 弱點庫的推估結果。按套件及公告計數，同一公告可出現多次。即使功能驗收完成，仍須檢查 `acceptance.json` 的 `native.status=REVIEW_REQUIRED`、證據摘要及未比對項目，維持正式阻擋。

<a id="en"></a>

# Minimal Python 3.14 and PostgreSQL 17 source validation

This isolated Linux amd64 experiment leaves G1 checking the original registry digests. Run from the repository root with full trusted Git history, a verified baseline builder, both pinned 3.14 workflow source images locally available, Docker and a Trivy database less than 48 hours old.

1. Complete [PostgreSQL prototype acceptance](../postgres17/README.md#en) and set `PG_ACCEPTANCE` to the successful `acceptance.json` path.
2. Run `bash prototypes/python314/run.sh integration` as described in the [3.14 instructions](../../README.md#run-the-pilot) and set `COMPAT_REPO` to the printed checkout path. Only its wheels are used and their hashes are checked against the baseline locks.
3. Use the command above with a private cache. Supply `--fetch` on first use. If Alpine replaces the index, retain the original snapshot or review new digests independently. Keep verification enabled.

A restricted offline builder verifies APK signatures, disables installation scripts and creates a fresh root filesystem. The base starts from `scratch`. Only verified application packages and bridge files are added to the final image. Non-root checks exercise authorization on fixed and vulnerable variants. Untagged images remain after container cleanup.

The [source baseline](source-baseline.json) pins 79 PostgreSQL and 16 Python findings and hashes of both 49-package inventories. Validation checks the PostgreSQL acceptance record against the builder, image ID, single layer and runtime user. Scanner version, digest and database schema must match. A newer database is allowed. For inventory changes, additions, removals, replacements or metadata changes including fixed versions, inspect `source_checks` and independently review any baseline update. Validation never rewrites the baseline.

Invalid arguments exit with 64 before creating a report. Exit 1 indicates incomplete validation. Exit 2 means the prototype passed while the formal decision stays `BLOCK`. For exit 2, also require `prototype=PASS`, `stage=complete` and `decision=BLOCK` in this run’s report. Inspect `acceptance.json`, `trace.json`, both Python inventories and `postgres/comparison.json` in the output directory. Interpret `changed` (different version) and `absent` (missing from candidate inventory) alongside rescan results. This does not determine reachability or guarantee coverage of the interpreter, bundled libraries or all build tools. Registry provenance, signing and formal release require independent verification. See the [tracking record](../../docs/security-recovery.zh-TW.md#en).

## ELF inventory for both drivers

Both commands automatically run the [ELF check](elf_inventory.py). Compare `sha256sum elf-inventory.json` in the output directory with `elf.inventory_sha256` in `acceptance.json`.

- All staged wheels including build tools and all runtime APKs are scanned for regular files with ELF magic bytes. Each record identifies the parent package, package version, archive digest, file path and SHA-256. The version identifies only the parent package.
- The host reads the Docker image export and checks the image ID and both uncompressed layer digests. The first layer must match the APK ELF files exactly and the second must match runtime wheel ELF files. Unknown, missing, replaced or shadowed base files, native build tools and unsupported layouts abort validation.
- A separate isolated process imports `probe_imports` and reads executable file mappings from `/proc/self/maps`. A single observation of `loaded=false` cannot rule out future loading. Load status comes from inside the container. File digests are independently checked outside it.
- `APK_PACKAGE` indicates package-level APK coverage. All wheel ELF files carry `REVIEW_REQUIRED`. Check `elf.status` even when `native.status=SYSTEM_VERIFIED`. Compiler hints in `gcc_comment_versions` cannot establish a bundled library version or patch status.

Scope is the two-layer Linux x86_64 prototype. The check does not unpack nested archives or distinguish statically linked code. Unselected cache files, test tools and the PostgreSQL server image are outside this inventory.

## Local CPython 3.14.11 security backports

Use `--stdlib-fixes CACHE` with either driver. The command above combines the PyO3 source fix with system libpq. Use `--fetch` for initial private cache population and omit it for offline validation. The next section lists resource requirements.

The [backport inventory](stdlib-fixes.json) pins advisory IDs, CPython 3.14 commits and SHA-256 digests for original, downloaded and patched files. After APK signature verification and before packaging the base, the build replaces three pure Python modules and removes their stale bytecode. Only the security hunk is taken from the asyncio commit. Wrong digests, missing files and additional matching bytecode abort the build.

The host needs OpenSSL with `req -addext`. Validation builds an unpatched runtime control. A temporary certificate, container loopback and in-memory fixtures check IP identity mismatch, conflicting HTTP response lengths and buffer transfer during TLS upgrade. In `stdlib-behavior.json` all three checks must be `false` for the control and `true` for every patched image. The toolchain must pass before compilation.

`stdlib-comparison.json` records before and after inventory hashes, counts and changed paths for files and links. The locked APK comparison permits only seven ensurepip omissions, six generated APK database and configuration files and 307 pinned BusyBox links in the toolchain. The host checks content or link targets, type, mode and ownership from Docker exports. Only three module replacements and three bytecode removals are allowed. The application layer digest must match the control. Validation records both report digests under `stdlib.reports` and checks them again before completion.

Check `stdlib.status=LOCAL_BACKPORT` in `artifacts/stdlib314-*/acceptance.json`. The base, runtime and any source-build toolchain must match the patched source digests and the imported functions must match code objects compiled from that source. The original APK and inventory retain 3.14.11-r0. These local changes diverge from the APK file records and do not establish a distribution fix. Review the inventory and retire superseded backports when upgrading the signed APKs.

## Building pydantic-core from source

Use the prerequisites above and two private caches. Run the `--source-core` command above with `--fetch` to populate missing inputs. Omit that flag for offline rebuilds. Allow six CPUs, a 6 GiB container memory limit and a 3 GiB temporary filesystem.

This option enables system libpq. The [prototype inventory](core-inputs.json) pins PyPI digests for Pydantic 2.14.4, the pydantic-core 2.50.5 source and maturin 1.17.3. Only the temporary runtime lock replaces the Pydantic pair. Formal locks stay unchanged. The source Cargo.lock pins 101 crates.io archives. All PyO3 family members must be 0.30.1.

The toolchain image uses 55 Alpine APKs with offline signature verification. The maturin wheel supplies a separate CycloneDX inventory covering the tool and 324 dependencies. Only the compiler container mounts the tool. Compilation runs without networking under a non-root user with a read-only root and executable temporary storage for Rust build scripts. The built pydantic-core wheel must match the [expected digest](core_build.py) and its embedded inventory must match all Cargo.lock dependency names, versions and hashes. Independently review updates and reproduce the build. Untagged images remain local.

Inspect `core`, `elf` and `native` in `artifacts/core314-*/acceptance.json` alongside `compiler-findings.json`, `maturin-findings.json`, `cargo-findings.json` and `runtime-findings.json`. Either targeted PyO3 advisory aborts validation. Other toolchain and Rust lock findings remain separate. Missing package coverage, unexpected wheels, additional wheel ELF files or failure to load the expected system libgcc abort validation. Lock entries may include dependencies absent from the binary and cannot establish reachability. Functional success retains a formal `BLOCK`.

## System libpq prototype

Use the same prerequisites and the separate cache in the `--system-libpq` command above. Add `--fetch` to populate missing APKs and omit it for offline runs. The default remains the bundled control.

Only the temporary runtime lock excludes psycopg-binary. It preserves psycopg 3.3.6 and all remaining pins and hashes. The [PostgreSQL prototype lock](../postgres17/inputs.json) supplies libpq 19.0-r1 from the same Alpine main index. PostgreSQL 17 remains the server. Host validation tools and formal 3.12 locks are unchanged.

In `artifacts/system314-*/acceptance.json`, check `driver=system`, `native.status=SYSTEM_VERIFIED`, `native.implementation=python`, both library source records and authorization cases. Validation checks for absent binary psycopg packages and compares loaded libpq, libcrypto and libssl paths and SHA-256 hashes against pinned APKs. Review sources and digests in [system_libpq.py](system_libpq.py) when updating APKs. This path scans the installed APK inventory and omits bundled projections. Functional success still returns 2 with a formal `BLOCK` decision.

## Bundled libraries (default)

The same command checks the pinned x86_64 musllinux psycopg-binary 3.3.6 wheel. Review the digest, auditwheel name splits and version mapping in [native.py](native.py) whenever the wheel changes. Missing, extra or replaced files, mismatched loaded paths or incomplete package coverage abort validation.

- `native.cdx.json` lists SHA-256 hashes for 12 files. After importing psycopg inside an isolated container, validation checks paths in `/proc/self/maps` and compares installed files against the wheel. This demonstrates loading during the probe only. Function reachability remains unknown.
- `native-projection.cdx.json` maps 11 auditwheel declarations to seven inferred Alpine packages by filename and count. It models the runtime 3.25 branch because the source branch is unknown. Keep this projection separate from the installed inventory. `psycopg.pq.version()` reports libpq 18.6, excluded from APK matching because package metadata is missing.
- `native-matches.json` records projections against the same Trivy database. Each package and advisory pair counts once, so an advisory may repeat. Even after functional completion, inspect `native.status=REVIEW_REQUIRED`, evidence digests and unscanned items in `acceptance.json`. The formal gate remains blocked.
