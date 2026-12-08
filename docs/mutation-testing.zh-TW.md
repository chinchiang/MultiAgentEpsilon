[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# 離線突變測試與性質測試

現有 30 個人工授權缺陷變體（`tests/test_adversarial_authorization.py` 的 `MUTATIONS`）持續保留。新增 `scripts/mutation_check.py` 自動以 Python AST 產生單一條件變更，檢驗測試是否確實攔截退化；Hypothesis 則產生輸入並縮減失敗反例。兩者用途不同，測試階段皆不需要外部服務、模型金鑰或 E2B。

## 安裝與執行

先依 README 建立 Python 3.12 環境，再安裝測試專用依賴：

```bash
python3 -I scripts/install_test_tools.py
.venv/bin/python -m pytest tests/test_security_properties.py tests/test_mutation_runner.py
.venv/bin/python -I scripts/mutation_check.py
```

首次安裝需要 PyPI、套件下載與 OSV 網路連線。`requirements-test.lock` 固定 Hypothesis／sortedcontainers／ruff 版本及 wheel SHA-256；安裝前核對名稱、來源、七天冷卻期、未撤回版本與漏洞結果，再以 wheel-only、no-deps、require-hashes 安裝。測試工具獨立於應用的 `requirements.lock`，不加入候選執行映像。安裝後突變與性質測試不使用網路；不是宣稱整套 G1／G2 安裝及安全管線均能離線運作。

## 範圍與判定

| 目標 | 自動突變範圍 |
|---|---|
| `security_harness/results.py` | `validate_cases`、`seeded_defects`、`decide` |
| `security_harness/github_http.py` | `strict_json`，不是整個 GitHub 傳輸層或發布器 |
| `security_harness/github_readonly.py` | `GitHubReader._url`、`GitHubReader.items`、`GitHubReader.check_source`（verifier、guard 與發布程式讀 GitHub 的共同入口：路徑範圍、分頁讀完、總數相符、check run 的來源 run 與 attempt） |
| `security_harness/preflight.py` | `validate_package_policy`、`check_metadata` |
| `security_harness/authorization.py` | `same`（oracle 的型別嚴格 JSON 比對） |
| `security_harness/isolation.py` | `verify_container`、`stop_candidate`（終止候選後結束其資料庫連線，並回報是否仍有敘述在執行） |
| `security_harness/scope.py` | `valid_remote_hosts`、`validate_model_roe`、`valid_deadline_policy`、`call_seconds`、`run_seconds` |
| `security_harness/supervision.py` | `child_environment`（子程序共用的基本環境與角色名稱）、`gated_command`、`register_group`、`release_gated_group`、`run_gated_subprocess`（子程序閘門協定：先登記程序群組再放行，以假程序測試） |
| `scripts/run_security.py` | `planned_configuration`（worker 核對評估者摘要與 RoE／政策雜湊） |
| `security_harness/llm/benchmark.py` | `bounded_text`、`validate_review`、`parse_review` |
| `security_harness/github_trust.py` | `validate_review`、`review_decision`、`approved_review`、`pr_commit_identities`、`validate_run_base`、`related_pull_path`、`same_branch`、`closed_before`、`base_relevant`、`RunBaseEvidence.validate`、`trusted_run`、`GitHubTrust.head_push`、`GitHubTrust.review_ids`、`GitHubTrust.baseline_approval`、`GitHubTrust.reverify_publication`（類別方法以 `類別.方法` 指名） |
| `security_harness/regression_inventory.py` | `parametrize_cases`、`case_count`、`check_count`、`declared_removals`、`floor_errors`（候選測試的檢查數下限與移除宣告） |
| `security_harness/trusted_publisher.py` | `validate_settings`、`reject_newer_runs`、`validate_pr`、`validate_evidence`、`validate_bundle`（預定的最後合併閘門：設定、PR、run 清單、證據與整包驗證） |
| `scripts/verify_required_check.py` | `verify`（App 部署前，審查者合併前執行的必要檢查來源核對） |
| `scripts/audit_merge_protection.py` | `ruleset_protections`（合併保護稽核與排程監看共用的規則集判斷） |
| `scripts/monitor_ruleset.py` | `assess`、`monitor`（線上規則集弱於稽核要求時回報漂移；讀不到時回報錯誤） |
| `security_harness/trust_scope.py` | `load`、`load_policy`（guard、verifier 與發布程式共用的信任範圍與信任政策） |
| `security_harness/lifecycle.py` | `resume_worker`、`SecurityRun.close`（worker 接續前的計畫核對；supervisor 把 worker 報告關成發布用證據的條件） |
| `security_harness/audit.py` | `AuditRun.finish`（延後收尾與缺少必要 gate 時的待定判定） |
| `security_harness/fixture_database.py` | `FixtureDatabase.create`（種子與 oracle 快照使用注入的資料庫連線） |
| `security_harness/guard_evidence.py` | `build`、`validate`（guard 證據格式，guard、CI 自我檢查與發布程式共用） |
| `scripts/check_publishable_evidence.py` | `check_guard`（PR run 必須有合格的 guard 證據，其他 run 不得有） |
| `security_harness/dependencies.py` | `identifier`、`findings_for`、`validate_evidence`（相依套件弱點掃描回應與證據） |
| `security_harness/scan_content.py` | `load_binary_allowlist`、`is_text`、`zip_extra`、`zip_central`、`zip_payloads`、`ContentInventory.account`、`ContentInventory.gunzip`、`ContentInventory.member`、`ContentInventory.add`（機密掃描前的封存展開與二進位審查） |

運算子涵蓋比較反轉、成員（`in`／`not in`）與身分（`is`／`is not`）反轉、含等號／不含等號的邊界、`and`／`or` 交換、否定條件反轉，以及刪除檢查敘述（把 `need(...)` 或 `raise Denied(...)` 換成 `pass`）。突變節點以 AST 走訪順序定位，巢狀且起點相同的同型節點（例如 `a and b or c`）不會混淆。只變更指定函式，每份快照一次只有一個突變；來源與測試先複製為固定快照，原始工作目錄不被改寫。基準與格式化對照只在第一份快照執行；突變則由最多 4 個 worker 平行處理（不超過 CPU 核心數），每個 worker 有自己的快照副本與暫存目錄，報告仍依原順序記錄。未涵蓋任意 AST 節點、任意程式或整個儲存庫。

突變子程序只選取純函式測試，模型命令列的子程序整合測試由完整 pytest 保留執行，不在禁止外部程序的突變子程序中重跑。supervisor 與 worker 兩端核對計畫摘要的測試需要真的子程序，同樣只在完整 pytest 執行。需要 gitleaks 執行檔的機密掃描測試（`tests/test_scan_coverage.py`）也只在完整 pytest 執行；`scan_content.py` 的突變改用不需 gitleaks、測試 ID 固定的 `tests/test_scan_content.py`。

每個目標先執行未修改的基準，以及只經 AST 重新格式化、沒有突變的對照；兩者必須通過且案例識別一致，否則停止，避免把格式差異當成成功攔截。突變子程序以失敗即停（`-x`）執行，基準與格式化對照仍完整執行。突變測試的 JUnit 必須存在、案例識別不重複且沒有錯誤／跳過。退出碼 1、有測試失敗，且案例都屬於基準案例才記為 `KILLED`（失敗即停，可只跑到第一個失敗）；正常全過且跑完全部基準案例才記為 `SURVIVED`，逾時為 `TIMEOUT`，收集失敗、缺少證據等為 `ERROR`。逾時與工具故障均不算攔截，任何存活、逾時或錯誤都使命令及 CI 失敗；空清單或超過 900 個突變也失敗，不截斷成假綠。

每個子程序最多 30 秒、CPU 25 秒、位址空間 2 GiB、資料段 1 GiB、輸出檔案 2 MiB、128 個檔案描述元，禁用核心傾印；整批上限 25 分鐘。任一 worker 失敗、整批逾時或收到中斷時，停止派送新突變並終止所有執行中的子程序群組，整批記為未完成。子程序使用隔離 Python、清空繼承憑證，並以 audit hook 禁止 socket 連線／綁定／DNS，以及 `subprocess`、`os.system`、`exec`、`posix_spawn`、`fork` 等所有外部程序啟動途徑。命令退出碼：0 全數攔截、1 有存活或逾時、2 參數錯誤、3 基礎設施錯誤。取消及逾時回收程序群組，暫存快照隨工作結束刪除。這是可信原始碼與固定運算子的測試護欄，**不是惡意候選程式的安全沙箱**。

## 證據與持續整合

報告位於 `artifacts/mutations/report.json`，含目標範圍、快照與來源雜湊、每個突變 ID／內容雜湊／結果、基準測試數、總數及分數。未完成時先保存 `INCOMPLETE`，正常完成才有 `COMPLETE` 與清理成功標記；工具錯誤記為 `ERROR`。原始分數為成功攔截數除以全部產生的突變數，不是產品安全分數或完整測試覆蓋率。等價突變亦須檢視原因，不能默默排除或算為成功攔截。

CI 在獨立的 `trusted-mutation-tests` job（35 分鐘上限）只執行可信評估器版本的突變測試，不取得候選檔案；最終必要檢查與發布器都要求該 job 成功，報告另存為 `trusted-mutations-*` artifact。本機報告本身未簽章。主機程序遭 SIGKILL／主機中斷時，報告可能停留 INCOMPLETE，不能當成成功。

Hypothesis 使用固定可重現設定、每項性質最多 80 個案例、停用範例資料庫；測試本身不連線。可重現反例另外寫成固定回歸。首輪已重現發布器接受浮點溢位 `1e309` 的問題，修正為拒絕巢狀非有限浮點數；並補上空白案例 ID、零覆蓋、精確有效期限、三項 finding、16 KiB 回應及 Unicode 變體選擇符邊界。

<a id="en"></a>

# Offline mutation and property testing

The existing 30 hand-authored authorization mutations (`MUTATIONS` in `tests/test_adversarial_authorization.py`) remain. `scripts/mutation_check.py` adds automatic single-predicate Python AST mutations to check whether tests detect regressions. Hypothesis generates inputs and shrinks failing examples. Neither test phase needs external services, model keys, or E2B.

## Installation and execution

After the README's Python 3.12 bootstrap, run the three commands in the Chinese section's command block (`install_test_tools.py`, the property/runner tests, `mutation_check.py`). Initial installation needs PyPI, wheel downloads, and OSV connectivity. `requirements-test.lock` pins Hypothesis/sortedcontainers/ruff and wheel SHA-256 hashes. Installation checks identity, origin, seven-day cooling, yanked artifacts, and vulnerabilities, then uses wheel-only/no-deps/require-hashes. Test tooling is separate from the application's requirements.lock and is not installed into the candidate runtime image. Subsequent mutation/property runs are offline; the entire dependency/security pipeline is not claimed to be offline.

## Scope and outcomes

Targets are results.py's validate_cases/seeded_defects/decide, github_http.py's strict_json, github_readonly.py's GitHubReader._url/items/check_source (the shared GitHub read path of the verifier, guard and publisher: path scope, complete paging, matching totals and a check run's source run and attempt), preflight.py's validate_package_policy/check_metadata, authorization.py's typed JSON comparison `same`, isolation.py's verify_container/stop_candidate (ending the candidate's database sessions after it is killed and reporting a statement still running), scope.py's valid_remote_hosts/validate_model_roe/valid_deadline_policy/call_seconds/run_seconds, supervision.py's gated_command/register_group/release_gated_group/run_gated_subprocess (the subprocess gate protocol: register the process group, then release it, tested with fake processes) and child_environment (the base environment every child shares, plus its role's names), run_security.py's planned_configuration (the worker's evaluator, RoE and policy digest checks), benchmark.py's bounded_text/validate_review/parse_review, and github_trust.py's validate_review, review_decision, approved_review, pr_commit_identities, validate_run_base, related_pull_path, same_branch, closed_before, base_relevant, RunBaseEvidence.validate, trusted_run, GitHubTrust.head_push, GitHubTrust.review_ids, GitHubTrust.baseline_approval and GitHubTrust.reverify_publication (class methods are named `Class.method`), lifecycle.py's resume_worker and SecurityRun.close (the worker's plan check before resuming, and the conditions under which the supervisor closes a worker's report into published evidence), audit.py's AuditRun.finish (the deferred finish and the pending decision when a required gate is missing), fixture_database.py's FixtureDatabase.create (the seed and oracle snapshots use the injected database connection), and regression_inventory.py's parametrize_cases/case_count/check_count/declared_removals/floor_errors (the candidate's check-count floor and declared removals), trusted_publisher.py's validate_settings/reject_newer_runs/validate_pr/validate_evidence/validate_bundle (the intended final merge gate: settings, pull request, run listing, evidence and whole-bundle checks), verify_required_check.py's verify (the required-check source verification reviewers run before merging until the App is deployed), audit_merge_protection.py's ruleset_protections (the ruleset rules shared by the merge-protection audit and the scheduled monitor), monitor_ruleset.py's assess/monitor (drift when the live ruleset is weaker than the audit requires, an error when it cannot be read), trust_scope.py's load and load_policy (the trust scope and trust policy shared by the guard, verifier and publisher), guard_evidence.py's build/validate (the guard evidence format shared by the guard, the CI self-check and the publisher), check_publishable_evidence.py's check_guard (a pull request run must carry valid guard evidence and any other run none), dependencies.py's identifier/findings_for/validate_evidence (the dependency vulnerability scan response and evidence), and scan_content.py's load_binary_allowlist/is_text/zip_extra/zip_central/zip_payloads/ContentInventory.account/ContentInventory.gunzip/ContentInventory.member/ContentInventory.add (archive expansion and binary review before the secret scan). This is not the entire publisher or repository. Operators invert comparisons/membership/identity, change inclusive boundaries, swap and/or, invert negation, and delete a check statement (a `need(...)` call or `raise Denied(...)` becomes `pass`). Mutated nodes are located by AST walk position, so nested same-type nodes starting at one column (such as `a and b or c`) are not confused. Each snapshot holds one mutation at a time, applied to a fixed source/test copy; the working checkout stays unchanged. Baselines and the normalized control run in the first snapshot; mutants are then spread over up to 4 workers (never more than the CPU count), each with its own snapshot copy and temporary directory, and the report keeps the original mutant order.

The mutation worker selects pure-function tests; the model CLI subprocess integration test remains in full pytest but is deselected inside the process-denying mutation worker. The tests of the supervisor's and worker's plan-digest checks need real subprocesses, so they also run only in full pytest. The secret-scan tests that need the gitleaks binary (`tests/test_scan_coverage.py`) also run only in full pytest; scan_content.py's mutants use `tests/test_scan_content.py`, which needs no gitleaks binary and has fixed test IDs.

Each target first passes both its original baseline and an AST-normalized, nonmutated control with identical test identities. Failure of either stops the campaign, preventing formatting-only false kills. Mutant runs stop at the first failure (`-x`); baselines and the normalized control still run in full. JUnit must exist, have unique case identities, and contain no errors/skips. Exit 1 with a failing test, every case belonging to the baseline, is KILLED (the run may stop at the first failure); a clean pass that ran every baseline case is SURVIVED. Timeouts are TIMEOUT; collection failures/missing evidence are ERROR. Neither infrastructure failures nor timeouts count as kills. Any survivor/timeout/error fails the command and CI. Empty or more-than-900 inventories fail rather than being silently truncated.

Each child has a 30-second wall deadline, 25-second CPU limit, 2 GiB address space, 1 GiB data segment, 2 MiB file limit, 128 descriptors, and no core dumps. Campaign deadline is 25 minutes. If any worker fails, the campaign deadline passes or the run is interrupted, no further mutant is handed out, every running child process group is killed, and the campaign is incomplete. Isolated Python receives no inherited credentials; an audit hook denies socket connect/bind/DNS and every external process-launch path (subprocess, os.system, exec, posix_spawn, fork). Exit codes: 0 all killed, 1 survivors or timeouts, 2 usage error, 3 infrastructure error. Cancellation/timeouts terminate the process group, and temporary snapshots are removed. These are guards for trusted code and fixed operators, **not a hostile-candidate sandbox**.

## Evidence and CI

artifacts/mutations/report.json records scope, snapshot/source hashes, mutant IDs/content hashes/outcomes, baseline counts, totals, and score. INCOMPLETE is written first; normal completion records COMPLETE and successful cleanup, while tool errors record ERROR. Raw score is killed/generated, not product security or full coverage. Equivalent mutations must be investigated, not silently excluded or counted as killed. SIGKILL/host failure can leave INCOMPLETE evidence, never a pass.

CI runs only the trusted evaluator's mutation tool in a separate `trusted-mutation-tests` job (35-minute limit) without the candidate; the final required check and the publisher require that job, and its report is kept as a `trusted-mutations-*` artifact. Local reports are unsigned. Hypothesis uses deterministic settings, at most 80 examples per property, and no example database or network. Reproduced failures also become fixed regressions. The first campaign reproduced publisher acceptance of floating-point overflow 1e309, now rejected even when nested, and added empty-case-ID, zero-coverage, exact-expiry, three-finding, 16 KiB, and Unicode variation-selector boundary regressions.
