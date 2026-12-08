[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# 掃描覆蓋、資源限制與取消驗收

## 掃描契約

工作樹與 subject manifest 共用檔案清冊。G2 額外掃描**候選 HEAD 可達的全部 Git blobs**，包括從工作樹移除的舊內容；不將其他本地分支、遠端不可得物件算入本次覆蓋。報告保存 history_head、history_blobs 與 finding 的 object_id，結束前再次核對 HEAD。

支援 UTF-8 文字及以 magic 辨識的 gzip、zip、ustar。壓縮成員只讀入平坦掃描快照，絕不依 archive 路徑解壓至檔案系統。未經審查的二進位、加密 ZIP、link／特殊成員、不安全路徑、壞檔與超限皆產生 G2 ERROR／INCOMPLETE，不能當成零 findings 通過。二進位內容若其 SHA-256 已經審查列入 evaluator 端的 `security/binary-allowlist.json`，則改以 ASCII／UTF-16LE 可讀字串掃描（報告的 reviewed_binaries 計數），內嵌的明文機密仍會被找到；內容一改就須重新審查。這不代表支援任意編碼、加密或所有封裝格式。

報告區分 selected_files／selected_bytes、scanned_leaves／scanned_bytes、expanded_bytes、archives 與 history_blobs。政策要求 COMPLETE、unsupported_files=0 及與 gate 相符的檔案數；單獨填入正數 coverage_count 不足以放行。

## 硬上限

| 項目 | 上限 |
|---|---|
| 工作樹檔案數／單檔／總輸入 | 20,000／20 MiB／64 MiB |
| Git 歷史 blobs／原始 blob 總量 | 20,000／128 MiB |
| 工作樹＋歷史＋展開內容累計讀取 | 64 MiB（壓縮前後皆計費） |
| Archive 巢狀深度／成員 | 3／2,000 |
| 外層管線執行期限 | 600 秒；AUTH 另有 120 秒期限 |
| Worker 與其子程序 | 每程序資料記憶體 512 MiB、虛擬位址 8 GiB、CPU soft/hard 120/125 秒、單一輸出檔 64 MiB、256 descriptors、禁用 core dump |
| 候選／資料庫容器 | 各 1 CPU、512 MiB、128 PIDs；既有唯讀 root 與無網路限制 |
| HTTP 通道 | 16 KiB request、64 KiB body、128 KiB envelope；每個請求的 host bridge 期限 8 秒（容器內 socket 逾時 3 秒），整輪評估 45 秒；橋接請求超過期限時，清理後以新的容器與 schema 整輪重跑一次（不重試單一請求）；整輪期限另以 RoE `max_seconds` 扣除 10 秒保留時間為上限，剩餘預算不足以再跑同樣長的一輪時不重跑，避免第二輪被外層逾時截斷；隔離證據的 `bridge_attempts` 記錄次數；仍逾時則 AUTH 記為 `TIMEOUT` 並 BLOCK，理由為 `AUTH: TIMEOUT`；候選 tmpfs 16 MiB |

較大的虛擬位址上限供 Gitleaks 的 WebAssembly 引擎保留位址；不等於允許每程序寫入 8 GiB 資料。過小的 RLIMIT_AS 會讓掃描器無法啟動，因此另以 RLIMIT_DATA 約束資料記憶體。來源清冊、展開量及 scanner report 另有獨立上限。

執行期限到達或收到取消後，另有有界終止／清理寬限（最多約 36 秒）。Docker 清理逾時或任何清理失敗皆 BLOCK，保留 owner 標記供重試，不宣稱已清除。

## 取消與孤兒回收

`run_security.py` 的 CLI 啟動外層 supervisor，整個 G1／G2／AUTH worker 使用獨立 process group。supervisor 擁有 `.state/runs/<run-id>` 標記與短路徑暫存目錄；短路徑避免 PostgreSQL Unix socket 超過 Linux 限制。worker 只收到共用的基本環境（[`supervision.py`](../security_harness/supervision.py)：`PATH`、`HOME`、使用者、語系、代理與 CA，名稱須完全相符）加上 docker 設定，及專屬 `TMPDIR`，不含 `GH_TOKEN`、供應商金鑰或 `PG*` 設定；其子程序（gitleaks、git、docker、isolation worker）都由此環境衍生。同一個 uid 下被入侵的 worker 仍有其他途徑取得秘密，見[可信執行的執行邊界](trusted-execution.zh-TW.md)。

- worker 與模型 worker 共用 [`supervision.py`](../security_harness/supervision.py) 的受監督執行：先以 `groups/<pid>.json`（PID、start ticks、boot ID、UID，fsync 後）持久登記，才透過閘門放行；supervisor 的期限上限由角色提供（security 為 RoE 的 600 秒）。收尾協定也在同一處：持有清理鎖、訊號處理器仍有效時，清除角色的外部資源（security 為容器），先寫阻擋檢查點再刪執行清冊，最後寫入最終證據；清理紀錄的鍵兩個角色相同。
- SIGTERM／SIGINT／SIGHUP／deadline：終止整個程序群組，依 run label 刪除容器，再刪除本輪暫存目錄。
- Supervisor 被 SIGKILL：沒有任何程式能在 SIGKILL 中執行 finally；須由 `scripts/cleanup_runs.py` 回收。模型 worker 以 supervisor 保留的 stdin 作為 lifeline，讀到 EOF 即自行取消，不必等 janitor 才停止付費呼叫。它比對 PID、start time、boot ID 與 UID，只回收已死亡 owner，不觸碰其他仍在執行的 run；依擁有者標記的 operation 分派 security 或模型復原，兩者都先停止登記的程序群組，並以 flock 避免同一 run 被並行回收。
- Docker daemon 很慢時，`docker run` 可能在 CLI 逾時、cleanup 刪除 run 目錄之後才真正建立容器，依 run label 的清理因此找不到它。janitor 最後會列出所有 `epsilon.isolated=true` 容器，移除建立超過 10 分鐘、且不屬於本 root 仍存活之 run 的容器（缺少 run label 者亦同）；未滿 10 分鐘的容器可能屬於同主機另一個 checkout，一律保留。Docker 查詢或移除失敗時，janitor 仍回報其他已回收的 run，並以 exit 1 列出 `containers` 失敗項目。
- CI 的 always 清理步驟與後續任務可執行 janitor；若 runner 本身也被立即摧毀，需 runner／環境生命週期負責容器銷毀，不能以本機 finally 保證。
- Worker 的 ALLOW 在清理前只是 pending_decision；對外 decision 維持 BLOCK。supervisor 清理成功後才正式放行，避免先發布綠燈再發現殘留資源。
- worker 綁定 supervisor 的計畫（見[信任執行](trusted-execution.zh-TW.md)第 7 點）：計畫摘要不符時以 exit 2 結束，supervisor 記為 `PlanMismatch` 並 BLOCK；worker 改動報告中的計畫欄位時，supervisor 一樣 BLOCK，並還原為自己的值。

```bash
.venv/bin/python -I scripts/cleanup_runs.py
.venv/bin/python -m pytest --junitxml=artifacts/coverage-lifecycle-pytest.xml
.venv/bin/python -I scripts/run_security.py
.venv/bin/python -I scripts/expect_block.py
```

2026-10-04 當時的本地回歸：125 passed，0 failures/errors/skips，1 項既有 Starlette 棄用警告。包含壓縮機密、已刪除的壓縮歷史機密、壓縮炸彈／巢狀／路徑穿越、完整狀態 AUTH 變體、真實程序群組 timeout，以及帶真實無網路容器的 SIGTERM／SIGINT／SIGKILL 回收。

## 遠端合併保護（2026-10-04～05 歷史紀錄）

> 本節記錄當時的觀測，已不是現況：main 現由規則集 24512048 保護，CatGrocery 已具 write 權限，首次基準遷移已於 2026-10-06 完成。現況與剩餘工作以[里程碑狀態](milestone-status.zh-TW.md)為準。

`scripts/audit_merge_protection.py` 是唯讀設定稽核，**不是行為驗收通過證明**。它保留六種尚未執行的 probe，回傳 BLOCK，不用管理員讀取結果代替普通開發者實測。

2026-10-04 再次觀測：main 未受保護、rulesets 為空、作者為唯一 collaborator／baseline reviewer。嘗試建立 disabled 規則草稿也得到 `403 Resource not accessible by integration`；沒有啟用或改動 main 保護。

完成前提：

1. 目前 GitHub 連線需要可寫儲存庫 Administration 的 integration 權限；repo 回傳使用者 admin=true 並不等於 integration 具有此 API 權限。
2. 提供並授權一位非作者的 reviewer，以及普通 Write 身分（可由同一人兼任），更新 reviewer／CODEOWNERS 並完成獨立核准。
3. 部署可信必要檢查來源：平台可用的 required workflow，或外部獨立 GitHub App 驗證 evaluator、candidate SHA、事件、run attempt 與完整證據。Actions app ID 15368 + 同名 check 不足以達成。
4. 先完成可信基準導入與 check/head 綁定，再啟用保護；不得將尚未審查的 PR 自行合併來繞過此步。
5. 以非管理員驗證直接 push 拒絕、未核准政策修改拒絕、偽造同名 check 無效、換 head 舊核准失效、撤回核准重新阻擋，以及合法獨立核准成功。

本輪管理權限拒絕屬 GitHub API 授權問題，並非自動核准審查拒絕。遠端 CI 成功也不代表上述保護已生效。

2026-10-05 再次查核：主分支仍未受保護，沒有啟用的規則集或可用的獨立審查者。以停用狀態建立供審查的規則草稿仍收到 GitHub API 的 `403 Resource not accessible by integration`。本次未建立或啟用任何遠端規則；這是 GitHub 連線的權限限制，不是工具自動核准審查拒絕。

（歷史紀錄；CatGrocery 已於 2026-10-07 接受邀請，現為具 write 權限的協作者。）使用者指定的獨立審查者 `CatGrocery` 已加入候選分支的 `security/trust-policy.json` 與 `.github/CODEOWNERS`。GitHub 查得其目前只有讀取權限；管理者仍須授予適當的寫入審查權限並完成可信基準的審核與部署。候選分支的設定不會自動改變主分支所使用的可信政策，也不等同已取得核准。本輪沒有寄送邀請或審查通知。

<a id="en"></a>

# Scan coverage, resource limits, and cancellation acceptance

The worktree and subject manifest share an inventory. G2 also scans all Git blobs reachable from the candidate's own HEAD, including deleted content, but does not claim other branches or unavailable remote objects. Evidence records history head, blob count, finding object IDs, and rechecks HEAD before completion.

UTF-8, magic-identified gzip/ZIP/ustar, and bounded archive metadata are supported. Members enter a flat scan snapshot; archive paths are never extracted directly onto the host. Unreviewed binaries, encrypted ZIPs, links/special members, unsafe paths, corruption, and limits produce ERROR/INCOMPLETE. Reviewed binary SHA-256 values permit ASCII/UTF-16LE string scanning and increment `reviewed_binaries`; changing bytes requires new review. This does not cover arbitrary encryption/encoding/formats.

Coverage separately records selected files/bytes, scanned leaves/bytes, expanded bytes, archives, and history blobs. Policy requires COMPLETE, zero unsupported files, and matching gate counts; a positive count alone is insufficient.

| Resource | Hard bound |
|---|---|
| Worktree files / single file / total input | 20,000 / 20 MiB / 64 MiB |
| History blobs / raw history bytes | 20,000 / 128 MiB |
| Cumulative worktree/history/expanded reads | 64 MiB, counting compressed and expanded input |
| Archive nesting / members | 3 / 2,000 |
| Pipeline / AUTH deadline | 600 / 120 seconds |
| Per-process worker limits | 512 MiB data, 8 GiB virtual address, CPU soft/hard 120/125 s, 64 MiB output file, 256 descriptors, no core dumps |
| Each candidate/database container | 1 CPU, 512 MiB, 128 PIDs, networkless; read-only candidate root |
| HTTP | 16 KiB request, 64 KiB body, 128 KiB envelope; an 8-second host bridge deadline per request (the in-container socket timeout is 3 seconds) and 45 seconds per evaluation; when a bridge request runs past its deadline the whole evaluation is repeated once after cleanup, in new containers on a new schema (a single request is never retried); the evaluation deadline is also capped at RoE `max_seconds` minus a 10-second reserve, and no repeat runs when the remaining budget cannot cover another attempt as long as the first, so the outer timeout never cuts a second attempt short; and `bridge_attempts` in the isolation evidence records the count; a second timeout records AUTH as `TIMEOUT` and blocks with the reason `AUTH: TIMEOUT`; 16 MiB candidate tmpfs |

The larger address-space reservation supports Gitleaks' WebAssembly engine; it is not permission to write 8 GiB of data. RLIMIT_DATA separately constrains data memory. Inventory, expansion, and scanner reports have their own caps. Termination/cleanup has a bounded grace period of approximately 36 seconds. Cleanup errors or Docker timeouts block and retain owner markers for recovery.

The supervisor owns `.state/runs/<run-id>` and short temporary paths suitable for PostgreSQL Unix sockets. The worker runs in its own process group and receives only the shared base environment (`security_harness/supervision.py`: `PATH`, `HOME`, user, locale, proxy and CA settings, matched by exact name) plus the docker configuration and its own `TMPDIR`: never `GH_TOKEN`, provider keys or `PG*` settings. Its children (gitleaks, git, docker, the isolation worker) derive their environment from it. A compromised worker under the same uid has other ways to reach secrets; see the [execution boundary](trusted-execution.zh-TW.md#en). The security and model workers share the supervised run in `security_harness/supervision.py`: each is registered durably in `groups/<pid>.json` (PID, start ticks, boot ID and UID, after fsync) before the gate releases it, and the role supplies the deadline ceiling (600 seconds from the RoE for security). The finalization protocol lives there too: under the cleanup lock and with the signal handlers still installed, it releases the role's external resources (containers for security), writes a blocking checkpoint before removing the run inventory, and then writes the final evidence; both roles share the same cleanup record keys. SIGTERM/SIGINT/SIGHUP/deadline kill the group, remove containers by unique run label, and remove owned temporary state. SIGKILL cannot execute `finally`; the model worker treats EOF on the stdin the supervisor keeps open as a lifeline and cancels itself, so paid calls stop without waiting for a janitor. `cleanup_runs.py` later matches PID, start time, boot ID, and UID and reaps only dead owners, dispatching on the owner marker's operation to the security or model recovery; both stop the registered process groups first, and a flock keeps two janitors off the same run. A slow daemon can create a container after the CLI timed out and cleanup removed the run directory, so run-label cleanup misses it; the janitor finally lists every `epsilon.isolated=true` container and removes those older than 10 minutes that do not belong to a live run of this root (including ones without a run label). Younger containers may belong to another checkout on the host and are kept. A failed Docker query or removal still reports the other reaped runs and exits 1 with a `containers` failure entry. CI `always` cleanup and later tasks can run the janitor. Destruction of the runner itself needs platform lifecycle cleanup. A worker's ALLOW remains pending/BLOCK until cleanup completes. The worker is bound to the supervisor's plan (item 7 of [trusted execution](trusted-execution.zh-TW.md#en)): on a plan-digest mismatch it exits 2, which the supervisor records as `PlanMismatch` and blocks; if the worker changes the report's plan fields, the supervisor also blocks and restores its own values.

```bash
.venv/bin/python -I scripts/cleanup_runs.py
.venv/bin/python -m pytest --junitxml=artifacts/coverage-lifecycle-pytest.xml
.venv/bin/python -I scripts/run_security.py
.venv/bin/python -I scripts/expect_block.py
```

Historical 2026-10-04 acceptance had 125 passes, no failures/errors/skips, and one existing Starlette warning. It included archived and deleted-history secrets, bombs/nesting/traversal, full-state AUTH mutations, actual process-group timeouts, and SIGTERM/SIGINT/SIGKILL with real networkless containers.

## Historical remote observations and current prerequisites

The October 4–5 observations of unprotected main, empty rulesets, only an author reviewer, and Administration API 403 are historical. Main now has active ruleset 24512048; CatGrocery has write access, and the initial migration completed October 6. See [current status](milestone-status.zh-TW.md#en).

`audit_merge_protection.py` is a read-only configuration audit, not a developer-role behavioral proof. Its six unexecuted probes remain NOT_RUN and acceptance stays BLOCK. User admin role does not grant a connector Administration API permission. A dedicated source must validate repository, evaluator/candidate SHA, event, attempt, and evidence; shared App 15368 plus a check name is insufficient. Complete trusted baseline/source binding before enforcement, with actual independent write-capable review.

Use a non-admin identity to verify direct-push denial, unapproved policy-change denial, forged-check rejection, stale-head rejection, rechecking dismissed approvals, and legitimate approval success. Preserve actual responses and identities; CI success or an administrator readback is not a substitute. Historical 403s were GitHub authorization failures, not automatic tool-approval rejections. CatGrocery's earlier read-only observation was superseded by accepted write access on October 7; candidate reviewer configuration never grants remote rights by itself. No invitations or review messages were sent by those checks.
