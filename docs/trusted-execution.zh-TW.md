[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# 可信執行、基準更新與合併保護

此版本修正覆蓋判定、掃描範圍與早期錯誤證據，並將候選程式移出評分器行程。主分支是否受到 GitHub 保護必須另行讀回驗證；本文件與規則 JSON 不構成已啟用的證據。

## 執行邊界

1. PR 工作流程由 `pull_request_target` 觸發，從 base SHA checkout evaluator。候選 head SHA checkout 到另一目錄，僅由可信工具讀取，不能在 runner 上直接執行候選 bootstrap、pytest、conftest、Dockerfile 或程式。
2. 可信 bootstrap 安裝基準 lock 的 wheels；runtime 以固定 Python image digest、離線網路及 `--require-hashes` 建置。候選來源不能提供建置指令。runtime 記錄 image ID 及 lock／entrypoint／builder 的 hash；修改後須重建。
3. AUTH 將限定的 Python fixture 來源複製成唯讀快照，容器使用非 root UID、唯讀 root filesystem、cap-drop、no-new-privileges、CPU／記憶體／PID 限制與 `--network=none`。
4. 候選只能讀取合成 app 設定、使用唯讀掛載的 PostgreSQL Unix socket，及在容器的限額 tmpfs 建立 HTTP socket；沒有可寫的 host HTTP 目錄。它不取得 DB 管理員密碼、評分器、報告、GitHub 權杖、模型憑證或 Docker socket。
5. PostgreSQL 在另一個無網路容器中使用 SCRAM 認證；app 帳號僅有指定 schema/table 所需權限。host oracle 獨立建置資料與查詢完整 fixture 狀態。唯讀 runtime bridge 在候選容器內發送 HTTP，不跟隨重新導向，拒絕壓縮及超大回應；host 使用限時、限量 Docker exec 串流接收不可信回應，不連接候選控制的 host socket 路徑。bridge 不負責評分。
6. AUTH 超時／取消後，supervisor 依唯一 run label 清除本次容器；普通結束亦在 finally 清除。錯誤及未完成 gate 保存為 BLOCK。來源或 evaluator 在執行期間持續變動也會 BLOCK。
7. supervisor 在放行 worker 前決定計畫：候選路徑、版本、限額、RoE 與政策雜湊及評估者摘要，並把計畫摘要經命令列交給 worker。worker 讀回的報告與摘要不符時不寫任何東西，以 exit 2 結束；RoE 與政策各只讀一次，雜湊與計畫不符即 BLOCK。supervisor 收尾時再核對報告中的計畫欄位，不符即 BLOCK 並還原為自己的值。候選內容不在計畫內：supervisor 沒有 rlimit，不代 worker 走訪不可信目錄樹；worker 計算 subject 摘要，並於結尾重新比對。

這是 Linux 容器邊界，仍共用 host kernel，不能宣稱抵抗 kernel／runtime 漏洞。正式敵意多租戶使用仍應採專用短生命週期 VM／microVM、受控 worker 身分與平台隔離。候選合成 app 可以破壞自己的資料或服務，這會導致測試失敗，不可把 app 自報結果當 oracle。

host 端的 worker 與操作者使用同一個 uid。supervisor 只把白名單內的變數交給 worker（見[取消與孤兒回收](coverage-lifecycle-acceptance.zh-TW.md)與[模型閘道](model-gateway.zh-TW.md)），這只能擋住經由繼承取得秘密；已被入侵、能執行任意程式碼的 worker，仍讀得到同一個 uid 下其他程序的 `/proc/<pid>/environ`（包括 supervisor 及其上層程序啟動時的環境），以及 `~/.config/gh`、`~/.aws` 等憑證檔；在 WSL 上開著 interop 時，還能執行 Windows 端的 `gh.exe` 等 credential helper，並讀取 `/mnt/c`。security worker 能使用 Docker socket，等同 host 的 root 權限；model worker 本來就持有本次所選供應商的金鑰。CI 上啟動 worker 的步驟，環境都不帶權杖，`GH_TOKEN` 只設在不執行 worker 的受保護變更檢查步驟；但 GitHub 代管 runner 的使用者本來就有免密碼 sudo，取得 root 的 worker 仍能從 runner 程序的記憶體取得本 job 的唯讀權杖，也能竄改同一個 job 之後的步驟，以及之後要上傳、簽章的證據。在本機執行 `run_security.py` 時，shell 不要 export `GH_TOKEN`；執行模型 supervisor 時，只設本次要用的供應商金鑰。這只能減少經由環境變數的暴露，憑證檔與 credential helper 裡的權杖照樣拿得到。要真正擋住被入侵的 worker，須以不同的 uid 執行 worker，且 worker 不能使用 Docker socket；在 WSL 上還須關閉 interop，並限制 `/mnt/c` 的存取；CI 上則須讓 worker 影響不到同一個 job 之後的證據檢查與上傳。

## 案例、輸入與錯誤證據

- `security/policy.json` 的 `gate_contracts` 指定 gate kind 與必要 case ID。AUTH 必須恰好涵蓋唯一集合；數量、findings 與逐案例結果須一致。schema 3 拒絕舊版（schema 1、2）證據及不同 run ID 的混用。G2 另須有候選儲存庫 本身的 HEAD 歷史（`history_required`）；沒有 `.git`、沒有 commit，或位於外層儲存庫 之中的子目錄都不能取得 ALLOW。
- 掃描／subject 共用 `security_harness/inputs.py`。只在 儲存庫根目錄排除生成目錄；Python／pytest 快取為明列例外，已追蹤的保留生成路徑會拒絕。候選容器使用相同清冊的 fixture Python 子集，未納入來源不會掛載。
- Gitleaks 使用重新命名的快照，映射回原始檔名；原始 `.git` 等名字不能觸發工具的隱含略過，候選 inline allow 與 ignore file 不能自行抑制可信掃描。壓縮檔除了展開成員，也掃描容器本身的可讀字串（註解、檔名、extra 欄位、gzip 標頭）；zip 中不屬於任何列出成員的位元組、帶資料的目錄項目，以及 tar 結尾之後的非零資料一律阻擋。成員以外的位元組須逐一對應已知結構：zip 註解須為文字、extra 欄位只接受有長度上限的已知紀錄、結尾紀錄後不得有資料；gzip 只接受單一成員，不接受標頭 extra 欄位，檔名與註解須為可讀 ASCII。
- 對候選儲存庫 的 git 呼叫一律經 `security_harness/candidate_git.py`：以命令列 `-c` 停用 fsmonitor、hooks、任何 transport 與 commit-graph（其中記錄的父 commit 不與 commit 物件核對，偽造後可讓歷史掃描漏掉舊提交），清除繼承的 `GIT_*` 環境變數，不讀取系統／全域設定，並以明確的 `--git-dir` 指向候選自己的 `.git` 目錄（gitfile 或 symlink 拒絕）。候選的 `.git/config` 是資料，不能讓 host 執行程式。
- Audit envelope 在設定解析之前寫出，subject／policy 尚不可得時保留 null。錯誤只記錄階段與例外型別。報告採原子替換，初始 RUNNING 報告一律 BLOCK；沒有成功完成的證據不得放行。
- `artifacts/latest.txt` 僅索引 security run；其他入口各有 `<operation>-latest.txt`。本機 artifact 未簽章；CI 另以獨立工作簽署上傳 ZIP，保存 30 天，仍不是長期不可竄改證據庫。

## 合法基準更新

所有路徑均須獨立核准，包括 app Python、Markdown 文件及新增 `conftest.py`、Python import 入口、ignore/config、workflow、工具與測試。

受保護變更使用以下流程：

1. 開立 PR，完成差異審閱及候選版本驗證。此時舊基準可以拒絕變更，屬預期行為。
2. `security/trust-policy.json` 中的基準 reviewer 對目前 head SHA 核准；reviewer 必須不同於 PR 作者。核准權限來自 base 版本的政策，不能由 PR 自增 reviewer。
3. 重新執行可信工作流程。guard 即時查詢 GitHub PR 與 reviews，確認仍 open、base/head 相符、最後有效決定為 APPROVED 且 commit_id 相同；核准者必須具 write、maintain 或 admin 權限，PR 中任一 commit 的作者／提交者都不計入（GitHub 最多列出 250 個 PR commit，達上限即拒絕）。查詢失敗、撤回、CHANGES_REQUESTED、權限不足或 head 變動均不授權。
4. 此輪依然由舊 evaluator／policy 執行。核准變更不代表新 evaluator 已自動證明正確；維護者需評估新增政策與測試的驗收證據。合併後的新 commit 才成為下一輪基準。

`pull_request_target` 不會因 review submitted 自動重跑；審核後須 rerun 對應的 head run。CI 中的受保護變更守門員（`check_trusted_changes.py`）與專用發布程式走同一套審查規則（`github_trust.review_decision`）：PR 須非 draft、同一 head 只能有一個開放中的 PR（`SHARED_PR_HEAD`）、規則集須要求最後推送核准、head 推送當下或之前送出的核准不計入，並排除伺服器 activity 第一頁上所有推送過該分支的身分（含較早 commit 的推送者，不只靠可自報的 commit 名義）與所有 PR commit 身分；第一頁最新一筆 activity 必須就是 head 的推送，否則以 `LAST_PUSH_UNKNOWN` 擋下。run 的 actor 與 triggering actor 不再排除：審查者改標題、重開或按重跑，核准仍有效。改標題或描述觸發的 `edited` run 不再取消進行中的評估。guard 證據的 `approval_refusal` 記下沒有核准時的固定診斷碼，PR 已關閉或讀取期間 head／base 移動分別記為 `PR_NOT_OPEN`、`PR_HEAD_MOVED`、`PR_BASE_MOVED`；fork PR 以 `FORK_PR_UNSUPPORTED` 拒絕；bot 審查不計入核准，但 bot 要求修改仍阻擋。規則集以同一 head 上同名必要檢查的最新一筆判定：最新一筆失敗就拒絕合併，較早一筆失敗而重跑成功則可合併（2026-11-11 PR #84–#87 實測；2026-10-11 曾記為「任一筆失敗都拒絕」，與此實測不符而更正）。`verify_required_check.py` 同樣以最新一筆為準，並核對每筆同名檢查的來源；run 須屬本儲存庫、可信 workflow 路徑與此 head，判斷與發布程式共用 `github_trust.trusted_run`。核准後須整輪重跑的成本與替代設計見[核准閘門設計](approval-gate-design.zh-TW.md)。因此最新一筆失敗的 run 只能由另一位審查者核准後重跑，或換新 head 重新取得核准。建議由 PR 作者轉為可審查並負責重跑，審查者只送出核准（2026-10-11 PR #22、#23 均因此多跑一輪）。證據有效期為 `max_evidence_age_seconds`（3600 秒），超過後需再 rerun。禁止用 PR label、候選檔案或任意 CLI approval 字串取代 GitHub 的即時審核查驗。單人作者不能自行核准自己的 PR；需有合格的獨立 reviewer。

候選測試數下限：PR 的 pytest 跑的是可信 base，候選刪掉的測試在合併前不會顯現。CI 的候選文件檢查（`check_docs.py --root ../candidate`）因此以語法樹靜態列出 base 與候選的每個 `tests/test_*.py` 測試及其案例數（literal 的參數化清單依長度計，其他寫法計 1，不匯入也不執行候選程式碼）；base 中的測試在候選消失或案例數減少（含改名），即擋下並列出名稱。每個測試另計靜態檢查數（`assert` 加上 `pytest.raises`、`warns`、`fail` 呼叫），保留名稱卻減少檢查的弱化也擋下。確實要移除或削減時，PR 須在 `security/removed-tests.json` 逐一列出 `{"test": "<路徑>::<名稱>", "reason": "..."}`，理由必填，經審查核准後放行；列給未被削減的 base 測試屬過期宣告，一律擋下（避免預先放行日後的弱化），base 已不存在的測試則不影響。這份清單由下一次文件同步清空。

skill 鎖定檔：`skills-lock.json` 釘住開發者安裝的代理人 skill；skill 本身不進版本管理（`/.agents/` 已忽略）。文件檢查因此要求每一筆都來自 GitHub 上的 `mattpocock/skills`、釘在完整 40 位 commit 與 64 位 `computedHash`、`skillPath` 留在 `skills/` 之下且以自身名稱結尾、不含其他欄位；整份須為第 2 版且沒有重複的 key。CI 以 base 的檢查程式檢查候選，候選不能在同一次改動中放寬規則。這只是格式與釘住檢查，不重算已安裝 skill 的雜湊；那是 skill 安裝工具的責任。

## 基準自身失效時的受控遷移

正常的基準更新由舊基準判定。若**舊基準本身**有缺陷，使它在 CI 上必然失敗，任何 PR（包括修正 PR 與還原 PR）都無法通過必要檢查，就只能由擁有者暫時解除規則集。這是例外程序，不能用來繞過一般的失敗 PR。2026-10-11 PR #22 即依此處理（見[里程碑狀態](milestone-status.zh-TW.md)）。

**啟動條件（須全部成立）：**
- main 的 push run 失敗，失敗位置在 evaluator 自己的測試、guard 或 workflow，而不是候選程式。
- 修正 PR 已取得獨立核准、guard 放行，但 CI 在**同一個**基準缺陷上失敗；日誌須能看出跑的是 base 版本的程式。
- 任何不需解除規則集的做法都不可行。

**步驟：**
1. **修正 PR 保持最小**：只修正基準缺陷，附上能重現原失敗的本機證據，例如以 CI 相同的非 root 身分，修正前失敗、修正後通過。
2. **獨立核准對準 head**：由 `security/trust-policy.json` 中的另一位審查者核准修正 PR 的目前 head；核准者須具寫入權限，不是 PR 作者、未提交 PR 中任何 commit，也不在分支 activity 的推送者之列。CI 的觸發者不受排除（規則同上方「核准流程」）。
3. **記錄解除前狀態**：擁有者以具 Administration 讀取權限的權杖執行 `python3 -I scripts/audit_merge_protection.py --pr <編號>`，保存輸出作為恢復時的比對基準。
4. **最短時間窗**：擁有者暫時停用規則集，只以 merge commit 合併這一個 PR，並指定 head SHA 為已核准的版本；時間窗內不合併其他 PR、不推送 main。
5. **立即恢復並核對**：恢復規則集後重跑稽核，確認 `errors` 為空、規則集 active、bypass 名單為空，且設定與第 3 步一致。
6. **新基準驗收**：合併後 main 的 push run 必須全部通過（評估、突變、簽章、`trusted-security-pilot`）；若仍失敗，回到第 1 步，不得延長解除時間。
7. **留下紀錄**：在里程碑狀態記錄原因、失敗與通過的 run、核准者與 head、合併 commit、解除與恢復時間。

## 首次遷移與 GitHub 管理設定

舊 main 的 guard 不支援此更新流程，且新 workflow 尚未成為預設分支內容。因此第一次採納此版本屬明確的基準遷移：維護者先審查 PR 與手動 workflow 驗證，再採納新基準；不能把舊 guard 的拒絕偽裝成成功。手動 workflow 的 evaluator 由執行者選定 ref，只能當選定版本的測試證據；因此 main 上的 workflow 手動執行時，檢查名稱固定為 `manual-security-evaluation`。注意 `workflow_dispatch` 使用所選 ref 的 YAML：具推送權限者可在自己的分支改掉 job 名稱再手動執行，仍能產生同名檢查。`verify_required_check.py` 會拒絕 `workflow_dispatch` 來源，所以審查者核准前仍須執行它。

`docs/github-main-ruleset.json` 提供最低合併保護候選設定：禁止刪除／強推、獨立 CODEOWNERS 核准、變更後重審、嚴格 required check `trusted-security-pilot`、無 bypass。原訂於基準遷移後才套用；實際上規則集 24512048 在遷移前就已啟用，當時舊 workflow 只會產生 `security-pilot`、CODEOWNERS 也只有作者本人，任何 PR 都無法依規則合併。**首次遷移已於 2026-10-06 完成：** 擁有者暫時停用規則集，合併 #6 與 #7，完成真實流程驗收後恢復規則集（結果見 [里程碑狀態](milestone-status.zh-TW.md)）。當時沒有獨立審查者，因此省略了下列第 1、2 步，由擁有者直接合併。日後若需再次進行基準遷移，依下列程序：

**規則集監看（2026-11-14）：** `.github/workflows/ruleset-monitor.yml` 每天（另可手動觸發）執行 `scripts/monitor_ruleset.py`，以專用的唯讀權杖（secret `RULESET_READ_TOKEN`，只具規則集管理讀取權限 Administration: read）讀回 main 分支與所有規則集，逐項比對稽核要求（`audit_merge_protection.ruleset_protections`，與範本測試同一份判斷）：main 受保護、有生效的規則集、禁止刪除／強推、獨立審查與最後推送核准、只允許 merge commit、須解決審查對話、未歸屬變更需額外核准、必要檢查來自 Actions App、嚴格檢查。任何一項不成立即回報 `DRIFT` 並使 workflow 失敗，接著由同一 workflow 的 `notify` job 自動開一個 issue；監看被取消或沒有結果時也一樣，只有成功才不開（已有 Actions 開的同名開放 issue 時不重複開；只有這個 job 有寫 issue 的權限，它不 checkout、不執行任何 action）。GitHub 的排程失敗通知只寄給最後修改排程設定的人，不能當成示警；issue 示警也需要有人追蹤 Issues。公開儲存庫 60 天沒有活動時，GitHub 會停用排程（監看與每日評估皆然），屆時不會有任何警報，須有人留意。讀取失敗回報 `ERROR`，同樣失敗，不默默通過。權杖讀不到 bypass 名單時（例如 secret 未設定或權限不足），該項列為 `unknown`，以錯誤註記並回報 `ERROR`，workflow 失敗並開 issue：讀不到不等於沒有 bypass。其他保護同時漂移時仍回報 `DRIFT`。workflow 不退回內建權杖，因為內建權杖讀不到 bypass 名單。監看的 job 名稱不同於必要檢查，結果不影響合併；它只示警，不取代合併前的 `verify_required_check.py` 與尚未執行的行為探測。

1. 確認獨立審查者具 write 權限（CatGrocery 已於 2026-10-07 讀回為 write）；以 `python3 -I scripts/audit_merge_protection.py` 讀回確認。
2. 審查者審閱可信閘門 PR 的差異、遠端手動 run（`manual-security-evaluation`）的結果，以及 artifact 中 `audit/publishable-evidence.json` 為 PUBLISHABLE，並以審查者帳號核准目前 head。
3. 使用現行 guard 的獨立核准流程，完整重跑正式 CI、核對簽章及必要檢查來源後正常合併。不要把歷史停用規則的遷移方式當成日常操作；若基準自身失效（例如 main 上的測試在 CI 必然失敗，導致任何 PR 都無法通過），才依前述[基準自身失效時的受控遷移](#基準自身失效時的受控遷移)程序處理，不得當成日常操作。
4. 合併後，main 的 CODEOWNERS 包含三位審查者（與 `security/trust-policy.json` 一致），`pull_request_target` workflow 生效：之後的 PR 會在 head 上產生 `trusted-security-pilot`。專用 App 綁定前，每次核准或合併前以 `python3 -I scripts/verify_required_check.py --pr <編號>` 確認該檢查來自可信 workflow 的 `pull_request_target` run。
5. 疊在其上的發布程式與多模型 PR 改以 main 為 base 後，依一般流程審查；它們會由已合併的新 evaluator 評估。

**GitHub Actions app ID + check 名稱仍不唯一綁定 evaluator workflow。** `pull_request_target` 執行的是 PR **base 分支**上的 workflow 檔案，而 run 中繼資料不記錄 base；同一路徑在其他分支的修改版本有相同 workflow ID。因此 `verify_required_check.py` 與發布程式另外要求：run 的 head 分支與 head repository 必須等於此 PR，且同一 head 分支上任何狀態（含已關閉）的 PR 只要以其他分支為 base 就 BLOCK，不看它目前的 head 或關閉時間；曾改 base 的 PR 也 BLOCK（head 已移到別的 commit、且在 run 建立前超過 7 天就已關閉的才省略這項紀錄；7 天是事件到 run 建立的延遲上限假設）。PR 無法刪除，所以「開到其他分支、取得綠燈後關閉」的雙胞胎 PR 仍會被看見。較強的做法是以 GitHub artifact attestation（OIDC 簽署的 `security.yml@refs/heads/main` 身分）綁定證據，此項已實作並通過 main 真實簽章驗收。 若要把檢查視為不可偽造的自動閘門，需額外採平台支援的 required workflow，或獨立 GitHub App：App 必須查核 repository、workflow 身分／可信 evaluator SHA、事件、候選 SHA、run attempt、完整報告與結論後，才對候選 SHA 發佈必要檢查。其他 workflow 的 GITHUB_TOKEN 不應能以該 App 身分發佈檢查。此獨立來源機制目前未部署，不能聲稱一般開發者無法偽造同名檢查。

管理驗收至少包含：普通開發者直接 push 失敗、未核准政策修改阻擋、同名假檢查不放行、核准後換 SHA 失效、合法更新成功、規則讀回顯示 active。需使用普通開發者角色，不以 owner/admin 的測試代替。若 ruleset API 回覆 403，程式與 CI 驗證仍可完成，但遠端保護必須維持未完成狀態。

## 本地驗收

```bash
python3 -I scripts/bootstrap.py
python3 -I scripts/install_test_tools.py
python3 -I scripts/build_runtime.py
python3 -I scripts/dev_db.py start
.venv/bin/python -m pytest --junitxml=artifacts/pytest.xml
.venv/bin/python -I scripts/expect_block.py
.venv/bin/python -I scripts/run_security.py
python3 -I scripts/dev_db.py stop
```

隔離回歸會執行缺陷版、修正版，以及在候選匯入時嘗試寫入唯讀來源／入口、讀取 evaluator／Docker socket／權杖、建立 IP 出向連線的探測。必要結果為：完整 62 案例、缺陷版恰好政策 `seeded_defect_case_ids` 的 9 個 findings／BLOCK、修正版 0 findings／ALLOW。另有錯誤密碼登入、404 洩漏、匯出夾帶跨租戶資料、其他資料列被非法修改、admin 寫入條件越過租戶邊界、過期工作階段、跨租戶刪除、寫入端點較弱的工作階段檢查、回應後才排程的跨租戶寫入、拒絕讀取時以回應標頭外洩資料、租戶欄位改寫、`/health` 外洩項目，以及候選終止後仍在資料庫執行的跨租戶寫入共十三種變體（另含四種契約外與後門變體），必須產生指定 AUTH findings；評估前也會核對兩個容器的網路、唯讀根目錄、權限、記憶體、程序數、使用者與映像；socket 改指向 host 測試端點必須失敗且端點不得收到連線。

候選 lock digest 必須等於已驗證 runtime lock digest；尚不支援任意候選依賴映像建置。受保護變更使用禁用 rename 折疊的 diff，同時判斷刪除與新增路徑。結果 schema 3 使用版本化逐檔 manifest，不能沿用 schema 2 的 gate 證據。

目前管理 API 的實際阻礙、獨立檢查來源需求及遠端負向驗收步驟，見[遠端合併保護設定與驗收缺口](remote-merge-protection.zh-TW.md)。

G2 現在也掃描 HEAD 可達提交的訊息、作者與提交者中繼資料，以及所有標籤名稱與附註標籤內容；標籤指向但 HEAD 不可達的檔案歷史仍不在範圍。只掃 HEAD 歷史是刻意的設計：會被合併的只有 HEAD；CI 取回的候選帶有其他分支，若一併掃描，別的 PR 分支中的秘密會擋下這個 PR，而那些分支在自己的 PR 中會被掃描。原始中繼資料不寫入證據，超過清冊或位元組限制時保持 BLOCK。Git manifest 只使用 Git 儲存的擁有者執行權限分類，避免 checkout umask 不同造成摘要誤差。

Gitfile（linked worktree 或部分 submodule 使用的 `.git` 文字檔）會在檢查候選儲存庫 時提前拒絕；這是目前輸入格式限制，不是掃描完成或容器執行失敗。請使用一般 clone 的實體 `.git` 目錄，不接受可指向任意 host 路徑的 gitfile。跨開機清理先比較 boot ID，程序登記持久化前的子程序只能等待握手，不能執行候選工作。

<a id="en"></a>

# Trusted execution, baseline updates, and merge protection

Coverage, scan scope, and early-error evidence are enforced, and candidate code runs outside the evaluator process. Documents/rules JSON alone do not prove GitHub enforcement; read back remote settings separately.

## Execution boundary

1. pull_request_target checks out the evaluator from base SHA. Head is separate candidate data, never host-executed bootstrap, pytest, conftest, Dockerfile, or imports.
2. Trusted bootstrap installs baseline locked wheels. Runtime builds offline using a pinned Python image and --require-hashes, never candidate build instructions. Image ID and lock/entrypoint/builder hashes are recorded; changes require rebuilding.
3. AUTH snapshots the limited Python fixture read-only into a non-root, read-only-root, capability-dropped, no-new-privileges, networkless container with CPU/memory/PID limits.
4. Candidate gets only synthetic app settings, read-only PostgreSQL Unix socket mount, and bounded HTTP-socket tmpfs. It has no writable host HTTP directory, DB admin password, evaluator, reports, GitHub/model credentials, or Docker socket.
5. PostgreSQL is a separate networkless SCRAM-authenticated container; app privileges are schema/table-specific. Host oracle seeds and inspects complete state independently. A read-only in-container bridge performs HTTP without redirects/compression/oversized responses. Host receives bounded, timed Docker exec output rather than connecting to candidate-controlled host sockets. Bridge never scores.
6. Parent cleans uniquely labeled containers on timeout/cancel and normal completion. Errors, incomplete gates, or changing source/evaluator block.
7. Before releasing the worker, the supervisor decides the plan: candidate path, variant, limits, RoE and policy digests, and the evaluator digest. It passes the plan digest to the worker on the command line. A worker whose report no longer matches that digest writes nothing and exits 2. The worker reads the RoE and policy once each and blocks if their digests differ from the plan. At finish the supervisor checks the report's plan fields again, blocks on any difference and restores its own values. The candidate's content is not in the plan: the supervisor has no rlimits and does not walk an untrusted tree for the worker. The worker computes the subject digest and checks it again at the end.

Linux containers still share a kernel; this is not kernel/runtime-exploit resistance. Hostile multi-tenancy needs dedicated short-lived VM/microVM workers and platform isolation. Candidate damage to its own synthetic data/service should fail tests; self-reported results are never the oracle.

Host-side workers run under the operator's uid. The supervisor passes workers only allowlisted variables (see [cancellation and orphan reaping](coverage-lifecycle-acceptance.zh-TW.md#en) and the [model gateway](model-gateway.zh-TW.md#en)), which stops secrets from being inherited and nothing more: a compromised worker that can run arbitrary code can still read the `/proc/<pid>/environ` of other processes under that uid, including the environment the supervisor and its ancestors started with, and credential files such as `~/.config/gh` and `~/.aws`; on WSL with interop enabled it can also run Windows credential helpers such as `gh.exe` and read `/mnt/c`. The security worker can use the Docker socket, which is equivalent to host root, and the model worker holds the selected providers' keys by design. In CI no step that starts a worker has a token in its environment (`GH_TOKEN` is set only on the protected-changes check, which runs no worker), but the GitHub-hosted runner user already has passwordless sudo, so a worker that gains root can still take this job's read-only token from the runner's process memory and tamper with later steps of the same job and with the evidence later uploaded and signed. When running `run_security.py` locally, do not export `GH_TOKEN` in that shell, and give a model supervisor only the keys of the providers it will use. This only reduces exposure through environment variables; tokens in credential files and credential helpers remain reachable. Containing a compromised worker would need a separate uid for the worker and no Docker socket access, interop disabled and `/mnt/c` access restricted on WSL, and in CI a worker that cannot affect the same job's later evidence checks and uploads.

## Cases, input, and error evidence

Gate contracts specify kind and exact unique AUTH case IDs, consistent counts/findings/per-case results. Schema 3 rejects versions 1/2 and mixed run IDs. G2 requires the candidate's own HEAD history: missing .git/commits or a nested directory inside another repository cannot ALLOW.

Scanning and subject hashing share inputs.py. Generated directories are excluded only at root; Python/pytest caches are explicit exceptions, and tracked reserved generated paths are rejected. Candidate mounts contain only inventoried fixture Python. Gitleaks scans renamed snapshots mapped back to original names: .git names, inline allow comments, and candidate ignore files cannot silently skip trusted scanning. Archive container strings/metadata and expanded members are scanned; unlisted ZIP bytes, data-bearing directory entries, and nonzero trailing TAR bytes block. Every byte outside members must map to a known structure: text ZIP comments, length-capped known extra records, nothing after the end record, and single-member gzip without a header extra field and with printable-ASCII name/comment.

Candidate Git calls use candidate_git.py, disabling fsmonitor/hooks/transports and the commit-graph with -c (its recorded parents are not checked against the commit objects, so a forged one would hide earlier commits from the history scan), clearing inherited GIT_*, ignoring system/global config, and explicitly selecting a real candidate .git directory. Gitfiles/symlinks are rejected. Candidate configuration is data, never host execution authority.

An audit envelope exists before settings parsing, with null subject/policy when unavailable. Errors retain phase/type only. Atomic initial RUNNING reports stay BLOCK. artifacts/latest.txt indexes security only; other operations have separate indexes. Local artifacts are unsigned; CI separately signs the uploaded ZIP and retains it 30 days, not a permanent immutable archive.

## Legitimate baseline updates

Every path requires independent approval, including fixture Python, Markdown, conftest/imports, ignores/configuration, workflows/tools/tests.

1. Open a PR and review its diff/candidate verification; rejection by the old baseline can be expected.
2. A reviewer trusted by base security/trust-policy.json approves the exact current head, distinct from the author. Candidate-added reviewers cannot authorize themselves.
3. Rerun trusted CI. Live guard verifies open PR, matching base/head, latest effective APPROVED decision and commit ID, and write/maintain/admin permissions. Any PR commit author/committer is excluded; reaching GitHub's 250-commit listing cap rejects. Lookup failure, dismissal, CHANGES_REQUESTED, lost permissions, or changed head does not authorize.
4. Evaluation still uses old evaluator/policy. Approval does not prove the new evaluator correct; review its candidate evidence. Only the merged commit becomes the next baseline.

Review submission does not automatically trigger pull_request_target. Rerun the correct head. The CI protected-change guard (`check_trusted_changes.py`) and the dedicated publisher apply one review rule (`github_trust.review_decision`): the PR must not be a draft, only one open PR may use the head (`SHARED_PR_HEAD`), the ruleset must require last-push approval, an approval submitted at or before the head push does not count, and every identity that pushed the branch on the first page of the server's activity (earlier-commit pushers included, not only the self-asserted commit names) and every PR commit identity are excluded; the newest activity on that page must be the head push, otherwise it blocks as `LAST_PUSH_UNKNOWN`. Run actors and triggering actors are no longer excluded, so a reviewer who edits the title, reopens or re-runs still counts. An `edited` run no longer cancels an evaluation in progress. Guard evidence records the fixed diagnostic code in `approval_refusal` when no approval counts, including `PR_NOT_OPEN`, `PR_HEAD_MOVED` and `PR_BASE_MOVED` for a closed PR or one whose head or base moved while it was read; a fork PR is refused as `FORK_PR_UNSUPPORTED`; bot reviews never count, but a bot change request still blocks. The ruleset judges the latest same-name required check on the head: a failing latest check blocks the merge, while an earlier failure followed by a successful rerun merges (observed on PRs #84–#87 on November 11; the October 11 note that any failure blocks contradicts this and is corrected). verify_required_check.py likewise takes the latest check and checks the origin of every same-name check; the run must belong to this repository, the trusted workflow path and this head, a rule shared with the publisher through github_trust.trusted_run. The cost of the full rerun after approval and alternative designs are in the [approval gate design](approval-gate-design.zh-TW.md#en). A failing latest run therefore needs another reviewer's approval and a rerun, or a new head with fresh approval. The author should mark PRs ready and rerun; reviewers only submit approvals (PRs #22 and #23 each needed an extra run on October 11). Evidence expires after 3,600 seconds and needs rerun. Labels, candidate files, arbitrary CLI approval strings, or self-approval cannot replace live independent review.

Candidate test floor: a PR's pytest runs the trusted base, so tests the candidate deletes would not show before merge. The CI candidate documentation check (`check_docs.py --root ../candidate`) therefore lists every `tests/test_*.py` test and its case count in the base and the candidate from syntax trees (a literal parametrize list counts its length, anything else counts one; no candidate code is imported or run). A base test that disappears from the candidate or loses cases, renames included, blocks with its name. Each test also has a static check count (`assert` plus `pytest.raises`, `warns` and `fail` calls), so a test kept by name but stripped of checks blocks too. A removal or reduction that is really intended must be listed in `security/removed-tests.json` as `{"test": "<path>::<name>", "reason": "..."}` with a reason, and passes once the review approves it. An entry naming a base test the candidate did not reduce is stale and blocks, so it cannot pre-authorize a later weakening; entries for tests the base no longer has are harmless. The next documentation sync clears the list.

Skill lock: `skills-lock.json` pins the agent skills developers install; the skills themselves are not version-controlled (`/.agents/` is ignored). The documentation check therefore requires every entry to come from `mattpocock/skills` on GitHub, to be pinned to a full 40-character commit and a 64-character `computedHash`, to keep its `skillPath` under `skills/` and ending in its own name, and to carry no other field; the file must be version 2 with no duplicate keys. Since CI checks the candidate with the base checker, a candidate cannot weaken the rule in the same change. This is a format and pinning check only: it does not recompute the hash of installed skills, which is the skill installer's job.

## Controlled migration when the baseline itself is broken

Ordinary baseline updates are judged by the old baseline. If **the old baseline itself** is defective so that it always fails in CI, no PR (including the fix or a revert) can pass the required check, and only the owner can temporarily lift the ruleset. This is an exception procedure, never a way around an ordinary failing PR. PR #22 was handled this way on October 11 (see [milestone status](milestone-status.zh-TW.md#en)).

**Preconditions (all must hold):**
- The main push run fails in the evaluator's own tests, guard or workflow, not in candidate code.
- The fix PR has independent approval and passes the guard, but CI fails on **the same** baseline defect; the log must show base-version code running.
- No option that keeps the ruleset enforced is available.

**Steps:**
1. **Keep the fix minimal**: fix only the baseline defect, with local evidence reproducing the original failure (for example, failing before and passing after the fix as the same non-root user CI uses).
2. **Exact-head independent approval**: another reviewer from `security/trust-policy.json` approves the current head; the approver must have write access and must not be the PR author, a committer of any PR commit or a pusher in the branch activity. The run's actor is not excluded (the same rule as the approval flow above).
3. **Snapshot before lifting**: the owner runs `python3 -I scripts/audit_merge_protection.py --pr <number>` with a token holding Administration read and keeps the output for comparison.
4. **Shortest window**: the owner temporarily disables the ruleset and merges only this PR, as a merge commit pinned to the approved head SHA; no other merges or main pushes in the window.
5. **Restore and verify immediately**: after restoring, rerun the audit and confirm `errors` is empty, the ruleset is active, the bypass list is empty, and settings match step 3.
6. **Accept the new baseline**: the post-merge main push run must pass every job (evaluation, mutation, attestation, `trusted-security-pilot`); if not, return to step 1 instead of extending the window.
7. **Record it**: add the reason, failing and passing runs, approver and head, merge commit, and lift/restore times to milestone status.

## Initial migration and GitHub administration

The old guard could not adopt this workflow normally; initial migration was explicit, not a disguised pass. Manual workflow_dispatch evaluates the chosen ref and is named manual-security-evaluation. A developer can modify their branch YAML/job names, so a same-name green manual run is not trusted; verify_required_check.py rejects workflow_dispatch.

The minimum rules template requires no deletion/force push/bypass, independent CODEOWNER review, stale-review dismissal, and strict trusted-security-pilot. Ruleset 24512048 was enabled before migration, when old jobs only produced security-pilot and CODEOWNERS contained only the author, preventing normal merges. On October 6 the owner temporarily disabled rules and merged #6/#7 without independent review, then restored enforcement after acceptance. This historical exception is not routine guidance.

**Ruleset monitor (November 14, 2026):** `.github/workflows/ruleset-monitor.yml` runs `scripts/monitor_ruleset.py` daily (and on manual dispatch). With a dedicated read-only token (the `RULESET_READ_TOKEN` secret, holding only ruleset administration read access, Administration: read) it reads back the main branch and every ruleset and compares them with the audit requirements (`audit_merge_protection.ruleset_protections`, the same rules the template tests use): main is protected, a ruleset is active, deletion and force push are refused, independent review with last-push approval is required, only merge commits are allowed, review threads must be resolved, unattributed changes need an extra approval, the required check comes from the Actions App, and checks are strict. Any protection that does not hold reports `DRIFT` and fails the workflow, and the workflow's `notify` job then opens an issue, as it also does when the monitor is cancelled or leaves no result, since only a success opens none (none while an open issue of the same title opened by Actions exists; only that job may write issues, and it checks nothing out and runs no action). GitHub mails a failed schedule only to whoever last edited the schedule, so that is not an alert, and the issue alert still needs someone watching Issues. GitHub disables schedules after 60 days without activity in a public repository (the monitor and the daily evaluation alike), and then nothing alerts at all, so someone has to watch for that; a failed read reports `ERROR` and fails too, never passing silently. A bypass list the token cannot read, for example because the secret is missing or lacks access, is reported as `unknown` with an error annotation and an `ERROR` decision, which fails the workflow and opens an issue: unreadable is not the same as no bypass. Drift in any other protection is still reported as `DRIFT`. The workflow never falls back to the built-in token, which cannot read the bypass list. The monitor's job name differs from the required check and its result never affects a merge; it only raises an alarm and replaces neither `verify_required_check.py` before merging nor the behavioral probes that have not been run.

For subsequent updates: confirm independent write access (CatGrocery confirmed October 7), review diff/manual candidate run/PUBLISHABLE evidence, approve exact head, then use current guard, full formal CI, signature and source verification for normal merge. If the baseline itself breaks (for example a main test that always fails in CI so no PR can pass), use the controlled-migration procedure above instead of reusing historical disablement; it is never routine. CODEOWNERS/main workflow then apply to later PRs. Until dedicated App binding, run verify_required_check.py --pr <number> before approval/merge. Stacked PRs retargeted to main follow normal review and new evaluator rules.

Shared Actions App ID plus check name does not uniquely identify YAML. pull_request_target uses base-branch workflow and run metadata omits base; alternate-base YAML can share workflow ID/path. Publisher/verifier require matching head repository/branch and reject any PR from the same head branch (including closed ones) targeting another base, whatever its head or close time, or ever changing base (that history is skipped only for a PR whose head moved and that closed more than seven days before the run was created, an assumed bound on the event-to-run delay). Closing a twin PR does not erase it. Implemented GitHub artifact attestation binds security.yml@refs/heads/main and evaluator SHA, with real main signature acceptance. An unforgeable automated required source still needs platform required-workflow support or a dedicated App validating repository/workflow/evaluator/event/candidate/attempt/full evidence. Ordinary GITHUB_TOKEN must not impersonate it. Dedicated source is not deployed; same-name forgery resistance is not claimed.

Acceptance needs actual non-admin direct-push denial, unapproved policy rejection, spoofed-name rejection, stale-SHA rejection, legitimate update success, and active rule readback. Owner tests do not substitute. Administration API 403 leaves remote acceptance incomplete even if local/CI tests pass.

## Local acceptance

```bash
python3 -I scripts/bootstrap.py
python3 -I scripts/install_test_tools.py
python3 -I scripts/build_runtime.py
python3 -I scripts/dev_db.py start
.venv/bin/python -m pytest --junitxml=artifacts/pytest.xml
.venv/bin/python -I scripts/expect_block.py
.venv/bin/python -I scripts/run_security.py
python3 -I scripts/dev_db.py stop
```

Isolation regressions attempt writes to read-only source/entrypoint, reads of evaluator/Docker socket/tokens, and IP egress. Required results: exact 62 cases; fixed zero findings/ALLOW; seeded exact nine policy IDs/BLOCK. Thirteen additional real-container variants (plus four out-of-contract and backdoor variants) cover wrong-password login, 404 disclosure, cross-tenant export, hidden unrelated-row mutation, admin cross-tenant writes, expired sessions, cross-tenant deletion, a weaker write-endpoint session check, a cross-tenant write scheduled after the response, a denied read that leaks the row through a response header, tenant-field reassignment, `/health` item leakage, and a cross-tenant write that keeps running in PostgreSQL after the candidate is killed. Both containers' network, read-only root, privileges, memory, process, user and image settings are verified before evaluation. Redirecting the HTTP socket to a host endpoint must fail without contacting that endpoint.

Candidate lock must match verified runtime lock; arbitrary candidate dependency images are unsupported. Protected diffs disable rename collapsing and check both old/new paths. Schema 3 uses versioned per-file manifests. See [remote gaps](remote-merge-protection.zh-TW.md#en).

G2 also scans HEAD-reachable commit messages/authors/committers and all tag names/annotations, but not file history reachable only from tags. Scanning HEAD history only is deliberate: HEAD is what merges; the CI candidate clone carries other branches, and scanning them would block this PR on another PR's secrets, which that PR's own run scans. Raw metadata is not retained; limits block. Manifest executable classification follows Git owner-executable bits, not checkout umask. Linked-worktree/submodule gitfiles are an explicit unsupported input, not completed scanning or runtime failure; use a normal clone with real .git. Cross-boot cleanup checks boot ID first, and registered children wait for persistent-registration handshake.
