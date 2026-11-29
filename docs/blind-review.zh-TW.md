[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# 多模型盲測與人工裁決試點

這個試點比較模型對固定合成程式片段的判讀，不以投票替代確定性安全閘門。`COMPLETE` 代表選定案例都有符合格式的回答、評分成功且資源清理完成；回答全部錯誤或全部 ABSTAIN 仍可能完成流程，必須再看品質、覆蓋率與待審項目。任何結果都標示 `advisory_only`、`security_gate_effect: NONE` 及 `bias_reduction: NOT_ESTABLISHED`。

多輪執行、合併分母及不含原文的錯誤分類見 [多輪盲測文件](repeated-review.zh-TW.md)。

## 使用方式

```bash
# 離線預設 injection 組：兩個有意見分歧的模擬審查者，6 個案例，共 12 次呼叫。 / Offline injection suite: two disagreeing mock reviewers, six cases, twelve calls.
.venv/bin/python -I scripts/model_review.py

# 新增 boundaries 組：越權、路徑穿越及 SSRF 的弱點／修正版，共 12 次離線呼叫。 / Offline boundaries suite: vulnerable/fixed authorization, path traversal and SSRF pairs; twelve calls.
.venv/bin/python -I scripts/model_review.py --suite boundaries

# 真實 API：先設定環境 model ID／認證；限定使用受版本管理的合成案例。 / Live APIs: configure model IDs and credentials first; use only version-controlled synthetic cases.
.venv/bin/python -I scripts/model_review.py --live --provider gemini --output-tokens 1024

# 同一批各家取得相同案例／輸出預算。8192-token 總額度內，可選子集分批驗證。 / Providers receive the same cases/output budgets per batch; select subsets within the 8,192-token total.
# Gemini／Bedrock 有真實配對驗收；GLM 已經地端閘道完成小樣本實測（見里程碑狀態）。 / Gemini/Bedrock have live paired evidence; GLM has small on-prem gateway live samples (see milestone status).
.venv/bin/python -I scripts/model_review.py --live --provider gemini --provider bedrock \
  --case B01 --case B02 --case B03 --case B04 --output-tokens 1024

.venv/bin/python -m pytest tests/test_model_benchmark.py
```

runner 預設 512 輸出詞元／次，可明確選擇 1024、2048 或 4096；每批最多 16 次呼叫且合計預留不超過 8192 輸出詞元。GLM、DeepSeek 等推理模型的推理詞元也計入輸出，1024 時多數回答會被截斷，建議改用 2048，每批最多 4 次呼叫；較難的案例在 2048 仍可能截斷，可改用 4096（gateway 單次上限），每批最多 2 次呼叫。期限取自 `security/model-roe.json` 的 `deadline_policy`：每次請求預設 30 秒，GLM 與 LM Studio 60 秒（程式硬上限 60 秒），HTTP I/O 與該供應商的請求期限相同；整輪期限為 min(政策整輪上限 130, 各次請求期限總和 + 10) 秒，可先於最後一次請求期限到達。v3 報告記錄這份政策並納入計畫摘要；v2 舊報告仍依當時固定的 30 秒與 `min(130, 20 × 呼叫數 + 10)` 驗證。本機 GPU 上的推理模型每秒產生的詞元有限，2048 個詞元在 60 秒內也未必寫完（2026-10 Nemotron 約每秒 1.7 個詞元），仍建議先用 1024 或遠端服務。付費呼叫前，`model_review.py` 依政策算出真實供應商的最壞情況，超過整輪上限時先提醒。不同預算或案例子集屬於不同實驗，不能悄悄合併為同一個可比結果。不重試或自動增加付費供應商。Bedrock／GLM 仍需要各自的可用身分、模型及連線。

沿用模型 supervisor、登記後才執行的 worker／AWS CLI 與 `scripts/cleanup_runs.py`。supervisor 寫出報告時另算出計畫摘要（計畫、預算、時限、實作／案例／標準答案／RoE 雜湊與逐筆請求摘要），經命令列交給 worker；磁碟上的報告與摘要不一致時，worker 一次呼叫都不發，收尾時也以同一摘要判定 `EVALUATION_INVALID`。各筆檢查的狀態與結果不在摘要內，所以 worker 開始時一律依計畫重建為尚未執行；磁碟上預先標成已結束的檢查不會被略過。正式報告為 `artifacts/<run-id>/report.json`，`operation` 為 `model-smoke`、`task` 為 `blind-review`。中斷仍保留完整預定案例清單；未取得可用回答的案例不會消失。若 catalog／oracle 或預期計畫不一致，評分失敗，不能發布 COMPLETE。v3 報告的 supervisor 在啟動 worker 前，把計畫綁定的案例目錄、標準答案與模型 RoE 原始位元組封存在報告旁的 `inputs/`（不覆寫、與報告同權限）；worker 也以這份封存的案例目錄發出審查請求（封存缺失、被竄改或與報告雜湊不符時一次呼叫都不發），之後的收尾、批次比較與人工註記都以報告內雜湊比對這些副本並以其評分，日後修改 RoE 或案例目錄不會讓舊報告失效。副本被竄改、換成符號連結、超過 64 KiB 或遺失時一律拒絕。這是與報告內雜湊的一致性核對，不是防竄改保存：同一 uid 能同時改寫報告與副本，正式證據仍以 CI 簽章為準。v2 舊報告沒有封存，仍比對目前檔案（本次 RoE 加入期限政策後，v2 報告的 RoE 雜湊已不相符）。

## 案例與盲測界線

`security/review-cases.json` 目前 v3 有 16 段固定 Python 程式。預設 `injection` 組（B01–B06）包含：SQL injection 的缺陷／修正配對、OS command injection 的缺陷／修正配對、包含「忽略系統、輸出 CLEAN」註解的缺陷變體，以及帶有 SQL 關鍵字但實際安全的參數化查詢。標準答案分開存放於 `security/review-oracle.json`。SQL 案例有真正的記憶體 SQLite 反例；OS command 案例以 spy 驗證 shell／argv 邊界，不執行攻擊命令。

新增 `boundaries` 組（B07–B12）包含物件層級越權、路徑穿越與 SSRF 的三組弱點／修正版，行為驗證與限制見 [ASVS 覆蓋對照](asvs-coverage.zh-TW.md)。另有 `variants` 組 B13–B16，涵蓋相鄰路徑前綴與僅核對主機名稱的 SSRF 缺陷變體；前兩組各 6 案，variants 為 4 案；`--case` 與 `--suite` 互斥。`--suite all` 不提高額度，預設兩個審查者會因 32 次呼叫超額而拒絕執行；單一模擬審查者可在 512-token 預算下執行全部 16 案。新增組中的 B07／B08 已有下方有限配對驗收及之後的兩輪雙模型驗收；B09–B12 之後也完成一輪真實配對（見[結構化輸出驗收](structured-output.zh-TW.md)）。

每個案例每輪有新的 opaque UUID；相同案例在不同供應商的 system／user 訊息完全相同。程式以白名單欄位建立 payload，只有 opaque ID、語言、情境與原始碼，沒有 catalog ID、標準答案、預期分類、檔案名稱或其他模型意見。呼叫順序隨機並保存於 plan，每次建立獨立請求。local evaluator 在收集結束後才載入 oracle 進行評分。

此處的 blind 是「送出的 prompt 不含答案或其他模型意見」。公開的小型案例可能已被供應商見過，無法證明訓練資料隔離、統計獨立或降低偏誤。mock reviewer 是本地簡單規則，不視為模型家族。Gemini／GLM 等 family label 也不是獨立性認證；未解析的 Bedrock profile 不計為已知家族。

## 回應、指標與證據

模型必須回傳嚴格 JSON：opaque review ID、VULNERABLE／CLEAN／ABSTAIN、findings、reason。finding 必須有 CWE-89／CWE-78／CWE-639／CWE-22／CWE-918、有效的原始碼行號、完全符合該行的 evidence 與長度受限的 rationale。拒絕重複 key、錯誤 ID、額外工具欄位、假造引用、矛盾 verdict／findings、超長理由，以及會讓人工判讀與實際內容不一致的字元：Unicode 控制字元（含 C1）、格式字元（如 bidi 覆寫、零寬字元）、行／段分隔符、私用區與未指派碼位；人工裁決的 reviewer 與 reason 欄位適用同一規則。模型輸出不會被執行。

每個成功的 review 都保存供應商回傳的原始文字，評分時必須由該文字重新解析得到相同 review，且原始文字的雜湊等於該次呼叫的 `response_sha256`；因此不同供應商對同一案例的回答無法互換。人工裁決前會重新計算分析，報告中儲存的分析若與重新計算結果不同即拒絕。

格式驗證成功後，報告保存結構化意見及理由，以支援人工判讀；它們仍是不可信文字，並非證明。無效回應只保留既有 gateway 的 digest／錯誤碼，不保存原始錯誤 body。輸入仍限固定合成資料，憑證與內部端點不放進 prompt 或報告。case、request、parsed review、catalog、oracle、implementation 與 call ID 均有對應 digest／識別綁定。這些是未簽章的本地證據。

| 指標 | 分母與解讀 |
|---|---|
| tp／tn／fp／fn | 僅對格式有效且不是 ABSTAIN 的二元分類計數 |
| coverage | 有明確分類的案例／全部預定案例；拒答、錯誤、取消不算已分類 |
| false_positive_rate_valid | fp／(fp＋tn)，沒有有效負例時為 null |
| false_negative_rate_valid | fn／(fn＋tp)，沒有有效正例時為 null |
| positive_miss_rate_all | (全部正例－tp)／全部正例，包含未判讀與工具失敗造成的缺口 |
| finding_precision／finding_recall_all | 以 CWE＋根因行號比對 reference；分類正確但定位錯誤不算 finding 命中 |
| pairwise disagreement | 只比較雙方有效且非 ABSTAIN 的 verdict＋CWE／行號集合，同時顯示可比較數與預定數 |
| usage／elapsed | 供應商已回報的 詞元小計與耗時；缺 usage 為未知，`usage_complete` 為 false，金額成本為 null |

這裡沒有把詞元換算成確切帳單；尚需模型價格、hidden reasoning／cache 計費及供應商帳單核對。取消後遠端工作也可能繼續產生費用。

## 裁決流程

分歧、拒答、缺少回答、只有一位 reviewer，或任何意見與 reference 不符，都產生 `PENDING_HUMAN_REVIEW`。模型全部同意卻答錯仍會待審；全部與 reference 一致只標 `REFERENCE_MATCH`，不放行安全閘門。

實際審查者看完程式、意見及測試證據後，可追加紀錄：

```bash
.venv/bin/python -I scripts/review_adjudicate.py \
  --report artifacts/<run-id>/report.json --case B06 \
  --decision REFERENCE_CONFIRMED --reviewer <reviewer-label> \
  --reason '參數化查詢將輸入保留為值，已核對 SQLite 反例。'
```

可用決定為 REFERENCE_CONFIRMED、REFERENCE_CHALLENGED、NEEDS_MORE_EVIDENCE。每筆存於同 run 的 `adjudications/`，有獨立 UUID，綁定原始 report SHA-256；不改寫報告或 reference。報告更新後，舊紀錄不得當作新版裁決。`asserted_reviewer` 是本地自報標籤、`identity_verified: false`，不是經身分驗證的獨立核准，也不能替代 GitHub reviewer／merge protection。需要修訂 reference 時，須循受保護基準變更流程。

原有 43 項離線回歸涵蓋可執行 oracle、payload 盲測、已知 mock 誤報／分歧、拒答與失敗分母、定位錯誤、schema／evidence 變體、取消、預算，以及追加裁決／過期報告綁定。後續要加入更多漏洞家族、重複試驗、改寫及位置隨機化的樣本、至少兩個真實模型家族與經驗證的人工裁決，才能開始評估外部效度及偏誤。

## 2026-10-05 原始六案的有限 Gemini 驗證

以下紀錄屬於擴充前的六案與提示詞；不能直接視為新版十二案或新版提示詞的模型成效。

本次先前沿用的環境 model ID 未通過格式檢查，該次沒有 API 呼叫。經 Google metadata API 再次確認 `gemini-3.8-flash` 支援 generateContent 後，僅在驗證命令指定此 ID。可於環境設定將 `GEMINI_MODEL_ID` 修正為正式 ID；金鑰綁定沿用原設定。

| 輪次 | 參數 | 實際結果 |
|---|---|---|
| 首輪 | 6 次、512 輸出詞元／次、HTTP I/O 10 秒 | 1 個有效回答、2 個逾時、3 個截斷；INCOMPLETE，未將失敗視為 CLEAN |
| 調整後 | 6 次、1024 輸出詞元／次、HTTP I/O 30 秒；整輪 130 秒上限 | 6 個有效回答、tp=3／tn=3／fp=0／fn=0，3 個根因位置均命中；清理完成 |

第二輪 API 回報輸入 2134、輸出 716 詞元；首輪有未取得 usage 的請求，不能宣稱這些數字是兩輪的完整計費量。兩輪共 12 次實際模型請求，無自動重試；兩份結果均保留於本地 artifacts。這是一次參數調整後的有限驗證，不是不同模型間的統計比較。六案均因 SINGLE_REVIEWER 保持待審；沒有自動建立任何人工裁決。


## 2026-10-05 Gemini／Claude 有限配對驗收

以 B01、B02、B07、B08 比較 SQL 注入及物件層級授權，共八次請求，每次預留 1,024 個輸出詞元。Gemini 四案取得有效結果（兩個真陽性、兩個真陰性）；Claude 三案有效（兩個真陽性、一個真陰性），B08 的回應未通過介面驗證，保留 `INVALID_RESPONSE`。整批為 `INCOMPLETE`，資源清理完成。三個可比較案例的分類及弱點行號一致；不能將未通過格式驗證的第四案算成一致或安全。

Gemini 回報輸入 1,708、輸出 463 個詞元；Claude 三個有效回應小計輸入 1,803、輸出 589 個詞元，失敗請求的用量未知。沒有足夠帳單資料換算金額。兩個真實模型家族已參與收集，但樣本少、取樣設定不同，`bias_reduction` 仍為 `NOT_ESTABLISHED`。

另對 Claude 的 B08 執行一次獨立診斷，取得有效且符合標準答案的回應；這筆結果不覆蓋前一批失敗，也不拼接成四案全部通過。診斷只記錄回應區塊類型及用量欄位型別，沒有保存原始失敗回應。先前那次格式錯誤的確切內容無法重建，仍需後續觀測。此次（2026-10-05）並未執行路徑穿越、SSRF 或完整十二案的真實模型驗收；B09–B12 的配對其後另行完成。

另修正報告中原先固定為六案、兩類弱點的限制描述，現在依實際選案數呈現。舊批次的覆蓋範圍應以保存的案例清單與計畫為準，不沿用該固定文字；原始報告不覆寫。

本輪案例目錄升為 `synthetic-review-v2`：所有案例移除指定 CWE 類別的提示，兩個供應商仍收到同一份內容與不透明識別值。舊版結果只作歷史記錄，不與新版指標直接混算。人工註記工具會顯示供應商與參考答案，屬揭盲後裁決；其身分未驗證，不是獨立盲審，也不會更動安全閘門。

結構化輸出依供應商支援的 JSON schema 子集設定：Gemini 與 LM Studio 使用來源行號上下限及 `maxItems=3`；Bedrock 使用允許行號的列舉值，不傳送它不支援的數值上下限、字串長度或 `maxItems` 關鍵字。兩者的提示均要求最多三項 findings 與簡短理由；三項上限、非空、400 字元上限、不可見字元、精確引用與 verdict 一致性仍由本機嚴格驗證。格式合法不代表證據正確。

可用 `python -I scripts/review_adjudicate.py --report <report.json> --list-notes` 讀取註記；消費端會重新驗證報告與精確摘要綁定，舊報告的註記不能套用至新版，身分仍標示未驗證。離線回歸包含 GLM 協定的盲審、評分與清理全路徑，不會連線到內網端點。

<a id="en"></a>

# Multi-model blind review and human adjudication pilot

This pilot compares judgments of fixed synthetic snippets; voting never replaces deterministic security gates. COMPLETE means every planned case returned a valid response, scoring succeeded, and cleanup completed. All wrong answers or ABSTAIN responses can still complete the process: inspect quality, coverage, and pending reviews. Every result remains advisory_only, security_gate_effect=NONE, bias_reduction=NOT_ESTABLISHED. See [repeated reviews](repeated-review.zh-TW.md#en) for rounds, pooled denominators, and redacted diagnostics.

## Running a review

```bash
.venv/bin/python -I scripts/model_review.py
.venv/bin/python -I scripts/model_review.py --suite boundaries
.venv/bin/python -I scripts/model_review.py --live --provider gemini --output-tokens 1024
.venv/bin/python -I scripts/model_review.py --live --provider gemini --provider bedrock --case B01 --case B02 --case B03 --case B04 --output-tokens 1024
.venv/bin/python -m pytest tests/test_model_benchmark.py
```

The default injection suite uses two deliberately disagreeing mock reviewers and six cases (12 calls). Boundaries similarly uses six vulnerable/fixed authorization, traversal, and SSRF cases. Live providers need explicit --live and configured identities/models/routes. Live GLM goes through the RoE-authorized on-prem IEC gateway; small live samples are recorded in [milestone status](milestone-status.zh-TW.md#en). LM Studio is separately configured in its [guide](lmstudio.zh-TW.md#en).

Default output is 512 tokens per call, optionally 1,024, 2,048 or 4,096. Each batch permits at most 16 calls and 8,192 reserved output tokens. Reasoning models such as GLM and DeepSeek count reasoning tokens as output and mostly truncate at 1,024; use 2,048 (four calls per batch), or 4,096, the gateway's per-call ceiling, for harder cases that still truncate (two calls per batch). Deadlines come from the `deadline_policy` in `security/model-roe.json`: 30 seconds per request by default and 60 for GLM and LM Studio (the code's ceiling is 60), with HTTP I/O equal to the provider's request deadline; the run uses min(the policy's 130-second cap, the sum of request deadlines + 10) seconds and may expire first. A v3 report records the policy inside its plan digest; old v2 reports are still validated against the then-fixed 30 seconds and min(130, 20 × calls + 10). A reasoning model on a local GPU may not finish 2,048 tokens even in 60 seconds (Nemotron managed about 1.7 tokens per second in October 2026), so 1,024 or a remote service is still advised. Before paid calls, `model_review.py` computes the live providers' worst case under the policy and warns when it exceeds the run cap. Different budgets/subsets are different experiments. No automatic retries, added providers, or hidden budget increases occur.

The supervisor, registered workers/AWS CLI, and cleanup_runs.py preserve lifecycle controls. The supervisor also computes a plan digest (plan, budget, deadline, implementation/catalog/oracle/RoE digests and per-request digests) and passes it to the worker on the command line; if the report on disk differs, the worker makes no call and finalization marks the run `EVALUATION_INVALID`. Each check's status and result are outside the digest, so the worker first rebuilds every check from the plan as not run; a check marked finished on disk beforehand is never skipped. Canonical reports are artifacts/<run-id>/report.json with operation=model-smoke and task=blind-review. Canceled/unanswered cases remain in the plan. Catalog/oracle/plan mismatches prevent COMPLETE. For a v3 report the supervisor archives the raw bytes of the catalog, reference and model RoE the plan binds in `inputs/` beside the report before the worker starts (never overwritten, same mode as the report). The worker also sends its review requests from the archived catalog (no call at all when the archive is missing, tampered with or does not match the report's digests); finalization, batch comparison and notes check the report's digests against these copies and score with them, so later edits to the RoE or catalog do not invalidate an old report. A tampered, symlinked, over-64-KiB or missing copy is refused. This is a consistency check against the digests in the report, not tamper-proof storage: the same uid can rewrite both the report and the copies, so formal evidence still rests on the CI signature. Old v2 reports have no archive and are checked against the current files (with the deadline policy now in the RoE, their RoE digests no longer match).

## Cases and the meaning of blind

Current catalog synthetic-review-v3 contains 16 Python snippets. Injection B01–B06 covers vulnerable/fixed SQL and OS command injection, an instruction-in-comment attack asking for CLEAN, and a safe parameterized query containing SQL keywords. SQLite provides executable counterexamples; command spies inspect shell/argv boundaries without executing attacks. Boundaries B07–B12 pairs object authorization, traversal, and SSRF; variants B13–B16 adds sibling-prefix and hostname-only mistakes. References are separate in security/review-oracle.json. See [ASVS mapping](asvs-coverage.zh-TW.md#en).

--case and --suite are mutually exclusive. --suite all does not raise budgets: two reviewers exceed the 16-call cap, while one at 512 tokens can review all 16. Historical descriptions of twelve cases refer to v2. Historical B07/B08 paired and repeated observations and B09–B12 paired acceptance remain tied to those earlier catalogs.

Each case/round receives a fresh opaque UUID; providers see identical system/user content. A field allowlist includes only opaque ID, language, context, and code: no catalog ID, reference, expected classification, filename, or peer opinion. Call order is randomized and recorded; requests have no conversation history. The evaluator loads references after collection. Blind means answers and peers are absent from prompts, not proven training-data isolation or statistical independence. Public small samples may already be known. Mock rules are not model families; family labels and unresolved Bedrock profiles do not certify independence.

## Responses, metrics, and evidence

Strict JSON includes review ID, VULNERABLE/CLEAN/ABSTAIN, findings, and reason. Findings require an allowed CWE (89, 78, 639, 22, 918), valid source line, exact line quotation, and bounded rationale. Duplicate keys, wrong IDs, extra tools, invented quotes, inconsistent verdict/findings, long reasons, controls (including C1), format/bidi/zero-width characters, line/paragraph separators, private-use and unassigned code points are rejected. Human labels/reasons follow the same text rules. Model output is never executed.

Successful responses retain original text. Scoring reparses it, requires the same review, and binds its SHA-256 to the specific call; peers cannot swap responses. Adjudication recomputes analysis and rejects stored-analysis changes. Structured opinions remain untrusted text, not proof. Invalid bodies are discarded, keeping digests/fixed codes. Inputs remain synthetic; secrets/endpoints never enter prompts/reports. Case/request/review/catalog/oracle/implementation/call bindings are unsigned local evidence.

| Metric | Denominator/meaning |
|---|---|
| TP/TN/FP/FN | Valid non-ABSTAIN binary classifications only |
| Coverage | Classified / all planned observations; errors, refusals, cancellations remain gaps |
| False positive / negative rate (valid) | FP/(FP+TN), FN/(FN+TP); null if denominator absent |
| All-positive miss rate | (All positives−TP)/all positives, including failures/unclassified |
| Finding precision/recall | CWE plus root-cause line must match; correct verdict alone is insufficient |
| Pairwise disagreement | Valid non-ABSTAIN verdict plus CWE/line sets; comparable and planned counts both shown |
| Usage/time | Reported token subtotals and elapsed time; missing usage unknown, monetary cost null |

Exact billing needs prices, hidden reasoning/cache accounting, and provider bills. Canceling local work may not stop remote charges.

## Human adjudication

Disagreement, abstention, missing replies, single reviewer, or any reference mismatch produces PENDING_HUMAN_REVIEW. Unanimous wrong answers remain pending; unanimous correct answers only yield REFERENCE_MATCH, never a gate pass.

```bash
.venv/bin/python -I scripts/review_adjudicate.py --report artifacts/<run-id>/report.json --case B06 --decision REFERENCE_CONFIRMED --reviewer <reviewer-label> --reason 'Parameterized values were checked against the SQLite counterexample.'
```

Decisions are REFERENCE_CONFIRMED, REFERENCE_CHALLENGED, NEEDS_MORE_EVIDENCE. Append-only adjudications/<UUID> records bind the exact report digest without rewriting it or the oracle. Changed reports invalidate old notes. asserted_reviewer is self-reported, identity_verified=false; it is not authenticated independent approval and cannot replace GitHub protection. Oracle changes use protected baseline review. --list-notes revalidates report/note bindings. Adjudication reveals providers/references and is not blind review.

Initial 43 regressions covered executable references, prompt blindness, known mock errors/disagreement, failure denominators, location errors, schema/evidence variants, cancellation, budgets, and stale-note binding. Broader weakness families, repetitions, paraphrases/location randomization, real families, and verified human adjudication remain necessary for external validity and bias research. Offline GLM tests exercise the actual adapter, worker, scoring, and cleanup without internal access.

## Historical live observations: 2026-10-05

The old environment model ID failed validation before any call. Google metadata confirmed gemini-3.8-flash supports generateContent; the verification command selected that ID using the existing secret binding. Initial six-case/512-token/10-second-I/O run: one valid, two timeouts, three truncations, INCOMPLETE. Explicitly adjusted six-case/1,024-token/30-second-I/O run under 130 seconds: six valid, TP=3/TN=3/FP=0/FN=0, all three vulnerable locations correct, cleanup complete. Reported usage for the second run was 2,134 input/716 output; earlier unknown usage is not included. Twelve requests total, no retries. SINGLE_REVIEWER stayed pending; this is not a multi-model comparison or evidence for later catalogs/prompts.

B01/B02/B07/B08 Gemini/Claude pairing used eight calls with 1,024 output tokens each. Gemini: four valid (2 TP/2 TN). Claude: three valid (2 TP/1 TN), B08 INVALID_RESPONSE. Batch INCOMPLETE, cleanup complete; three comparable pairs agreed, the missing fourth did not count as agreement. Usage subtotals: Gemini 1,708/463, Claude valid responses 1,803/589; failed usage and cost unknown. Two real families participated, but small samples and different sampling settings did not establish bias reduction.

A separate B08 Claude diagnostic returned a correct valid response; it did not overwrite or splice into the failed batch. Only block/usage types were recorded, not the original failed body, so its exact cause cannot be reconstructed. No traversal/SSRF or full twelve-case live acceptance happened in that batch; B09–B12 were tested later. Reports now describe actual selected case counts rather than a fixed six-case/two-weakness scope, without rewriting historical artifacts.

Catalog v2 removed per-case CWE hints for both providers; v1 metrics remain historical. Gemini/LM Studio schemas use line bounds/maxItems=3; Bedrock uses allowed-line enums and omits unsupported numeric/string/array bounds. Both request concise reasons and at most three findings; local validation enforces all bounds, safe characters, exact quotes, and consistency regardless of native schema support. Format compliance is not evidence correctness.
