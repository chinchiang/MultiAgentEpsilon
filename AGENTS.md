[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# 協作指引

本檔是協作規則的唯一來源。修改規則時只編輯本檔。`CLAUDE.md` 僅保留一行 `@AGENTS.md`。

解說與報告使用臺灣正體中文，專有名詞附英文，例如介面（interface）。程式碼、CLI 命令、路徑與識別名稱保留原文，其他英文僅在必要時使用。

## 操作前

- 核准。破壞性、需特權、安全敏感或不可逆操作，先取得該範圍的明確核准。
- 資安。發現評估框架的疑似弱點，先讀 [SECURITY.md](SECURITY.md#zh-tw)，依私人管道處理。區分刻意植入的測試缺陷。
- 領域。探索架構或記錄設計決策時，先讀[領域文件](docs/agents/domain.md#zh-tw)。替程式、測試或概念命名前，查 [GLOSSARY.md](GLOSSARY.md#zh-tw) 的名詞與「避免」清單。
- 議題。查詢、建立或更新議題、規格與相依關係時，依[議題追蹤指引](docs/agents/issue-tracker.md#zh-tw) 使用本儲存庫的 GitHub Issues 與 `gh`。分類或調整標籤時，依[檢傷分類指引](docs/agents/triage-labels.md#zh-tw)。
- 文件。修改文件、docstring 或註解時，依[雙語維護規則](docs/documentation-policy.zh-TW.md#zh-tw)。
- 審查。審查 diff 時，套用 [CODING_STANDARDS.md](CODING_STANDARDS.md#zh-tw)。
- 驗證。跑測試、ruff 或文件檢查前讀 [README「開始執行」](README.md#開始執行)。額外工作樹（linked worktree）使用主工作樹的 `.venv`，以 `pytest tests/test_check_docs.py` 取代 `scripts/check_docs.py`。

## 產出位置

以下檔案在儲存庫根目錄的 `scratch/` 新建，覆寫技能預設暫存位置。每次使用新時間戳並回傳實際連結。`scratch/` 不納入版本管理。

- `/improve-codebase-architecture` → `scratch/architecture-review-<timestamp>.html`
- `/handoff` → `scratch/handoff-<timestamp>.md`

## 任務完成後

分列已完成工作、驗證結果與剩餘風險。按價值排序列出 3 至 5 個編號選項，首項標示 [Recommended]。各項說明行動、預期結果及適用命令，另列「0. 結束，不進行後續操作」。接受單一數字，等使用者選擇後再執行新增的後續工作。

<a id="en"></a>

# Collaboration instructions

This file is the only source of collaboration rules. Edit rules here. `CLAUDE.md` contains only `@AGENTS.md`.

Use Traditional Chinese (Taiwan) for explanations and reports with bilingual technical terms. Preserve code, commands, paths and identifiers. Use other English only as needed.

## Before acting

- Approval. Obtain explicit approval for the scope of destructive, privileged, security-sensitive or irreversible actions.
- Security. For suspected harness vulnerabilities, read [SECURITY.md](SECURITY.md#en) and follow private reporting guidance. Distinguish intentional fixture defects.
- Domain. Before exploring architecture or recording decisions, read the [domain guide](docs/agents/domain.md#en). Before naming code, tests or concepts, check [GLOSSARY.md](GLOSSARY.md#en) and its avoid list.
- Issues. To look up, create or update issues, specs and dependencies, use GitHub Issues in this repository via `gh` following the [tracker guide](docs/agents/issue-tracker.md#en). For triage or label changes, consult the [triage guide](docs/agents/triage-labels.md#en).
- Documentation. Apply the [bilingual policy](docs/documentation-policy.zh-TW.md#en) to docs, docstrings and comments.
- Review. Apply [CODING_STANDARDS.md](CODING_STANDARDS.md#en) to diffs.
- Verification. Before tests, ruff or documentation checks, read [Run the pilot](README.md#run-the-pilot). In a linked worktree use the main checkout's `.venv` and substitute `pytest tests/test_check_docs.py` for `scripts/check_docs.py`.

## Output

Save `/improve-codebase-architecture` reports to `scratch/architecture-review-<timestamp>.html` and `/handoff` files to `scratch/handoff-<timestamp>.md` under the repository root, overriding default temporary paths. Use a new timestamp each time and link the actual file. `scratch/` is untracked.

## After the task

Separate completed work, verification and remaining risks. Offer 3–5 numbered next steps in value order, marking the first [Recommended]. Give actions, outcomes and applicable commands, plus 0 to finish. Accept one number and wait for the selection before starting additional work.
