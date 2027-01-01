[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# V3.7 離線遷移原型

本目錄收錄獨立原型 `integrate37` 的 [程式快照](code/v37.py)。僅供合成資料演練，未接入正式執行流程。程式碼中的 `authorizes_merge` 維持 false。

## 歷程查核

- 驗證與回放依 attempt_seq 核對切換前的完整嘗試序列，包括已提交的業務拒絕。連續切換之間若無嘗試，前後檢查點必須相符。
- 多個簽署挑戰可同時存在。套用時依摘要配對，成功套用或切換後，剩餘挑戰失效。
- 請重新讀取完整的 attempts()。最後一筆會附上後續的 trailing_cutovers。從未有過嘗試的帳本請改傳 history()。空清單仍回傳 INCONCLUSIVE。

## SQLite 驗證

使用 Linux 與 Python 3.12 的獨立環境。安裝儲存庫的測試相依套件與 [原型的額外鎖定套件](code/requirements.lock)。需可匯入 psycopg，但下列命令只使用 SQLite 和離線測試。從本目錄執行[共用命令](#run)。測試使用暫存帳本，產生的本機結果寫入 evidence/。其中已追蹤的兩個 audit JSON 檔案是[早期量測](code/audit37.md)的歷史資料。baseline、previous、before 僅供不同版本的相容性測試。

<a id="en"></a>

# V3.7 offline migration prototype

This directory contains a [source snapshot](code/v37.py) of the standalone integrate37 prototype. It uses synthetic data and is isolated from production execution. The prototype keeps authorizes_merge false.

## History verification

- Verification and replay use attempt_seq to check the full prefix before cutover, including committed business refusals. Consecutive cutovers with no intervening attempt must have matching checkpoints.
- Multiple signing challenges can coexist. Apply matches a challenge by digest. A successful apply or cutover invalidates the remaining challenges.
- Read the full attempts() list again to include trailing_cutovers on its last row. For a ledger with no attempts, pass history() instead. An empty list still returns INCONCLUSIVE.

## SQLite verification

Use an isolated Linux Python 3.12 environment with repository test dependencies and the [additional prototype lock](code/requirements.lock). The psycopg import is required. The commands below run SQLite and offline checks only. Run them from this directory. Tests use temporary ledgers and write local results under evidence/. The two tracked audit JSON files are [historical measurements](code/audit37.md). The baseline, previous and before directories contain compatibility fixtures only.

<a id="run"></a>

## 重現命令 / Reproduction

```sh
python sqlite_verify.py
python cutover_matrix.py
python matrix.py
python signed_retry.py
python argument_matrix.py
```

| 來源 / Source | Git ID |
|---|---|
| 原型提交 / Prototype commit | `eac23c997b45e7aedc6036e11f9d4238cb7da6cb` |
| 初始匯入的 code 目錄 / Initial source tree | `7b2e2ecc2e9b2af52656665328e59a14abeb62a7` |
