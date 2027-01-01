[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# V3.7 離線遷移原型

本目錄收錄獨立原型 `integrate37` 的 [程式快照](code/v37.py)。僅供合成資料演練，未接入正式執行流程。程式碼中的 `authorizes_merge` 維持 false。此分支保留已審查版本的行為。

## 尚未解決的歷程查核問題

- P1　遺漏切換前已提交但業務拒絕的紀錄、切換事件位置錯誤或相鄰檢查點矛盾時，驗證和回放仍可能通過。
- P2　切換前有多個未使用的簽署挑戰時，合法歷程可能被判為 FAIL。
- P2　切換後尚無新嘗試時，最新切換只出現在 history()。僅傳入 attempts() 可能得到 INCONCLUSIVE。

## SQLite 驗證

使用 Linux 與 Python 3.12 的獨立環境。安裝儲存庫的測試相依套件與 [原型的額外鎖定套件](code/requirements.lock)。需可匯入 psycopg，但下列命令只使用 SQLite 和離線測試。從本目錄執行[共用命令](#run)。測試使用暫存帳本，產生的本機結果寫入 evidence/。其中已追蹤的兩個 audit JSON 檔案是[早期量測](code/audit37.md)的歷史資料。baseline、previous、before 僅供不同版本的相容性測試。

<a id="en"></a>

# V3.7 offline migration prototype

This directory contains a [source snapshot](code/v37.py) of the standalone integrate37 prototype. It uses synthetic data and is isolated from production execution. The prototype keeps authorizes_merge false. This branch preserves the reviewed behavior.

## Open history verification findings

- P1　Verification and replay may accept a missing committed business refusal before cutover, a misplaced cutover event or contradictory adjacent checkpoints.
- P2　Valid histories with multiple unconsumed signing challenges before cutover can return FAIL.
- P2　Until the next attempt, the latest cutover appears only in history(). Supplying attempts() alone can return INCONCLUSIVE.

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
| code 目錄 / Source tree | `7b2e2ecc2e9b2af52656665328e59a14abeb62a7` |
