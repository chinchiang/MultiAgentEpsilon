[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# V3.7 完整查核原型

[開啟互動比較](audit37.html) · [原始量測](../evidence/audit.json) · [異常演練](../evidence/audit-drill.json)

在 38b5e78 的 3704 格式上，建議保留查詢內逐筆比對，供後續審查。完整檢視的中位數在額外 16,384 筆時降低 21.41%。先前的 50.11 毫秒來自另一次執行，本次採同一帳本交替量測。

| 額外嘗試 / Extra attempts | 未決意圖 / Intents | 原版 / Prior ms | 新版 / New ms |
|---:|---:|---:|---:|
|0|0|0.635|0.631|
|256|0|1.155|1.026|
|4094|0|9.804|7.819|
|4096|0|9.718|7.613|
|16384|0|44.574|35.031|
|0|2048|6.749|6.943|

兩版都執行 SQLite 完整結構檢查。新版讓 SQLite 呼叫 Python 函式核對每筆 SHA-256、欄位型別與序號範圍，僅回傳總筆數和有效筆數。兩者都要符合預期。序號是唯一整數主鍵，所以範圍與總數足以證明沒有缺號。意圖、復原紀錄、循環查核與寫入格式維持原樣。摘要比對針對不一致，無法驗證有能力重寫整份帳本者的身分。

測試以單一核心、SQLite 控制檔與 WAL 業務儲存執行。每組保留一筆初始請求，暖機兩輪，再交替先後順序各量十次並核對完整檢視結果。另測的紀錄查核與結構檢查分屬不同時間窗，不可相加。共用主機同時執行 V3.6，無法從小幅差距推論穩定退步。成本仍隨筆數線性成長。兩處摘要編碼須同步維護。尚未執行正式 P8、P9，未授權合併。

直接對兩版各測開頭、中間、末尾的八種異常及兩個筆數或缺號案例。額外尾筆使用完整驗證，其他案例直接檢查紀錄，避免觸發器先攔下錯誤。另以 control_drill.py 檢查正常介面的五種竄改、復原與分頁。

在解壓目錄使用 Python 3.12 與專案相依套件，依下列命令重現。量測時可在命令前加 taskset -c 31 固定到本次使用的核心。

<a id="en"></a>

# V3.7 full audit prototype

Keep the query for review. Full view median fell 21.41% with 16,384 extra attempts against 38b5e78 on schema 3704. The table uses paired measurements from this run. The earlier 50.11 ms came from another run.

Both versions run SQLite integrity_check. A Python callback inside SQLite checks every SHA-256 seal, field type and sequence range. Only total and valid counts return to the caller. Both must equal the expected count. Unique integer primary keys in range prove continuity given that count. Intents, recovery, rotating checks and writes are unchanged. Seals detect inconsistency and cannot authenticate an actor able to rewrite the ledger.

One initial request, SQLite control, WAL business store, one core, two warmups and ten alternating measured pairs per case with equal views. Independent scan and structure timings cannot be added. V3.6 ran concurrently, so small differences are inconclusive. Cost remains linear. Keep both seal encodings in sync. P8 and P9 remain pending. No merge authorization.

Both versions faced eight changes at each of three positions plus two count or gap cases. The extra tail uses full verification. Other cases exercise the scan directly to isolate it from triggers. The separate control drill covers five changes through public operations, recovery and paging.

From the extracted folder use Python 3.12 with project dependencies. Prefix commands with taskset -c 31 to match the original CPU affinity where available.

```bash
cd code
python3.12 audit_drill.py
python3.12 control_drill.py
python3.12 audit_bench.py
python3.12 render_audit.py
```
