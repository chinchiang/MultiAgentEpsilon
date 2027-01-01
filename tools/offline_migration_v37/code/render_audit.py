"""產生離線查核比較。 / Render the offline audit comparison."""

from pathlib import Path
from statistics import median
import re, json

here = Path(__file__).resolve().parent
data = json.loads((here.parent / "evidence/audit.json").read_text())
rows = []
for d in data:
    row = dict(history=d["extra"], intents=d["intents"])
    for j, k in enumerate(["old", "next"]):
        row[k] = [median(d["ms"][m][j]) for m in ["view", "scan", "structure"]]
    rows.append(row)
    print(
        row["history"],
        row["intents"],
        round(100 * (1 - row["next"][0] / row["old"][0]), 2),
    )
s = (here / "control37.html").read_text()
s = re.sub("<title>.*?</title>", "<title>V3.7 完整查核 / Full audit</title>", s)
s = re.sub(
    "<h1>.*?</p>",
    """<h1>保留每筆驗證，完整檢視能快多少？</h1>
<p>在同一份 SQLite 帳本交替執行兩版查核。新版在查詢中驗證每筆摘要與序號範圍，並核對總筆數。<br>How much faster is a full view with every seal checked? Both versions read the same ledger. The new query checks each seal, sequence bounds and total count.</p>""",
    s,
    count=1,
    flags=re.S,
)
s = re.sub(
    "<small>毫秒.*?</small>",
    """<small>各項分開計時，取十次中位數，不能直接相加。兩版均執行相同的 SQLite 結構檢查。<br>Independent medians of ten runs, not additive. Both use the same SQLite integrity check.</small>""",
    s,
    flags=re.S,
)
s = re.sub(r"^const data=.*;$", "const data=" + json.dumps(rows) + ";", s, flags=re.M)
s = re.sub(
    r"\['新增 / Append'.*?\]\.map",
    "['完整檢視 / View','紀錄查核 / Record scan','結構檢查 / SQLite integrity'].map",
    s,
)
(here / "audit37.html").write_text(s)
