[正體中文](#zh-tw) | [English](#en)

<a id="zh-tw"></a>

# 安全性回報

本儲存庫 是刻意包含缺陷測試標的的資安測試試點，`fixture_app` 中的已知弱點屬於設計內容，不需回報。

若發現 harness 本身的問題（例如可信閘門被繞過、候選程式能在隔離外執行、證據可被偽造，或機密外洩），請**不要**開立公開 issue 或 PR，改以 GitHub 的 [Private vulnerability reporting](https://github.com/chinchiang/MultiAgentEpsilon/security/advisories/new) 私下回報，並附上重現步驟與受影響的 commit。

回報內容請只使用合成資料，不要附上真實憑證或個人資料。

私人弱點回報已啟用（2026-12-08 以 API 讀回 `enabled: true`）；上方連結即可建立私下回報。

<a id="en"></a>

# Security reporting

This repository deliberately includes vulnerable synthetic targets. Known weaknesses in `fixture_app` are intentional and do not need vulnerability reports.

For harness vulnerabilities—gate bypass, execution outside isolation, forged evidence, or secret disclosure—do not open a public issue or PR. Use GitHub [private vulnerability reporting](https://github.com/chinchiang/MultiAgentEpsilon/security/advisories/new) and include synthetic reproduction steps and affected commits. Never attach real credentials or personal data.

Private vulnerability reporting is enabled (read back through the API as `enabled: true` on 2026-12-08); the link above opens a private report.
