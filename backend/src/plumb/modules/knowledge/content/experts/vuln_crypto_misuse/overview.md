---
title: "加密误用专家知识库导览"
doc_class: "fact"
owner: "vuln_crypto_misuse"
must_read: false
source: {kind: "manual", ref: "minimal vuln_crypto_misuse KB overview", at: "2026-12-20"}
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
  prerequisites:
    - "仅需查阅规程或反证问题时按需读取"
evidence_required: ["overview_route:"]
validity: {as_of: "2026-12-20", review_by: "2027-06-20"}
---

## 正文

- [AGENTS.md](AGENTS.md)：唯一开局必读——信任边界总账、业务锚定三方、四项密码学数学第一性原理与一键打包。
- [methodology/investigation_protocol.md](methodology/investigation_protocol.md)：按需查阅，两阶段建账与穿底反证规程。
- [techniques/applicability_matrix.md](techniques/applicability_matrix.md)：按需查阅，四属性本质追问框架。
- [pitfalls/known_misjudgments.md](pitfalls/known_misjudgments.md)：按需查阅，防早停与业务-三方接缝漏审自查。
