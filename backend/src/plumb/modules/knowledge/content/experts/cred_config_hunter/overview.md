---
title: "硬编码凭据收集专家知识库导览"
doc_class: "fact"
owner: "cred_config_hunter"
must_read: false
source: {kind: "manual", ref: "first-principles cred_config_hunter overview", at: "2026-12-21"}
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:A"}
  prerequisites:
    - "仅需查阅桥接技法或误判自查时按需读取"
evidence_required: ["overview_route:"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

- [AGENTS.md](AGENTS.md)：唯一开局必读——3 类 Sink 逆向切片、全链路间接层桥接、物理结构解析、同包离线解开与 3 条物理判据。
- [methodology/investigation_protocol.md](methodology/investigation_protocol.md)：按需查阅，双通道规程与 13 列交付契约。
- [techniques/applicability_matrix.md](techniques/applicability_matrix.md)：按需查阅，环境/上下文/配置/数据库桥接与离线解析技法。
- [pitfalls/known_misjudgments.md](pitfalls/known_misjudgments.md)：按需查阅，防间接层断链、防噪音污染与防空转自查。
