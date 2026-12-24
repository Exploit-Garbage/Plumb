---
title: "二进制代码还原专家知识库导览"
doc_class: "fact"
owner: "code_restorer"
must_read: false
source: {kind: "manual", ref: "minimal progressive-disclosure code_restorer overview", at: "2026-12-21"}
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
  prerequisites:
    - "按需查阅专项规程或工具矩阵"
evidence_required: ["overview_route:"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

- [AGENTS.md](AGENTS.md)：唯一开局必读——全 `ExtractedTree` 递归拆壳不动点、SHA-256 去重、P1→P2→P3 分级并发与轻量交付。
- [methodology/investigation_protocol.md](methodology/investigation_protocol.md) / [restoration_coverage_contract.md](methodology/restoration_coverage_contract.md) / [runtime_code_carrier_closure.md](methodology/runtime_code_carrier_closure.md)：按需查阅，覆盖契约与真分母闭环。
- [methodology/general_restoration_pipeline.md](methodology/general_restoration_pipeline.md) / [jvm_artifact_recovery.md](methodology/jvm_artifact_recovery.md) / [managed_assembly_recovery.md](methodology/managed_assembly_recovery.md) / [preparation_tool_sources.md](methodology/preparation_tool_sources.md)：按需查阅，各栈还原要点与工具矩阵。
- [techniques/applicability_matrix.md](techniques/applicability_matrix.md) / [pitfalls/known_misjudgments.md](pitfalls/known_misjudgments.md)：按需查阅，多形态技法与假闭合自查。
- `scripts/parallel_restore.py`：参考多核递归拆包还原脚本（专家可基于其自编定制脚本）。
