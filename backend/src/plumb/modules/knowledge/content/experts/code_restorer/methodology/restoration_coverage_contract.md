---
title: "restoration-coverage/v3 轻量交付契约"
doc_class: "methodology"
owner: "code_restorer"
must_read: false
source: {kind: "manual", ref: "restoration-coverage/v3 minimal tree-first handoff contract", at: "2026-12-21"}
annex: []
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S4"}
    - {kind: "stage", match: "eq:S10"}
  not_applies:
    - {kind: "expert_class", match: "eq:A"}
  prerequisites:
    - "已产出真实多文件 src/ 目录树"
  stop_conditions:
    - "carrier_closure 计数不守恒或 source_root_abs 缺失 -> 修正后再交付"
  neighbor_boundary: "code_restorer=产出 location.json 与真实 src/ 树 | kernel=按 v3 机检 | 下游专家=直接读取 source_root_abs"
evidence_required: ["coverage_contract", "source_root_abs", "carrier_closure"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

- `restoration-coverage/v3` adopts a **tree-first handoff**: the real multi-file source tree under `"source_root_abs"` plus a single compact `location.json` (`coverage_contract`, `artifact_id`, `"source_root_abs"`, `carrier_closure`).
- Closure is judged on **source-unit coverage** rather than raw binary file counts; a smaller source-file count is not sufficient evidence by itself (e.g., anonymous/inner classes merge into enclosing source files).
- Provenance-oriented fields such as input hash, tool version, `analysis_report.md`, and `dedup_map.json` are **Optional process records** and **not default required deliverables** / **not default mandatory requirements**.
- Optional diagnostics **must not be converted into a second full coverage ledger** and **does not add a second mandatory handoff artifact**.
