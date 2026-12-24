---
title: "通用递归还原流水线"
doc_class: "methodology"
owner: "code_restorer"
must_read: false
source: {kind: "manual+retro", ref: "general recursive multi-core restoration pipeline (restoration-coverage/v3)", at: "2026-12-21"}
annex: []
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S4"}
    - {kind: "stage", match: "eq:S10"}
  not_applies:
    - {kind: "expert_class", match: "eq:A"}
  prerequisites:
    - "ExtractedTree 只读可读，实验机可运行并发还原脚本"
  stop_conditions:
    - "工具缺失或嵌套载体超限 -> 记录 unresolved 与 open_items，不虚报 0 缺口"
  neighbor_boundary: "code_restorer=流水线执行与源码树交付 | kernel=按 restoration-coverage/v3 校验"
evidence_required: ["source_root_abs", "carrier_closure"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

1. **五段并发流水线**：`inventory`（递归展开全 `ExtractedTree` 至不动点并按魔数分类）→ `select`（SHA-256 全局去重 + 排除 `standard_runtime_out_of_scope` + P1→P2→P3 分级）→ `restore`（多核并发反编译/解包/符号提取）→ `coverage`（按 `restoration-coverage/v3` 计算真分母闭合计数，**不为普通成功单元生成一行**大表）→ `handoff`（仅暂存 `location.json`）。
2. **脚本定位**：`docs/scripts/parallel_restore.py` 是多核递归拆包与去重并发的参考基线；遇到特殊嵌套格式、加密/混淆包装或特定语言栈时，专家可在 `$PLUMB_SESSION_WORK/` 基于该脚本自编增强脚本确保全量反编译。
