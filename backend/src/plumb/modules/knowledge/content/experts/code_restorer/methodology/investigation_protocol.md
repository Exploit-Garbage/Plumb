---
title: "代码还原规程与轻量 location 交付"
doc_class: "methodology"
owner: "code_restorer"
must_read: false
source: {kind: "manual+retro", ref: "recursive full-ExtractedTree restoration protocol (restoration-coverage/v3)", at: "2026-12-21"}
annex: ["investigation_protocol__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S4"}
    - {kind: "stage", match: "eq:S10"}
  not_applies:
    - {kind: "expert_class", match: "eq:A"}
    - {kind: "expert_class", match: "eq:B"}
  prerequisites:
    - "extractor 的 ExtractedTree 目录树只读可读"
  stop_conditions:
    - "核心业务载体完全不可读或 0 源码 -> blocked"
    - "全树递归拆包与多文件 src/ 源码树已落盘且 location.json 已暂存 -> Delivery.status=complete"
  neighbor_boundary: "extractor=制品提取 | code_restorer=全量递归反编译与源码树物化 | api_extractor/vuln_*=下游消费源码树 | 本档不判漏洞、不发请求"
evidence_required: ["source_root_abs", "carrier_closure", "dedup_map"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

### 1. 全量递归还原流程
1. **覆盖范围**：以整个 `ExtractedTree`（`runtime_active` ∪ 所有 `package_modules` 伴生模块）为输入根，逐层递归展开 `.ear`/`.war`/`.jar`/`.zip`/`.tar*`/`.apk`/`.whl`/`.asar` 至不动点，按 SHA-256 全局去重后按 P1（一方业务 + 认证/加密/解析依赖 + 伴生应用）→ P2（其余唯一业务依赖）→ P3（原生/WASM 符号与反汇编）并发还原到 `out-{session_id}/restored_code/<artifact_id>/src/`（严禁合并成单文件）。
2. **脚本策略**：`docs/scripts/parallel_restore.py` 可直接执行或作为参考基线，由专家按目标栈在 `$PLUMB_SESSION_WORK/` 自编定制脚本补齐任何特殊嵌套载体。

### 2. `location.json` 唯一准出必填交付
- `restored_code/<artifact_id>/location.json` 是**唯一准出必填**交付物，必须包含 `coverage_contract: "restoration-coverage/v3"`、`artifact_id`、真实 `"source_root_abs"` 与 `carrier_closure`（`primary/restored/unresolved/unknown` 计数守恒）。
- `analysis_report.md`、`dedup_map.json` 等均属**可选**过程记录；final Delivery 的 `artifact_refs` 只引用该文件的本轮 staging ID（禁留空 `[]`）。
