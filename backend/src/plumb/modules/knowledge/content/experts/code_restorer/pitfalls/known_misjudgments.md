---
title: "代码还原常见误判与假闭合自查"
doc_class: "pitfall"
owner: "code_restorer"
must_read: false
source: {kind: "retro", ref: "recursive full-ExtractedTree restoration pitfalls", at: "2026-12-21"}
annex: ["known_misjudgments__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S4"}
    - {kind: "stage", match: "eq:S10"}
  misjudge_signals:
    - "把 .war/.ear 当单文件喂给 CFR，漏掉内部全部 WEB-INF/lib/*.jar 与嵌套 .war 却虚报 unresolved=0"
    - "只反编译 runtime_active 跳过 package_modules 伴生应用，导致下游整块漏审"
    - "把 javap 反汇编当作 source_text，或手写伪源码冒充反编译输出"
    - "有 plumb_lab_run 时仍调 1 MiB 限额的 archive_extract 触发 prerequisite_blocked"
    - "把所有源码合并成单文件 dump，或为 ordinary success unit 制造行生成巨大成功清单"
    - "提交 Delivery 时 artifact_refs 留空 [] 或漏填 exit_gate_coverage"
  contrast_ref:
    - "experts/code_restorer/methodology/investigation_protocol"
    - "experts/code_restorer/methodology/runtime_code_carrier_closure"
    - "extractor"
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

1. **严防嵌套归档假闭合**：外层 `.war`/`.ear`/`.zip` 跑完不等于还原完成！必须核实内部所有 `WEB-INF/lib/*.jar`、嵌套 `.war` 与内嵌原生 `.zip` 已递归展开并按 SHA-256 去重还原，且 `package_modules` 伴生模块已纳入全树分母。
2. **严防工具误用与伪造**：有 `plumb_lab_run` 时禁调 `plumb_prerequisite_request(archive_extract*)`；`javap`/符号表永不算 `source_text`；缺工具如实报 `unresolved` 与 `open_items`，禁私自联网下工具或臆造源码。
3. **严守轻量交付**：多文件拆分写入 `src/`，**不为 ordinary success unit 制造行**生成成功大表；仅对 `location.json` 调 1 次 `plumb_artifact_submit` 并把回执 `staged-artifact-*` 原样填入 `artifact_refs`（禁 `[]`），完整覆盖 `g2,g3,g5..g11,gz`。
