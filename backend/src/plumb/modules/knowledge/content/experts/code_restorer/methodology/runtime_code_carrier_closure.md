---
title: "格式无关递归代码载体闭合准则"
doc_class: "methodology"
owner: "code_restorer"
must_read: false
source: {kind: "manual+retro", ref: "recursive format-agnostic code carrier closure rule", at: "2026-12-21"}
annex: []
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S4"}
    - {kind: "stage", match: "eq:S10"}
  not_applies:
    - {kind: "expert_class", match: "eq:A"}
  prerequisites:
    - "ExtractedTree 全部目录与嵌套归档可读"
  stop_conditions:
    - "存在未展开嵌套归档或未闭合一方主载体 -> 必须如实记录 unresolved 计数与 open_items"
  neighbor_boundary: "extractor=外层提取 | code_restorer=递归载体闭合与反编译 | 下游静态专家=按 source-unit 消费"
evidence_required: ["carrier_closure", "source_unit_mapping"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

1. **A complete outer archive is not a complete source restoration.** Every nested archive (`.ear` → `.war` → `WEB-INF/lib/*.jar`, nested `.zip`/`.tar`/`.asar`) and companion module in `ExtractedTree` **must still participate in closure** via recursive unpacking and whole-tree SHA-256 deduplication.
2. Every **primary runtime carrier** and business dependency (including JavaScript/TypeScript bundles, managed assemblies, Python bytecode, and Native ELF/PE/Mach-O / WASM carriers) must be accounted for; only unmodified standard language runtimes (`standard_runtime_out_of_scope`) may be excluded.
3. Track both **unresolved primary-carrier count** and **unresolved dependency-carrier count** honestly. **Interface registries** and companion service manifests help verify no active module is silently dropped.
4. **Source-unit equivalence**: closure is judged on **source-unit mapping**, **not on raw binary-unit count equality** — a **raw class-file/source-file count mismatch is not, by itself**, a failure when inner/synthetic classes legitimately collapse into one source file.
