---
title: "跨形态二进制与混淆还原技法"
doc_class: "technique"
owner: "code_restorer"
must_read: false
source: {kind: "manual+retro", ref: "cross-format recursive unpacking and restoration techniques", at: "2026-12-21"}
annex: ["applicability_matrix__source_excerpts.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S4"}
    - {kind: "stage", match: "eq:S10"}
  prerequisites:
    - "已对 ExtractedTree 完成魔数识别与递归嵌套容器展开"
  falsify_by: "仅扫外层目录或跳过伴生模块/嵌套 JAR 即宣称 100% 还原完成。"
  failure_modes:
    - "直接把 .war/.ear 交给 CFR 导致漏掉全部 WEB-INF/lib/*.jar 与嵌套 .war"
    - "跳过 package_modules 伴生应用导致整块产品零还原"
    - "混淆/压缩包直接调 1 MiB 限额的 archive_extract 导致 prerequisite_blocked"
evidence_required: ["source_root_abs", "carrier_closure", "dedup_map"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

1. **嵌套容器递归拆壳**：用参考脚本 `docs/scripts/parallel_restore.py`（默认递归拆包至深度 5 + SHA-256 去重）或在 `$PLUMB_SESSION_WORK/` 基于其自编增强脚本，确保 `.ear` → `.war` → `WEB-INF/lib/*.jar` 与内嵌 `.zip`/`.tar`/`.asar` 全部解到叶子载体。
2. **多形态并行策略**：
   - **JVM / .NET / Python / JS**：按 P1（一方业务 + 认证/加密/XML/解析关键库 + 伴生业务包）→ P2（其余唯一业务依赖）多核并发还原为多文件源码树；同步提取内部 `.xml`/`.properties`/`.jsp`/`.sql` 配置与模板。
   - **Native ELF / PE / Mach-O / WASM**：优先用 `readelf`/`nm`/`objdump`/`wasm2wat` 提取符号与导出导入表；复杂原生或 Windows PE/packer/bundle 评估 **REA**（`https://github.com/morluto/rea`）与 **exe-reverse** 路线（需实际执行/调试交 runner/kernel），缺原生反编译器时诚实记 `disassembled` + `unresolved`。
