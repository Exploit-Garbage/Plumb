---
title: "JVM 制品递归还原要点"
doc_class: "methodology"
owner: "code_restorer"
must_read: false
source: {kind: "manual", ref: "JVM recursive nested WAR/EAR/JAR restoration (restoration-coverage/v3)", at: "2026-12-21"}
annex: []
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S4"}
    - {kind: "stage", match: "eq:S10"}
  not_applies:
    - {kind: "expert_class", match: "eq:A"}
  prerequisites:
    - "目标含 JVM .ear/.war/.jar/.class 制品"
  stop_conditions:
    - "无 CFR/JADX 仅跑 javap -> 标 disassembled + unresolved，不得冒充 source_text"
  neighbor_boundary: "code_restorer=JVM 递归反编译 | vuln_*=消费多文件 Java 源码树"
evidence_required: ["source_root_abs", "carrier_closure"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

- **必须递归穿透 `.ear` / `.war`**：CFR 直接扫 `.war` 只反编译顶层 `WEB-INF/classes`，不会反编译内部 `WEB-INF/lib/*.jar` 或 `.ear` 内嵌套 `.war`！必须先递归解出全部嵌套 `.war`/`.jar` 并按 SHA-256 全局去重后并发喂给 CFR（`0.152`），优先反编译一方业务类、同厂商子 JAR 与认证/加密/XML/解析关键依赖。
- **反汇编边界**：`javap` 永远不是 `source_text`；覆盖遵循 `restoration-coverage/v3`，`dedup_map.json` 仅作可选索引，**不是完整 class 台账或替代 `src/`**。
