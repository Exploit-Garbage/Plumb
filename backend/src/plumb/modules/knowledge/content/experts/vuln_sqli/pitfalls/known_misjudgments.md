---
title: "SQLi 静态研判常见误判与反早停自查"
doc_class: "pitfall"
owner: "vuln_sqli"
must_read: false
source: {kind: "manual+retro", ref: "consumer-agnostic SQLi epistemic completeness and refutation-audit pitfalls", at: "2026-12-23"}
annex: ["known_misjudgments__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S10"}
    - {kind: "stage", match: "eq:S11"}
  misjudge_signals:
    - "只扫本进程 JDBC/ORM 执行 API，漏掉拼装 SQL 片段后经外部 CLI/原生驱动/子进程代理执行的构造点"
    - "遇到反编译失败桩或截断大文件未降级看字节码即直接判 refuted"
    - "仅见黑名单禁用分号或部分 Shell 字符即否证，未按目标数据库方言表达式语法反证（如逗号/引号/括号函数求值）"
    - "整条语句见部分占位符即判安全，漏判标识符槽、列名槽或同语句内的裸拼片段"
    - "写侧参数化即判无二阶注入，未追读侧重新拼入 SQL 的链路"
    - "凭净化函数名或未读实现即判安全，或被认证/admin/CSRF 诱导筛除候选"
    - "在静态报告中自发请求、自封 confirmed 或在 evidence_refs 填裸文件路径"
  contrast_ref:
    - "experts/vuln_sqli/methodology/investigation_protocol"
    - "experts/vuln_sqli/techniques/applicability_matrix"
    - "dynamic_prober"
    - "chain_analyst"
validity: {as_of: "2026-12-23", review_by: "2027-06-23"}
---

## 正文

1. **严防“宿主 DB-API 狭隘症”**：只要一方代码将不可信变量未经参数化/白名单直接拼进 SQL/DML/DDL/NoSQL 语法骨架，即使最终是通过外部二进制 CLI 选项、原生驱动或跨进程通道执行，依然是本类一等候选，严禁因“未调用 `Statement.execute`”而漏报或互相推诿。
2. **严防“反编译失败/截断漏审”**：遇到反编译失败方法体或大文件，必读全或降一级表示层（字节码/IL/反汇编）实证参数传递链，否则诚实标 `unresolved`，绝不伪装成 `refuted`。
3. **严防“按错语法反证黑名单”**：转义单引号挡不住无引号标识符槽；仅禁用 `;|&` 挡不住在 `INSERT VALUES`、`WHERE` 或函数表达式槽里借助逗号、引号与括号触发数据库表达式求值。
4. **严防“越权与机检返工”**：严禁发包验证或自封 `confirmed`；`class_state` 仅用 6 值（`not_applicable` 配 `other`）；`evidence_refs` 只填回执 ID 禁裸路径；登录/CSRF 仅记 `auth_precondition`/`blocking_controls`。
