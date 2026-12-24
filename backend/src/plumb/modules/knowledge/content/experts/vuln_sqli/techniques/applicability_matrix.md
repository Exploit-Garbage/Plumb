---
title: "数据库注入跨方言槽型与消费者反证矩阵"
doc_class: "technique"
owner: "vuln_sqli"
must_read: false
source: {kind: "manual+retro", ref: "cross-dialect slot and cross-process consumer SQLi inquiry matrix", at: "2026-12-23"}
annex: ["applicability_matrix__payload_forms.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S10"}
    - {kind: "stage", match: "eq:S11"}
  prerequisites:
    - "已由 Wave 0 单脚本产出双向发现总账（DB-API 反向 ∪ 语法拼接正向）与不可读桩表"
  falsify_by: "双向通道全 0 命中且全槽位均经真参数化或严格白名单查表（逐槽附源码行号），且无未核查的不可读桩。"
  failure_modes:
    - "漏查跨进程/外部原生工具消费的 SQL 片段拼接"
    - "混淆字面量槽、标识符槽、IN 列表槽与表达式片段槽的净化标准"
    - "未判目标数据库方言即套用错误语法或错误时延/盲注探测设计"
evidence_required: ["sink_row_ref", "dialect_evidence", "slot_classification", "three_layer_filter_audit", "verification_spec"]
validity: {as_of: "2026-12-23", review_by: "2027-06-23"}
---

## 正文

对双向总账中的每条一方查询构造点，按 **「消费者形态 × 槽型 × 目标方言」** 逐一反证并定制 `verification_spec`（行为验证交 `dynamic_prober`）：

1. **消费者形态（含跨进程通道）**：
   - **进程内直连**：原生 JDBC/DB-API、ORM 逃逸口（`raw`/`text`/`${}`）、存储过程动态执行、NoSQL 查询对象。
   - **跨进程/原生代理**：一方代码将用户输入拼入查询/DML 片段（如 `INSERT`/`SELECT`/`WHERE` 字符串），再作为命令行选项、配置文件或 IPC 参数交给内置原生二进制/客户端工具的数据库驱动执行——**须双端落证（Java/宿主拼接点行号 + 跨进程传递行号/字节码）**。
2. **四槽反证标准**：
   - **字面量槽**：须真参数化绑定；单凭黑名单或字符过滤必核对引号闭合、转义符与表达式逃逸。
   - **标识符槽**（表名/列名/`ORDER BY`/`GROUP BY`）：参数化不可覆盖，**仅严格静态白名单或元数据存在性查表算净化**；同语句即使校验了表名，未校验的列名槽仍为独立候选。
   - **`IN` 列表与批量数组槽**：须验证逐项强类型/白名单校验，防数组元素拼接逃逸。
   - **片段与二阶槽**：写侧参数化不代表读侧安全；必须闭合“写入持久化列 → 读出重新拼入查询/标识符槽”双端行号。
3. **方言对齐与无回显验证设计**：
   - 依驱动/连接串/配置确认生效方言（关系型/嵌入式/NoSQL），为 `dynamic_prober` 定制与槽型、方言及异步/盲态特性匹配的良性对照与无害差分验证方案。
