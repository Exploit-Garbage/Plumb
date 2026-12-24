---
title: "数据库注入双向发现与 Subagent 三波审计规程"
doc_class: "methodology"
owner: "vuln_sqli"
must_read: false
source: {kind: "manual+retro", ref: "consumer-agnostic bidirectional query-grammar SQLi subagent protocol", at: "2026-12-23"}
annex: ["investigation_protocol__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S10"}
    - {kind: "stage", match: "eq:S11"}
  not_applies:
    - {kind: "expert_class", match: "eq:A"}
    - {kind: "expert_class", match: "eq:B"}
  prerequisites:
    - "源码与生效配置只读可读；仅交付静态证据与验证设计，禁发攻击请求"
  stop_conditions:
    - "核心源码不可读 -> blocked（标明墙类型）"
    - "6 单元经双向扫描闭合、QA 完成 refuted 反证、打包自检 0 错并暂存 -> Delivery.status=complete"
  neighbor_boundary: "vuln_code_exec=服务端命令与求值|vuln_server_injection=非 SQL 解释器/配置|dynamic_prober=行为验证|chain_analyst=跨域升级成链|本档=消费者无关的数据库注入静态审计，禁发包"
evidence_required: ["sink_row_ref", "taint_path", "construction_point", "dialect_evidence", "three_layer_filter_audit", "verification_spec"]
validity: {as_of: "2026-12-23", review_by: "2027-06-23"}
---

## 正文

### 1. Wave 0 单脚本双向发现与二维降噪漏斗
主 Agent 在 `$PLUMB_SESSION_WORK/` 用 **1 个综合只读 Python 脚本**（`<=120s`）剥离通用三方库后一次性产出 4 张零截断总账（严禁主线程串行跑几十次零散 `grep`/`nl`）：
1. **`ledger_dialect.json`**：由驱动依赖、连接串（禁抄口令）、ORM/原生工具配置判定生效数据库方言。
2. **`ledger_dbapi.json`（反向通道）**：索引进程内 `Statement`/`PreparedStatement`/ORM raw/存储过程/NoSQL 执行点。
3. **`ledger_query_forward.json`（二维结构共现正向通道 — 消费者无关闭合）**：按**「查询/DML 子句结构共现（例如子句对、参数列表或操作骨架，严禁孤立匹配单个动词如 `"DELETE"` 混入 HTTP 方法噪音）∩ 字符串变量拼接或格式化」**定位一方源码中所有查询片段构造点，沿返回值正向追踪至最终消费者——无论消费者是本进程 JDBC/ORM，还是**跨进程外部原生二进制、CLI 选项、原生 OCI/ODBC 驱动或 IPC 代理**，并将跨进程消费项置顶。
4. **`ledger_unreadable.json`**：独立扫描一方全树的反编译失败桩，交 Wave 1 降一级表示层（字节码/IL/反汇编）实证或诚实标 `unresolved`。

### 2. Wave 1 强制 Subagent 并行分片（`max_children=5`）与 Wave 2 轻量化打包
- **并行深审**：Wave 1 必须将 6 单元 + `ledger_unreadable.json` 拆为 4–5 路子 Agent 并行执行，每路子 Agent 在独立上下文内完成四槽判型、三层过滤核查（全局/绑定/DAO，落定义行号禁泛写 `none observed`）与方言表达式语法反证，仅回写精简 JSON `$W/w1_<slice>.json`。
- **对抗 QA 与防上下文浪费**：Wave 2 派 1 路独立 `QA` 专攻全部 `refuted` 结论；**严禁通读 `package_static_audit.py` 或 `static_audit_check.py` 源码**，仅运行 `--print-schema --expert-id vuln_sqli` 对齐字段写 `$W/audit_draft.json`（逐 Sink 入账并回填真实 `sinks_reviewed` 守恒），打包并自检 0 错后暂存交付。
