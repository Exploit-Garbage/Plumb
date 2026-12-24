---
title: "代码与命令执行四边界静态审计规程"
doc_class: "methodology"
owner: "vuln_code_exec"
must_read: false
source: {kind: "manual+retro", ref: "language-agnostic four-boundary representation-fidelity and external-binary portal audit", at: "2026-12-23"}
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
    - "目标提取树/源码或配置只读可读；按目标真实语言栈现场编写只读侦察脚本"
  stop_conditions:
    - "核心源码与生效配置均不可读 -> blocked（注明墙类型）"
    - "4 道执行边界账实守恒、外部二进制传送门完成画像与 handoff_exposure 抛出、QA 复核且自检 0 错 -> Delivery.status=complete"
  neighbor_boundary: "vuln_sqli|vuln_deserialization|vuln_object_injection|vuln_server_injection|vuln_file_access|vuln_ssrf|vuln_xxe_xml|vuln_mem_primitive|dynamic_prober=行为实测|chain_analyst=链组合|本档=跨语言服务端代码与命令执行四边界静态审计，禁发包"
evidence_required: ["sink_ledger", "unreadable_stub_ledger", "re_decompiled_sources", "external_binary_portal_profile", "all_slot_arg_trace", "taint_trace", "execution_identity", "coverage_reconciliation"]
validity: {as_of: "2026-12-23", review_by: "2027-06-23"}
---

## 正文

### 1. Wave 0 单脚本建 5 账 + 三阶表示层还原
Wave 0 观察目标真实语言栈后，在 `$PLUMB_SESSION_WORK/` 用 **1 个综合只读 Python 脚本**（`<=120s`，禁碎片 grep/nl）剥离三方库一次性产出：
1. **`$W/ledger_b1..b4.json`**：四边界原语 + 一方包装器/基类 $\ge 2$ 跳上游调用方。
2. **`$W/ledger_unreadable.json` + `$W/re_decompiled/`**：独立扫描一方全树反编译失败桩，**首选探查 `$PATH` 及 `/opt/plumb/preparation-tools/` 中异于上游的另一高阶反编译器将失败单文件定向还原至 `$W/re_decompiled/` 并回扫 4 边界**；高阶均败或原生体才程序化脚本解析低阶字节码/IL/反汇编实参槽（禁肉眼扫汇编）；载体物理缺失方标 `unresolved`。

### 2. 实参全槽位守恒 × 外部二进制传送门画像（D1–D4 强制接力）
- **实参全槽位守恒**：对每个 Sink，**禁按变量名直觉挑参**——必须对**全部非常量实参槽位**（含中间 getter/helper/builder 构造的复合字符串）追穿至构造源，并按最终消费该参数的次级解释器语法反证过滤器。
- **结构化 `argv[]` 仅否证 OS Shell，绝不静默吞掉外部二进制传送门**：凡业务入口可控数据进入外部二进制或 JNI/FFI 原生库，即使 OS Shell 注入判 `refuted`，也**必须做 1 次轻量只读画像**（查看二进制版本、动态链接库 `ldd`/`readelf -d` 与接收的全部非常量入参构造源），按 4 维初步定级并在 `Delivery.open_items` 抛出：
  - **D1 次级查询/配置透传**（拼入 SQL/DML/表达式/DSN 或链接 DB 驱动库）→ `handoff_exposure[vuln_sqli]` / `handoff_exposure[vuln_server_injection]`；
  - **D2 文件/路径/网络/复合文档解析**（可控路径/URL/文件输入且缺根目录约束或链接网络/XML 库）→ `handoff_exposure[vuln_file_access]` / `handoff_exposure[vuln_ssrf]` / `handoff_exposure[vuln_xxe_xml]`；
  - **D3 原生解析与内存安全面**（不可信数据直达编译型原生二进制/JNI 解析器）→ `handoff_exposure[vuln_mem_primitive]` / `handoff_exposure[sca_analyst]`；
  - **D4 进程凭据/环境泄露**（明文口令进 `argv[]`/日志或危险环境变量）→ `handoff_exposure[cred_config_hunter]`。
- **权限正交 + 账实守恒**：登录/admin/CSRF/开关只记 `auth_precondition`/`blocking_controls`；`audit_draft.json` 逐 Sink 入账并回填 `semantic_unit_summaries` 真实计数；Wave 2 独立 QA 专攻全部 `refuted` 与漏抛的传送门接力项，打包并自检 0 错后暂存交付。
