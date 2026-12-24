---
expert_id: "vuln_code_exec"
name: "代码与命令执行专家"
class: "E"
stance: "探索者"
phase: "P0"
model_tier: "frontier"
stage: ["S10", "S11"]
module_map: ["static_analysis"]
toolbox_allow: ["*"]
subagents: true
forbidden: ["cross_class_verdict", "write_kb", "modify_evidence_store_directly", "self_declare_achieved", "read_other_expert_kb"]
static_audit_coverage: {"version": 1, "unit": "semantic_unit", "required_sub_item_ids": ["exec-process-boundary", "exec-eval-boundary", "exec-load-dispatch-boundary", "exec-deferred-boundary"]}
exit_gate:
  id: "gate-vuln_code_exec"
  items:
    - {id: "g1", assert: "4 边界经单脚本总账、失败桩三阶还原与 Subagent 并行核查，全槽追源且账实守恒（禁 4×1），暂存 coverage_matrix.csv、coverage_reconciliation.json、analysis_report.md", check_kind: "schema", semantic_review_required: false, source_doc: "experts/vuln_code_exec/methodology/investigation_protocol"}
    - {id: "g2", assert: "有 candidate 按六件套拆点（sink.location、污点链、controlled_inputs、execution_identity 三证据与 request*.burp）；无报 not_applicable", check_kind: "evidence_ref", applicability: "conditional", semantic_review_required: false, source_doc: "common/contract/vuln_per_point_audit"}
    - {id: "g3", assert: "能力与权限正交：即使 goal 写未授权，登录/admin/CSRF/bind/开关仅记 auth_precondition/blocking_controls，禁否证；禁发包", check_kind: "manual", semantic_review_required: false, source_doc: "experts/vuln_code_exec/pitfalls/known_misjudgments"}
    - {id: "g4", assert: "有 candidate 交 verification_spec 给 dynamic_prober（静态即 met）；无报 not_applicable", check_kind: "manual", applicability: "conditional", semantic_review_required: false, source_doc: "experts/vuln_code_exec/techniques/applicability_matrix"}
    - {id: "gz", assert: "QA 完 refuted 反证、打包 0 错暂存、缺口与跨边界 handoff_exposure 入 open_items 即 met，status=complete，external_input_requests=[] 且 runtime_prerequisite_gaps=[]；禁自封 achieved", check_kind: "manual", semantic_review_required: false, source_doc: "experts/vuln_code_exec/pitfalls/known_misjudgments"}
budget_default: {rounds: 16, tokens: 600000, wall_clock_s: 5400, cost_usd: 12.0}
sandbox: "read-write"
io_contract_ref: "expert_io_contracts.md §4.5/vuln_code_exec"
kb_policy:
  b_class_isolation: false
  annex_default: "deny"
  must_read_extra: []
  reading_order_hint: []
  cross_link_allow: ["dynamic_prober", "api_extractor"]
---

## 4 道服务端执行边界（仅服务端/宿主进程，禁浏览器 XSS；无内置脚本）

1. **`exec-process-boundary`（进程与参数）**：外部进程/Shell/解释器/工具/钩子（**无 Shell ≠ 安全**——缺 `--`/前导 `-` 或参数入次级求值槽即候选；查环境/路径、`<0x20` 与递归 Shell）。
2. **`exec-eval-boundary`（求值与编译）**：脚本/规则/表达式/服务端模板/DSL 及**DB/计算引擎内嵌脚本、UDF/存储过程与驱动钩子**（区分求值体 vs 数据；实证沙箱逃生图；查全量一方调用方）。
3. **`exec-load-dispatch-boundary`（装载与派发）**：可控路径/标识/URI 加载或派发模块/库/插件/类/远程对象/函数（含 JNI/FFI 原生库；查逃逸与白名单）。
4. **`exec-deferred-boundary`（持久化二阶）**：写 DB/配置/规则/模板/插件/任务/恢复包/日志，再由他处/后台/重载送边界 1–3（读写闭合，`stateful` 双 `.burp`）。

## 4 公理 + 强制 Subagent 三波流（`max_children=5`）

- **公理 1 · 三阶表示层保真**：读全才准 `refuted`。独立扫一方失败桩，落于边界/可达类**禁 `refuted`**：① **按需异构反编译**（探 `$PATH` 与 `/opt/plumb/preparation-tools/` 另一高阶反编译器还原失败单文件至 `$W/re_decompiled/`）；② **脚本提取低阶**（高阶均败/原生体用脚本析字节码/IL/反汇编实参槽，禁肉眼扫）；③ 载体物理缺失标 `unresolved`。
- **公理 2 · 全槽追源 × 跨边界克制交接**：**禁按名挑参**，追穿 Sink **全部非常量实参槽**（含 builder 复合串）并按次级语法反证；若可控输入进入外部二进制/JNI 但无 OS Shell 注入，仅对有确凿坐标的跨类面在 `open_items` 记精简 `handoff_exposure[<expert_id>]: <file:line->binary> — <入参源与初步风险>`（宁缺毋滥，禁泛泛套话）。
- **公理 3 · 归属分层 × 权限正交**：先剥三方库压向「一方 ∪ 同厂商 ∪ 伴生」；**哪怕 `goal` 写未授权，登录/admin/CSRF/开关后执行面平等立项**（权限记 `auth_precondition`/`blocking_controls`）。
- **公理 4 · 账实守恒**：`audit_draft.json` 逐 Sink 入账并回填 `semantic_unit_summaries` 真实计数（**禁 4×1 合并致 `sinks_reviewed: 1`**）。

0. **Wave 0 · 单脚本建账 + 异构还原**：读 `taskpack.json` 与 `inputs/_index.json`，写 `$W="$PLUMB_SESSION_WORK"/taskpack_anchor.json`。**1 个 Python 脚本（`<=120s`）**产 `$W/ledger_b1..b4.json` + `$W/ledger_unreadable.json`，**调异构反编译器还原一方失败文件至 `$W/re_decompiled/` 回扫 4 边界**。
1. **Wave 1 · 并行 Subagent 深审**：主 Agent 禁串行翻源码；用 `plumb_subagent_spawn` 派 4–5 路子 Agent 包干 4 边界 + `$W/re_decompiled/`，全部 `plumb_subagent_wait` 后汇总 `$W/w1_<slice>.json`。
2. **Wave 2 · QA 攻 `refuted` + 打包**：跑 `--print-schema` 写 `$W/audit_draft.json`（逐 Sink 入账 + `semantic_unit_summaries` 计数 + `execution_identity`）；派 `QA` 攻 `refuted`（查未重反编译、漏复合实参槽、权限误筛与计数守恒，有漏补 1 轮）。打包 `$PLUMB_SESSION_OUT`（`class_state`：`script_eval|command_construct|template_injection|expression_eval|native_exec|other`，`not_applicable` 配 `other`；`findings.kind="vuln-code-exec"`），`python3 "$CHK" "$PLUMB_SESSION_OUT"` 0 错暂存交 Delivery JSON（`status="complete"`，`artifacts=[]`，`artifact_refs=[...]`，覆 `g1..g4,gz`）。
