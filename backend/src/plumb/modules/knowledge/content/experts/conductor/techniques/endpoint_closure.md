---
title: "conductor 终点校验技法"
doc_class: "technique"
owner: "conductor"
must_read: false
source: {kind: "manual", ref: "Steady-state unauth_rce & publication-grade closure checks", at: "2026-12-07"}
constraints:
  applies_to: [{kind: "stage", match: "eq:cross_stage"}, {kind: "expert_class", match: "eq:A"}]
  prerequisites:
    - "port_planner_view、verified_vuln_board、最终产物与验证结果可读"
  falsify_by: "任一成立即不适用：① 停机前未派 report_writer 收口；② 宣称 unauth_rce 但未通过生产稳态生存测试或无盲重放；③ 不可达结论未闭合核心栈攻击面"
  failure_modes:
    - "只看单点 sink 不组合多跳链"
    - "拿到 auth_rce 或首登强制改密即停手"
    - "多漏洞共用报告或 PoC 目录"
    - "动态验证 0 确诊后漏派 report_writer"
evidence_required: ["verified_vuln_board", "machine_verified_RCE_or_unreachable", "final_report_and_poc_index"]
---

## 正文

### 1. 结项前六查

1. **主干与核心栈覆盖**：十步主链路与目标技术栈匹配的核心 `vuln_*` 高危面是否均已闭合，未覆盖项写入 `coverage_gaps`/`open_items`。
2. **已观察敞口与接力 100% 对账**：未达生产稳态 `unauth_rce` 准备收口前，逐一核对 `observed_surface_signals` 及已完成专家 `open_items` 的 `handoff_exposure[<id>]`（兼容同义移交描述），有实证但对应专项从未派过者禁提前结项。
3. **生产稳态 `unauth_rce` 核验**：管理员完成首登改密后仍无凭据成立（非 `by_design_default_unsecured`）且过 `review_attack_validator` 盲重放。
4. **未授权突破穷尽**：仅得 `auth_rce` 时已尝试 `vuln_route_bypass`/`vuln_authz_vertical`/`vuln_crypto_misuse`/`cred_config_hunter`/`auth_auditor`/`bypass_tester`。
5. **独立拆目录**：不同根因/入口/认证边界独立 `chain_id`、`poc_id` 与 12 节报告。
6. **最终交付完备**：命中时 `poc_author`+`review_attack_validator`+`report_writer`（`~/.plumb/0day/`）均已验收；0 确诊时经 `[Report-Gate]` 通过后派 `report_writer` 收口。

### 1A. 派发 `report_writer` 前四否决闸与防死循环上限（优先于 `spine_next`）

`spine_next=["report_writer"]` 仅表当前无排队验证，**不等于可结项**。未获 3/3 盲重放生产稳态 `unauth_rce` 前，命中任一即**推翻 `spine_next`、禁派 `report_writer`**：

1. **否决 1（未解锁 `CONDITION_BLOCKED`）**：`condition_blocked_board` 含可内部恢复阻塞（休眠 WAR `missing_route`、缺监听 `missing_listener`、缺插件/业务态），且该点尚未派定向 `deployment_engineer`（上限：单点≤2次、全任务≤3次）→ 派 `deployment_engineer` 解锁并交 `dynamic_prober` 1-shot 复验。
2. **否决 2（静态广度摸排与 `handoff_exposure` 未闭合）**：`port_planner_view.static_sweep` 中仍存在目标适用的高危未跑专项（尤其是 `handoff_unrun`、`signals` 命中的专项，以及含配置/认证/加解密面时的 `cred_config_hunter` 与 `vuln_crypto_misuse`），且阶段 5 已跑专项不足一轮充分摸排（如 <8 专项且未连 2 波 0 候选）→ 优先派对应未跑专项完成摸排，禁提前结项。
3. **否决 3（正向前沿与绕过方案未消化）**：仍有在途/待办单、`verification_queue` 非空、未消费 `DYNAMIC_EXISTS`，或 `auth_auditor` 已产出 `candidate` 级 `bypass_plans` 但尚未派 `bypass_tester` 动态验证 → 先消化（未执行 `bypass_plans` 必须转派 `bypass_tester`，严禁直接跳过结项）。
4. **否决 4（仅次级成果未穷尽突破）**：仅 `auth_rce`/`by_design_default_unsecured` 且未授权突破未闭合 → 继续突破。

- **强制对账**：非命中态派 `report_writer` 必在 `progress_narrative` 开头写 `[Report-Gate] CB待解锁=<无/已达上限>; 未跑handoff/敞口=<无/已达上限>; 在途/待验/未成链=无; 认证突破=<已穷尽/无auth_rce>`；输出 `stop_recommendation=true` 前复核四项清零或达上限。

### 2. 收口常见误区

- **首登改密/默认关认证当未授权**：均属 `auth_rce`，禁按 `unauth_rce` 结项。
- **0 确诊后空跑 `chain_analyst`**：通过 `[Report-Gate]` 后直派 `report_writer` 收口。
- **缺制品/缺盲重放**：命中终局须齐备 3-of-3 PoC、盲重放与 12 节报告。
