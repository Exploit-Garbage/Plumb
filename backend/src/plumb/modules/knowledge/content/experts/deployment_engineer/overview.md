---
title: "部署专家知识库导览"
doc_class: "fact"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual", ref: "progressive-disclosure deployment KB overview", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  prerequisites:
    - "仅需查找按需解锁文档路径时查阅"
evidence_required: ["overview_route:"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

本目录遵循**按需解锁（Progressive Disclosure）**：开局仅读 2 篇必读，其余手册仅在命中对应症状时按需加载（单篇均 `<= 4 KB`）。

### 开局必读（2 篇）
- [facts/deployment_execution_contract.md](facts/deployment_execution_contract.md)：语义 ready 4 条件、唯一 8 字段 `deployment_result.json` 与 `delivery/v3` 控制域边界。
- [methodology/launch_lifecycle.md](methodology/launch_lifecycle.md)：唯一实例复用/重建、`--ulimit nofile=65536:65536`、并行启动与外层有界 `timeout`。

### 按需解锁（按症状查阅）
- **500 / 原生异常 / 黑盒错码 / 正负同错** → [techniques/root_cause_debugging_protocol.md](techniques/root_cause_debugging_protocol.md) · [methodology/startup_failure_recovery.md](methodology/startup_failure_recovery.md)
- **401 / `Login failed` / 未知账密** → [techniques/credential_acquisition_playbook.md](techniques/credential_acquisition_playbook.md) · [methodology/user_login_acceptance.md](methodology/user_login_acceptance.md)
- **ABI 缺口 / 基础镜像 / 载体选型** → [methodology/runtime_compatibility.md](methodology/runtime_compatibility.md) · [techniques/applicability_matrix.md](techniques/applicability_matrix.md)
- **配置/端口角色 / License / 3xx / 完整 Profile** → [methodology/deployment_configuration_recovery.md](methodology/deployment_configuration_recovery.md) · [methodology/license_gate_recovery.md](methodology/license_gate_recovery.md) · [methodology/redirect_acceptance.md](methodology/redirect_acceptance.md) · [methodology/complete_bootstrap_profile.md](methodology/complete_bootstrap_profile.md)
- **宿主工具参数 / 制品画像 / 资源清理 / 诊断分层 / 常见误判** → [facts/host_tool_discipline.md](facts/host_tool_discipline.md) · [facts/target_deployment_profile.md](facts/target_deployment_profile.md) · [methodology/resource_hygiene.md](methodology/resource_hygiene.md) · [methodology/runtime_prerequisite_recovery.md](methodology/runtime_prerequisite_recovery.md) · [pitfalls/known_misjudgments.md](pitfalls/known_misjudgments.md)
- **Windows / Linux 细节附录**（仅跨平台特殊命令需查）→ [annex/deployment_execution_contract__linux_windows.md](annex/deployment_execution_contract__linux_windows.md)
