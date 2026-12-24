---
title: "完整 Profile 与全量模块引导"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "concise complete bootstrap profile", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  not_applies:
    - "仅含单一二进制且无 profile 或子模块选择的简单目标"
  prerequisites:
    - "产品存在多 profile、可选模块或随包多服务组件"
  stop_conditions:
    - "完整 profile 依赖不可获得的外部硬件/闭源授权且官方无离线模式 -> partial/blocked"
  neighbor_boundary: "deployment_engineer=拉起完整业务攻击面供下游审计，不擅自删减随包模块"
evidence_required: ["selected_profile", "module_reconciliation"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

1. **优先完整 Profile**：存在 `complete/full` 与 `minimal/dev` 等多套 profile 时，默认选择完整官方 bootstrap 与全量随包模块，不因局部报错反向缩小部署分母。
2. **制品分母 1:1 守恒**：提交前对比原始制品目录内全部可部署模块（如全部 `.war`/`.ear`/子服务）与运行容器内实际挂载并探活的模块清单，确保全部非启动失败 404/500、全部守护端口 LISTEN；多包场景严禁只挂 1 个主包改 `ROOT.war` 就提前宣称 `installation_completed=true`。
3. **唯一交付物**：profile 选型与模块对账证据留在过程观测中，最终仅提交 `deployment_result.json`（`artifact_refs.length=1`）。
