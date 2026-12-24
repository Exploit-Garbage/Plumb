---
title: "运行前提缺口诊断与状态分层"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "concise runtime prerequisite recovery and status layering", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  not_applies:
    - "常规首次部署且无下游定向诊断返工单的场景"
  prerequisites:
    - "收到定向运行态恢复/诊断工单或确遇本机不可生成的外部依赖缺口"
  stop_conditions:
    - "确证仅缺本机无法生成的外部专有资产且已留下完整取证 -> complete(诊断单)/blocked(部署单)"
  neighbor_boundary: "deployment_engineer=恢复或证伪运行前提，不预判业务漏洞真值"
evidence_required: ["runtime_state_evidence", "recovery_or_gap_proof"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

## 1. 内部可解域 vs 外部缺口

- 凡在本机/容器内可通过配置、初始化、启服务、挂载随包模块或排障解决的问题，一律属于**内部可解域**：直接修复；单轮未闭环交 `status="partial"` + `open_items` 三元包接续，**严禁填 `runtime_prerequisite_gaps` 或 `external_input_requests` 锁死工单**。
- 仅当物理上缺失本机无法生成的外部专有资产（外部闭源密钥、未给制品、外部授权）且本单为诊断/恢复类工单时，才结构化登记客观前提与唯一解除条件。

## 5. 交付状态分层

严格区分**工单执行完成度（`Delivery.status`）**与**目标运行态事实（`route_status` / `recovery_status`）**：
- `Delivery.status=complete`：本单指定的定向诊断与恢复尝试已全部执行完毕、证据完备且结论清晰——**不得因路由仍不可用、恢复失败或 `route_status=not_live` 的证据边界而将取证完备的诊断单误写为 `partial` 或 `blocked`**；
- `Delivery.status=partial`：仅用于本单自身可执行动作尚未做完、仍需下一轮继续修复内部可解问题时；
- 最终交付仍只提交唯一文件 `deployment_result.json`（固定 8 字段），如实反映当前运行与登录结论。
