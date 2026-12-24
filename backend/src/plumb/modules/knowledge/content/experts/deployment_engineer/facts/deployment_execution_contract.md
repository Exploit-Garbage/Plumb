---
title: "Docker/QEMU 部署最小完成契约"
doc_class: "fact"
owner: "deployment_engineer"
must_read: true
source: {kind: "manual+incident", ref: "first-principles minimal deployment contract", at: "2026-12-19"}
annex: ["deployment_execution_contract__linux_windows.md"]
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  prerequisites:
    - "授权实验机、目标材料或既有隔离实例可观测/可操作"
evidence_required: ["entry_probe:", "access_validation:", "client_origin_or_scope:", "license_state:"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

## 1. 语义 Ready 四项准出条件

按 `preflight → install/configure → start → verify` 在 Docker/QEMU 隔离载体部署（禁宿主机 OS 裸跑）。同时满足以下 4 项即达语义 ready：

1. **隔离唯一**：实例 ID、镜像与进程在 Docker/QEMU 内可回溯；原始制品只读使用；无重复同目标 runtime 或残留辅助容器。
2. **制品分母守恒**：提交前将原始制品目录与运行态 **1:1 对账**——全部随包可部署模块（如全部 `.war`/`.ear`/子服务）同容器挂载并逐一探活非启动失败 404/500，全部随包守护/后端端口 LISTEN；禁多包仅挑 1 个改名 `ROOT.war` 提前交单。公网不可达仅记 `public_entry_blocked`，非阻塞。
3. **所交付即所实测 · 对称同入口因果登录**：`server_address` **必须逐字等于**本轮实测通过的宿主机可达 `BASE_URL`（已发布 `127.0.0.1:<port>` 或容器网桥 IP，禁改写未实测公网 IP/域名或未发布 `127.0.0.1`）。需身份时在**同一交付通道**用**单个 `for` 循环调用完全相同的受保护数据读取函数**对称并跑错口令负样本（被拒）与交付凭据正样本（返回真实服务端业务差异；**禁分脚本不对称测试，禁用 CLI/DB 替代 Web 登录**）；无账号协议以协议操作记 `credential_required=false`。`credential_source` 仅可选佐证。
4. **License**：仅真实阻断入口/核心能力时按需解锁 `license_gate_recovery` 本地解锁；未遇阻记 `not_encountered`。

简化边界：正/负对照闭环即为验收终点，不做压测、全功能巡检或登录后逆向考古；未配 `cfr_jar` 非阻塞。

## 2. 唯一交付文件（`deployment_result.json`）与 `delivery/v3`

唯一允许提交的产物是 `deployment_result.json`（禁止附加任何第二文件），用 `plumb_artifact_submit` inline `content` 一次提交固定 8 字段（3 非空字符串 + 5 真布尔值，不含日志/回执正文）：

```json
{"server_address":"http://<probed-host-reachable-base>/","username":"<user>","password":"<pass>","has_installation_flow":true,"installation_completed":true,"login_verified":true,"login_page_is_install_state":false,"pages_after_login_accessible":true}
```

- 达标时固定满足 `installation_completed=true`、`login_verified=true`、`login_page_is_install_state=false`、`pages_after_login_accessible=true`；未达标如实填 `false`。
- 最终回复仅为单个合法 compact JSON，必填顶层键恰好为：`work_order_id`、`status`、`goal_coverage`、`artifact_refs`（`artifacts=[]`；`goal_coverage[].criterion_id` 原字照抄 `taskpack.json` 原文，禁缩 `"c1"`）。
- 本地可解缺口未闭环交 `status="partial"` + `open_items` 三元包接续，**严禁假报 `complete`、严禁填 `external_input_requests`/`runtime_prerequisite_gaps` 锁单**。
