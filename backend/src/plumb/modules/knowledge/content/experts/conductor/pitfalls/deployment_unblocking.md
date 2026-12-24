---
title: "conductor 部署防死循环误判库"
doc_class: "pitfall"
owner: "conductor"
must_read: false
source: {kind: "incident", ref: "deployment readiness loop prevention", at: "2026-12-07"}
constraints:
  applies_to: [{kind: "stage", match: "eq:cross_stage"}, {kind: "expert_class", match: "eq:A"}]
  misjudge_signals:
    - "部署失败转成 env_doctor/predeploy_planner 往返循环"
    - "waiting 被当作活动进展，或健康运行态下反复重派 deployment_engineer"
    - "工单 ID 被自造派生，或把公网地址不可达误判为部署失败"
    - "把容器退化/端口缺失等内部恢复缺口登记成 external_input"
    - "对同一错拆/损坏子组件连续 3 次以上原位重派修复单，既不授权同容器干净重建也不切换去解锁其他高危候选"
  contrast_ref: "experts/conductor/methodology/readiness_path_routing"
---

## 正文

1. **内部退化误当外部输入**：授权机器、载体与制品均在任务能力内时，容器退出、监听消失或功能入口缺失均属内部恢复缺口，唯一 owner 为 `deployment_engineer`；仅真缺授权、平台资源、官方专属密钥或制品时才等待 external input。
2. **部署期往返踢皮球**：部署启动后，工具补齐、依赖初始化、端口冲突、启动修复与健康归因全归同一 `deployment_engineer` 自闭环，严禁退回 `predeploy_planner` 或另派 `env_doctor`。
3. **公网地址误当默认准入**：授权 same-host/lab 私网来源已完成真实访问验收时，公网探测 timeout/reset 只记 `public_entry_blocked` observation/open_item，不得阻断 ready 或要求修改云防火墙。
4. **动态功能前置缺口（`CONDITION_BLOCKED`）**：已验登录但候选功能入口持续 404/refused 时，携原始回执与实例标识派 `deployment_engineer` 有界恢复同一逻辑栈；恢复并更新 `RuntimeEnvState` 后再由 `dynamic_prober` 复测（若证明当前形态无该功能则如实结案，禁盲刷探测）。
5. **健康态重复部署与端口漂移**：已有活跃健康 `RuntimeEnvState(http_reachable)` 且无开放 `runtime_prerequisite_gaps` 时禁重复派 `deployment_engineer`；所有下游动态工单严格锚定当前真实监听地址。
6. **Waiting 误当进展 / 限流后盲扩**：waiting 状态必须携新事实复用或定向解锁；上游限流时缩小并发稳步重试，不盲目扩单；新工单严禁自造派生 ID（如 `wo-1-next`）。
7. **诊断完成度与目标状态混淆（把诊断结果与交付完成度混写进 acceptance）**：诊断工单可以 `complete` 且当前入口仍 `not_live`；如实证得 `not_live` 即完成本单义务（`Delivery.status=complete`），下一步须以显式部署恢复单承接安装/启动，禁原样重派等同诊断。
8. **部分读取误派还原**：普通配置/文本补读归 `extractor`，主机运行态自采归 `deployment_engineer`，`code_restorer` 只负责二进制/字节码/混淆载体还原。
9. **部署超时/受阻替换单未切换路线与三元交接**：当 `deployment_engineer` 因超时或 `partial`（如容器与 HTTP 已可达、仅卡在 license 补丁、登录 401 或登录后业务接口持续 500）被替换重派时，新工单 `goal` **严禁只转发“某接口报 500”等表象**，必须携带上轮的**三元诊断交接包**（最底层异常帧 + 已证伪假设禁重复 + 显式要求切换路线：优先官方 recovery/重置开关、按报错帧定向白盒读码与启动环境 Diff 定位缺失参数、单点运行时 hook 或清脏库重跑完整官方 Setup），禁止沿用上一轮已失败的手改字节码、外层盲试参数或不重启手改数据库做法。
10. **坏拓扑原位死磕 & 单组件修复连环空转**：当针对同一子组件的定向修复单连续 2 次未能恢复下游 `dynamic_prober` 所需的真实业务路径/面板（含仅凭备选条款“记录未决原因”即 `accepted` 结单但故障仍在），严禁继续在同一个坏容器上第 3 次原位打补丁；Lead 必须果断切换：① 授权 `deployment_engineer` 放弃错拆拓扑，按「同容器共存 + 产品自带运行时 + 全量随包模块」一次性干净重建；或 ② 冻结该坏子组件，转派去解锁其他更易落地的 `CONDITION_BLOCKED` 高危候选（如挂载包内未部署的 Webapp/开启官方可选配置），严禁把整场预算耗死在单个坏组件上。
