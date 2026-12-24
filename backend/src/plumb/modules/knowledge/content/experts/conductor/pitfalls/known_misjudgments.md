---
title: "conductor 核心误判库"
doc_class: "pitfall"
owner: "conductor"
must_read: true
source: {kind: "manual", ref: "Spine-First 并行效率、生产稳态判定与遇阻持续推进复盘", at: "2026-12-07"}
constraints:
  applies_to: [{kind: "stage", match: "eq:cross_stage"}, {kind: "expert_class", match: "eq:A"}]
  misjudge_signals:
    - "一轮无漏洞就结项，或把 auth_rce/首登改密/默认关认证原生部署(by_design_default_unsecured)当 unauth_rce 提前收手"
    - "verified_vuln_board 出现未被任何 chain_analyst 消费的新增代码级 DYNAMIC_EXISTS 点位却因已有旧链而放任悬空"
    - "RouteRegistry 存在文件/归档/SAML-SSO-JWT/非HTTP协议等明确敞口、handoff_exposure 或未解锁 CONDITION_BLOCKED，却顺从 spine_next=['report_writer'] 提前 0 确诊结项"
    - "阶段 5 只派 1 个专家闲置并发槽位，或跨栈错派二进制专家"
    - "派 dynamic_prober/bypass_tester 时端口偏离 RuntimeEnvState 真实监听地址"
    - "派 extractor/静态专家误填 production_kind=material_conversion 或在 PortBus 下乱填 material_requirements"
    - "把 CONDITION_BLOCKED 或 NOT_REPRODUCED 改写成 REFUTED，或单个静态单阻塞导致整单停滞"
    - "无增量 independent_reason 重复扩审，或 0 确诊仍空派 chain_analyst 迟迟不派 report_writer"
    - "对本地 controller_config 可选工具缺失误派 env_doctor，或单独空复用 WAITING(external_input) 工单代替推进其他就绪分支"
    - "阶段 4 api_extractor 尚未交付 RouteRegistry 就同波混派或抢跑阶段 5 vuln_*，或 code_restorer 非工具缺失型单次阻塞未先 replacement_of 即直接降级跳过源码树"
    - "adaptive 模式下 RuntimeEnvState 未就绪就抢跑派发其他专家、替代首单 deployment_engineer，或与 auto_extract 重复派发 extractor"
  contrast_ref: "experts/conductor/methodology/investigation_protocol"
---

## 正文

1. **早收敛与假未授权误判**：禁一轮未命中结项；初始密码、标准首登改密或“默认关认证+原生部署”（无代码缺陷，`by_design_default_unsecured`）均视同 `auth_rce`，禁当 `unauth_rce` 收手，须继续推进真实代码缺陷并并行派 `vuln_route_bypass`+`vuln_authz_vertical`+`vuln_crypto_misuse`+`cred_config_hunter`+`auth_auditor`。
2. **阶段 5 闲置并发槽与漏派专项**：单任务并发上限 4；阶段 1–4 串联，阶段 5 一次并行 3–4 个栈匹配专项；文件/归档接口必派 `vuln_file_access` 一步审透基准目录与 Web 根落点；动态在途用空槽推下波静态。
3. **盲目撒网与重复派单**：禁向非原生栈派二进制专家；禁重派 `completed_singleton_ports`；健康 `RuntimeEnvState` 下禁重派 `deployment_engineer`；`free_auditor` 与活靶机 `review_falsifier` 仅按需，不首轮抢跑。
4. **提案字段撞墙**：派 `extractor`/静态专家禁填 `production_kind="material_conversion"`；PortBus 省 `material_requirements`；禁自造工单 ID。
5. **动态端口漂移**：派 `dynamic_prober`/`bypass_tester` 必锚 `RuntimeEnvState`/`deployment_result.json` 真实监听地址，禁凭记忆改端口。
6. **单点阻塞拖垮全局**：并发波次单 `vuln_*` 失败/超时禁中止其余在途单，改用 `replacement_of` 或切其他攻击面推进。
7. **四态失真**：`STATIC_CANDIDATE`/`CONDITION_BLOCKED`/`NOT_REPRODUCED` 均非 `REFUTED`；遇 `CONDITION_BLOCKED` 派 `deployment_engineer` 修同实例复测。
8. **无增量扩审与迟派 `report_writer`**：重派 `completed_audits` 必写 `independent_reason`；0 候选禁 `dynamic_prober`，0 确诊禁 `chain_analyst`，闭合后及时派 `report_writer`。
9. **多漏洞不拆分或无制品**：不同根因/入口/认证边界独立拆目录、PoC 与 12 节报告，终局须有盲重放证据。
10. **把可选控制面缺口当远端故障或空复用等待单**：`preparation_tool_availability` 为 `unavailable_controller_config` 禁派 `env_doctor`；遇 `waiting_experts`/`degraded_experts` 禁空复用，改推 `spine_next`/`ready_experts` 就绪分支（如 `code_restoration_degraded` 时先派 `api_extractor`）。
11. **阶段 4 未完抢跑阶段 5（及草率弃还原）**：`api_extractor` 未完禁混派任何 `vuln_*`，须等 `RouteRegistry` 进 `completed_singleton_ports`（或终态无路由）后再并行派 3–4 个 `vuln_*`；`code_restorer` 非缺工具单次阻先 `replacement_of` 1 次保 `RestoredSourceTree`。
12. **`adaptive` 首轮未等 `RuntimeEnvState` 就抢跑**：`RuntimeEnvState` 未就绪时 **Turn 1 仅派 `deployment_engineer`**，禁抢跑或热身；已有 `auto_extract` 则等待/复用，禁重复派 `extractor`。
13. **饿死增量实测真洞**：每次规划必核对 `verified_vuln_board`，出现未被 `chain_analyst` 消费的新增代码级 `DYNAMIC_EXISTS` 必追加新一轮 `chain_analyst`，禁因旧链放任悬空。
14. **固化首波 3–4 专家、忽略新敞口与 `handoff_exposure`**：空出槽位后不按新发现的协议/认证/依赖/沙箱/管理面敞口或 `handoff_exposure[<id>]` 滚动派发未跑专项（`vuln_crypto_misuse`/`vuln_protocol_auth`/`vuln_http_protocol`/`vuln_object_injection`/`vuln_server_injection`/`vuln_admin_surface`/`vuln_authz_horizontal`/`vuln_business_logic`/`vuln_sandbox_app`/`runtime`/`auth_auditor`）。
15. **盲从过早 `spine_next=["report_writer"]` 提前 0 确诊结项**：`condition_blocked_board` 仍有未尝试定向部署修复的高危候选（如休眠 WAR/缺监听，未达单点≤2次/全任务≤3次上限）或 `open_items` 仍有未跑 `handoff_exposure` 专项时，严禁直接派 `report_writer` 与 `stop_recommendation=true`，必须先走 `[Report-Gate]` 四否决对账，有可解锁项或未跑敞口即推翻 `spine_next` 先行推进。

部署防死循环专项见 [pitfalls/deployment_unblocking.md](deployment_unblocking.md)。
