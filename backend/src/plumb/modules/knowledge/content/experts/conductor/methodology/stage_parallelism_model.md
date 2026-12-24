---
title: "主链路部署先行与阶段内并行编排模型"
doc_class: "methodology"
owner: "conductor"
must_read: true
source: {kind: "manual", ref: "Deploy-first 10-stage spine, parallel vuln_* waves & downgraded fallback routing", at: "2026-12-07"}
constraints:
  applies_to: [{kind: "expert_class", match: "eq:A"}, {kind: "stage", match: "eq:cross_stage"}]
  not_applies: [{kind: "expert_class", match: "eq:B"}]
  prerequisites:
    - "port_planner_view、verified_vuln_board 与 dispatchable_profile_ids 可读"
  stop_conditions:
    - "靶机部署未就绪 -> 优先闭环 deployment_engineer，不盲跑静态全扫"
    - "已打通经 review_attack_validator 确认的生产稳态 unauth_rce 且 report_writer 落盘完成，或全攻击面穷尽闭合"
  neighbor_boundary: "kernel=并发账本与动态直派快车道 | conductor=主链路与缺口编排 | execution_experts=单点研究与验证"
evidence_required: ["dependency_gate_decision", "parallel_batch_reason", "accepted_upstream_refs"]
---

## 概述

确立 Plumb 产品安全研究的**标准十步主链路（Deploy-First）**与**满载并发波次模型（单任务并发上限 4）**：前四步严格串联筑底，第五步由栈匹配 `vuln_*` 专项并发满载主攻，第六至十步交错流式实弹闭环。

## 下一跳

- [调查规程](investigation_protocol.md) · [工单字典](work_order_dictionary.md) · [就绪态路由](readiness_path_routing.md)

## 正文

### 1. 标准十步主链路（Deploy-First Spine）

```text
1. deployment_engineer —— 部署活靶机并完成首登改密达生产稳态（RuntimeEnvState）
2. extractor —— 原地物化只读目录树（extracted_root_abs / detected_stacks）
3. code_restorer —— 字节码/二进制栈还原源码树（source_root_abs；缺本地工具触发 code_restoration_degraded 时保留盲区直切阶段 4）
4. api_extractor —— 产出 interface_location.json 分片路由表（RouteRegistry）
5. 栈匹配 vuln_* 专项并发主攻（每波 3–4 路并行；free_auditor 降级按需补漏）
6. dynamic_prober —— 活靶机实弹验真（review_falsifier 降级纯静态/按需；盯紧 verified_vuln_board）
7. chain_analyst —— 组合已验证原语与绕过跳板，聚焦生产稳态 unauth_rce
8. poc_author —— 固化 3-of-3 单文件标准库 Python PoC（严格分立 unauth_rce/auth_rce）
9. review_attack_validator —— 洁净靶机独立盲重放终审
10. report_writer —— 产出 6 节总览 + 12 节深度报告，流式落盘 ~/.plumb/0day/
```

### 2. 阶段并发与按需补漏准则

#### 阶段 1 强制部署先行判定表（`adaptive` 模式同样生效）

| `port_planner_view` 状态 | 唯一允许派发 | 严禁派发 |
|---|---|---|
| 有授权实验机目标、`RuntimeEnvState` 不在 `completed_singleton_ports`，且无在途/终态失败部署单 | `next_work_orders` 仅含 1 条 `deployment_engineer` | `extractor`、`predeploy_planner`、`env_doctor`、`code_restorer`、`vuln_*`、`free_auditor` |
| `deployment_engineer` 在途 | 等待本单完成，不跨阶段扩派 | 禁提前并行派 `extractor` 或静态单 |
| `RuntimeEnvState` 已就绪 | 进阶段 2 `extractor`（已有 `auto_extract` 则复用/等待，勿重派） | 禁重派健康态 `deployment_engineer` |
| 部署多次尝试终态不可部署（`blocked`/`static_only`） | 记录降级原因后切入 `extractor` 纯静态分支 | 禁空转或死循环重派 |

1. **阶段 1–4 严格串联（并发 1，禁跨阶段混派）**：依次闭合 `RuntimeEnvState` → `ExtractedTree` → `RestoredSourceTree` → `RouteRegistry`；`completed_singleton_ports` 禁重派。`code_restorer` 因单次格式错或限额（如 `member_capture_limit`）被阻时先 `replacement_of` 1 次保源码树；仅确属 `unavailable_controller_config` 或替换仍阻才跳过阶段 3 并先单独派 `api_extractor`（禁派 `env_doctor`、禁空复用 `WAITING(external_input)`）。
2. **阶段 5 广度全量摸排优先 → 基于结果深挖（每波 3–4 路；阶段 4→5 硬栅栏）**：
   - 必须等 `RouteRegistry` 进入 `completed_singleton_ports`（或 `api_extractor` 终态无可用路由）后方可进入阶段 5；`api_extractor` 首次未完时严禁抢跑静态专项；后续阶段发现未展开协议/RPC 命令表时，允许按需增量重派 `api_extractor`，并用其余并发槽并行滚动未跑静态专项；
   - **首波（Wave 1）不固化为固定名单**：按 `detected_stacks`、`static_sweep.signals` 与 `RouteRegistry` 暴露的高危敞口并行派 3–4 个互补专项；非原生栈禁派二进制专家；
   - **滚动广度摸排（Wave 2..N，先全量摸排再聚焦深挖）**：只要尚未拿到经盲重放确认的生产稳态 `unauth_rce`，每当空出并发槽，Lead 必须检查 `port_planner_view.static_sweep`（`unrun` / `handoff_unrun` / `signals`）与已滚动更新的 `recommended_rce_specialists`，**基于目标真实架构与敞口主动派发所有适用的未跑静态专项**，与 `dynamic_prober` 并行吃满 4 槽，避免被单一非 RCE 发现或局部验证吸干全部槽位：
     - **凭据/硬编码/配置（闭源企业软件默认高优）**：配置文件/默认账号/内置口令/静态密钥/证书/数据库连接串 → **`cred_config_hunter`**；
     - **密码学与算法误用（闭源企业软件默认高优）**：口令加解密/弱哈希/硬编码盐或密钥/SSO/SAML/OpenSAML/OIDC/OAuth/JWT/X.509/自定义签名与验签/TLS 弱校验（含出厂默认注释但官方可配置启用的 SSO 模块）→ **`vuln_crypto_misuse`** +（认证流程复杂时二波直派）**`auth_auditor`**；
     - **文件与归档**：文件上传/下载/导入导出/备份归档/解压 → **`vuln_file_access`**；
     - **组件供应链**：含大量第三方 JAR/NPM/原生依赖 → **`sca_analyst`**；
     - **XML 与出站/注入**：XML/SOAP/WSDL/SAML/SVG/XFA/DTD → **`vuln_xxe_xml`**；Webhook/Callback/Proxy/URL 拉取 → **`vuln_ssrf`**；关系型 DB/JDBC/ORM → **`vuln_sqli`**；
     - **非 HTTP/协议与解释器**：自定义 TCP/UDP/RPC/二进制监听 → **`vuln_protocol_auth`**；双层反代/HTTP 头走私 → **`vuln_http_protocol`**；LDAP/JNDI/XPath/SMTP → **`vuln_server_injection`**；动态反射/Bean 绑定/原型链 → **`vuln_object_injection`**；
     - **管理面/越权/逻辑/沙箱**：管理/Actuator/诊断台 → **`vuln_admin_surface`**；多租户 IDOR/角色越权 → **`vuln_authz_horizontal`**/**`vuln_authz_vertical`**；多步重置/审批/竞态 → **`vuln_business_logic`**；脚本/插件/容器沙箱 → **`vuln_sandbox_app`**/**`vuln_sandbox_runtime`**；
   - **聚焦深挖与止损护栏**：完成适用静态摸排后，把算力集中到最高价值突破口（链组合、环境解阻、鉴权绕过、PoC 与盲重放）；有据敞口均已摸排仍 0 确诊或遇非标架构再按需唤醒 `free_auditor`；主目标生产稳态 `unauth_rce` + 盲重放 + 报告闭环即按收敛交接律停扩面。
3. **阶段 6–10 交错推进**：有候选推 `dynamic_prober`，空槽推下波静态或 `auth_auditor`→`bypass_tester`；仅得 `auth_rce` 禁停手，并行派 `vuln_route_bypass`+`vuln_authz_vertical`+`cred_config_hunter`+`auth_auditor`；突破后推 `chain_analyst` → `poc_author` → `review_attack_validator` → `report_writer`（落盘 `~/.plumb/0day/`）。
