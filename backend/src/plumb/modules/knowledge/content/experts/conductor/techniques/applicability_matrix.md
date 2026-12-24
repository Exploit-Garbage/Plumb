---
title: "研究缺口调度矩阵"
doc_class: "technique"
owner: "conductor"
must_read: true
source: {kind: "manual", ref: "Spine-First parallel wave dispatch & gap-driven routing", at: "2026-12-07"}
constraints:
  applies_to: [{kind: "stage", match: "eq:cross_stage"}, {kind: "expert_class", match: "eq:A"}]
  prerequisites:
    - "port_planner_view、verified_vuln_board 与最终产物规范可读"
  falsify_by: "任一成立即不适用：① 有未探索高危面却反复派已闭合专家；② 停止建议无覆盖差集；③ 终稿缺报告或脚本；④ 阶段 5 长期只派 1 个专家闲置并发槽位"
  failure_modes:
    - "阶段 5 只派单专家拖慢整体耗时"
    - "过早结项或把 auth_rce/首登改密误当 unauth_rce"
    - "动态工单端口漂移或重复派发健康部署"
    - "跨技术栈错派二进制专家"
evidence_required: ["plan/v1", "覆盖差集", "machine_observed引用", "最终报告与PoC目录"]
---

## 正文

### 1. 主干优先（Spine-First）与敞口滚动波次总纲

```text
阶段 1–4（串联，并发 1）：deployment_engineer -> extractor -> code_restorer -> api_extractor
阶段 5（敞口滚动波次，并发 3–4）：按 detected_stacks / observed_surface_signals / handoff_exposure 滚动派发互补专项（全量 vuln_* + cred_config_hunter + sca_analyst + 复杂认证直派 auth_auditor）
阶段 6–10（交错闭环）：dynamic_prober -> chain_analyst -> poc_author -> review_attack_validator -> report_writer
按需折叠（gap_only）：free_auditor / review_falsifier（活靶机态）/ bypass_tester / arch_analyst / surface_mapper / intel_scout
```

### 2. 全量风险敞口与缺口调度矩阵

| 暴露的风险敞口 / 缺口信号 | 调度策略 | 合格产出 |
|---|---|---|
| 未部署 / 容器退化 / `CONDITION_BLOCKED` | 唯一派/复用 `deployment_engineer`（锚同实例，健康禁重派） | `RuntimeEnvState(http_reachable)` |
| 源码未物化 / 未还原 / 缺路由 | 串行 `extractor` → `code_restorer` → `api_extractor` | `ExtractedTree`/`RestoredSourceTree`/`RouteRegistry` |
| 首波高危原语（Web/托管栈） | **并行 3–4 路**按实测最高危敞口动态组合（禁固定套同一组）；非原生栈禁派二进制 | `StaticCandidateBundle` |
| **硬编码凭据/静态密钥/配置文件/默认账号** | **`cred_config_hunter`**（闭源企业软件含配置/认证面时，阶段 5 Wave 1–2 主动纳入摸排，不需等到 `auth_rce`） | 硬编码凭据清单与消费方映射 |
| **口令加解密/弱算法/SSO-SAML-OIDC-OAuth-JWT-X.509/验签/TLS（含可配置注释 SSO）** | **`vuln_crypto_misuse`**（阶段 5 主动纳入摸排）+（首波有静态包后第二波直派）**`auth_auditor`** | 算法/验签绕过与认证方案 |
| 文件上传/下载/导入导出/备份归档 | `vuln_file_access` | 路径穿越/任意读写候选 |
| XML/SOAP/WSDL/SAML/SVG/XFA/DTD | `vuln_xxe_xml` | XXE/实体扩展候选 |
| Webhook/Callback/Proxy/URL 拉取/内网跳板 | `vuln_ssrf` | SSRF 候选 |
| 关系型 DB/JDBC/ORM | `vuln_sqli`（首波未出 RCE 时第二波先于 `free_auditor`） | SQLi 候选 |
| **非 HTTP/自定义 TCP/UDP/RPC/二进制协议** | **`vuln_protocol_auth`**（若命令表未展开，同步允许 `api_extractor` 增量扩面） | 协议握手认证绕过候选 |
| **反代/HTTP 头走私；LDAP/JNDI/XPath/SMTP；反射/Bean/原型链** | **`vuln_http_protocol`** / **`vuln_server_injection`** / **`vuln_object_injection`** | 协议/解释器/对象注入候选 |
| **管理诊断台；多租户 IDOR/角色越权；多步竞态；脚本/容器沙箱** | **`vuln_admin_surface`** / **`vuln_authz_horizontal`** / **`vuln_authz_vertical`** / **`vuln_business_logic`** / **`vuln_sandbox_app`** / **`vuln_sandbox_runtime`** | 对应专项候选 |
| 第三方旧依赖 / 原生 ELF-PE | `sca_analyst` /（仅原生栈）`vuln_mem_primitive` + `vuln_rop_chain` | 依赖/原生候选 |
| **`port_planner_view.static_sweep` 仍有未跑适用专项或 `handoff_unrun`** | 未获 `unauth_rce` 前，利用空闲槽滚动派发 `static_sweep.unrun` 中有目标证据支撑的未跑专项（先完成一轮摸排再聚焦深挖） | 广度静态覆盖与增量候选 |
| 候选未实弹验真 | `dynamic_prober`（锚 `RuntimeEnvState` 端口；0 候选禁派） | `ValidatedVulnRegistry` |
| 仅 `auth_rce` / 首登改密 / `by_design_default_unsecured` | 并行 `vuln_route_bypass`+`vuln_authz_vertical`+`vuln_crypto_misuse`+`cred_config_hunter`+`auth_auditor` | 真实未授权突破原语 |
| 高危链被过滤/沙箱/鉴权拦住 | `auth_auditor` → `bypass_tester` | `bypassed/not_bypassed` |
| 有据敞口均闭合仍 0 确诊或非标架构 | 按需 `free_auditor`；无活靶机/争议链按需 `review_falsifier` | 增量候选 / 盲审 |
| 成链与收口 | `chain_analyst` → `poc_author` → `review_attack_validator` → `report_writer` | 3-of-3 PoC + 12 节报告 + `~/.plumb/0day/` |

### 3. 前沿优先级与并发纪律

```text
已验成链/PoC/盲重放/报告 > 活靶机验真 > 阶段 5 敞口滚动波次（并发 4） > 按需补漏
```

- 并发上限 4；`dynamic_prober` 在途时用空槽滚动推未覆盖专项；
- 禁重派 `completed_singleton_ports`；重派 `completed_audits` 写 `independent_reason`；无新上游禁连环 `replacement_of >= 2`；收口六查见 [endpoint_closure.md](endpoint_closure.md)。
