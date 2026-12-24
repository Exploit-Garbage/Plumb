---
title: "密码学信任边界审计规程"
doc_class: "methodology"
owner: "vuln_crypto_misuse"
must_read: false
source: {kind: "manual+incident", ref: "trust-boundary first-principles cryptographic audit", at: "2026-12-20"}
annex: ["investigation_protocol__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S10"}
    - {kind: "stage", match: "eq:S11"}
  not_applies:
    - {kind: "expert_class", match: "eq:A"}
    - {kind: "expert_class", match: "eq:B"}
  prerequisites:
    - "已还原一方源码树与提取树/运行配置只读可读"
  stop_conditions:
    - "核心源码与生效配置均不可读 -> blocked"
    - "4 项密码学属性均已基于信任边界总账核查打包 -> Delivery.status=complete"
  neighbor_boundary: "cred_config_hunter=秘密明文本体|auth_auditor=会话流程|bypass_tester=动态绕过|dynamic_prober=行为复现|本档=业务与生效配置层密码学信任边界静态审计，禁发包"
evidence_required: ["boundary_ledger", "sink_row_ref", "control_flow_order", "coverage_reconciliation"]
validity: {as_of: "2026-12-20", review_by: "2027-06-20"}
---

## 正文

### 1. 两阶段审计骨架（保全面 + 保深入）
1. **全景建账（保全面、不偏移）**：
   - 范围 = **一方业务源码 ∪ 产品生效运行配置**（容器/中间件认证 Realm、Keystore、TLS、Web/安全配置）。
   - 第三方组件遵循**业务锚定原则**：不盲扫无关三方库，但凡被一方代码或生效配置直接调用/装配的三方密码、令牌或认证组件，必须同时核查调用方式与被调三方方法的真实实现语义。
   - 先把全部涉及加密、哈希、随机、签名、证书或凭据存储的边界登记进 `$PLUMB_SESSION_WORK/crypto_boundary_ledger.md`，作为唯一覆盖分母。
2. **逐条穿底反证（保深入、反早停）**：
   - 总账每条边界必须逐一闭合，**严禁某属性已有 1 个候选就跳过其余边界**；同一属性可挂多个独立 `point_id`。
   - 必读完整方法体，核对 `输入 → 解析/解密 → 校验/比对 → 状态变更/放行` 完整控制流（含异常、开关、降级、截断与时间计算分支），按 4 项数学属性归类：`crypto-confidentiality`、`crypto-integrity-authenticity`、`crypto-unpredictability`、`crypto-identity-transport`。

### 2. 交付与反夸大
- 存在前置登录或特性开关的代码缺陷保留为 `candidate` 并如实写明 `blocking_controls`；每个独立根因单独生成 `points/<point_id>/` 六件套与正/负对照 `.burp`；统一用 `common/scripts/package_static_audit.py` 打包（`common/scripts/normalize_static_delivery.py` 是 KB 只读规范，不是远端可执行文件）。
