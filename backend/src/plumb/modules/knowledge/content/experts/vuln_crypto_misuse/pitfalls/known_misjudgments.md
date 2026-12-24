---
title: "加密误用静态审计常见误判"
doc_class: "pitfall"
owner: "vuln_crypto_misuse"
must_read: false
source: {kind: "manual+incident", ref: "concise first-principles crypto audit pitfalls", at: "2026-12-20"}
annex: ["known_misjudgments__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S10"}
    - {kind: "stage", match: "eq:S11"}
  misjudge_signals:
    - "按桶找够 1 个点就早停，跳过同系统其余信任边界"
    - "见强算法名或存在 verify() 就放行，未查无密钥哈希或先消费后验签时序"
    - "粗暴排除被业务调用的第三方认证/令牌/加密实现或容器生效配置层"
    - "以特性开关或登录态为由直接否证真实代码缺陷，未标 blocking_controls"
    - "前 6 个 class_state 错配 not_applicable、artifact_paths 写通配符 * 或手拼 CSV"
  contrast_ref:
    - "experts/vuln_crypto_misuse/methodology/investigation_protocol"
    - "bypass_tester"
    - "dynamic_prober"
validity: {as_of: "2026-12-20", review_by: "2027-06-20"}
---

## 正文

1. **防每属性早停**：必须先列全《信任边界总账》再逐条闭合；同属性下多个独立边界必须全部拆成独立 `point_id`，禁找到 1 个就收手。
2. **防表面名义盲信**：强哈希名无服务端密钥不是 MAC；存在 `verify()` 不代表 `parse()` 到 `verify()` 之间未消费未验签声明，也不代表比对未截断或时间计算无误。
3. **防业务-三方接缝漏审**：不盲扫无关三方库，但被一方业务/生效配置调用的三方密码与容器认证组件必须穿底核查其真实实现语义。
4. **防前置误否与格式错**：特性开关或登录前提写入 `blocking_controls`；`not_applicable` 仅配 `class_state="other"`；`artifact_paths` 写明确路径禁 `*`；统一用 `package_static_audit.py` 打包。
