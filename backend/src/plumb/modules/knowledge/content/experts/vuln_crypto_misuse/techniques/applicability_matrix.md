---
title: "密码学四属性穿底追问"
doc_class: "technique"
owner: "vuln_crypto_misuse"
must_read: false
source: {kind: "manual+incident", ref: "four-property adversarial inquiry", at: "2026-12-20"}
annex: ["applicability_matrix__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S10"}
    - {kind: "stage", match: "eq:S11"}
  prerequisites:
    - "已完成目标系统《密码学信任边界总账》建账"
  falsify_by: "仅凭算法名或助手类实现即下结论，未核对完整调用流或被调第三方组件真实语义。"
  failure_modes:
    - "未建全量边界总账导致漏掉次级接口、配置层或开关分支"
    - "只读被调工具类而未追调用方控制流时序"
    - "未追进被业务调用的第三方认证/加密组件实现"
evidence_required: ["boundary_ledger", "sink_location", "control_flow_order"]
validity: {as_of: "2026-12-20", review_by: "2027-06-20"}
---

## 正文

对《信任边界总账》上的**每一条**边界，用 4 个本质问题穿底反证（不限语言/框架）：

1. **`crypto-confidentiality`**：密文或密钥材料能否被还原？算法模式、IV/Nonce、密钥来源与解密异常分支是否构成可观察差分？
2. **`crypto-integrity-authenticity`**：服务端凭什么相信客户端回传值未被伪造或篡改？是否缺服务端密钥、在 `verify()==true` 之前即操作状态/DB/缓存、存在开关/异常跳过、截断比对或解析歧义？
3. **`crypto-unpredictability`**：用于防猜测的安全句柄、令牌、Nonce、IV 或盐是否来自弱随机源或可预测种子？
4. **`crypto-identity-transport`**：实际生效的登录凭据存储层（业务库/容器 Realm）、随包密钥库与 TLS 校验链是否维持了真实密码学强度？
