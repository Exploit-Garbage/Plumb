---
title: "硬编码凭据常见误判自查"
doc_class: "pitfall"
owner: "cred_config_hunter"
must_read: false
source: {kind: "retro", ref: "domain-closure and representation-agnostic hardcoded credential pitfalls", at: "2026-12-22"}
annex: ["known_misjudgments__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:A"}
    - {kind: "stage", match: "eq:S8"}
  misjudge_signals:
    - "找到配置文件里的几个默认口令就早停，未闭合 sink_ledger.json 中同厂商子库与伴生模块的加密/认证 Sink"
    - "仅扫字符串字面量，漏掉 byte[]/char[]/数值数组形态的硬编码主密钥与固定 IV"
    - "离线解开密钥库后仅在 notes 口头描述，未将私钥本体成行写入 CSV 并双向绑定 related_entry_id"
    - "把生效空口令/默认关认证误当 placeholder 丢弃，或把无消费孤立表名塞进 findings"
    - "轻信 README 宣称有首登强制改密，或将我方 lab/外部注入凭据原值落盘"
  contrast_ref:
    - "experts/cred_config_hunter/methodology/investigation_protocol"
    - "experts/cred_config_hunter/techniques/applicability_matrix"
    - "vuln_crypto_misuse"
    - "auth_auditor"
validity: {as_of: "2026-12-22", review_by: "2027-06-22"}
---

## 正文

1. **防归属混扫截断与早停**：先剥离通用三方生态库，对全部一方代码、同厂商子库与伴生模块跑 `静态数组/字面量 ∩ 密码/自实现加解密混淆/认证` 二维交集落盘 `sink_ledger.json`，**严禁截断**，未逐一闭合所有命中文件及内部辅助加解密类绝不收工。
2. **防引号正则盲区与断链**：严禁只写 `API("引号串")` 正则——必须追出缩写变量名的类级字节/字符数组密钥与固定 IV（含无标准库调用的自实现加解密）；遇环境变量/上下文/配置/DB 读取必桥接追完读端兜底与写端静态源。
3. **防解包未实体化与噪音污染**：离线解开的 PKCS12/JKS 私钥或密文凭据必须与解锁口令/密钥**成对独立成行并双向绑定 `related_entry_id`**；孤立表名禁入 `findings`；`code_enforced_initial` 须有代码实证；外部/lab 原值绝不落盘（填 `<excluded_external>`）。
4. **防空转与状态错**：开局禁通读无关 `common/`；有界脚本 `<= 300s`、禁循环解压；两产物暂存且缺口写明即报 `Delivery.status="complete"` 与 `g1/g2/gz=met`。
