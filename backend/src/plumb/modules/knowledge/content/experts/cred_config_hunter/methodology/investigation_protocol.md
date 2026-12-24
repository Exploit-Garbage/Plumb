---
title: "硬编码凭据溯源与解析规程"
doc_class: "methodology"
owner: "cred_config_hunter"
must_read: false
source: {kind: "manual+retro", ref: "domain-closure + representation-agnostic sink-ledger + paired-materialization credential audit", at: "2026-12-22"}
annex: ["investigation_protocol__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:A"}
    - {kind: "stage", match: "eq:S8"}
  not_applies:
    - {kind: "expert_class", match: "eq:B"}
    - {kind: "stage", match: "eq:S11"}
  prerequisites:
    - "extractor 提取树与 code_restorer 完整还原源码树只读可读"
    - "目标自身秘密原值输出；我方 lab/宿主/外部注入凭据原值禁落盘"
  stop_conditions:
    - "核心载体完全不可得 -> blocked（产物与 findings 留空）"
    - "sink_ledger.json 全域闭合、两份合同产物暂存且缺口写入 open_items -> Delivery.status=complete"
  neighbor_boundary: "extractor=解包 | code_restorer=全量还原 | vuln_crypto_misuse=算法与验签数学属性 | auth_auditor=认证流程 | bypass_tester/dynamic_prober=动态验证 | 本档=跨部署不变硬编码凭据/密钥/证书的只读溯源、离线解析与成对原值登记"
evidence_required: ["scan_index", "sink_ledger", "raw_value_and_sha256", "consumer_location", "persistence_code_proof"]
validity: {as_of: "2026-12-22", review_by: "2027-06-22"}
---

## 正文

### 1. 三条结构不变量与两通道闭合
1. **归属分层与零截断二维交集建账**：先将 `ExtractedTree` ∪ `RestoredSourceTree` 按包归属分离出**全部一方业务代码、同厂商子库与伴生模块**（剔除通用三方生态库、未修改标准运行时与公共根 CA 包），严禁把海量三方库混入扁平账本后再用关键词截断丢点。
2. **通道 A（`X ∩ Y` 二维交集 + 间接层桥接 + 反早停）**：
   - 在全部一方/同厂商/伴生源码中提取同时满足 **X（静态不可变字节/字符/数值数组或字面量）∩ Y（密码学/哈希/编码原语、自实现加解密/混淆变换、身份认证或配置口令加解密）** 的零截断文件清单落盘 `$PLUMB_SESSION_WORK/sink_ledger.json`；
   - 严禁仅搜 `API("引号串")`；遇环境变量/启动脚本、应用上下文、配置或 DB 表/嵌入 DB 间接读取，必须以 `key`/表列为桥双向查清读端兜底与写端静态源；
   - **找到配置文件明文口令不构成停机条件**，必须将 `sink_ledger.json` 全部一方/同厂商 `X ∩ Y` 文件逐一读完闭合。
3. **通道 B（物理结构解析 + 解包必成对实体化）**：
   - 按魔数与结构扫 PEM/DER/PKCS12/JKS/SSH key、Realm/SQL/嵌入 DB、配置与二进制常量；
   - 凡离线只读解开加密密钥库或密文凭据，必须将「解锁口令/密钥」与「解出的私钥/明文实体」**分别成行写入 CSV 并以 `related_entry_id` 双向绑定**。

### 2. 输出契约
- `out-{session_id}/hardcoded_credentials.csv`（`taskpack` 指定列优先；默认 13 列）：`entry_id,category,principal,raw_value,value_sha256,value_encoding,invariance,persistence,location,consumer,related_entry_id,state,notes`（`category`：`auth_gate|crypto_key_store|service_connector|other_gate`）。
- `out-{session_id}/analysis_report.md`：摘要（区分 `persistent_secret` vs `code_enforced_initial`）、全域分母与阳性对照、关键条目与消费方、排除项与缺口移交。
