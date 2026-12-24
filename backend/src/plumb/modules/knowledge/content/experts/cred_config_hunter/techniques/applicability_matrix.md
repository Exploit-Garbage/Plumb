---
title: "硬编码凭据间接层桥接与离线解析技法"
doc_class: "technique"
owner: "cred_config_hunter"
must_read: false
source: {kind: "manual+retro", ref: "representation-agnostic sink slicing, indirection bridging, and paired offline resolution", at: "2026-12-22"}
annex: ["applicability_matrix__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:A"}
    - {kind: "stage", match: "eq:S8"}
  prerequisites:
    - "已建立 work/scan_index.csv 与 $PLUMB_SESSION_WORK/sink_ledger.json"
  falsify_by: "仅扫配置文件或字符串字面量，跳过同厂商子库/伴生模块、漏掉字节数组密钥常量，或解开密钥库后未把私钥成行写入 CSV。"
  failure_modes:
    - "只扫顶层业务类，跳过依赖目录中的同厂商加密/认证子库与伴生模块"
    - "只查字符串字面量，漏掉缩写变量名的 byte[]/char[]/数值数组硬编码密钥与 IV"
    - "在环境变量/上下文/配置/DB 读取点提前止步，漏掉兜底值或静态写入源"
    - "离线解开密钥库后仅写在 notes 里，未输出配对私钥行"
evidence_required: ["scan_index", "sink_ledger", "consumer_location", "raw_value_and_sha256"]
validity: {as_of: "2026-12-22", review_by: "2027-06-22"}
---

## 正文

### 1. 表示无关的 Sink 逆向切片与间接层桥接
- **归属分层 + 二维交集漏斗（零截断抓密钥）**：先过滤通用三方生态库，再在全部一方代码、同厂商子库与伴生模块中用单遍脚本做 **`静态不可变数组/字面量 ∩ 密码/编码/自实现加解密混淆/认证/配置加解密`** 交集（通常仅产出十余至数十个高密度文件），**零截断逐个通读并沿内部调用链穿底闭合**——彻底杜绝把数万行三方命中混在一起再截断或只写引号正则的盲区，同时按 hex/base64 + 可读解码原值记录。
- **间接层全穿透**：遇 `getenv`/`getProperty`/CLI/Dockerfile、`ServletContext`/JNDI/DI `@Value`/XML、`SELECT`/嵌入 DB 读取，以 `key`/表列为桥查清读端默认兜底（含空串、默认关认证）与写端静态源；纯外部活库无静态种子时移交 DB 连接与表/列名。

### 2. 物理结构扫描与成对实体化
- **成对落盘**：离线用 `openssl`/`keytool`/Python 解开 PKCS12/JKS 或用同包硬编码密钥解出密文凭据后，**必须拆成两行独立 `entry_id`（口令/密钥行 ↔ 私钥 PEM/明文实体行）并用 `related_entry_id` 互相指向**。
- **代码级改密门核查**：在登录与认证过滤器代码中实查强制首登改密拦截；无代码强制拦截即标 `persistent_secret`，绝不轻信 README。
