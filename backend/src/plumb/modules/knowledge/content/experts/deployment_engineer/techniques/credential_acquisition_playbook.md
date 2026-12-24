---
title: "部署凭据获取与初始化手册"
doc_class: "technique"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "systematic credential acquisition, silent-install verification, and 401 recovery across 7 auth models", at: "2026-12-18"}
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:A"}
    - {kind: "stage", match: "eq:S3"}
    - {kind: "stage", match: "eq:S4"}
  prerequisites:
    - "目标产品已安装或启动，需确立有效测试凭据或验证其认证模式"
  falsify_by: "仅凭页面 HTTP 200 或拿到 session cookie 即宣称认证通过；或在静默安装后未核对生效认证配置即盲猜口令。"
  failure_modes:
    - "静默安装退出码 0 但管理员字段留空或落为空串 MD5，导致后续盲猜口令耗尽超时"
    - "未捕首启日志即重启容器，丢失一次性自动生成的随机口令"
    - "跳过官方配置/CLI/应急开关，盲目查外部彩虹表或大量反编译密码编码器"
    - "把业务态缺失（如缺 Catalog/插件/许可）误判成口令错误反复换密码试错"
evidence_required: ["credential_model", "effective_auth_config", "authenticated_business_probe"]
validity: {as_of: "2026-12-18", review_by: "2027-06-18"}
---

## 正文

> **启用前置守卫**：本手册仅在服务端明确返回**鉴权拒绝（`401`/`403`/`Login failed`）且已排除输入无关 500/初始化错误**时使用（若正负口令返回完全相同的 500/黑盒错码，立刻转读 `docs/techniques/root_cause_debugging_protocol.md`）。**部署期严禁使用 `objdump`/`ghidra` 反汇编原生密码校验函数或手工伪造密码哈希**——优先官方 CLI 重置工具、配置模板或干净重跑安装流程。

### 1. 七类企业产品账密形态与对应取证动作

| # | 账密形态 | 典型特征 | 标准获取 / 建号动作 |
|---|---|---|---|
| 1 | **固定出厂默认账密** | 文档写死的初始账号（如 `admin/admin`、默认测试号） | 查安装包文档、配置模板或对应版本官方文档；遇首登强制改密或 EULA 门控必须改密为本轮随机测试口令达生产稳态 |
| 2 | **首启自动生成随机口令** | 首次启动打印在 stdout/日志或写入固定文件（如 `initialAdminPassword`、`bootstrap-token`） | 首启即捕获容器日志与安装目录新文件；禁未查日志即清屏/重建 |
| 3 | **安装流程设置（交互/静默）** | 安装器（交互或静默向导）要求安装/首启时设管理员 | **安装完、启动前必回读生效配置/用户表**：确认主体名与密钥/哈希**双非空**、非占位符、非空串哈希；若落空直接按官方格式补写或用自带 CLI 初始化再启服务 |
| 4 | **配置文件 / 环境变量注入** | 通过 Docker `ENV`、`.env`、`server.xml`、`users.xml`、`realm.properties`、`htpasswd` 声明 | 核实明文或哈希格式（MD5/SHA/BCrypt/加盐），写入本轮随机测试管理员，**改完必须重启服务清内存缓存** |
| 5 | **官方 CLI / 应急重置机制** | 产品自带 `create-admin`/`reset-password` CLI、本地控制面或 JVM `-D` 应急模式 | 遇 401 或静默漏建号优先走官方 CLI/应急开关，远优于逆向手改 DB |
| 6 | **外置认证 / OS-PAM 绑定** | 绑定 Linux 本地用户（PAM）、外部 AD/LDAP 或可选 SSO（SAML/OIDC） | 区分本地用户库、PAM（在容器内建本地测试用户）与默认未启外部目录；外部 IdP 阻断时核查能否切回本地模式，否则如实登记前置缺口 |
| 7 | **非账密 / 无登录概念** | 默认 `security=none`、API Key、mTLS 或纯协议服务 | 不硬套网页登录；按产品契约完成真实协议/业务操作，无身份时记 `credential_required=false` |

### 2. 五步探测决策顺序（5 分钟收口，严禁跑偏）

```text
① TaskPack/授权输入 → ② 安装包文档、首启日志与新生成文件 → ③ 生效认证配置（server.xml/users/env/DB用户表）
→ ④ 产品自带 CLI / Setup 向导 / 官方应急重置开关 → ⑤ 对应版本公开文档（最多 2 组关键词）
```

- **严禁**：未核查生效配置前猜口令、查彩虹表、批量反编译或 `objdump` 逆向密码哈希。

### 3. 三条硬纪律

1. **认证存储闭环**：启服务前与每次鉴权失败后，先核生效认证存储满足**主体非空 + 密钥/哈希匹配 + 改后重启清缓存**。
2. **共享落盘（`0600`）**：确立的本轮测试账密写入实例共享目录，防跨轮丢失。
3. **同入口因果区分**：在同一交付 `BASE_URL` 上对读取服务端真实业务数据的受保护操作并跑正/负对照（错口令被拒 vs 交付凭据返回真实业务差异）；正负同错（输入无关）立即转 [root_cause_debugging_protocol.md](root_cause_debugging_protocol.md)。
