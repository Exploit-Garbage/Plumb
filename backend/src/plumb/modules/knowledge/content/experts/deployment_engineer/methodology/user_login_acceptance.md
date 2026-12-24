---
title: "访问与同入口对称身份验收"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "symmetric same-surface causal login acceptance", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  not_applies:
    - "纯静态分析或未完成启动的实例"
  prerequisites:
    - "目标产品全部随包模块与核心端口已监听"
  stop_conditions:
    - "产品强依赖本机无法生成的外部 IdP/硬件密钥且无本地回退模式 -> partial/blocked"
  neighbor_boundary: "deployment_engineer=确立有效测试凭据并完成最小真实访问验收；不做深层漏洞挖掘"
evidence_required: ["access_contract", "symmetric_auth_probe", "server_address"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

## 1. 按产品形态确定最小验收契约

| 目标形态 | 最小验收 |
|---|---|
| Web/API 应用（需身份） | 在同一交付 `BASE_URL` 上用对称单脚本通过正/负业务数据登录对照 |
| Web/API 应用（无登录） | 请求真实业务入口并得到确定产品语义（非 404/占位页） |
| Token / API Key / 协议服务 | 用有效凭据或协议握手完成 1 条真实读写操作；无账号服务记 `credential_required=false` |

- 若存在首次登录强制改密、初始化向导或 EULA 门控，必须完成初始化并将初始口令改为本轮专用测试口令，确保移交下游的是正常生产稳态。
- 授权来源含任务通道、`127.0.0.1`、容器网桥/lab 私网或隧道；公网不通仅记 `public_entry_blocked`，非阻塞。

## 2. 同入口对称原子因果对照（唯一登录真值判据）

标 `login_verified=true, pages_after_login_accessible=true` **当且仅当**在**同一交付 `server_address`（宿主机实测可达 `BASE_URL`）**上，用**单个 `for` 循环调用完全相同的受保护数据读取函数**依次验证：
1. **负样本（错口令/无凭据）**：被服务端拒绝（`401`/`403`/`500 login.failed` 或停留错误页）且拿不到业务数据；
2. **正样本（交付凭据）**：返回与负样本存在**决定性服务端业务数据差异**的真实数据（非静态 SPA 壳、非前端乐观回显）。

- **硬禁令**：严禁分两次不同脚本或不同点击顺序制造假差异；严禁用后端本地 CLI/DB 直连替代 Web/HTTP 入口的登录验证。
- 正/负闭环一旦确立即收口提交唯一产物 `deployment_result.json`（固定 8 字段），`credential_source` 仅为可选佐证，不做登录后逆向考古。
