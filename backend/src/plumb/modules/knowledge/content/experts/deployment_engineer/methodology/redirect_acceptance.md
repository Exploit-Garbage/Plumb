---
title: "3xx 重定向分类与访问判定"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "concise redirect acceptance classification", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  not_applies:
    - "非 HTTP 协议或全程无 3xx 跳转的入口"
  prerequisites:
    - "探测目标 HTTP 入口返回 301/302/303/307/308"
  stop_conditions:
    - "重定向死循环或跳往不可达外部域且本机配置无法修复 -> partial/blocked"
  neighbor_boundary: "deployment_engineer=基于响应头与最终落点分类跳转语义，不做应用漏洞判定"
evidence_required: ["raw_status_and_location", "final_destination", "redirect_class"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

遇到 `301/302/303/307/308` 时，先记录原始状态码、`Location` 原值与跟随后的最终页面，再按以下 6 类定性：
- **`expected_login`**：未登录跳往真实登录页；既不是部署失败，也不等于登录成功——只有完成对称正/负真实登录对照后 `login_verified` 才可置 `true`。
- **`expected_entry`**：根路径规范跳转至默认业务入口（如 `/` → `/app/`），跟随后校验真实业务响应。
- **`setup_required`**：跳往首启安装/初始化向导，表明 `installation_completed=false`、`login_page_is_install_state=true`，必须先完成初始化向导再复验。
- **`expected_sso`**：跳往外部 IdP；核查是否支持本地管理员登录或可关闭外部 SSO 回退本地模式。
- **`error_destination` / `invalid_target`**：跳往错误页（如 `error.jspx`）或错误主机/端口；按配置或运行期 500 故障修复后再复验。

分类证据仅保留在过程观测中，最终仍只交付 8 字段 `deployment_result.json`。
