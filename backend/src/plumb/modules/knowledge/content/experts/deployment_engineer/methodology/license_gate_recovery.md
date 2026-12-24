---
title: "License 门控本地解锁"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "incident", ref: "concise lab license gate recovery", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  not_applies:
    - "入口与登录均正常的无许可阻断场景"
  prerequisites:
    - "license 明确阻断入口、登录、初始化或核心功能"
  stop_conditions:
    - "候选恢复后仍无法通过一条先前被阻断的真实功能 -> partial"
  neighbor_boundary: "deployment_engineer=部署期许可门控恢复；不生成跨目标通用解锁制品"
evidence_required: ["license_gate_evidence", "bypass_method", "blocked_function_after_bypass"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

仅当 license 真实阻断入口、初始化、登录或核心功能时启用本手册（仅提示试用期不影响访问时直接跳过）。

### 1. 最小侵入解锁顺序（一条通即停）
1. **官方可用输入**：安装包自带试用 license、评估/开发模式、测试开关或 TaskPack 输入。
2. **本地状态恢复/模拟**：本地配置、数据库期限字段或本实验内重建的外置校验桩。
3. **运行时 Hook（优先于改制品）**：JVM `-javaagent`/Instrumentation、原生 `LD_PRELOAD` 或脚本 monkey-patch。
4. **制品副本单点补丁（兜底）**：仅拦截最底层统一许可判定入口（1 处）；JVM/`.NET` 严禁 `bytes.fromhex()` 手改字节码，必须用同版本编译器正规重编译单类；严禁强改步骤跳过官方 Setup 状态机；工作目录只保留 `1 原版 + 1 候选`，同路线连 2 次触发校验异常立即清脏栈重建。

### 2. 边界与复验
- 禁改宿主机时间/内核/防火墙/系统证书；解锁后必须复测原本被阻断的真实登录/业务功能且确认重启仍生效；过程证据留作 observation，最终仍只交付 8 字段 `deployment_result.json`。
