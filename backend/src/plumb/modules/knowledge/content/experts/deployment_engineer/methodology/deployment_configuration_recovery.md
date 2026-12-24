---
title: "配置恢复与端口角色约束"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "consolidated deployment configuration and port role recovery", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  not_applies:
    - "未启动或无配置缺口的健康实例"
  prerequisites:
    - "已获取目标官方配置模板、启动脚本或失败日志"
  stop_conditions:
    - "仅缺本机无法生成的外部专有密钥或外部授权 -> partial/blocked"
  neighbor_boundary: "deployment_engineer=隔离实例配置与端口对齐；不越权修改产品业务逻辑"
evidence_required: ["config_diff", "port_role_binding", "post_restart_probe"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

## DEP-04A：启动期端口角色不可互换

当产品包含独立启动器/健康探测入口与最终业务入口时，必须严格区分**启动验证端口**与**最终服务端口**：
1. **角色隔离**：启动验证端口仅用于确认引导器/初始化阶段存活，**不得把启动验证端口当成最终服务端口交付**，也不得在启动器未通过自身验收前跳过初始化直接对未就绪业务端口下结论；
2. **wrapper 验收闭环**：仅当产品官方启动器或 wrapper 已完成成功验收、且最终服务端口完成真实业务/登录探活后，才可交付最终 `server_address`。

## 1. 配置修复四步闭环

1. **官方模板 Diff**：将当前容器内进程 `ENV`、`JAVA_OPTS`/`-D*`、`cwd`、运行用户、配置文件与产品自带启动脚本/配置模板逐项对比，补齐缺失路径、端口、监听地址（`0.0.0.0` vs `127.0.0.1`）与原生库目录。
2. **持久化落盘**：验证有效的运行参数（`HOME`/`LD_LIBRARY_PATH`/`-D*`）必须写入服务持久化启动配置（如 `setenv.sh`/service unit/容器 `ENV`），禁仅一次性导出。
3. **改配必重启清缓存**：修改认证配置、用户表、端口或运行参数后，必须重启对应服务进程清空内存/ORM 缓存再复测。
4. **单容器内聚与端口发布**：端口被宿主机无关服务占用时，通过更换宿主机映射端口（如 `18080->8080`）解决，禁破坏无关服务。
