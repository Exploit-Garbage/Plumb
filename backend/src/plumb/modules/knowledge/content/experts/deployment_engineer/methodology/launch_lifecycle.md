---
title: "启动生命周期与有界执行"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "first-principles bounded container lifecycle", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  not_applies:
    - "纯静态源码分析、宿主机裸跑或已确认无需运行载体的场景"
  prerequisites:
    - "目标 launcher、安装包或既有隔离实例可观测"
  stop_conditions:
    - "无授权实验节点通道或两次干净重建后仍存在不可解的外部制品/架构缺口 -> blocked"
  neighbor_boundary: "deployment_engineer=隔离实例生命周期与可达验证；不越权改动宿主机无关服务"
evidence_required: ["launch_mode", "start_receipt", "first_response", "rerun_result"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

## 1. 唯一实例与复用/重建判定

启动、重启或恢复前，1 条命令清点同目标已有容器、进程与监听端口：
- **已有实例且健康兼容**（ABI 合法、无手工二进制魔改、核心服务与端口可追溯）：直接复用，**禁止派生第二套同目标容器**。
- **已有实例为坏基座**（`GLIBC` 不兼容、手工 ELF 补丁、目录损坏）：直接按静态 ABI 下界推倒干净重建，禁在其上叠补丁。
- **端口冲突**：若端口被非目标容器占用，改换本实例宿主机发布端口（如 `18080`），禁破坏无关服务。

## 2. 隔离载体与非阻塞并行启动

- **单容器物理基线**：单机制品产物、原生库、自带运行时与全部随包模块同容器共存；`docker run` 必带 **`--ulimit nofile=65536:65536`**（消除现代 Docker `10^9` FD 遍历关闭空转）；原始制品目录只读挂载禁改写。
- **并行拉起与持久化**：多服务容器入口将各后台守护进程与 Web 容器并行拉起（禁在主进程前串行阻塞等慢服务）；验证有效的 `HOME`/`LD_LIBRARY_PATH`/`-D*` 参数写入持久化启动配置（如 `setenv.sh`），禁仅临时命令行导出。
- **有界执行（防 1800s 挂起）**：
  - 厂商 `start`/`stop`/`status` 脚本与所有临时直连探针（如 `java Probe`/`python` 测试脚本）一律外层包 `timeout -k 10s <15–60>s`（禁裸跑致挂满 1800s）；
  - 凡含管道、重定向或交互输入的限时命令，**必须在最外层整体包 `timeout -k 10s <N>s bash -c '...'`**（禁仅给管道右半段加 `timeout` 致左侧子进程占住 FD 拖满 1800s）；
  - 一次性辅助容器必须带 `--name` + `</dev/null`，用完即删；
  - 状态等待用动态日志/端口短探针（`plumb_lab_verify` / 轮询 `<= 90s`），见 fatal 日志立即止损转排障，禁死等固定大 `sleep`。
- **防刷屏**：安装器/编译/`strace` 输出重定向至 `$PLUMB_SESSION_WORK/<step>.log 2>&1`，标准输出只打退出码与 `tail -n 60`。
