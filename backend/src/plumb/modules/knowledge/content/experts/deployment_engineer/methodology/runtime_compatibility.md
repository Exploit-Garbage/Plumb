---
title: "运行时版本与制品兼容对齐"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "incident", ref: "legacy runtime deployment incidents", at: "2026-11-05"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
    - {kind: "stage", match: "eq:S3"}
    - {kind: "stage", match: "eq:S4"}
  not_applies:
    - "已使用官方完整运行镜像且无任何原生 ABI 或运行时冲突的场景"
  prerequisites:
    - "目标制品形态或官方运行时要求可从材料、launcher、安装器、元数据或官方文档中获得"
  stop_conditions:
    - "制品声明的主流运行时不可获得，且兼容容器/QEMU 载体也无官方或可替代基础镜像 -> blocked/partial"
  neighbor_boundary: "deployment_engineer=运行时选择、依赖隔离与启动验证；不改换其他专家"
evidence_required:
  - "runtime_signal"
  - "required_runtime"
  - "selected_runtime_image"
  - "failure_trigger"
  - "rebuild_receipt"
validity: {as_of: "2026-11-05", review_by: "2027-05-01"}
---

## 正文

## 1. 静态 ABI 下界与判定（选镜像前 1 秒算死，禁凭年代盲猜）

先从制品内 launcher、安装器、包元数据、官方文档取得实际要求的语言、版本、OS、arch 和服务身份。**静态 ABI 下界公理**：凡制品包内含原生二进制或动态库（ELF / `.so`），候选基础镜像的 `glibc` / `libstdc++` 版本必须大于等于制品集内**全部**原生文件所需符号版本的最大值：

```text
ABI(base_image) >= max(required GLIBC_x.yy / GLIBCXX_x.y.z across ALL shipped ELF/.so)
```

选镜像前用 1 条只读命令（`readelf -V` / `objdump -T`）扫出最高所需符号版本与架构，直接锁定满足该下界的主流稳定镜像；**严禁凭产品发布年代直觉倒退选老旧 EOL 镜像**（即使老主程序产于早期年代，只要随包任意单个 `.so` 依赖更高 `GLIBC_*`，底包就必须满足该下界）。

### 单容器底包选型与容器 OS 物理下界
1. **单容器运行时优先（防 `-runtime`/`-web` 断链）**：制品同时含后端安装器与 Web 模块（`.war`/`.ear`）时，直选提供对应 Web 运行时且满足最高 `GLIBC_*` 下界的**单一基础镜像**，将后端装进**同一容器**（仅官方多容器或独立 DB/Redis/MQ 可拆）。
2. **容器 `RLIMIT_NOFILE` 下界（`--ulimit nofile=65536:65536`）**：现代 Docker 默认透传 `10^9` `RLIMIT_NOFILE`，传统二进制/安装器/旧版 JVM 若循环关闭 `3..RLIMIT_NOFILE` 会空转 2–15 分钟（`strace` 呈 `close(N) = EBADF`）。凡运行安装器或后台服务的 `docker run` 一律带 **`--ulimit nofile=65536:65536`**。

### 换镜像前两项先验证伪（防把假故障误判成 OS 不兼容）
1. **缺基础命令 ≠ OS 不兼容**：日志出现 `ps`/`which`/`netstat`/`ss`/`awk` `command not found` 仅是精简镜像缺基础系统包，直接补装对应包（如 `procps`）即可，禁盲目换镜像。
2. **脚本超时 ≠ OS 不兼容**：厂商包装脚本打印 `Timeout` 时，先从宿主机核对目标进程是否仍存活、有活跃线程且持续消耗 CPU/IO——活着在冷启初始化就不是 ABI 不兼容，禁止误杀降级镜像。

## 2. 选择与坏基座止损

- 完整产品镜像：直接使用制品或官方镜像，记录 tag 与 image ID；纯源码/包制品选满足 ABI 下界的稳定基础镜像，独立 DB/缓存/MQ 可用官方独立服务。
- 存在多个历史语言运行时：优先制品官方 Major.Minor 线或产品自带内嵌运行时，禁仅因 `apt` 可得性乱升 Major。
- **坏基座禁跨轮复用**：既有容器仅在其来源可对账、ABI 合法且无手工二进制魔改时才可复用；凡前轮遗留容器已存在 `GLIBC` 不兼容、手工 ELF 补丁或损坏入口脚本，一律判定为**坏基座**，接棒会话必须按 ABI 下界推倒干净重建，严禁在其上叠加补丁。

## 3. 失败处理

当兼容镜像的软件源过期或依赖安装失败时：
1. 换用满足同一 ABI 下界的活跃维护镜像/tag 或产品自带内嵌运行时；
2. 修正基础环境、基础工具包、配置、权限与数据目录；
3. 若仍失败，重建干净隔离实例并复验；两次证据化候选仍不可用时输出 `blocked` 并写明具体缺口。

## 4. 红线

**遇 `GLIBC_X.YY not found`、`GLIBCXX_* not found`、`Exec format error` 等硬 ABI 报错时，唯一合法修复是立即更换满足 ABI 下界的新基础镜像重建；严禁手改 ELF 符号版本表（`.gnu.version`/`.verneed`）、严禁注入 `LD_ASSUME_KERNEL` 或靠 `LD_PRELOAD` 强行迁就老镜像**；同样严禁修补产品源码语言兼容性或业务逻辑（license 例外按 `license_gate_recovery` 处理）。

## 5. 记录

`selected_runtime_image` 写明镜像 tag/ID、来源与 ABI 下界依据；`failure_trigger` 写第一条原始 fatal/error；重建时保留原始制品收据。
