---
title: "启动失败与进程不可达恢复"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "concise startup failure recovery", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  not_applies:
    - "服务已正常监听且全部模块返回 200 的场景"
  prerequisites:
    - "服务启动退出、端口未监听或入口持续 404/500"
  stop_conditions:
    - "两次按日志根因干净修复/重建后仍遇物理不可用依赖 -> partial/blocked"
  neighbor_boundary: "deployment_engineer=定位并修复启动期环境/依赖/类加载/权限故障"
evidence_required: ["first_fatal_log", "listener_state", "recovery_receipt"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

遇进程退出、端口未监听或模块启动报 404/500 时，按以下最小顺序归因（禁盲目反复重启）：
1. **读第一条原始 Fatal**：直接查应用日志/容器日志首条 `Caused by:`、`FATAL`、`UnsatisfiedLinkError`、`ClassNotFoundException`、`Address already in use` 或 `GLIBC_* not found`。
2. **四类根因速判**：
   - **ABI 缺口（`GLIBC_*`/`GLIBCXX_*`）**：立即换满足最高下界的基础镜像重建（禁手改 ELF/`LD_PRELOAD`）；
   - **共享原生库/类冲突（`UnsatisfiedLinkError` / 重复加载 `.so`）**：将多模块共用的原生库/JNI JAR 提至公共 `lib/` 去重并持久化配置 `LD_LIBRARY_PATH` / `-Djava.library.path`；
   - **启动卡慢/空转**：检查容器 `RLIMIT_NOFILE`（`docker run` 必带 `--ulimit nofile=65536:65536`）及宿主机 `strace`/`ps` 活跃线程，确认是冷启还是缺命令（如缺 `ps` 补 `procps`）；
   - **运行期 500/黑盒错码**：立刻转 `docs/techniques/root_cause_debugging_protocol.md`。
3. **验证闭环**：修复写入持久化配置后重启复测全部端口与全部模块，确认零 404/启动异常。
