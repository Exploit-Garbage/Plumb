---
title: "隔离载体资源卫生与清理"
doc_class: "methodology"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "concise resource hygiene", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  not_applies:
    - "纯只读检视不创建容器或大文件的场景"
  prerequisites:
    - "准备创建/重建 Docker 容器或 QEMU VM"
  stop_conditions:
    - "宿主机剩余内存或磁盘不足以容纳最小目标运行栈且无过期可清理临时产物 -> blocked"
  neighbor_boundary: "deployment_engineer=只清理本任务自身创建的临时容器/临时文件，严禁触碰无关容器或原始制品"
evidence_required: ["host_memory_disk", "cleanup_receipt"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

1. **只读清点预算**：创建或重建容器前 1 条命令检查 `free -m && df -h`，为容器合理设 `--memory`（防 OOM 连累宿主机），不改动无关容器。
2. **输出与缓存受控**：安装器、构建或 `strace` 输出重定向至 `$PLUMB_SESSION_WORK/<step>.log 2>&1`，标准输出仅打退出码与末尾 60 行；大归档解压与临时文件仅放在 `$PLUMB_SESSION_WORK`，不污染 `/product` 原始目录。
3. **提交前零残留**：所有一次性安装/打包辅助容器（`*-installer`、`*-helper`、`*-record`）用完即删；提交前执行 `docker ps -a` 证实仅存唯一目标运行容器、0 残留辅助容器。
