---
title: "载体选择矩阵"
doc_class: "technique"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual", ref: "deployment carrier selection", at: "2026-11-02"}
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:A"}
    - {kind: "stage", match: "eq:S3"}
    - {kind: "stage", match: "eq:S4"}
  prerequisites:
    - "有 predeploy 结果或可推导的 TaskPack 等价入口"
  falsify_by: "材料形态、官方 OS/arch/runtime 或授权载体不支持所选方案。"
  failure_modes:
    - "默认发行版或包代际导致 ABI 不兼容"
    - "将宿主端口、容器状态或孤立安装器退出码当成功"
    - "未区分 public entry 与 internal component 端口"
    - "把页面 200 或壳层可达当作用户登录成功"
evidence_required:
  - "material_kind"
  - "carrier"
  - "official_runtime"
  - "start_receipt"
  - "readiness_probe"
  - "user_login"
validity: {as_of: "2026-11-02", review_by: "2027-05-01"}
---

## 正文


## 选择

| 目标材料 | 首选载体 |
|---|---|
| OCI/compose 镜像 | Docker/Podman |
| Linux 包、目录、archive、JVM 或内嵌 runtime 服务 | 兼容官方发行版的基础容器 |
| ISO/OVA/qcow2/VMDK/rootfs/固件 | QEMU VM |
| Windows MSI/EXE/磁盘镜像 | Windows QEMU VM；仅官方支持容器才用容器 |

材料形态未知时，先从目录结构、文件签名、安装器、launch 脚本、包元数据或官方文档判定，不默认 Debian/Ubuntu/RHEL，也不把镜像验证失败当不兼容。

## Docker 序列

确认材料、架构、内部 launcher；确认 daemon、存储、网络、挂载与权限；归因既有容器；固定镜像、实例、挂载、端口、运行用户、PID 1/entrypoint 后再执行安装与配置。实例内查看依赖状态、日志、socket 和 lock，宿主仅提供授权发布端口；验证以授权入口和登录（如适用）为准；内部依赖探针仅在入口失败或排障时执行。

## 兼容性

- 官方支持 OS、发行版、架构。
- launcher、JRE/Python/native library、ABI 与运行身份。
- 资源、磁盘、数据目录、服务管理器和初始化要求。
- 端口、外部路径、域名/反代、内部依赖和 license 首启流程。
- 访问契约、凭据来源、协议身份或匿名语义；登录后功能仅作为排障延伸，不能把端口开放或登录页可达当作访问成功。

## 切换与工具

初始载体可来自 predeploy、TaskPack 或 deployment 判定。运行证据证明首次载体不兼容时，可切换一次到另一种隔离载体，并复测入口/登录/功能；禁止回退宿主 native 或反复切换。Docker/Podman/QEMU/qemu-img 缺失时在本单安装并复测；基础镜像优先使用官方来源，记录 tag 与不可变 ID。
