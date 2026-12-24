---
title: "目标部署画像与制品清点"
doc_class: "fact"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "concise target deployment profile", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  prerequisites:
    - "授权制品目录或镜像可只读检视"
evidence_required: ["material_inventory", "module_denominator", "runtime_abi_bound"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

部署前用 1 条只读命令清点 5 项核心画像事实：
1. **制品分母 $N$**：列出授权目录内全部安装包、容器镜像、Web 归档（`.war`/`.ear`/子应用）、守护进程与脚本，建立提交前 1:1 核对分母；原始制品目录只读挂载禁原地改写。
2. **静态 ABI 与运行时**：用 `readelf -V`/`file` 扫出全量 ELF 最高 `GLIBC_*`/`GLIBCXX_*` 下界与目标运行时（JDK/Python/Node/Go/native）。
3. **部署拓扑**：单机制品产物、原生库与全部随包模块默认**同容器共存**；仅官方多容器 Compose/K8s 或独立 DB/Redis/MQ 可拆。
4. **身份与初始化**：识别认证模式（默认账密/首启随机/安装器配置/CLI/PAM/无认证），测试凭据仅写入隔离共享目录（`0600`）并在验证通过后交付至 `deployment_result.json`。
5. **唯一交付物**：仅提交 `deployment_result.json`（固定 8 字段），过程画像与日志不作为第二产物提交。
