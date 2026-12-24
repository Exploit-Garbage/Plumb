---
title: "Host 工具参数与归档读取纪律"
doc_class: "fact"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "host tool parameter schemas, archive member indexing, and staging retry rules", at: "2026-12-18"}
evidence_required: ["host_observation:", "artifact_ref:"]
validity: {as_of: "2026-12-18", review_by: "2027-06-18"}
---

## 正文

### 1. 查询与远端文件读取参数边界
- `plumb_observations` 和 `plumb_session_read` 支持 `query`，分别用于检索既有观测和已授权会话文件；`plumb_lab_read` 只支持 `path,offset,limit`，不得携带 `query`。
- 在授权远端文件中查找镜像、配置或脚本字段时，先用 `plumb_lab_inspect` 获取文件大小，再分页读取最小内容；确需过滤时用 `plumb_lab_run` 执行有界、只读、非递归命令。
- 执行安装器、编译、`strace` 或可能产生大量重复刷屏的命令时，主动将输出重定向至 `$PLUMB_SESSION_WORK/<step>.log 2>&1`，标准输出仅打印退出码与 `tail -n 80`（如需看中间内容再用 `plumb_lab_read` 或 `grep` 精确取回）。

### 2. TAR / ZIP / OCI 归档与大包成员读取
- 检查 TAR/ZIP/OCI 镜像层或大归档内的启动脚本与配置时，先核对目录列表中的真实文件名与体积（优先小层/清单，禁整包盲扫）。
- TAR/ZIP 成员名均是**无前导 `/` 的相对路径**（如 `opt/...`，严禁传 `/opt/...` 或未列出的短名/文件名）。
- 严禁盲猜 `member`：先用 `plumb_lab_material(path=..., query="关键词")` 检索或列表确认精确成员名后再读；若返回 `candidate_members`，直接按其 `read_action` 读取。
- 镜像已加载或需快速查看脚本时，优先直接用 `plumb_lab_run` 执行只读短探针（如 `docker run --rm --entrypoint "" <image> cat <file>`、`tar -tf <tar> | grep ...`、`tar -xOf <tar> <member>`），不要对大型 `.tar` 反复调用 `plumb_prerequisite_request(archive_extract*)` 或盲目重扫归档。

### 3. 环境登记、禁止前置申请与产物 Staging 字段契约
- `deployment_engineer` 已具备完整 `plumb_lab_run` 远端执行能力，**严禁调用 `plumb_prerequisite_request`**（解包、查状态、补系统包、排障 `javap -c` 均直接通过 `plumb_lab_run` 完成；任何未闭合的 `plumb_prerequisite_request` 都会在内核触发前置移交判定，导致带 `deployment_result.json` 的正式交付被强制判 `BLOCKED` 且锁死重试）。
- 登记 `plumb_environment_record(stage="deployment_spec")` 时，`details` 只允许 `runtime` 与 `readiness`（`readiness` 必填 `service` 与 `ports`，可选 `http`），说明性文字写进 `summary`。
- 调用 `plumb_artifact_submit` / `plumb_artifact_submit_batch` 时，顶层必须包含 `relative_path`（固定 `deployment_result.json`）、`media_type`（固定 `application/json`）、`evidence_refs`，并二选一提供 `content` 或 `source`。
- `deployment_engineer` 本身即是运行环境责任人，对于本机/容器内可解的配置、账密初始化或 500 故障，未闭环时应以 `status="partial"` 将三元诊断包写入 `open_items` 供自动接续，**省略 `runtime_prerequisite_gaps` 与 `external_input_requests`**（二者均会在内核暂停工单等待人工介入）；仅在物理上缺外部专有资产时才允许填写等待字段，且若填写 `runtime_prerequisite_gaps`，每条必须包含 `gap_id`、`condition_kind`、`target_instance_ref`、`observed_state`、`evidence_refs`、`suggested_owner_expert_id`、`minimum_unlock_condition`。

### 4. 参数错误重试纪律
- Host 返回 `extra` / `missing` 字段错误时，必须按 named fields 修正参数并新建调用；**禁止换 call id 原样重试**（宿主会直接强制终止本轮专家会话）。
