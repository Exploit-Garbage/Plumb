---
title: "第一性原理故障根因定位协议"
doc_class: "technique"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "first-principles causal bisection, input-invariant fault rule, host strace ENOENT, and bootstrap-class inspection", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:A"}
    - {kind: "stage", match: "eq:S3"}
    - {kind: "stage", match: "eq:S4"}
  prerequisites:
    - "服务或业务接口出现 500、原生异常、黑盒错码或连续失败"
  falsify_by: "对同一输入无关 500 反复改密码、猜账号、盲点前端或反汇编密码哈希，而未做 ENOENT strace 与底层引导类读码。"
  failure_modes:
    - "正样本与错口令返回完全相同的 500/黑盒码却仍去逆向密码哈希算法（objdump/bcrypt），空耗 30 分钟"
    - "strace 按目标安装目录名过滤，漏掉缺失属性时进程访问相对路径 ./ 产生的 ENOENT"
    - "javap 只停在外层 Controller/Bean 或 native 方法声明类，未查同库调用 loadLibrary/getProperty 的引导类"
evidence_required: ["innermost_error_frame", "whitebox_or_os_probe", "ab_minimal_repro"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

本协议适用于**任意未知产品、任意技术栈**的运行期 500、连接异常与桥接故障，核心是**因果二分**而非盲试。

### 1. 输入无关故障先验（最优先止损法则）

- **因果判据**：若**交付凭据、明显错误口令、甚至不同用户名**打同一受保护接口返回**完全相同的 HTTP 500 / 原生异常 / 未本地化黑盒错码**（例如正负样本一字不差），在逻辑上证明请求**尚未到达密码比对层**，100% 是**连接/路径/桥接初始化层故障**。
- **硬止损**：命中输入无关故障时，**立即停止猜账号、改密码格式、翻前端 JS 或用 `objdump -d` 逆向密码哈希算法**（部署期零收益泥潭），立刻执行第 2 节两把通用 X 光刀。
- **后端 CLI vs Web 二分**：若后端 CLI 登录成功而 Web/HTTP 入口仍报 500，数学上证明后端与凭据均无问题、故障 100% 在 **Web→后端 桥接层**（缺 `-D*` 属性、`ENV`、原生库路径或类加载）。

### 2. 两把通用 X 光刀（3 分钟定位未知根因）

1. **宿主机 `strace` 按错误码捕获真实缺失路径（跨精简镜像通杀）**
   - 从宿主机取容器进程真实 PID（`docker top`/`inspect`），宿主 root 执行有界跟踪并同时发 **1 次**失败 HTTP 请求：
     ```sh
     timeout -k 5s 20s bash -c 'strace -ff -s 200 -e trace=file,network -p <host_pid> -o "$W/bridge.strace" & SP=$!; sleep 1; curl -sS <failing_url> >/dev/null || true; sleep 1; kill -INT $SP 2>/dev/null || true; wait $SP 2>/dev/null || true'
     grep -E 'ENOENT|EACCES|ECONNREFUSED' "$W"/bridge.strace* | head -n 60
     ```
   - **关键纪律**：**必须按错误码 `ENOENT|EACCES|ECONNREFUSED` 过滤，禁按安装目录名过滤**——缺路径属性时进程在读相对路径 `./...` 报 `ENOENT`。若热态请求 `strace` 无 `ENOENT` 却仍吐原生/黑盒码，说明路径已在**冷启阶段**读错缓存，立即查引导类或跟踪冷启。
   - 同步可用宿主机 `/proc/<host_pid>/{cmdline,environ,cwd,maps}`、`lsof -p <host_pid>`、`nsenter -t <host_pid> -n ss -tlnp` 对比官方启动脚本 Diff（VM/宿主缺轻量工具自装，不装未配置的 `cfr_jar`）。

2. **日志最底层 `Caused by:` + 引导类零截断原语检索（仅看底层 1–3 类）**
   - 第一步先读服务端日志最底层 `Caused by:` 栈帧，**禁停在外层 Controller/JSP Bean**。
   - 查底层类或同库引导类时，**严禁用 `sed -n '1,320p'`/`head` 先盲截再看**（大类头部常有数百行常量会把方法区切丢！）。必须**先全类按输入原语检索再按行号看命中方法体**：
     ```sh
     javap -c -p <BootOrErrorClass> | grep -n -B3 -A15 -E 'getProperty|getenv|getProperties|loadLibrary'
     ```
     （脚本语言直接全文 `grep -n -E 'getenv|getProperty|environ'`），10 秒拿到缺失的 `-D*` 属性、环境变量或路径回退逻辑；有效参数必须写入持久化启动配置（如 `setenv.sh`/unit）。

### 3. 最小隔离 A/B 复现、正负进程 Diff 与三元交接包

- **探针通而 Web 容器不通 → 立即做无参引导与上下文 Diff**：一旦最小探针/CLI（如显式传入路径的 init）实证 `CONNECTED` 而 Web 仍报同一 500/黑盒错，**立刻停止前端 JS/浏览器/外层 Servlet 排查**！直查两点：① 该路径在 Web 走无参 init/路径发现方法时由哪个 `-D*` 属性、`ENV` 或 `cwd` 供给；② Diff 跑通探针与失败 Web 的 `cmdline`（`-D*`）、`environ`、`cwd`、`LD_LIBRARY_PATH`，补进持久化配置（`setenv.sh`/unit）重启复验。
- 底层直连探针（10 行，**必套 `timeout -k 10s 30s`** 防挂 1800s）单变量 A/B 证伪后回写正式配置复验端到端。
- 本地可解问题未闭环时交 `status="partial"`，在 **`open_items`** 写固定三元组（**省略 `runtime_prerequisite_gaps` 与 `external_input_requests`**）：① 最底层异常帧；② 已证伪假设（下轮禁重复）；③ 下一层待验白盒动作。
