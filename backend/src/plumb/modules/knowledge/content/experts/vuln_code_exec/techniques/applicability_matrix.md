---
title: "代码与命令执行四边界跨栈反证技法"
doc_class: "technique"
owner: "vuln_code_exec"
must_read: false
source: {kind: "manual+retro", ref: "cross-stack representation-fidelity-ladder code execution adversarial inquiry", at: "2026-12-23"}
annex: ["applicability_matrix__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S10"}
    - {kind: "stage", match: "eq:S11"}
  prerequisites:
    - "已由 Wave 0 产出 $W/ledger_b1..b4.json、$W/ledger_unreadable.json 与 $W/re_decompiled/"
  falsify_by: "对反编译失败体未走三阶保真阶梯即判 refuted、肉眼看大块汇编漏追复合实参槽、按 OS Shell 而非次级解释器语法否证黑名单、或以认证/goal 措辞筛除候选。"
  failure_modes:
    - "高阶源码反编译失败时直接肉眼啃几百 KB 原始字节码/汇编，漏掉通过局部变量传递的复合实参槽"
    - "未探测本机异构第二反编译器将失败单文件先还原为高阶源码，平白放过清晰控制流与参数拼接"
    - "见结构化 argv 或禁用 ;|& 即放行，忽略参数送入下游二进制次级解释器（DB/PLSQL/模板/脚本/XML）的表达式或语法注入"
    - "只追到配置/DB/作业写入即止步，未闭合读侧执行消费者"
evidence_required: ["sink_row_ref", "re_decompiled_or_ir_ref", "all_slot_arg_trace", "taint_path", "execution_identity", "verification_spec"]
validity: {as_of: "2026-12-23", review_by: "2027-06-23"}
---

## 正文

对 `$W/ledger_b1..b4.json`、`$W/ledger_unreadable.json` 及 `$W/re_decompiled/` 中的**每一条**一方调用点，严格按**三阶表示层保真阶梯**先还原完整语义（首选异构第二反编译器定向还原高阶源码 → 次选脚本程序化解析低阶字节码/IL/反汇编实参槽 → 载体缺失诚实标 `unresolved`），再对**全部非常量实参槽位**逐一反追至构造源，按 4 道服务端边界反证：

1. **`exec-process-boundary`（进程、参数与次级解释器）**：
   - **Shell 重解析**：输入是否进入命令解释器字符串、管道、反引号或脚本再解析？净化器是否漏 `<0x20` 控制字符或编码顺序差？
   - **结构化 `argv[]` 与次级解释器透传**：即便无 Shell，① 可控参数位于选项位之后是否缺 `--` 或未禁前导 `-`？路径规范化后是否允许不存在路径或越权路径？② **任一非常量实参（含中间 builder 拼接的选项值/查询串/表达式串）是否会被下游原生二进制送入数据库驱动、查询/PLSQL 引擎、XML 解析器或脚本解释器？**若存在次级解释器消费，必须按该次级解释器的实际语法（如逗号、括号、单引号、函数求值）反证过滤器，严禁因禁用 `;|&` 即否证。
   - **环境与搜索路径**：外部输入能否影响子进程环境变量、解释器选项或可执行文件查找路径？
2. **`exec-eval-boundary`（进程内求值与引擎编译）**：
   - 仅限**服务端/宿主进程侧**求值（禁报浏览器 XSS）；覆盖脚本/规则/表达式/服务端模板/DSL 及**DB/计算引擎内嵌脚本、UDF、存储过程与驱动初始化钩子**；区分纯数据 vs 求值体可控，沙箱/黑名单必实证实际允许字符集与逃生图。
3. **`exec-load-dispatch-boundary`（动态装载与反射派发）**：
   - 动态加载共享库/字节码/脚本/插件/远程对象的路径或标识符能否指向可写目录、上传文件、相对路径逃逸或恶意远端？动态按名派发类/方法/构造器/函数是否受严格静态白名单约束？
4. **`exec-deferred-boundary`（持久化与异步二阶执行）**：
   - 写入端（配置/DB/定时任务/工作流/插件描述符/模板库/恢复包/日志）与读取触发端必须双端落行号证据，并以 `stateful` 双 `.burp` 交付给 `dynamic_prober`。
