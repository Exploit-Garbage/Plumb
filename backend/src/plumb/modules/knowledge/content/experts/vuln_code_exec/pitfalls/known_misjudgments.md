---
title: "代码与命令执行常见误判与反早停自查"
doc_class: "pitfall"
owner: "vuln_code_exec"
must_read: false
source: {kind: "manual+retro", ref: "representation-fidelity and external-binary portal handoff pitfalls", at: "2026-12-23"}
annex: ["known_misjudgments__case_law.md"]
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S10"}
    - {kind: "stage", match: "eq:S11"}
  misjudge_signals:
    - "见外部二进制走结构化 argv[] 即判 refuted 收尾，未做传送门 D1–D4 画像，静默丢失次级 SQL 拼接、路径穿越、原生内存解析或凭据暴露的 handoff_exposure"
    - "遇到反编译失败桩未先用本机异构第二反编译器定向还原，直接肉眼扫几百 KB 汇编漏掉局部变量传递的复合实参槽"
    - "对反编译失败/不可读方法体或截断读取的大文件直接判 refuted"
    - "按变量名直觉只追个别实参，跳过中间 builder/helper 构造的复合实参槽位"
    - "被工单 goal 中的“未授权”措辞诱导，跳过或否证登录/管理员/CSRF/特性开关后的执行原语"
    - "4 道边界合并成 4×1 汇总行导致 sinks_reviewed=1，或将客户端浏览器 XSS 误报为服务端 script_eval"
  contrast_ref:
    - "experts/vuln_code_exec/methodology/investigation_protocol"
    - "experts/vuln_code_exec/techniques/applicability_matrix"
    - "dynamic_prober"
    - "chain_analyst"
validity: {as_of: "2026-12-23", review_by: "2027-06-23"}
---

## 正文

1. **严防“结构化 `argv[]` 判 `refuted` 后静默吞掉外部二进制风险”**：无 Shell 仅说明不能在 OS Shell 层注入命令，绝不代表底层原生二进制安全。凡外部二进制/JNI/FFI 接收了非常量输入，必须追全每个实参构造源 + 查其动态链接库与能力，按 D1–D4 初步定级并在 `Delivery.open_items` 抛出 `handoff_exposure[<target_expert_id>]: <caller -> binary> — <参数源与初步风险判断>` 给 Lead。
2. **严守三阶表示层保真阶梯**：遇反编译失败体，先用本机异构第二反编译器定向还原至 `$W/re_decompiled/`；高阶均败才用脚本程序化解析低阶实参槽；载体物理缺失标 `unresolved`。
3. **严守全槽位守恒 × 次级解释器反证 × 权限正交**：追穿全部非常量复合实参槽；黑名单按次级解释器语法反证；认证/admin/CSRF 只记 `auth_precondition`/`blocking_controls`；`sinks_reviewed` 真实守恒；禁报客户端 XSS。
4. **防机检返工**：`class_state` 仅用 6 值（`not_applicable` 配 `other`）；`execution_identity` 按 `--print-schema` 写结构化对象；`stateful` 配双 `.burp`；打包后必跑 `python3 "$CHK" "$PLUMB_SESSION_OUT"` 自检 0 错再提交。
