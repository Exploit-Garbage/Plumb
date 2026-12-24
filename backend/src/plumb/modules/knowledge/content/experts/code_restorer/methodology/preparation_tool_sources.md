---
title: "还原工具与下载源矩阵"
doc_class: "methodology"
owner: "code_restorer"
must_read: false
source: {kind: "manual", ref: "plumb/scripts/install_preparation_tools.sh#sources", at: "2026-12-21"}
annex: []
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
    - {kind: "stage", match: "eq:S4"}
    - {kind: "stage", match: "eq:S10"}
  not_applies:
    - {kind: "expert_class", match: "eq:A"}
  prerequisites:
    - "运行时/语言已初步判定"
  stop_conditions:
    - "固定工具缺失 -> 记录 capability_missing 与管理员离线分发建议，禁私自联网下载"
  neighbor_boundary: "code_restorer=路线选择与覆盖裁决 | deployment_engineer=环境部署 | runner/kernel=受信工具执行"
evidence_required: ["runtime", "tool_version", "capability_state"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

- 无“全语言通用反编译器”；管理员须按固定版本 + SHA-256 离线部署（下载失败唯一合法动作是**管理员离线分发**，禁专家私自联网安装）；结果按 `restoration-coverage/v3` 交付。

| 运行时 / 语言 | 目标 / 动作 | 工具 / 版本 | 下载源 / 备源 | 边界说明 |
| --- | --- | --- | --- | --- |
| Java .class / JAR | 源代码级 Java 重建（`cfr`） | CFR 0.152 | `repo1.maven.org` / `repo.maven.apache.org` | 递归拆出嵌套 WAR/JAR 后并发反编译 |
| .NET .dll / .exe | 源代码级 C# 重建（`ilspy`） | ILSpy 9.1.0.7988（.NET 8） | `api.nuget.org` / `globalcdn.nuget.org` | 跳过标准框架运行库 |
| Python bytecode | `.pyc` 反编译 | uncompyle6 3.9.3 / pycdc | `files.pythonhosted.org` | 无工具交 `disassembly` + `capability_missing` |
| JavaScript / minified bundle | SourceMap + 反混淆 | webcrack 2.16.0 | `registry.npmjs.org` | 无 `sourcesContent` 禁臆造原名 |
| Electron ASAR | ASAR 解包 | `@electron/asar` 4.3.2 | `registry.npmjs.org` | 先解包再按子载体还原 |
| Native PE / ELF / Mach-O / Go / Rust / C / C++ | 符号 + 反汇编 + 伪代码 | Ghidra 12.2 / REA / exe-reverse | `https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip` | 需**管理员离线分发**，**不承诺还原成原始源码** |
