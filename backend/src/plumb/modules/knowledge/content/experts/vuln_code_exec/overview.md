---
title: "代码与命令执行专家知识库导览"
doc_class: "fact"
owner: "vuln_code_exec"
must_read: false
source: {kind: "manual", ref: "minimal cross-stack vuln_code_exec overview", at: "2026-12-21"}
constraints:
  applies_to:
    - {kind: "expert_class", match: "eq:E"}
  prerequisites:
    - "仅需查阅四边界规程或跨栈反证框架时按需读取"
evidence_required: ["overview_route:"]
validity: {as_of: "2026-12-21", review_by: "2027-06-21"}
---

## 正文

- [AGENTS.md](AGENTS.md)：唯一开局必读——语言无关四道执行边界、运行时自编脚本三步图发现、并行深审与一键打包。
- [methodology/investigation_protocol.md](methodology/investigation_protocol.md)：按需查阅，运行时脚本图发现与四边界覆盖规程。
- [techniques/applicability_matrix.md](techniques/applicability_matrix.md)：按需查阅，四边界跨栈反证与防误否追问。
- [pitfalls/known_misjudgments.md](pitfalls/known_misjudgments.md)：按需查阅，防漏包装类、防无 Shell 误否与机检自查。
