---
title: "部署常见误判与止损表"
doc_class: "pitfall"
owner: "deployment_engineer"
must_read: false
source: {kind: "manual+incident", ref: "consolidated deployment misjudgments", at: "2026-12-19"}
constraints:
  applies_to:
    - {kind: "expert_id", match: "eq:deployment_engineer"}
  contrast_ref: "experts/deployment_engineer/facts/deployment_execution_contract"
  misjudge_signals:
    - "凭年代选老镜像或手改 ELF"
    - "正负口令同报相同 500 却逆向密码哈希"
    - "分脚本不对称登录或只挂 1 个模块改 ROOT.war"
    - "改写未测公网 IP 或遗留辅助容器"
evidence_required: ["entry_probe:", "access_validation:"]
validity: {as_of: "2026-12-19", review_by: "2027-06-19"}
---

## 正文

| # | 误判形态 | 正确第一性原理动作 |
|---|---|---|
| 1 | **凭产品年代盲选老镜像 / 手改 ELF** | 先 `readelf -V` 扫全量 ELF 最高 `GLIBC_*` 下界直选兼容单一底包；缺 `ps`/慢冷启先证伪再换镜像；遇 ABI 缺口立即换镜像重建，禁手改 ELF/`LD_PRELOAD` |
| 2 | **把输入无关 500 当密码错误去逆向哈希** | 正/负口令返回相同 500/黑盒错码证明未到鉴权层，100% 是连接/路径/桥接初始化错；禁 `objdump` 逆向密码算法，立即走 `root_cause_debugging_protocol.md` |
| 3 | **`javap` 盲截前 320 行把答案切丢** | 查引导/报错类必须先全类 `grep -n -B3 -A15 -E 'getProperty|getenv|getProperties|loadLibrary'`，禁 `sed -n '1,320p'` 盲截常量区 |
| 4 | **不对称脚本 / CLI 旁路 / SPA 回显假登录** | 正负对照必须在**同一个 `for` 循环调用同一探测函数**，在交付 `server_address` 上读取真实服务端业务数据；禁用 CLI/DB 替代 Web 登录 |
| 5 | **只挂 1 个主模块改名 `ROOT.war` 就交单** | 提交前与原始制品 1:1 对账全部随包模块与守护端口，全绿且 `docker ps -a` 证实 0 残留辅助容器 |
| 6 | **测试用 `127.0.0.1` 交付却改写未测公网 IP** | `server_address` 必须逐字等于本轮实测通过的宿主机可达 `BASE_URL` |
| 7 | **把本地可解故障丢给 `plumb_prerequisite_request` 或 `external_input_requests`/`runtime_prerequisite_gaps`** | 内部可解域未闭环交 `partial` + `open_items` 三元包接续，禁锁死工单 |
| 8 | **多交第二份产物或缩写 `criterion_id`** | 唯一提交文件 `deployment_result.json`（固定 8 字段，`artifact_refs.length=1`）；`criterion_id` 原字照抄 `taskpack.json`（禁 `c1`） |
