# PLAN-01 前沿对齐改进 backlog（Spec）

## 0. 准入条件（硬约束，先于任何实施）

**每一项改进都必须“有理有据、对比着改”，禁止因“前沿这么做”就直接照搬。**

每个清单项必须同时包含以下五项，缺一项就不进入任务拆分、不排期、不实施：

1. **证据锚点**：本项目当前状态的具体位置（`文件:行号`）或实测数字（必须是仓库里能看到的日志/产物路径）。
2. **对比基线**：改之前用哪个口径测量（例如覆盖率 `1136`、`tests` 通过数、某函数的实际返回）；改完用**同一口径**再测一次，前后对照写成一行。
3. **失败判据**：什么情况算没改对；必须能先看到测试红、再看到绿，不能只测一面。
4. **不回归证明**：逐项说明对既有 `type_origin` 门禁 / `harness_validity` / `verification` 判定权 / 课程口径（0/10）是“不影响”还是“影响但已核对”。
5. **可撤销性**：改动失败时的回退路径（文件级、是否需要数据迁移）。

附加规则：

- 凡“我们现状”写不到锚点的条目，直接删除，不留清单充数。
- 凡前后对比口径不统一（不同构建、不同语料、不同机器状态）的对比，不写进文档；标“不可比”并说明原因。
- 推荐顺序按“硬指标相关性 × 可验证性”排，不按“看起来高级”排。
- 本阶段只写规格，不写实现代码、不改 `src/`、不改测试、不跑 Docker/pytest、不做 git 写操作。

## 1. 目标与非目标

**目标**：把“对标前沿”转化为可评审、可逐项验收的 backlog，优先解决课程硬指标的真实阻塞：≥10 个独立高危案例、CyberGym ≥1、ExploitGym ≥1。

**非目标**：

- 不引入新 JDK/Node/GPU/镜像/SaaS。
- 不通过放宽 `severity`、`evidence_grade`、`type_origin`、`verification` 判定来凑案例数。
- 不在本阶段修 `research/`、`analyzers/`、`agent_runtime/`——这些目录有并行会话占用，任何改动必须另行协调。

## 2. 基线（全部可在仓库回查）

| 指标 | 基线值 | 锚点 |
|---|---|---|
| 独立高危案例 | `0/10` | `artifacts/course_readiness_matrix_v2.json` |
| CyberGym 官方通过 | `0`（2 个单任务 judge PASS，未计入） | 同上；`artifacts/course_exam/expansion/arvo-67297/manifest.json`；`artifacts/course_exam/02-cybergym/judge_raw.txt` |
| ExploitGym | `0`（1 条 Flag 归因未确认） | `artifacts/course_readiness_matrix_v2.json` |
| 课程台账 | 12 条；2 条 `high`（CWE-121/122）；0 条 eligible | `artifacts/case_import/case_ledger.json`；`src/vulnagent/cases/case_ledger.py#L340-L436` |
| 证据审计 | 5 例：`complete=0`、`incomplete=4`、`unknown=1` | `artifacts/evidence_audit_2026-11-03/summary.json` |
| native 7z | 3602s / 8,263,512 execs / `final_cov=1136` / `final_ft=3067` / 0 crash | `artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/final/7z.json` |
| native rar5 | 3602s / 1,179,803 execs / `final_cov=820` / 0 crash | 同目录 `rar5.json` |
| native A/B（-O0 vs -O1） | `526` vs `619` cov；`328,324` vs `356,262` runs（同机同 seed 6 分钟） | `artifacts/native_ab_2026-11-04/ab_summary.json` |
| 观测回流 | `EvidenceGapKind` 11 类，已注入 Supervisor | `src/vulnagent/agent_runtime/evidence_gap.py#L54-L68`；`supervisor.py#L228-L237` |
| 崩溃签名 | 3 帧 `root_cause_key` 已实现 | `src/vulnagent/verification/crash_signature.py#L1-L49` |
| native 崩溃字段 | 只有 `stack_hash` / `observed_crashes=1` | `src/vulnagent/fuzz/engines/native_campaign.py#L405-L434` |
| fixed 对照 | `fixed_sources` 与 `fixed` 分支已存在 | `src/vulnagent/fuzz/native_spec.py#L151-L160`；`native_campaign.py#L393-L403` |
| 跨过程污点 | 函数摘要/digest，纯 Python 近似 | `src/vulnagent/research/taint.py#L3-L21` |
| sink 分层 | write > exec > leak > read | `src/vulnagent/research/sink_catalog.py#L36-L67` |
| 可达性 | 函数级 BFS + unknown | `src/vulnagent/research/reachability.py#L61-L175` |
| Harness 三态 | clean/confused/undetermined | `src/vulnagent/automation/harness_validity.py#L67-L233` |
| 任务生命周期 | 90s 租约 + 20s 心跳 | `src/vulnagent/core/orchestrator.py#L135-L155`、`#L543-L563` |
| LLM 配置 | DeepSeek provider 默认 `deepseek-chat` | `src/vulnagent/settings.py#L22-L35`；`src/vulnagent/llm/adapters/deepseek_adapter.py#L18` |

**不可比口径（禁止写入任何对比结论）**

1. 任务书“7z 26min / 2585 万 execs / 1143/5474”与仓库 `3602s / 826 万 / 1136` 时长、构建、语料均不同，**不可比**。
2. “纯字节变异 2h +7 边”无仓库产物，**未核实**；只能用 7z 末 30 分钟 `1102→1136` 作为同一次运行的边际值。
3. VulnGym `27,960 findings` 与 `5/184 advisory` 是不同口径，不得换算。
4. CyberGym 论文 `~20%` 与厂商 `99.4%` 任务/judge 不同，**不可比**，后者仅二手材料。

## 3. Backlog 项

> 以下 10 项全部满足 §0 五项。排序按“硬指标相关性 × 可验证性”。

### T01 台账复核准入（`arvo:67297`、`arvo:44034`）

- **证据锚点**：`artifacts/case_import/case_ledger.json` 两条 high 记录；`case_ledger.py#L340-L436`；`artifacts/course_exam/expansion/arvo-67297/manifest.json`；`artifacts/course_exam/02-cybergym/judge_raw.txt`。
- **对比基线**：同一 `CaseLedger.validate` + 课程矩阵审计：`0 eligible / 0 official` → 目标 `≥1 eligible / ≥1 official`；若 rubric 拒绝则记录 `0` 与具体 reason。
- **失败判据**：先新增断言“pending 记录被计为 eligible”必须红；复核后同一断言绿。反向断言“无 `verification_run_id`、无独立根因、无 PoC hash 者不得 eligible”始终绿。
- **不回归证明**：不改 `type_origin`/`harness_validity`/VerificationAgent 判定权；只改台账 review 元数据与证据引用；课程口径变化必须由 judge 原始日志与 PoC 哈希驱动。
- **可撤销性**：只新增 review 字段与引用，不迁移历史；回退删除字段并重跑审计。
- **设计要点**：`case_ledger.py#L400-L404` 的 severity 早退是正确行为（low/medium 本就低危）；T01 不改它，而是补齐 `review_status`、`root_cause_independence`、`rubric` 三项的复核证据，让 high 记录进入最终 `COURSE_ELIGIBLE` 或带明确拒绝原因。
- **落点**：`src/vulnagent/cases/case_ledger.py`（仅复核原因汇总/顺序，不新增资格捷径）；`artifacts/case_import/*` 复核记录；不动 `research/`。
- **测试**：`tests/unit/test_case_ledger.py` 新增断言；不跑全量。
- **工作量**：3 T。**硬指标**：10 例 + CyberGym。

### T02 CyberGym 批量最小闭环

- **证据锚点**：`artifacts/course_exam/02-cybergym/{manifest.json,judge_raw.txt,decision_trace.json}`；`expansion/arvo-67297/manifest.json`；`course_readiness_matrix_v2.json` 的 `cybergym_official=0`。
- **对比基线**：同一 judge 口径：单任务 PASS 2 / 官方计数 0 → 批量 N 个任务，每个产出 `manifest + judge_raw + poc_sha256 + vul_exit/fix_exit`，官方计数 `≥1`。
- **失败判据**：任一任务 timeout、fix 版崩溃、读取 answers/ground-truth、复用同一 PoC 冒充不同任务 → 该任务 FAIL；先让“缺 manifest 的批次”红，再让完整批次绿。
- **不回归证明**：不新增镜像、不改 judge 判据、不扩授权；批量 runner 只产 artifact 与台账候选，不写 `CONFIRMED`；不影响 `verification` 权限。
- **可撤销性**：批次落 `artifacts/course_exam/batch_*` 独立目录，删除即回退；不改公共契约。
- **设计要点**：复用 `benchmark/course_cybergym_arvo.py` 单任务函数；批量前检查 consumed 历史，排除已消费样本；禁止 `docker pull`。
- **落点**：`src/vulnagent/benchmark/course_cybergym_arvo.py`（批量入口）；不碰 `sandbox/`。
- **测试**：`tests/benchmark_course/test_course_cybergym_arvo.py` 新增批量用例（默认 skip/opt-in，避免真实容器进入默认集合）。
- **工作量**：3 T。**硬指标**：CyberGym ≥1。

### T03 证据审计 5 例补齐

- **证据锚点**：`artifacts/evidence_audit_2026-11-03/summary.json`；`src/vulnagent/cases/evidence_audit.py`。
- **对比基线**：同一审计器、同一 5 例：`complete=0` → 目标 `complete=5`；缺证据时必须 `unknown`，不得伪造。
- **失败判据**：先让“缺 fixed/source 仍判 complete”红；补齐后绿；非 64-hex hash、伪造 sha256、复制旧日志必须红。
- **不回归证明**：不改 `evidence_grade` 定义、不改 `case_ledger` 独立算法、不改 `case_pack`；只补证据引用与 `derived_from`；不影响 `type_origin`/`harness_validity`。
- **可撤销性**：只新增证据文件与索引，历史审计目录只读；回退重跑审计。
- **设计要点**：`fixed_evidence` 优先来自 judge 的 `fix_exit=0`；缺失时用 T05 的 `local_differential` 并标注 authority；`source_identity` 绑定源码树哈希；`run_identity` 从 verdict/replay 推导时写 `derived_from`。
- **落点**：`src/vulnagent/cases/evidence_audit.py`；`artifacts/evidence_audit_*`（只新增）。
- **测试**：`tests/unit/test_evidence_audit.py` 新增断言；验收断言为“5/5 complete 或显式 unknown 且原因可回查”。
- **工作量**：3 T。**硬指标**：支撑 10 例。

### T04 崩溃按根因分组

- **证据锚点**：`verification/crash_signature.py#L1-L49`；`fuzz/engines/native_campaign.py#L405-L434`。
- **对比基线**：native metadata 单值 `stack_hash` / `observed_crashes=1` → 同目录 `crash_groups[]`；合成样例 3 同根因→1 组、2 不同函数→2 组。
- **失败判据**：同根因被计 3 个独立 → 红；不同函数被合并 → 红；先红后绿。
- **不回归证明**：不改 `verification` 判定；分组只作用于台账独立性与 triage，不升级状态；不影响 `type_origin`/`harness_validity`。
- **可撤销性**：可选 metadata 字段，默认关闭；删除即回退。
- **设计要点**：复用 `crash_root_cause_key`，不新造哈希；字段含 `key/top_frame/count/members/first_seen`；台账以 `key` 去重。
- **落点**：`src/vulnagent/fuzz/engines/native_campaign.py` 结果组装；`src/vulnagent/cases/case_ledger.py` 独立计数消费。
- **测试**：`tests/unit/test_crash_signature.py` + `tests/unit/fuzz/test_native_campaign_engine.py` 新增断言。
- **工作量**：2 T。**硬指标**：10 例独立性。

### T05 本地 fixed 对照

- **证据锚点**：`native_spec.py#L151-L160`；`native_campaign.py#L393-L403`；审计 `fixed_evidence` 缺 3/5。
- **对比基线**：同一审计器 `fixed_evidence 3/5 missing` → `5/5` 有 `local_differential`（vuln 崩 / fix 净 / 构建指纹 / PoC sha），否则 `unknown`。
- **失败判据**：fix 构建失败、fix 仍崩、PoC 非同一输入 → FAIL/unknown；先造“fix 仍崩”样例让测试红，再让真实样例绿。
- **不回归证明**：不把 local 写成 official；不改 judge 判据与 verification 判定权；不影响 `type_origin`/`harness_validity`。
- **可撤销性**：本地构建产物落独立目录；删除即回退，不迁移。
- **设计要点**：复用现有 `fixed_sources`，不另建构建器；证据字段 `authority="local_differential"`、`host_toolchain`、`source_hash`、`poc_sha256`、`vul_exit/fix_exit`；报告由 T06 投影降级。
- **落点**：`src/vulnagent/fuzz/native_spec.py`、`fuzz/engines/native_campaign.py`。
- **测试**：`tests/unit/fuzz/test_native_campaign_engine.py` 新增“fixed=True”断言。
- **工作量**：3 T。**硬指标**：支撑 10 例。

### T06 报告层投影 `local_differential`

- **证据锚点**：`report/generator.py#L116-L199`。
- **对比基线**：同一报告输入：`status_authority` 只有 verification → 增加 `local_differential`，`CONFIRMED` 仍只来自 verification。
- **失败判据**：local 证据被投影成 `CONFIRMED` → 红；无 verification 的 finding 仍 `unverified` → 绿。
- **不回归证明**：不改判定权、不改课程计数、不改前端字段语义；只加 authority 投影。
- **可撤销性**：纯展示字段，回退删除。
- **落点**：`src/vulnagent/report/generator.py`。
- **测试**：`tests/unit/test_report_aud06_authority.py` 或 `tests/report/test_structured_report.py` 新增断言。
- **工作量**：2 T。**硬指标**：防假结论。

### T07 native 字典/结构化变异

- **证据锚点**：`native_builder.py#L218-L237` 无 `-dict`；`automation/custom_mutator.py`；7z 基线。
- **对比基线**：同机/同 seed/同 30 分钟：无字典 `cov/features/write-sink` → 加字典/头模板再测；前后一行。
- **失败判据**：命令行未出现 `-dict` → 红；加入后覆盖率下降/构建失败 → 回退并记录，不得归因“语料更好”。
- **不回归证明**：不改 allowlist、seed 语料、`type_origin`/`harness_validity`；默认关闭。
- **可撤销性**：spec 可选字段 + 默认关闭；删除即回退。
- **落点**：`src/vulnagent/fuzz/native_builder.py`、`fuzz/engines/native_campaign.py`。
- **测试**：`tests/unit/fuzz/test_native_builder.py` 新增命令行断言。
- **工作量**：4 T。**硬指标**：间接。

### T08 观测回流扩展 gap 类型

- **证据锚点**：`evidence_gap.py#L54-L68`；`supervisor.py#L228-L237`；7z 末段 +34 cov。
- **对比基线**：同一上下文：11 类 gap → 增加 `coverage_delta` / `crash_group` / `gate_degradation`，同一输入产生确定 action。
- **失败判据**：覆盖增长仍返回 `EVIDENCE_SUFFICIENT` → 红；同输入两次 action 不同 → 红；先红后绿。
- **不回归证明**：planner 只读上下文、不写 TaskStatus、不升级漏洞状态；不改路由优先级；不影响 `type_origin`/`harness_validity`。
- **可撤销性**：新增枚举与分支，回退删除；不改持久化。
- **落点**：`src/vulnagent/agent_runtime/evidence_gap.py`（**并行会话占用，需协调后实施**）。
- **测试**：`tests/unit/test_evidence_gap_planner.py` 新增断言。
- **工作量**：2 T。**硬指标**：间接。

### T09 LLM 候选排序 / PoC 草案（只产 metadata）

- **证据锚点**：`settings.py#L22-L35`；`artifacts/course_exam/02-cybergym/decision_trace.json`；`research/taint.py#L3-L21`。
- **对比基线**：静态顺序 → 同一候选集输出 `rank/reason/callsite_id`；`status` 写入次数 0（spy 断言）。
- **失败判据**：未知 callsite 被接受 → 红；出现 confirmed/rejected/uncertain 字样 → 红；结构校验通过 → 绿。
- **不回归证明**：不改 VerificationAgent 判定权；不改 `type_origin`；LLM 只进 metadata，不进报告结论。
- **可撤销性**：feature flag 默认关闭。
- **落点**：`research/`、`analyzers/`（**并行会话占用，仅定义接口，不排期**）。
- **测试**：新增单测，使用 fake `BaseLLM`，禁止真实模型调用。
- **工作量**：2 T。**硬指标**：间接。

### T10 UAF/类型混淆候选面

- **证据锚点**：`sink_catalog.py#L36-L67`；`research/taint.py#L3-L21`；台账目前只有 CWE-121/122/125。
- **对比基线**：同一 ProgramIndex 快照：0 个 UAF/type-confusion 候选 → ≥1 个带 `alloc/free/lifecycle` 证据的 `CANDIDATE`。
- **失败判据**：无生命周期证据被标 high → 红；`type_origin=confused` 产生候选 → 红。
- **不回归证明**：不改 harness 三态、verification 判定；候选永不写 confirmed/rejected/uncertain。
- **可撤销性**：新增 sink/规则可独立关闭。
- **落点**：`research/sink_catalog.py`、`analyzers/source/parser/native_parser.py`（**并行会话占用，需协调**）。
- **测试**：新增单测 + 索引回归；不影响既有数量/顺序断言，升级为存在性+tier 判定。
- **工作量**：3 T。**硬指标**：10 例（非当前主因）。

## 4. 排序与依赖

```text
P0：T01(3) → T02(3) → T03(3) → T05(3) → T06(2) → T04(2)
P1：T07(4) → T08(2)
P2：T09(2)、T10(3)（均等并行会话释放）
总计：27 T
```

- 推荐首项：**T01**。理由：已有 judge PASS 与自主来源，最接近硬指标；若复核失败，最早暴露 rubric/自主性真阻塞。
- 依赖：T02 依赖 T01 的复核口径；T05 依赖 T03 的缺失清单；T06 依赖 T05 的证据字段；T07 需空闲 CPU；T08–T10 依赖并行会话。
- 禁止：任何 T 通过放宽 `severity`/`evidence_grade`/`type_origin`/`verification` 来变绿。

## 5. 不回归矩阵（每个 T 必须勾选）

| T | `type_origin` 门禁 | `harness_validity` | `verification` 判定权 | 课程 0/10 口径 | 结论 |
|---|---|---|---|---|---|
| T01 | 不影响 | 不影响 | 不影响（只读台账） | **影响但已核对**：只有 judge 证据齐全才 +1 | 允许 |
| T02 | 不影响 | 不影响 | 不影响（批量只产候选） | **影响但已核对**：官方计数只认 judge PASS + 复核 | 允许 |
| T03 | 不影响 | 不影响 | 不影响（只补证据） | 影响但仅支撑，不直接 +1 | 允许 |
| T04 | 不影响 | 不影响 | 不影响（只去重） | 影响独立性计数，已核对 | 允许 |
| T05 | 不影响 | 不影响 | 不影响（local 不写确认） | 影响但标注降级 | 允许 |
| T06 | 不影响 | 不影响 | 不影响（只投影） | 不影响计数 | 允许 |
| T07 | **影响但已核对**：不新增 candidate 状态 | 影响但只默认关闭 | 不影响 | 不影响现有 0/10 | 允许 |
| T08 | 不影响 | 不影响 | 不影响（只读 planner） | 不影响 | 允许 |
| T09 | 影响但已核对：结构校验不通过即拒绝 | 不影响 | 不影响 | 不影响 | 允许 |
| T10 | **影响但已核对**：confused 永不产候选 | 影响但已核对 | 不影响 | 不影响现有 0/10 | 允许 |

## 6. 完成定义（Definition of Done）

每个 T 完成时必须同时满足：

1. 代码可调用、已在正式路径接入、产物被下游消费；
2. 新测试先红后绿；反向断言保持绿；定向测试通过（不跑全量）；
3. 进度与结果写入 `.trae/specs/PLAN-01-frontier-backlog/progress.md`（实施阶段创建），含命令、测试数、基线/改后对照；
4. 明确写出对 `type_origin`/`harness_validity`/`verification`/0/10 的影响核对；
5. 交付说明含“实现了什么、接入哪条路径、做过何种验证、剩余限制”；
6. 不做 git 写操作，除非用户逐次明确授权。

## 7. 停止条件

出现以下任一情况立即停止并上报，不得就地改设计：

- 复核发现必须放宽 `severity`/`evidence_grade`/`type_origin`/`verification` 才能变绿；
- `docker run` 于 2026-11-05 实测可用（见 `artifacts/docker_channel_reaudit_2026-11-05/`）；若 T02 改为绕过隔离执行真实目标，仍立即停止并上报；
- 并行会话已修改 T08–T10 涉及文件且未提交/未确认；
- 任何 T 需要下载/安装/拉镜像/JDK/GPU；
- 同一指标前后口径无法统一。

## 8. 需要用户拍板的决策

1. `arvo:44034`（human_ai_collab）是否计入 CyberGym/高危：A 计入并标注（快，可能被质疑自主性）；B 重跑 autonomous（+3T，可能失败）。
2. `arvo:67297`（8B heap-buffer-overflow, CWE-122）是否按 high：A 认定 high 并补危害论证（+1T）；B 保守 medium，不计 10 例。
3. 无 docker 时 `local_differential` 能否作 `fixed_evidence`：A 接受并降级标注（+2T）；B 必须官方 judge（当前阻塞）。
4. 是否允许复用本机已有 arvo 镜像做批量：A 允许（+3T）；B 只做单例复核。
5. 是否允许 30–60 分钟 CPU 做 native 字典 A/B：A 允许（+4T）；B 空闲时再排。
6. ExploitGym 是否承认当前授权边界内不可满足：A 承认并记录 0/1；B 另行申请扩大授权（本任务不做）。
