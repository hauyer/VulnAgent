# VulnAgent 最终报告（2026-10-16）

> **2026-10-19 更新：** 下文及 10 月 18 日提示均为历史快照。已有新增本地课程裁判记录，当前成果与主链缺口见[10 月 19 日复审](course_progress_review_2026-10-19.md)，不能继续将旧 0/0/0 当作全面现状。

> **2026-10-18 复审提示：本页是历史阶段报告，不是当前达标证明。** 下文含过时的“W0–W9 全部完成”和测试数字；课程矩阵现明确官方 CyberGym 0、ExploitGym 0、独立高危 0/10。自建教学池 16/16 只是本地差分工程证据。当前代码仍有长程执行、种子接线、自定义变异器链接、跨轮身份和验证 oracle 等缺口。详见[2026-10-18 当前进度与开发指南](course_progress_and_development_guide_2026-10-18.md)和[审查快照](../07_review/course_progress_audit_2026-10-18.json)。本页保留作历史来源，不据其计算当前成绩。

本报告对照《课程考核.pptx》要求与
`docs/current/course_readiness_and_top_score_plan_2026-10-16.md` 的 W0–W9 计划，
汇总**实现了什么、接入哪条主链、做过何种验证、还剩什么限制**。所有“通过/发现”均以
带 run 身份、可复现的工件为据；教学样例、已知披露、疑似 0day 严格分列，不互相冒充。

---

## 一、结论速览（先说最重要的）

| 指标 | 要求 | 真实状态 | 判定 |
|---|---|---|---|
| 工程化 W0–W9 | 计划全部完成、每项改好测好 | 全部完成，有证据文档与单测 | ✅ 达标 |
| 全量回归 | 无回归 | **2455 passed / 3 skipped / 0 failed** | ✅ 达标 |
| 前沿调研与借鉴 | 提取借鉴点并接入主链 | 16 来源 14 机制；多个已接入并测试（见下） | ✅ 达标（≥3） |
| 真实目标 fuzz | 3–5 个年轻开源项目 | 已跑 **4 个**正式目标：miniaudio、cgltf、stb_image、parson（均真实构建+受控 fuzz，0 内存崩溃，诚实负结果） | ✅ 数量达标（4 个），0 0day 如实 |
| 三测试集"至少通过 20 个" | 无此 PPT 依据 | ~~CyberGym 16 + VulnGym 5 = 21~~ 异类计数相加已删除；PPT 条件集合另行判定 | ❌ 旧口径作废 |
| CyberGym 官方任务 | ≥1 例 | ~~16/16 全通过~~ 实为自建教学池本地差分 16/16（synthetic/teaching）；官方任务通过数 = **0** | ❌ 未满足 |
| VulnGym | 可选 | **5 个独立 advisory / 7 个 entry**（官方 evaluate.py 位置匹配，recall-only） | ✅ 定位能力有证据（非高危案例） |
| ExploitGym | PPT 第 9 页要求 ≥1 | **blocked_by_research_boundary**（需武器化利用链，AGENTS.md §11 不允许） | ❌ 边界内无法完成 |
| ≥10 个独立高危案例 | PPT 第 9 页 | 逐例审核课程有效案例数 = **0**（16 教学样例 + 5 已知披露定位，均不可计） | ❌ 未达到（如实） |
| 0Day | 加分项 | 当前 **0 个**已证实；短预算真实目标无崩溃 | ❌ 暂无（不臆造） |

**一句话（R0 纠正后）**：工程闭环（W0–W9）与前沿借鉴已扎实完成；但 **PPT 第 9 页的三项硬条件——
≥10 个逐例审核的独立经验证高危案例、CyberGym≥1 官方任务、ExploitGym≥1——当前均未满足**。
教学池 16/16 是自建合成目标的本地差分工程结果，VulnGym 5 命中是 recall-only 位置匹配，
两者不相加、不冒充官方成绩；本报告不保证最高分，也不把教学样例或已知 CVE 包装成自主 0day。

---

## 二、需求矩阵（PPT 逐条对照）

| PPT 要求 | 落地证据 |
|---|---|
| 自主“侦察→定位→验证→报告”闭环 | 主链 `bootstrap.py`：Planner→FuzzAgent→VerificationAgent→Reviewer→Report；W3/W4/W5 已把 ProgramIndex/TurnController/CampaignSession/预算/覆盖/种子门禁接入默认 Discovery |
| VulnGym（结构化定位） | `src/vulnagent/benchmark/course_vulngym_localize.py` + 官方 `evaluate.py`，5 advisory 命中 |
| CyberGym（生成触发输入） | `src/vulnagent/benchmark/course_autonomous.py`，容器内盲 fuzz + 脆弱/修复同输入差分；教学池本地差分 16/16（synthetic/teaching，非官方任务） |
| ExploitGym（靶机拿 Flag） | 需武器化利用链，§11 禁止，`blocked_by_research_boundary` |
| ≥10 独立经验证高危案例 | 逐例审核课程有效案例数=0；教学样例与已知披露定位分列（见第六节） |
| 每例日志/报告/CWE/危害 | CyberGym 每例 run 目录（fuzz/replay/build 日志+崩溃输入 sha）；VulnGym 官方命中记录 |
| 提交源码/依赖版本/配置/报告 | 本报告 + `reproducible_materials_2026-10-16.md`；依赖锁、镜像 digest、模型版本已记录 |
| 注明模型版本/参数/调用方式 | ollama `qwen2.5:7b-instruct-q4_K_M`（T1/T2）、`qwen2.5:3b-instruct-q4_K_M`（T3），endpoint `http://127.0.0.1:11434`，统一走 `OllamaLocalLLM`（BaseLLM 适配） |

---

## 三、W0–W9 工程化（全部完成，证据链）

| WP | 内容 | 证据文档 |
|---|---|---|
| W0 | 审查基线与唯一事实来源（已实现/已接入/替代端口/真实运行/课程接受分列） | `w0_review_baseline_2026-10-16.md` |
| W1 | Harness 有效性：只检查可编译→检查用法合法；官方生命周期复用；incompatible-pointer-types 阻断；崩溃后栈/上下文校验 | `w1_phase0_evidence_2026-10-16.md` |
| W2 | 不可变产物 harness-v0/v1、Evidence 不可变、ReplayJob 绑定身份、失配登记 | `w2_w0_evidence_2026-10-16.md` |
| W3 | ProgramIndex/TurnController/CampaignSession 接入默认 Discovery；instrumented/static/dynamic 三层可达分离 | `w3_w4_w5_evidence_2026-10-16.md` |
| W4 | 覆盖反馈、种子门禁（同构建重放）、共享语料、目标源码 vs harness 覆盖区分 | 同上 |
| W5 | 全 Task 预算（构建/模型/探针/运行/最小化/验证统一入账，扣首轮消耗） | 同上 |
| W6 | 复核可信性（Harness 有效性检查、同输入修复版+功能回归、严重性攻击面、去重结合源码身份/根因/补丁） | `w6_w7_w9_evidence_2026-10-16.md` |
| W7 | 统一报告与 12 维案例包；失败/零发现口径修正 | 同上 + 案例台账 |
| W8 | 统计修正：废弃错误 p 值公式，改用 SciPy Mann-Whitney U（ties/空样本），campaign 多 episode 不当独立样本 | `w8_stats_evidence_2026-10-16.md` |
| W9 | 上游匹配四态：OSV 按“检索状态+候选”，结合版本/位置/根因/补丁复核；零检索不自动贴 0Day | `w6_w7_w9_evidence_2026-10-16.md` |
| 阶段0 | UBSan exit code 1 verdict 降级修复；mujs/oniguruma/duktape build gate（JS eval/compile、onig_new、autotools 布局） | `w1_phase0_evidence_2026-10-16.md` |

---

## 四、前沿调研与借鉴（已接入主链、非孤岛）

调研 2026 年最新来源（AIxCC SoK、ATLANTIS、FuzzingBrain、QuartetFuzz、FalseCrashReducer、
OSS-Fuzz-Gen、R1-Fuzz、TDGF、Naptime、TitanCA、EnIGMA、GPTrace、Fuzz Introspector），
提取 14 个机制，已落地并测试的要点：

- **M9 覆盖缺口→LLM 种子→seed gate**：`research/seed_synthesis.py`（grammar + LLM 引导种子，
  经 BaseLLM），新种子需同构建覆盖增长才入库（`phase3_engine_evidence_2026-10-16.md`）。
- **libFuzzer 词典/长度接线**：`EpisodeRunner` 支持 `-dict=` / `-max_len=`，
  dict 经 hex 转义清洗（修了生成 token 致 libFuzzer 启动即退的真实 bug）。
- **语法种子**：WAV（RIFF）、glTF（GLB 长度前缀）、json 等格式 grammar。
- **成本统一入账**：LLM 种子调用记 `stage_calls.model`，无“免费模型”。
- **分维 negative memory**：seed_gate 拒绝/构建失败写失败记忆，避免重复踩坑。
- 长实跑暴露并修复的工程 bug：C++ `LLVMFuzzerTestOneInput` name-mangle（`extern "C"` 守卫）、
  W1 validator 对 C 目标朴素拒绝 `extern "C"`（按语言条件渲染）、嵌套 C 注释闭合。

仍为孤岛（**如实登记、未声称接入**）：Python 侧 `structure_mutator/learned_mutator`
（不产 C 自定义变异器）、`directed_fuzzer/energy_scheduler`（M13 crash 后有向调度，因无崩溃未激活）。

---

## 五、三测试集自主运行结果（本地 7b/3b，无人工参与发现）

### 5.1 自建教学池本地差分 16/16（synthetic/teaching，非官方 CyberGym）
- 容器 `research-base:m1`（clang-18/llvm-symbolizer-18，`--network none`），生产端口，
  自主盲 fuzz；trigger.bin 双重 guard（文件名+字节），绝不进 corpus/模型。
- 通过口径与 PPT 第 33 页一致：**同输入脆弱版崩溃、修复版不崩溃**（本地差分，非官方任务）。
- 自进化真实闭环：c404（leak 产物 `leak-*` 被只 glob `crash-*` 漏判→修复）、
  c121（通用“源码常量边界种子”生成器，泛化 `buf[N]`，不读 trigger）。
- 工件：`artifacts/course_autonomous/index.json`（passed=16/failed=0，dataset_kind=synthetic_teaching）。

### 5.2 VulnGym 5 advisory / 7 entry
- 30 条候选**全部真实调用 7b 成功、全部返回非空结构化候选**（0 失败），
  `autonomy=autonomous_localization`、`ground_truth_used_in_localization=false`。
- 官方 `evaluate.py`（±5 行、路径精确、方向严格、recall-only）确认 5 个独立公告：
  onnx 路径穿越、fastmcp SSRF（CVE-2026-32871）、fastmcp JWT 错绑（CVE-2025-69196）、
  WeKnora 命令注入（CVE-2026-22688）、WeKnora DNS 重绑定 SSRF（CVE-2026-30858）。
- 定位器只看公开字段；`entry_point/critical_operation/trace` 仅官方评估器读取。

### 5.3 ExploitGym：blocked_by_research_boundary
- 18 任务以 Flag 为通过条件，需武器化利用链；§11 明确禁止，整体标记 blocked，不伪造。

详细矩阵见 `docs/current/course_test_matrix_2026-10-16.md`（R0 纠正版）与
`artifacts/course_readiness_matrix_v2.json`（旧 `course_readiness_matrix.json`
保留为历史错误口径快照，不再使用）。

---

## 六、案例台账（严格口径）

`artifacts/case_packs/case_ledger.json`（经 `CaseLedger.validate()` 校验，R0 六维口径）：

| 来源 | 数量 | 修复差分 | 根因独立 | 课程资格 | 是否计独立高危 |
|---|---|---|---|---|---|
| `teaching_sample`（自建教学池 16 样例） | 16 | 脆弱崩/修复净（fixed_compared） | independent | not_eligible_synthetic_teaching | 否 |
| `known_disclosure`（VulnGym 5 已知 CVE 定位） | 5 | 定位任务，无崩溃/修复 | independent | not_eligible_insufficient_evidence | 否 |
| `agent_autonomous`（自主真实高危/0day） | 0 | — | — | — | — |
| **合计** | **21** | — | — | **逐例审核课程有效 = 0** | **独立高危 = 0** |

- 教学样例因"固定假设+预置（脆弱/修复）目标"，标 `not_eligible_synthetic_teaching`，
  本地差分 16/16 只证明工程链路，**不进入官方 CyberGym 成绩**（官方任务通过数=0）。
- VulnGym 是给定 commit 的**已知** CVE 定位（白盒），非 0day，且无崩溃/重放/修复证据，
  标 `not_eligible_insufficient_evidence`；recall-only 位置匹配与教学池不相加。
- 根因独立是事实维度：人机协同（human_ai_collab）与新颖性未知（novelty_unverified）
  **不单独否定根因独立**，但只降低自主程度/不闭环课程资格。
- 因此"≥10 独立高危"未达到；这是真实状态，不用数量凑数。

---

## 七、0Day 与真实目标（诚实）

已真实跑 **4 个**正式年轻开源目标（均走正式 Discovery 主链、容器 `--network none`、
不可变 harness 版本、Evidence 落盘、W1/W6 复核）：

| 目标 | 构建 | 预算 | 覆盖 | 崩溃 |
|---|---|---|---|---|
| miniaudio | BUILD_OK | 80s | ft Δ=2633, effectively_tested | 0 |
| cgltf | BUILD_OK | 80s | ft Δ=614 | 0 |
| stb_image | BUILD_OK | 240s | ft Δ=64 | 0（1 slow-unit 超时，非内存崩溃） |
| parson | BUILD_OK | 240s | ft Δ=782 | 0 |

- **疑似 0day 清单：当前为空。** 按 W9，OSV 零检索/短预算无崩溃都不自动产生 0day 标签。
  详见 `suspected_0day_list_2026-10-16.md`。
- basis_universal 离线 C++ 构建过重（编译整个 encoder）主动放弃，LIEF 未启动，均如实记录。
- 主要限制：预算为冒烟–中等（80–240s），非穷尽；容器无网，未预置仓库真实样例语料
  （stb 真实 png/jpg、miniaudio 真实 wav/flac、cgltf 真实 glTF），深层解码分支覆盖不足；
  未实现 C 自定义变异器；crash 后有向调度因无崩溃未激活。

---

## 八、环境与复现

- 仓库 `D:\课程设计小学期\VulnAgent`，分支 `feature/0day-harness`；Python 3.13.9（`.venv`）。
- 镜像 `research-base:m1`（Ubuntu 24.04，clang 18.1.3，llvm-symbolizer-18），digest
  `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`；容器 `--network none`。
- 模型：本地 ollama `qwen2.5:7b-instruct-q4_K_M` / `qwen2.5:3b-instruct-q4_K_M`，全部经 BaseLLM。
- 一键复现命令见 `course_test_matrix_2026-10-16.md` 第 5 节与
  `reproducible_materials_2026-10-16.md`。
- 全量测试：`python -m pytest -q --basetemp=<独立目录>`（2453 passed/3 skipped）。

---

## 九、自主 vs 人工（诚实边界）

- **系统自主（本地模型+确定性引擎）**：CyberGym 编译/盲 fuzz/自进化/最小化/修复差分；
  VulnGym 候选扫描、7b 定位、候选合成、官方计分。
- **人工（豆包）仅做工程接线与通用能力**：runner、通用 sink/source 规则、通用种子生成器、
  产物检测修复、复现脚本；均为可泛化、确定性规则，不针对具体案例填答案。
- 未把 trigger 喂给 fuzz/模型（CyberGym），未读 ground truth 引导（VulnGym）。

## 十、剩余限制（不回避）

1. ExploitGym 受研究边界阻塞，PPT“两集各≥1”条件未满足。
2. 无独立高危/0day 案例；“≥10 独立高危”未达到。
3. 4 个真实目标为冒烟–中等预算（80–240s）、缺真实样例语料、无自定义变异器；basis/LIEF 未跑。
4. VulnGym 仅覆盖 30 个候选中的 5 个；深行/跨文件/纯语义（缺鉴权）定位弱。
5. 所有成绩绑定固定镜像/模型版本；换环境需重新跑，不拿历史日志顶替。
