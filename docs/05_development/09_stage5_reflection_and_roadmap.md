# 阶段5 · 反思：为什么本轮挖不出真实 0day，以及分优先级的改进方案

日期：2026-10-13（UTC-7）
分支：`feature/0day-harness`（本轮提交见文末）
定位：本文是"未挖到 0day（大概率事件）"的诚实复盘，不粉饰、不拿能力文档凑数。所有结论均可回溯到 `05_round2_capability_audit.md`、`06_round2_frontier_methods.md`、`07_longhaul_round2_results.md`、`08_course_three_tasks_results.md` 与真实 run 工件。

---

## 1. 一句话结论

**当前系统是一个"端到端打通、诚信可审计"的 L0/L1 漏洞研究流水线：在已知靶场与开源小目标上能稳定复现、证据化、分级已知/已知级缺陷；但尚不具备"从真实软件中自主发现维护者未知新漏洞（L2）"的发现力。** 5 个授权开源目标、每目标约 25 分钟、共 ~30 分钟×5 的真实 longhaul 中，唯一崩溃是 yajl 已知 CWE-404 资源泄漏（封存 GT 判定 `known`、非内存破坏），**0 个 novel 候选**。

L0–L4 口径（复现已知 ≠ 0day；harness 自崩 = 误报；novelty 未核验/上游未确认前禁写 0day）：

| 级别 | 定义 | 现状 |
|---|---|---|
| L0 | 课程靶场已知案例闭环 | **达成**（16/16 自研案例容器双构建验证，VulnGym 自主判定通过） |
| L1 | 开源小目标自动实验复现真实可复现 sanitizer 缺陷 | **达成**（yajl 泄漏 vuln rc=77/fix rc=0 重放 PASS、known 分级；端到端 5 目标跑通） |
| L2 | 经人工核对为维护者未知、可负责任披露 | **未达成**（0 novel，且 4/5 目标无 fixed 树与封存 GT，novel 判定能力本身缺位） |
| L3 | 取得 CVE | 未达成 |
| L4 | 规模化、可复制的自主挖洞 | 不承诺 |

---

## 2. 项目的真实缺点（按对发现力的影响排序，均有代码/运行证据）

### D1. 发现回路的"智能"一度是断的（高，本轮已修复并端到端验证）
- round-2 中 cjson/yajl 的**每一集** LLM 都报 `deepseek returned empty content`，整轮退回确定性假设库——LLM 在这两个目标的发现主回路里实际缺席。
- 实查是三个串联缺陷：①适配器只读 `message.content`（reasoner 输出在 `reasoning_content`）；②T1/T2 共用同一 adapter，T1 的 reasoner 模型覆盖把 T2 也改写成 reasoner；③T2 标准模型 `deepseek-v4-flash` 是推理模型，结构化 JSON 时推理耗尽预算（探针 16000 reasoning tokens、finish_reason=length、content 空）。
- 已修：`74852ae`（content 空回退 reasoning_content）+ `b51d2f7`（T1/T2 独立实例、T2 关推理）。
- 端到端验证（`12_stage6_llm_loop_verified.md`）：cjson 单 episode 由 `h-fallback` 变为真实接地的 `h-lead-1` CWE-125（run_id `run-a05f3c2f4c5b`、`llm_error=''`），0 崩溃/0 自崩。
- 仍待 M1：多目标 n≥10 长程复测，验证"假设是否引导到新覆盖/新崩溃"。

### D2. 结构化输入被"盲变异"打废，覆盖率撞顶（高，本轮已实测）
- libFuzzer 边覆盖真实但早早撞顶：cjson 卡在 ~5900–6100 ft（6097→5967 无增长），miniz 饱和 ~2600，pugixml ~6400–6690。
- 按 CWE 模板生成的定向种子**大多不是合法输入**（JSON 解析器在入口词法层就拒绝），未抬高覆盖；libyaml 后期注入 JSON 形态种子，ft 从 40879 掉到 ~29000（**配置还把 YAML 目标的种子目录映射成了 JSON**：`holdout_targets.yaml:125`，且 `seeds/yaml/` 目录根本不存在）。
- 现状种子极小且不全：`seeds/json` 6 条、`seeds/xml` 4 条、`seeds/zip` 3 条（且无真实 `.zip`，只走 raw deflate）、**`seeds/yaml` 0 条**。
- 前沿对照（见 06）：OSS-Fuzz/Fuzz4All 证明合法 grammar 种子能带来 +36.8% 覆盖、64 个新 bug；grammaringator + 成熟 corpus 是破撞顶的第一手段，且成本最低。

### D3. "发现→验证"闭环零件造好了、没全装进主回路（中，阶段2 已接线一部分）
- 阶段2 已把 ProgramModel 接地门、Critic 提示、覆盖率停滞检测、episode 证据门、crash origin/dict/CWE 种子、holdout 分级接进回路（559fe90/a4e777c/0761fb4），round-2 证明这些**真实执行**：miniz ep3 接地门真拦了一次编造符号；yajl 崩溃证据门 ok=True。
- 但仍有未闭环项：fixed-build 自动 patch 对比仍需人工跑（且出于防泄题，不能在 holdout 发现前自动接）；崩溃 root-cause 归因是 stub；LSan 泄漏被标 `class:unknown` 之外的可利用性写死 unknown。

### D4. 静态分析"只有地图没有瞄准镜"（中）
- 自研 `ProgramMap` 是 tree-sitter 符号表 + 调用图边 + 单函数生命周期，**无跨过程污点、无别名分析、无路径敏感**（`program_model.py`）。CodeQL 适配器真实存在但只在 tinyxml2 实践轨道跑过，longhaul 主回路不调用它。
- 后果：无法在 fuzz 前把"用户输入 → 危险 sink"的可达路径定位出来，harness 只能覆盖到入口层，深路径函数（Fuzz Introspector 术语的 reachable-uncalled）打不到。

### D5. 二进制侧只有地图，没有二进制发现路径（中，本轮未展开）
- Ghidra/angr/frida 适配器是"能跑命令"的壳，只被测试调用；5 个目标全是源码类，没有二进制 longhaul。
- 已按用户决策不接入 IDA。

### D6. 预算与实验严谨度不足（中）
- 每目标仅 ~25 分钟（5×300s），真实挖洞是数小时到数天量级；且没有 FuzzBench 口径的多次独立重复 + 显著性检验（Â₁₂/Mann–Whitney U），单次覆盖率涨跌无法区分"改进"与"随机波动"。
- 没有长程 checkpoint/恢复的成熟实战（虽有 `--resume` 骨架）。

### D7. novelty 判定基础设施缺位（中，机制在但数据不全）
- 封存 GT（`seal_gt.py`）与 `verify_holdout.py` 机制真实可靠（yajl 已正确判 known），但 4/5 目标**没有封存 GT、也没有 fixed 源码树**，所以即便出现崩溃也只能判 unknown，无法判 novel。
- 这不是代码缺陷而是"数据与流程"缺口，但它决定了 L2 不可证。

### D8. 动态/利用能力被有意裁剪（边界，非缺陷）
- 动态验证只做 loopback API 边界探测；PoC 只做证据回放、明确不产 exploit；ExploitGym 武器化按 V0.2 安全边界不做。这是**课程安全约束下的正确选择**，但也意味着"从崩溃到利用"不在能力范围内，03 测试集天然只能做环境验证。

---

## 3. 为什么挖不出真实 0day（机理层，避免"再跑久点就行"的幻觉）

1. **覆盖深度不到**：解析器入口周边的浅路径占满 ft，真正复杂的深状态机（流式解析、增量喂入、状态机迁移、巨型对象/深嵌套的边界）未被命中；cjson 14% 函数边覆盖意味着大量代码根本没执行到，bug 无从触发。
2. **输入合法性是门槛**：结构化解析器先验证语法再进入语义，bit-flip 与 CWE 模板种子 99% 死在语法层；没有 grammar 保持变异（grammaringator custom mutator / libprotobuf-mutator post_process），变异效率低一个量级。
3. **"找洞"不是"猜洞"**：LLM 单轮给一个 CWE 标签不会产生触发输入；前沿系统（VulnHuntr/Jedi 式按需取码、OSS-Fuzz-Gen 闭环 harness 生成、Fuzz4All 语法输入、Big Sleep variant analysis）都是"静态可达性 → 合法/可达 seed → 覆盖反馈 → 假设证伪"的紧耦合闭环，我们目前这些环节是松的。
4. **预算与算力差**：OSS-Fuzz 级目标常驻多 CPU 跑数天，DARPA AIxCC 决赛 143 小时、每队 $85K Azure + $50K LLM 额度；我们每目标 25 分钟单机，数量级差距决定撞顶前无法做穷举。
5. **稳定性是胜负手**：AIxCC 的 SoK 复盘指出多数强队在赛程后段崩溃；我们本轮就实修了两个真实工程缺陷（loop 收尾非法转移、harness 与库版本 API 不匹配），说明"能稳定跑完"本身已耗掉可观精力，L2 所需的稳定长程仍不足。
6. **novel 极稀有**：这 5 个库（cjson/yajl/pugixml/libyaml/miniz）是 OSS-Fuzz 长期高强度 fuzz 过的成熟项目，浅层 bug 早已被捞走；在它们身上"25 分钟出 0day"的先验概率极低，这是**预期结果**而非失败。真正的 L2 更可能来自：覆盖此前未测的 harness 面（新 API 组合、流式/增量路径）、较新/较少被 fuzz 的库、或 variant analysis 推广已确认根因。

---

## 4. 与前沿的差距（基于 06 调研，只比可核验的）

| 能力 | 前沿标杆 | VulnAgent 现状 | 差距 |
|---|---|---|---|
| 合法 grammar 种子/结构保持变异 | Fuzz4All（+36.8% 覆盖、64 新 bug）、grammaringator、OSS-Fuzz-Gen | 手写少量合法种子 + 盲 CWE 模板 + bit-flip | 大（本轮撞顶主因） |
| harness 自动生成 | OSS-Fuzz-Gen（14/31 项目成功，触发 CVE-2022-3602） | harness 全手写，`HarnessSynthesizer` 未接回路 | 大 |
| 按需取码的静态推理 | VulnHuntr（Jedi 两阶段，跨文件取码直到调用链闭合） | 单文件符号表，无跨过程/按需取码 | 大 |
| 独立验证层 | XBOW validator（headless 实测）、AIxCC bundle 互验 | 有证据门 + vuln/fixed 重放（机制对、覆盖窄） | 中 |
| 静态可达性驱动 seed | Fuzz Introspector reachable-uncalled、RandLuzz/HGFuzzer | CodeQL 未接主回路，无可达 seed | 中–大 |
| 崩溃归因/变体推广 | LLM 增强 root-cause、Big Sleep variant analysis | root-cause 是 stub，无变体推广 | 中 |
| 长程稳定与统计 | AIxCC 143h 稳定、FuzzBench 多次重复显著性 | 25min/目标、单次结果、无显著性 | 中 |
| 真实战绩 | Big Sleep SQLite/WebKit/Chromium、XBOW 3 个微软 CVE、OSS-Fuzz 海量 | 0 CVE/0 novel，1 个已知泄漏复现 | 数量级 |

---

## 5. 分优先级改进方案（含里程碑、验收标准、回退条件）

> 原则：每一项都必须是"可验证、可回退、不破坏冻结契约（Task/AgentMessage/VulnerabilityCandidate/Evidence）"的增量；无法证明带来真实覆盖/崩溃/稳定性提升的不合并。

### P0 — 立刻做（本轮阶段6 已落地/将落地）

- **P0-1 修复 reasoner 空 content（已完成，commit `74852ae`）**
  - 验收：真实 API 冒烟返回非空 notes（已达成：229 字/249 tokens）；新增 3 项单测在该提交点通过（历史记录，未记录 2026-11-03 复跑结果）。
  - 回退：回退该 commit；行为退回确定性 fallback，不影响任何契约。
- **P0-2 修正 YAML 种子目录 + 建合法种子库（已完成，commit `8e4a3cd`）**
  - 动作：新建 `seeds/yaml/`（映射/序列/锚点别名/标签/块式流式/多文档/标量边界，16 条，PyYAML FullLoader 全过）；`holdout_targets.yaml` libyaml `seed_dir` 改指 yaml；扩充 `seeds/json` 6→14、`seeds/xml` 4→10（DOCTYPE/实体/命名空间），`seeds/zip` 3→7（4 个真实 PK 头 `.zip`）。
  - 验收（已达成）：容器 5×60s 配对重复，libyaml ft 中位数 30002→37270（+24.2%）、吞吐 +61.3%、Â₁₂=1.0、p=0.0061、0 崩溃/0 自崩；leak_audit 结果 `{"leaks":[]}`。证据见 `_research/10_stage6_seed_statistics.md`。
  - 回退：种子是只读数据，删除新目录/还原 yaml 一行配置即可；任何种子导致 harness 自崩（origin=harness）即剔除该种子（本轮无自崩）。
- **P0-3 显著性检验工具（已完成，commit `21c9610`）**
  - 动作：新增 `experiments/research/fuzz_stats.py`，对多次覆盖序列计算 Vargha–Delaney Â₁₂ 与 Mann–Whitney U 单侧 p（FuzzBench 口径，含 tie/连续性修正），给"种子/字典是否真提升"的可复现判定。
  - 验收（已达成）：`tests/experiments/test_fuzz_stats.py` 7 单测覆盖严格占优 Â₁₂=1、相同分布 Â₁₂=0.5、分离组 p<0.01、同组不显著、manifest/目录提取；CLI 已对真实 5×2 数据输出结论。
  - 回退：纯新增脚本，不接回路，删除即回退。

### P1 — 下一里程碑 M1（目标：让 LLM 假设真正驱动覆盖，~1–2 周）

- **P1-1 端到端重跑验证 LLM 回主回路（阶段6 已达成单目标进板，commit `b51d2f7`，证据 `_research/12_stage6_llm_loop_verified.md`）**：除 P0-1 空 content 外，还定位并修复两个串联缺陷——T1/T2 共用同一 adapter 导致 T2 被改写成 reasoner；T2 标准模型 `deepseek-v4-flash` 是推理模型，结构化 JSON 时推理耗尽预算（探针 16000 reasoning tokens、finish_reason=length、content 空），改为 T2 关推理（`thinking=disabled`）。验收：cjson 单 episode 由 `h-fallback`（empty content）变为**真实接地的 `h-lead-1` CWE-125**（run_id `run-a05f3c2f4c5b`、`llm_error=''`、0 崩溃/0 自崩）。**未完成的部分**：多目标 n≥10 长程、"假设是否引导到新覆盖/新崩溃"仍属 M1 后续。
- **P1-2 合法 grammar 种子生产**：接入 grammarinator（JSON/XML/YAML ANTLR grammar）批量生成合法 seed 入库；miniz 走 post_process deflate（先变异未压缩层再压缩）。验收：cjson/pugixml 边覆盖在同预算下较 P0 显著提升（p<0.05）。
- **P1-3 字典与成熟 corpus 合并**：并入 JSONTestSuite、W3C XML conformance、yaml-test-suite、各库 test/ 语料（仅输入语料，不碰答案）。
- **P1-4 补齐 holdout 判定数据**：为 4 目标准备独立 fixed 树（或官方修复 commit 检出）并封存 GT，使 novel 可机器判定。验收：任一真实内存破坏崩溃能被 verify_holdout 判 known/unknown/novel 三态。

### P2 — 里程碑 M2（目标：静态可达性与 harness 自动化，~2–4 周）

- **P2-1 Fuzz Introspector 式覆盖画像**：输出 reachable-uncalled 高复杂函数清单 + 自动字典 + focus_function，喂给 Lead 假设 prompt（Ada Logics 6 字段）。
- **P2-2 CodeQL SARIF 回灌**：把 CodeQL 跨过程数据流结果作为"候选源-sink"证据注入 Lead（不直接当结论）；与自研 ProgramMap 互补。
- **P2-3 harness 生成闭环**：OSS-Fuzz-Gen 模式（LLM 生成 → 容器编译/冒烟 → 崩在 harness 自身即判误报并自动修复，Reflexion 循环）。验收：≥1 个新目标可在无手写 harness 下自动产出可编译、覆盖 >0 的 harness。
- **P1/2-5 结构保持 custom mutator**：grammaringator C++ libFuzzer mutator（json/xml/yaml）、miniz post_process。验收：吞吐/覆盖较 bit-flip 数量级提升。

### P3 — 里程碑 M3（目标：归因、变体与长程，研究性，~1 月+）

- **P3-1 LLM root-cause 归因 + LCS 栈归一化聚类**：同一崩溃不当 N 个；给候选 patch 位置（可解释性）。
- **P3-2 variant analysis**：确认根因后自动生成同类 Semgrep/ripgrep 查询，一洞变多洞（Big Sleep 路径）。
- **P3-3 长程 checkpoint/预算/恢复 + OpenTelemetry 追踪**：支持过夜级长跑与断点续跑。
- **P3-4 可选**：LLM 沿调用链生成可达 seed（RandLuzz 式）、AFLGo/BEACON 定向、SymCC concolic（仅在静态可达性充分后，作为综述/对比实现）。

### 明确不做（边界/低性价比）
- 不做自动利用/武器化/公网攻击/横向/持久化（V0.2 安全红线，03 不做）。
- 不接 IDA（用户决策）。
- 不在 holdout 发现前自动接 fixed-build patch 对比（防泄题）。
- 不为追求 UI 美观投入；正确性 > 安全性 > 可维护性 > 可解释性 > 可扩展性 > 性能 > UI（AGENTS.md §20）。

---

## 6. 本轮阶段6 已落地清单（截至本文）

| 项 | commit | 验证 |
|---|---|---|
| P0-1 reasoner reasoning_content 回退 | `74852ae` | 3 单测 + 真实 API 冒烟 229 字 notes |
| P0-2 YAML 种子库 + 配置修正 + 语料扩充 | `8e4a3cd` | 5×60s 配对重复：libyaml ft 中位数 30002→37270（+24.2%）、吞吐 36103→58235（+61.3%）、Â₁₂=1.0、单侧 p=0.0061、0 崩溃/0 自崩；详见 `_research/10_stage6_seed_statistics.md` |
| P0-3 fuzz_stats 显著性工具 | `21c9610` | `tests/experiments/test_fuzz_stats.py` 7 单测在该提交点通过（Â₁₂ 严格占优/同分布、MWU 分离组/同组、manifest 提取） |
| P1-1 LLM 回主回路（T1/T2 分层 + T2 关推理） | `b51d2f7` | cjson 单 episode 由 `h-fallback`→真实接地 `h-lead-1` CWE-125（run_id `run-a05f3c2f4c5b`、llm_error 空、0 崩溃）；详见 `_research/12_stage6_llm_loop_verified.md` |

P0-2 验收口径补充：改进臂与基线臂 ft 分布**完全不重叠**（基线最大 30514 < 改进最小 37033）；n=5 < FuzzBench 推荐的 10，工具已如实标 `low_power_warning`，M1 补 n≥10。该实验仅证明"合法种子显著抬升边覆盖/吞吐"，**0 崩溃，不等于发现漏洞**。

工程纪律：所有改动增量、不碰冻结契约；相关测试通过；阶段末全量 `pytest`（mock 环境）；leak_audit 保持 `{"leaks":[]}`；真实重跑容器 `--network none`；任何"0day"声明必须有上游确认与 novel 分级，否则保持未达标。
