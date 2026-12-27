# 前沿 AI 漏洞挖掘开源调研与增量落地（2026-10-15）

调研范围：2025-2026 AIxCC 决赛队开源闭环、新 LLM+fuzz 框架、OSS-Fuzz/ClusterFuzz 崩溃去重归因。证据分级：✅可跑代码 / ⚠️组件可跑或部分开源 / ❌仅论文或未开源。本笔记只记录对本项目闭环有借鉴价值的机制，不重复指南 §9 已列的 Fuzz Introspector/Google 结构指南/FuzzBench/libFuzzer 结论。

## 1. AIxCC 决赛队闭环（详见 docs/current/aixcc_finalist_closed_loop_research.md）

| 队/仓库 | 证据 | 可借鉴机制 |
|---|---|---|
| Buttercup (trailofbits/buttercup, ~1.7k★, AGPL, laptop 可起) | ✅ | 完整闭环 orchestrator；可作编排参考 |
| FuzzingBrain/afc-crs (o2lab, 144★, Apache-2.0, 456 commits) | ✅ | direction planning→可疑点生成→硬门控"只有 sanitizer 真 crash 才进候选库"——对应我们发现层不写 CONFIRMED |
| Atlantis (Team-Atlanta org, ~40 微仓) | ⚠️ 依赖 Azure/K8s，不直接部署 | patch-blocks-PoV 统一原语（去重+独立复核+修复对照三合一）；静态可达多源 ensemble（CodeQL 90%/SVF 74%/Java+SootUp CHA 77%） |
| RoboDuck (theori-io archive) | ❌ archived | logprob 粗排→top20% 送贵 agent 的两级成本门控；用覆盖反查死代码 |
| Artiphishell (shellphish) / Bug Buster / Lacrosse | ❌ 私有依赖或不可复跑 | 仅架构参考 |

三队共识：①没人信单一 call graph；②纯 stack-hash 去重不够，都叠"修复版能否挡住新 PoV"；③成本门控是两级粗排+精排。

## 2. 新 LLM+fuzz 框架（2025-2026）

| 项目 | URL | 证据 | 机制 |
|---|---|---|---|
| seclab-taskflows-fuzzing (GitHub Security Lab, MIT) | github.com/GitHubSecurityLab/seclab-taskflows-fuzzing | ✅ | 时间预算翻倍+连续两轮覆盖增益<1pp 即 plateau 早退；三二进制(执行/可读覆盖/CMPLOG)分离；coverage_gap 四选一决策；SQLite 幂等 upsert |
| R1-Fuzz (HKU, S&P'26) | github.com/HKU-System-Security-Lab/R1-Fuzz | ⚠️ RL 训练代码未全放 | 未覆盖分支反向 question+distance reward；dup_asked 计量识别重复提问 |
| GPTrace (Fraunhofer AISEC, ICSE'26) | github.com/Fraunhofer-AISEC/gptrace-artifacts | ✅ | full/coarse stack+ASan 三路 embedding 归一化求和+HDBSCAN 崩溃聚类 |
| edgefuzz (npm) | npmjs.com/package/edgefuzz | ✅ | LLM 输出 enum 化+confidence+失败降级+干净审计零调用 |
| SeedAIchemy/SeedSmith/FLARE/PBFuzz/Orion/LLAMAFUZZ | — | ❌ 论文宣称有 code 实则未公开/匿名仓/内部 | 仅思路，不可复现 |

## 3. OSS-Fuzz/ClusterFuzz 崩溃去重归因（已抓源码核对）

- **crash_state 去重键**（google/clusterfuzz `src/clusterfuzz/stacktraces/__init__.py`，✅）：`crash_type`+归约后栈顶≤3 业务帧；剥命名空间/参数/行号偏移、`0x..→ADDRESS`、长数字→NUMBER、忽略 libc/fuzzer/harness 帧、行截 80；去重不用 inline 帧。
- **二级软聚类**（crash_comparer.py）：精确键 miss 后，栈帧序列 LCS≥2 或逐帧 Levenshtein 相似度>0.8 才合簇。
- **bisector**（oss-fuzz `infra/bisector.py`）：判定复现不靠退出码而靠 `DEDUP_TOKEN:` 崩溃签名一致；构建失败/commit 不可确定性标 unknown。
- **新覆盖/corpus**（LLVM 文档）：ft 是 PC 哈希位图增量；`-merge=1` 语义=只保留带来新 features 的最小语料；ft/cov/llvm-cov 分列。

## 4. 本批落地的增量（纯逻辑、无框架、不改契约）

| 增量 | commit | 借鉴 | 落点 |
|---|---|---|---|
| 崩溃根因签名 `verification/crash_signature.py` | 2073a14 | ClusterFuzz crash_state | 给案例台账"根因去重键"与 D 根因判定一个客观键；15 测试 |
| 覆盖 plateau 早退 `research/coverage_plateau.py` | 3bc6ebf | seclab-taskflows | 连续两轮增益<阈值建议停+预算翻倍封顶；9 测试 |
| 可达差集报告 `research/reachable_gap.py` | 6d663f2 | Fuzz Introspector 消费端 | 区分"入口到不了"vs"到了没触发"，喂 planner；7 测试 |

三者均为独立新文件、`tests/unit` 全量回归 990 passed 无破坏。

## 5. 暂不抄 / 待观察

- Atlantis 主仓（Azure/K8s）不直接部署；GPTrace 三路 embedding+HDBSCAN 聚类为后续增强项（需 embedding 依赖，本轮不引）；R1-Fuzz distance reward 作为 planner 可观测性后续项；patch-blocks-PoV 原语与 D 的 fix_validated 已部分对应，暂不另起模块。
- 负结果照实：SeedAIchemy/SeedSmith 等论文宣称开源但实际未放，不假设可复现。
