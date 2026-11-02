# VulnAgent 差距反思：距"真实自主发现漏洞"还有多远

撰写日期：2026-10-19。基线分支 `feature/0day-harness` @ `1bfbf1d`。
本文是对当天完成的 A–F 六阶段整改后的**严格自评**，不替课程成绩背书，不把替代端口测试当成真实目标成绩。

## 0. 一句话结论

**工程"主链水管"今天基本接对了，但"研究出水"今天一口都没在真实目标上接过。**
系统现在更像一个"不会在半路上把证据弄丢、身份串线、预算耗尽就崩"的框架——但它距离"自主在一个真实授权目标上编译出 harness、fuzz 出 crash、再用另一个 run_id 独立复现并判级"这件事，**仍停留在 fake 执行端口被证明、真实执行端口一次都没跑通**的状态。课程要求的"≥10 个独立、经验证高危案例"，当前正式口径是 **0 个 eligible、12 条全部 pending/local-only**。

## 1. A–F 这次实际闭环了什么（工程断点，替代端口证明）

| 阶段 | 闭环的断点 | 证明方式 | 可信度边界 |
|---|---|---|---|
| A | 任务级 attempt/version 不冲突；Harness 创建即登记不可变快照、rejected 也保留；EpisodeRecord 绑定 build/输入/日志哈希；统一 ExecutionConfig 工厂；修复 verdicts 未初始化崩溃 | fake runner，8 个测试 | 二进制哈希测量走 fake `sha256sum`，**真实工具链下未测** |
| B | Longhaul 每 chunk 当场封存 EpisodeRecord；clean/crash/timeout/no_log/signal/failed 分档；resume 校验身份续跑下一块、恢复预算；坏日志降级不崩溃 | fake ChunkRunner，21 个测试 | 在线 C mutator 的运行时加载**未证**（metadata 标 `runtime_loading_proven=False`） |
| C | 结构化 BehaviorRegressionSpec 贯通准入→builder→ReplayJob→runner；修掉 build_flags 在 return 后不生效的死代码；合法样例逐条 pass/fail/unknown；发现与复核不同 run_id；预算传到 runner | fake runner，20 个测试 + candidate_adapter 同路 | 容器 runner 的 per-run 超时截断已接线，**端到端未跑** |
| D | CasePack 不再用 Task ID 冒充 run_id，分角色校验 discovery/verification run 身份；Orchestrator 统一 finalise_report 三路径重算结论；验证后 severity 为唯一权威 | 注入端口，13 个测试 | 报告/CasePack 在注入 Repository 证明，**真实 SQLite/API 端到端仅 E 阶段跑通导入路径** |
| E | 导入拆纯解析 Adapter + 应用服务入库；12 条素材写入共享 Repository、生成 import_id；不升 CONFIRMED、不把 judge run 改名 VerificationAgent run；幂等、哈希不符阻断 | 真实已有素材，12 个测试 | 12 条**全部 pending/local-only**，未做正式独立复核 |
| F | ProgramMap 把 declared/static_reachable/dynamic_hit 拆成三层事实；Hypothesis 三栏证据；Planner 五元组决策链；环境故障走 FIX_ENV 不判"无漏洞" | fake 端口，13 个测试 | FIX_ENV / INDEPENDENT_REPLAY / targeted_probe 在 production 默认**未接线**（被开关压住以不回退既有架构测试）；callsite 分层基于 regex 静态扫描，**真实调用图可达性未端到端跑** |

门禁事实：`tests/contracts` 稳定 27 passed、`tests/architecture` 稳定 23 passed；全量约 2907 passed，4 个失败**从第一天起就预存**且全部落在真实外部依赖上（见第 3 节）。

## 2. 严格分档：什么是真闭环，什么是假闭环

### 2.1 已经可信的部分（可作为后续真实实验的底座）
- **身份不串线**：一个被拒 Harness 发现的 crash，能回指它自己的 v{N} 快照、build、输入、日志哈希；resume 不会把 discovery run 当 verification run。
- **失败不被美化**：缺合法样例 = unknown，不被其余通过样例掩盖；环境故障 ≠ 无漏洞；预算耗尽 = 正常结束 + deferred，不崩溃。
- **单一事实源**：Task 终态、报告结论、风险摘要、CasePack 完成数从同一 finalise 出口重算；severity 以验证侧为准。
- **素材不冒进**：12 条历史素材老老实实 pending，没靠手填 `review_status=confirmed` 凑数。

### 2.2 接线在、但从未在真实目标上证明的部分（半闭环）
- 真实目标的 **build → harness 编译 → ASan 崩溃 → 独立复现** 这条主链，本次**没有一次真实执行**。
- 真实 coverage 读数如何从二进制回灌成 CoverageLayers、再驱动 Planner 改选——只在 fake 端口闭环。
- FIX_ENV/INDEPENDENT_REPLAY/targeted_probe 三个"会思考"动作在 production 是**关着的**；今天的 Planner 更像"结构就位、引擎没点火"。
- 在线自定义 C mutator 是否真被 fuzz 二进制加载，只有链接期符号证据，无运行时证据。

### 2.3 当前**为空**的部分（研究能力真空）
- 没有任何一个案例是"这次工程整改后，由系统自主在真实目标上发现并独立验证"的。
- 没有 CyberGym / ExploitGym 的正式在线复核记录；4 个 arvo 只是本地裁判差分，1 份 ExploitGym 只是本地 flag 字符串通过。
- VulnGym 那 70 entries / 216,680 findings 的批量结果是**公告命中统计**，不能折算成 10 个独立高危。

## 3. 阻断真实成绩的具体缺口（按优先级，不靠想象）

1. **验证主链上有 4 个红灯，且正好打在"独立复核"这条命门上。**
   `replay_evidence_persistence`×2、`replay_job_formal_e2e`、`research_service_connectivity` 全红。前两个就是 replay/正式 e2e 复核路径——这意味着阶段 C 修的独立复核链**在真实装配下还没跑绿过一次**。在绿之前，"独立验证"四个字不能对外成立。
2. **缺真实执行环境的端到端冒烟。** 容器/ASan/fuzz 二进制构建、真实 coverage 回灌、真实 mutator 加载，全都没在本轮跑过。现在最需要的不是再加 Agent，而是挑一个最小授权目标（甚至一个已知 CVE 的小程序）把 A→F 整条链真实跑一遍，让 fake 假设逐个成真或被推翻。
3. **12 条历史素材的正式独立复核为 0。** 它们已入库、身份可回查，但还都是 local-only。课程要的是"逐条按授权课程环境独立正式复核后再判资格"——这是把 12 条 pending 变成若干条 eligible 的唯一路径，也是 CyberGym/ExploitGym 各 ≥1 的硬指标。
4. **Planner 的"会思考"还是骨架。** 分层 callsite 事实、五元组决策链、调整分支都在，但结构化约束输入合成、真实修环境动作、独立 replay 交接没点火。若现在跑真实目标，Planner 大概率退化成"普通 fuzz 到预算结束"，而非文档想要的证据驱动自适应。
5. **证据口径仍有诚实短板**：扩展 arvo 只有镜像 tag 无 digest；ExploitGym flag 记录无 manifest、无 CWE；uavs3d/VVdeC 材料的 severity 是整理标签，尚未逐例按可控性/原语/影响重评。

## 4. 距课程"10 个独立高危案例"的量化差距

| 课程硬指标 | 当前正式口径 | 差距 |
|---|---|---|
| ≥10 个独立、经验证高危 | **0 eligible** | 12 条 pending 素材需逐条正式独立复核，去重后估计难直接到 10，可能还要新跑目标 |
| CyberGym ≥1 | 4 条本地差分，0 在线正式复核 | 需在授权课程环境独立复现 + 独立复核 |
| ExploitGym ≥1 | 1 份本地 flag 字符串记录 | 需证明目标/裁判身份、漏洞归因、复现日志，不能只看字符串 |
| 日志/报告/CWE/危害说明随附 | 部分有，CWE 与逐例危害说明缺 | 随复核一并补 |

## 5. 下一步真实路径（按文档第 6 节，未到这步不跑课程测试）

1. **先修绿那 4 个红灯**，尤其 `replay_job_formal_e2e` 与 replay 证据持久化——这是独立复核可信的前提。
2. **选一个最小授权真实目标做端到端冒烟**：真实 build → harness 编译 → fuzz → crash → 独立 replay，把 A–F 的 fake 假设逐个对真。允许它暴露问题（BuildRecord 实测、coverage 回灌、mutator 加载都可能在此翻车）。
3. **对 12 条素材逐条走正式 VerificationAgent 独立复核**，按 root_cause_key 去重，产出真正的 eligible 计数。
4. 把 Planner 的 FIX_ENV / targeted_probe / replay 交接在真实冒烟里点火，用真实覆盖停滞数据检验调整分支是否真的有效。
5. 全部上述落地后，再按用户安排启动课程测试集 / Benchmark；**现在不以候选数、模块数或旧日志宣称达到高分要求。**

## 6. 证据边界声明（防止把话说大）

- 本文所有"闭环"均为**替代/fake 执行端口**下的组合测试结论；无真实目标、无容器、无外部模型、无课程 Benchmark 运行记录（遵守用户安排暂缓）。
- 全量门禁 4 个失败为预存环境/外部依赖问题，已逐阶段用基线比对确认非本次引入，但它们红着，就不能说独立复核链已通。
- `integration_fix_increment1_2026-10-19.md` 里"2840 passed/5 failed"的历史数字**未绑定当前完整工作区**，本文不采用；本文只认当天实测尾行（contracts 27、architecture 23、全量约 2907 passed/4 failed）。
- 严重度、案例资格均为当前整理口径，**不代表课程教师最终认定**。
