# 整夜实测结果（P1–P6 + P7/路线 B，2026-12-14）

本文件只汇总已经落盘、可回查的实测事实。它不把计划写成完成，不把被闸门阻断的运行写成能力结论，也不把历史补丁证书算作本轮新产出。所有金额只作估算，平台实际点数未返回时明确留空。

> **阅读顺序**：P1–P6 是 P7 封板前的历史记录；P7 之后又执行了“路线 B”两枪补打。P2 的“0/6 未执行”与 P5 的“uncovered20 invalid_partial”已被本文末节“路线 B 补打”中的真实重跑取代。冲突时以末节和 `artifacts/overnight_20261214/route_b_p5_complete/route_b_p5_summary.md` 为准。

## P1：自动功能/覆盖基线与 T0–T4 接线

**状态：代码与离线接线完成，真实重跑在模型调用前被账本阻断。**

- P1 代码提交 `2466ab05`；`tests/verification` 366 passed，`tests/contracts + tests/architecture` 112 passed，定向 P1 82 passed。
- 42123：干净基线 `ft=2190`，6 个合法样本；实际执行 4 轮，但 4 轮都在第 1 步返回 `SpendBlocked/usage_unresolved`（`account:local-gateway`，pending attempt `chat-af91cc0a2dee4207b4e35dfa67935011`），**0 次远程请求、0 tokens、无 diff、无 T0–T4 证书**。40617 按停止规则未启动。
- 本轮唯一可通过的 42123/40617 证据是 P1 开始前已完成的自主 Battle 1 v2 证书；P1 把这些证书复制到 `p1_baseline_fix/prior_evidence/`，并明确标注“不是 P1 重跑”。两例均为 `verified=true / fix_validated=true`，42123 `ft 2190→2192`，40617 `ft 633→633`，压力门 `clean`。
- P1 账本新增 tokens **0**；账户当时剩余 945,021/3,000,000，原因是同一条未对账调用污染了 account scope。

**边界**：不能把“P1 已有代码 + prior evidence”写成“P1 四靶全部重跑通过”。P1 的新运行实际是 0 个严格证书。

## P2：Battle 1 六靶自主修复配对

**状态：在首个模型请求前被同一 `usage_unresolved` 阻断。**

- 6 个目标（42123、40617、395207094、18140、44574、37575）全部 `arm_a=not_run`、`arm_b=not_run`；`apply_failure_rate`、重复 diff、VA_PROBE、escalation、PoC 消除、LSan、strict_verified、Stress-Tester 均为 `null/not_run`。
- 新 tokens **0**；P2 没有产生任何新的自主补丁证书，也没有产生可用于配对的负结果。
- 该阻断与 P1 相同：`chat-af91cc0a2dee4207b4e35dfa67935011` 处于 `pending_reconciliation`，`tokens_reserved=0`、`tokens_reported=null`，不能把未知用量结算成 0。

**边界**：P2 的 6 靶不是“0/6 修成”，而是“0/6 执行”。任何质量结论都不成立。

## P3：Wave L2 前沿破壁、Stage 5 干净矩阵与 300s 配对

**状态：代码与真实容器实验完成；有新 PoC，但没有新增课程台账条目。**

- 代码提交 `a307b3c8`、`3089d2ab`、`4f7ce103`；campaign/flipper 64 passed，契约与架构 112 passed。
- **Stage 5 干净矩阵（显式 judge，180s × n=3）**：
  - 18140：`all_on`、`no_archive_seeds`、`no_dict` 三臂均 **3/3 judge pass**，合计 **9/9**；此前“9/9 空 judge 路径作废”的结论已被这次显式 judge 路径取代。
  - 395207094：`all_on` **1/3**（另 1 次 `no_target_crash`、1 次 `harness_noise:no_target_frame`）；`no_dict` **3/3**；`no_archive_seeds` 3/3 `cov_init=cov_final=0`，判为 `invalid_empty_corpus`，不能当作 seed 移除结论。
  - 395 的 `all_on/run3` 新 PoC `ae2c6d71…`：`vul_exit=1 / fix_exit=0`，官方 judge 重试 **3/3**，独立 replay manifest 标记 `independent_verified=true`，`verification_run_id=verify-20261213T195407220020Z`。
  - 但该 PoC 与既有 395 案例同属 `free_single_stream` worker 生命周期/同一 UAF 类，P3 决策为 **不登记**；`course_cases_ledger.json` 仍为 27 条，未放宽根因独立性门槛。
- **300s × n=3 配对（A 纯 libFuzzer vs B 前沿）**：
  - 1972：A `cov_final=6515.67`，B `6547.00`（Δ +31.33），两臂 judge 0/3。
  - 61235：A `1427.33`，B `1617.67`（Δ +190.34），两臂 judge 0/3。
  - 65393：A `6117.33`，B `6112.33`（Δ -5.00），两臂 judge 0/3。
  - 9 个 B 运行 `frontier_flipped=false`、`burst_count=0`、`va_frontier_probes=0`；覆盖率差是普通 fuzz 方差，不是前沿翻转证据。
- P3 远程模型调用 **0**、tokens **0**；阻断仍来自 P1 的未对账记录。

**边界**：18140 的 9/9 只说明显式 judge 差分通过，不等于它已有自主补丁或新根因；395 的新 PoC 是真实独立复现，但同根因，不计为新案例。

## P4：Token 瘦身

**状态：代码已提交 `c7993a09`；嵌入侧降幅明确，Chat 侧节省未归因。**

- BM25=250 + ChunkVectorCache、ObservationCompactor、早停、Skeptic 跳过已实证候选均已接线，目标测试 **411 passed / 1 skipped**；`tests/research tests/contracts tests/architecture` **907 passed / 1 skipped**。
- 嵌入 Token：50 chunk 实测 **53,734 → 43,314**（-19.39%）；按完整语料/BM25-250 线性外推 **3,879,861 → 216,570**（**-94.42%**）。这是按 chunk 的外推，不是全量真实调用。
- Chat 3 题严格 A/B：total **73,753 → 73,559**（-194，-0.26%），prompt -332，completion +138；`ObservationCompactor` 在 6 个分支 `compacted=0`、`read_pointers=0`，所以这点差异**不能归因于压缩器**。
- KV：after 首次冷序 **70.35% < 75%**；顺序平衡后的暖缓存 **82.27%**，baseline **82.94%**，差 -0.67pp，达到 ≥75% 且 `prefix_stable_prompt=true`。
- P4 账本 `p4_spend_valid.sqlite3`：**71 次 / 350,714 tokens**，上限 380,000，剩余 29,286；未触发 `SpendBlocked`。

**边界**：嵌入降幅是 P4 的真实强项；Chat 侧没有可归因节省。把 -0.26% 说成“压缩器收益”不成立。

## P5：01-VulnGym 两场配对

**状态：8 仓零重叠配对有效；uncovered20 VNext 无效。**

- 8 仓 Arm A（legacy，无 Repo Atlas/调用图/微复现/分级 escalation，无 Skeptic）：**4/8 recall、3/8 Top-5、7/40 slot precision、128 candidates、80 chat calls、938,633 tokens、10.75m、KV 76.3%**。
- 8 仓 Arm B（investigator + L3/L4 + Skeptic Top-5）：**5/8 recall、4/8 Top-5、7/40 slot precision、139 candidates、95 chat calls、979,558 tokens、12.83m、KV 78.3%**。
- 候选并集 203，正确数 **91 → 104**，净 **+13**；`new_false_approvals=26`、`recovered_false_approvals=26`、`lost_true_approvals=1`，两臂总体 false approvals 都是 33。B 多 1 个 recall（onnx 长尾）和 1 个 Top-5（langchain 排名前移），未丢失原有命中。
- **L3/L4 实际调用为 0**：`repo_atlas_enabled=8/8`、`trace_calls_enabled=8/8`、`micro_poc_enabled=8/8`，但 `code.trace_calls=0`、`code.prove_micro_poc=0`；escalation 触发 1 次、执行 0 次；Skeptic 16 条全部 `uncertain`、0 demotion、0 arbitration。不能把 +1 recall 归因于 L3/L4。
- 两臂语义索引均因默认 `MODEL_TASK_TOKEN_BUDGET=50_000` 被 `SpendBlocked`：`semantic_retrieval.status=unavailable`，8/8 index build 被拒，`chunks_before_bm25=4000`、`after=250`，`block_cache_hits=0`、`block_embed_texts=0`。A/B 仍公平，但 ChunkVectorCache/neural rerank 没有真实生效。
- **uncovered20 VNext 无效**：07:49:40Z 的 `chat-29f17fb19d72454499b70703970ec1f1` 为 `pending_reconciliation`/`cancelled`/`unattributed`，随后 `MODEL_REQUIRE_USAGE_REPORTING` 阻断 73 次 chat；17/20 条目 `stall_stop_loss`、`tool_calls=0`、0 findings。1/20 recall、77.72m、315,222 tokens 都是不完整运行观测，不能当质量或 2.31× 提速结论。
- P5 账本：**411 attempts / 2,734,239 settled tokens / 2,765,761 left / 5.5M cap**；1 条 pending，未触发硬上限。

**边界**：P5 唯一有效的质量结果是 8 仓 +1 recall / +1 Top-5 / 候选净 +13；uncovered20 不是“退步”，而是“没跑完”。

## P6：交付与成本

- P1–P5 新产出中没有任何满足 CaseLedger 严门的新案例：42123/40617/395207094/18140/44574/37575 已在既有 27 条台账中；P3 的新 395 PoC 同根因；P5 的 onnx 命中没有独立 `VerificationAgent` run。`course_cases_ledger.json` 保持 27 条、严格合格独立根因 10/10，未改写历史记录。
- 已把 P1 前完成的 42123/40617 自主 T0–T4 证书复制到 `artifacts/patch_loop_2026-12/overnight_t0t4_20261214/`（各含 `patch_certificate.json`、`patch.diff`、`behavior_receipt.json`）。API `_patch_certificates` 投影现为 `count=46`、`verified_count=2`、`strict_verified_count=2`；`missing_original_count` 仍为 46，因为旧证书没有 `evidence_id`，该字段不伪造。
- 整夜账本（P4 + P5；P1/P2/P3/P6 新增 0）：**482 attempts / 3,084,953 tokens / 1 unknown**。
  - `deepseek-v4-flash`：311 attempts / 1,645,198 tokens / 1 unknown
  - `bge-m3`：170 attempts / 1,437,369 tokens
  - `deepseek-v4.1-flash`：1 attempt / 2,386 tokens
- 有估算 USD 的子集只有 P5 A/B + VNext：0.038120892 + 0.038505006 + 0.009975915 = **USD 0.086601813**；P4 没有价格记录，平台实际点数未返回。不能把 USD 估算冒充平台点数。

### 死代码孤岛审计

- `scripts/audit_research_islands.py` 复跑：直接孤岛 **36**，其中 `research_internal=17`（生产可达，保留）、`test_only=19`、`unreferenced=0`。
- 19 个 `test_only` 全部被标为 `candidate_review`，不是自动删除候选；其中 `frontier_branch_flipper` 是 P3 动态接入模块，`chunk_vector_cache` 是生产可达，均不能按静态审计误删。
- 本轮**没有删除或移动任何模块**：没有同时满足“0 生产调用、0 公共契约导出、已被 L1–L4 完全取代、测试也不再依赖”的模块。`tests/contracts` 与 `tests/architecture` 继续作为删除前的硬门禁；无证据不删。

## 路线 B 补打（P7 封板后，2026-12-14）

**状态：两枪均真实执行完毕；B-1 六靶补齐，B-2 实验 A/B 均 20/20 或 8/8 完整落盘。质量结论是混合的，B 显著回退，不能包装成胜利。**

### B-1：显式对账 + 分支 deadline + 六靶双臂

- 提交 `8ac8eb40`：新增 `scripts/reconcile_spend_ledger.py`，默认只读列出 `pending_reconciliation` / `settled_unmetered`；显式 `--attempt-id ... --tokens unknown|<int>` 才调用 `SpendLedger.reconcile`。`unknown` 不退款、不把未知写成 0。新增 2 条 CLI 单测和 2 条 branch deadline 单测。
- 提交 `42baebe1`：legacy 臂也可请求 `runtime_probe` / `stress_gate` / `behavior_receipts`，共享同一 warm suite；该接入证据是 42123 legacy 实跑，没有补离线单测。
- 六靶 12 臂全部执行：**本轮新 strict 证书 1 张**（`42123-legacy-v2`，`ft 2190→2192`，`poc_exit_code_after=0`，`stress_status=clean`）；**新增 strict 目标 0**。唯一有 strict 的靶仍为 **2/6**（42123、40617）；strict 臂 **3/12**，其中 2 张复用既有 investigator 证书。
- `40617-legacy-v2` 4 轮：round 2/4 apply fail；round 3 发布 receipt，`ft_fixed=633`、`poc_exit_code_after=1`，strict false。`395207094` legacy/investigator 均 4 轮 no diff，strict false。`18140` legacy receipt 后 PoC 仍触发；`44574`/`37575` 均 4 轮 no diff。
- `44574`/`37575` 没有 route-B 账本 attempt 行，成本标为 `unavailable`，不是 0。
- 完整总表：`artifacts/overnight_20261214/route_b_p2_complete/route_b_battle1_6targets.md`。

### B-2 实验 A：8 仓严格零重叠（有效）

- `project_overlap=[]`；8/8 Repo Atlas、8/8 语义索引 `ready`、BM25=250、ChunkVectorCache、bge-reranker-v2-m3 全部真实生效。run `20261214T135552-f198da`，30.0m。
- 新 A：**5/8 recall、4/8 Top-5、6/40=15.0% slot 精确率、135 候选、Chat 501,966、Retrieval 63,373、KV 80.18%、30.0m**。
- 对旧基线：**净纠错 +7、新增误放行 28**；对旧 P5 B：**净纠错 -6、新增误放行 23**，召回/Top-5 持平、精确率低 2 个 slot。**新引擎没有超过旧 P5 B，且比旧 B（12.83m）慢。**
- L3 真执行：`trace_calls=113`、`trace_paths=592`、`middleware_calls=64`、`routes_with_args=5`；微复现 `runs=19`、`control_accepted=19`、`target_confirmed=0`、`target_refuted=0`、`attack_blocked=19`、`score_changed=0`。Skeptic `reviewed=38`、`supported=2`、`uncertain=36`、`demoted=0`、`arbitration=0`。
- 比较文件：`exp_a_vs_baseline.json`、`exp_a_vs_p5_b.json`。

### B-2 实验 B：uncovered20 完整重跑（完整但质量回退）

- 同一 20 个 entry ID，独立 `--case-history-root`；run `20261214T144821-527201`，**20/20 processed、0 failed、253 findings**，142.08m。
- 四版横评：R1 **5/20、Top-5 4/20、42.6m**；R3 **7/20、Top-5 3/20、91.9m**；P6 **7/20、Top-5 6/20、8/100=8.0%、179.73m、3,671,983 tokens、KV 50.89%**；VNext **2/20、Top-5 2/20、3/94=3.19%、142.08m、2,028,720 tokens、KV 80.55%**。
- 所以：**召回 7→2、Top-5 6→2、精确率 8.0%→3.19%；相对 P6 只有 1.26× 提速，不是 2–3×；Token 降 44.7%。**
- 配置不对等：P6 为 `10/7/2 + secondary=deepseek-v4.1-flash`；本轮为 `8/5/1 + no secondary`，并启用 `early_stop_zero_growth_turns=2`。20 条 trace 中 15 条 `converged_zero_growth`、1 条 `budget_exhausted`、1 条 `stall_stop_loss`、2 条 `max_turns`、1 条 `finished`。这是召回回退的主因之一；不能把 2/20 当作“同配置新引擎更差”的最终结论。
- 语义检索只部分生效：`index_builds=16`、`cache_hits=4`、`rerank_calls=16`；Flowise/paperclip/openclaw 3 个大仓被 task 级配额阻断，`semantic_retrieval.status=unavailable`。paperclip 的 task scope 为 `calls_left=26/30`、`tokens_left=259,892/300,000`，并未耗尽 token；更像默认并发在途上限 2 触发 `SpendBlocked`。只提高了 token 预算，没有同时提高 `MODEL_TASK_CALL_BUDGET`/并发重试，这是本次未覆盖的配置缺口。
- L3/L4 真执行：`trace_calls=214`、`trace_paths=896`、`middleware_calls=126`、`micro_poc_runs=46`、`control_accepted=46`、`target_confirmed=0`、`target_refuted=0`、`attack_blocked=46`、`l3_score_changed=0`；Skeptic `reviewed=85`、`supported=5`、`refuted=1`、`uncertain=79`、`demoted=1`、`arbitration_calls=0`。
- 通用 `MicroSandboxRuntime` 是隔离守卫探针，**从不执行目标程序**；46 次 `control_accepted` 只证明探针可运行，目标级 `confirmed/refuted` 均为 0，不改变排名、不冒充目标漏洞。
- 命中的 2 个报告：`GHSA-2X8M-83VC-6WV4`（entry-00475）、`GHSA-XFQJ-R5QW-8G4J`（entry-00442）。3 个语义被阻断大仓没有贡献命中，因此不能把 2/20 全部归因于这 3 个阻断。

### 路线 B 账本与合规

- 总账本：**852 attempts / 4,101,266 tokens / 全部 settled / 0 pending / 0 settled_unmetered**；`account:local-gateway` 剩 `1,898,734/6,000,000` tokens、3,148/4,000 calls；按 5.5M 硬上限剩 **1,398,734**。
- 分模型：`deepseek-v4-flash` 551/2,418,387；`bge-m3` 225/1,667,294；`bge-reranker-v2-m3` 69/0；`deepseek-v4.1-flash` 7/15,585。B 单次运行：415 attempts / 2,034,522 tokens。
- 只有 A/B manifest 有 USD 估算：A `$0.03805`、B `$0.15631`；B-1 没有统一价格元数据，不能把 USD 估算当平台点数。
- 没有新增满足 CaseLedger 严门的高危案例：台账 **27 条**、严格独立根因 **10/10**、官方原件 **12/12 可查、缺失 0**。B-1 只增加 1 张 strict 证书，没有新增 strict 目标，不登记新案例。
- 详细汇总：`artifacts/overnight_20261214/route_b_p5_complete/route_b_p5_summary.md` / `.json`。

## 结论

整夜最可靠的正向结果是：42123/40617 两张自主 T0–T4 严格证书、B-1 的 42123 legacy 新 strict 证书（但未增加 strict 目标）、P3 18140 的 9/9 显式 judge 干净矩阵、395 的新 PoC 独立复现（同根因不计数）、P4 的 94.42% 嵌入 Token 降幅，以及 P5 8 仓 +1 recall / +1 Top-5。

路线 B 的诚实结论：账本对账/分支 deadline 已修，A 的 8/8 语义检索与 L3 调用链真实跑通；但新引擎在 A 没有超过旧 P5 B，B 在低成本配置下从 P6 的 7/20 回退到 2/20，且仅 1.26× 提速。下一步必须先修 task call 配额/并发阻断，再用 P6 的 `10/7/2 + secondary` 配置重跑，才能判断 L3/L4 的真实质量增益；在此之前不能宣称“不牺牲准确率”的 Token 收益。
