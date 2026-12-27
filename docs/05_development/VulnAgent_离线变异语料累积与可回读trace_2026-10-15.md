# §4.E 离线结构变异收益可审计：去重累积语料、多准则保留、失败分类与可回读 trace（2026-10-15）

依据《课程高分指南》§4.E 与 §7.2 实施。范围严格限定：只做离线结构语料变换，不碰 `src/vulnagent/verification/`（D 批次）与 `experiments/research/fuzz_stats.py` / `paired_comparison.json`（F 批次）。

## 1. 事实边界（不夸大）

本次实现的是**离线结构语料变换**：读取已有语料 → 逐父种子套用 `mutate(bytes)->bytes` → 用注入的 probe/覆盖适配器观测候选 → 多准则决定保留。它**尚未实现在线 `LLVMFuzzerCustomMutator` 回调**，没有任何进程内 fuzzer 循环逐次调用本模块；在线 custom mutator 是后续单独步骤。`run_llm_seed_loop.py` 的单次 probe 比 ft 大小决定存活、存活后直接替换旧语料的旧行为本次**未改动**（它由 D/F 批次并行处理）；新逻辑独立落在新模块与新脚本中。

## 2. 交付内容

### 2.1 新模块 `src/vulnagent/research/mutator_corpus.py`

- **语料累积与 SHA-256 去重**：`CorpusStore` 按输入字节 SHA-256 识别身份，存活候选**并入**语料而非覆盖旧 `extra_seeds`；`load_existing` 把旧语料作为基线载入，`effective_ancestors()` 保留"有效前代"（曾贡献新覆盖的种子），下一轮 probe 基线是全语料覆盖并集（`coverage_union()`）。
- **多准则存活判定**（替换单 ft 判定）：`decide_keep` 要求 (a) 目标接受（未被格式拒绝），且满足 (b) 对基线有可测覆盖增量 `coverage_delta = coverage_after - baseline`，或 (c) 与既有语料的字节 bigram Jaccard 距离 ≥ 阈值且真实命中目标路径（`path_hits`）。ft 跨 run 不直接比较。无变化变异（输出 == 父输入）不计增益。
- **失败分类与有界纠错**：`FailureKind` 四类——`syntax_error` / `length_truncated` / `runtime_exception` / `no_change`；`attempt_mutation` 最多重试 `1 + max_retries` 次，`no_change` 立即短路（确定性 mutator 重试无意义），不无限循环。长度截断是软失败：记录后截断到 cap 继续 probe。
- **可回读 trace**：`MutatorTraceWriter` 追加式 JSONL，事件在**决策边界实时写入**（非 `seed_loop_evolve.py` 那种由结果回填的 `backfill` trace）。事件类型：`run_start` / `mutation_failed` / `mutation_aborted` / `duplicate_rejected` / `probed` / `seed_kept` / `seed_rejected` / `run_end`。`probed` 与 `seed_kept` 事件含 `parent_input_hash`（改了哪个父输入）、`input_hash`（生成了什么）、`accepted` / `format_rejected`、`coverage_before/after/delta`、`path_hits`、`crashed` / `crash_signature`、`cost{probes, wall_seconds, ft}`、`observation_prompt`（何种观测促使改变）。崩溃与全部 probe 成本记在同一 run。

### 2.2 新实验脚本 `experiments/research/run_offline_mutator_corpus.py`

离线 driver：默认用语法生成的 JSON 教学种子 + 结构保持 mutator（`structure_mutator.mutate_json`）+ 本地 JSON 结构 probe（特征 = 类型/键/深度/长度桶，自教学代理指标，非 libFuzzer 覆盖）。可选 `--mutate-script`，先走 host AST 校验（`host_mutator_check`）再 exec。产物：`trace.jsonl`、合并写入的 `corpus/`（基线 + 存活）、`summary.json`。

### 2.3 新单测 `tests/unit/test_mutator_corpus.py`（12 例）

全部用注入假 probe/假覆盖测量，不跑 libFuzzer：

1. 同 SHA-256 输入去重不重复保留（两父产出同字节 → 第二次记 `duplicate_rejected`，语料不重复并入）；
2. 存活输入**并入而非替换**旧语料（旧种子仍在、digest 变化），且 probe 基线是旧语料覆盖而非空集；
3. 四类失败都被分类；有界重试 3 次封顶、首次失败后可恢复；
4. trace 事件字段齐全（`parent_input_hash` / `accepted` / `coverage_delta` / `cost{probes,wall_seconds,ft}` / `observation_prompt`）；崩溃在 run 内记账；
5. 无变化变异不被当作增益（不触发 probe、记 `no_change`、kept=0）。

## 3. 运行证据

- 过滤集：`pytest tests/unit -q -k "mutator or seed or feedback or grammar or coverage_seed"` → **86 passed, 859 deselected**。
- 全量：见本次提交记录的尾部输出。
- 真实离线 run（自教学语法 JSON 语料，无 Docker/LLM）：`artifacts/mutator_corpus_2026-10-15/`
  - trace：`artifacts/mutator_corpus_2026-10-15/trace.jsonl`（run_start 1 / probed 32 / seed_kept 32 / mutation_failed 5 / mutation_aborted 5 / run_end 1）
  - 语料：`artifacts/mutator_corpus_2026-10-15/corpus/`（38 个种子 = 6 基线 + 32 存活并入）
  - 摘要：`artifacts/mutator_corpus_2026-10-15/summary.json`
  - 该自教学小 run 中 `rejected=0`、`duplicates=0`：结构保持 mutator 对小语法种子每次都贡献新结构特征；拒绝/去重路径由单测注入假测量覆盖。崩溃 0 次（教学语料无故障目标）。

## 4. 边界与后续

- 未引入新框架/MCP/符号执行/AFLGo；在线 `LLVMFuzzerCustomMutator` 回调未承担。
- 课程测试集/Benchmark 未启动；仅在自教学语料上做离线变换。
- 过滤器/路径命中仍是名称与结构启发式，不声称精确可达；排序需后续结合入口图与风险。
