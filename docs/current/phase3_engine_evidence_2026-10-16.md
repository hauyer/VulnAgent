# 阶段 3·引擎改进证据：变异 / 种子 / 字典 / 成本入账

日期：2026-10-16。分支 feature/0day-harness。本波次把字典、格式感知种子、LLM 引导种子与模型成本真正接进生产 libFuzzer 主链 `automation/discovery.py` / `episode_runner.py`，不新建第二套编排。

## 1. 审计结论：哪些复用、哪些仍孤岛

| 模块 | 结论 |
|---|---|
| `research/grammar_seeds.py`（json/yaml/xml 合法语料） | **复用**：`seed_synthesis.synthesize_grammar_seeds` 调用其 `generate_corpus`，落进 /workspace/corpus。 |
| `research/seed_synthesis.py`（新增） | 新建薄适配：格式探测 `detect_format`、grammar 种子、LLM 引导种子、`sanitize_libfuzzer_dict`。 |
| `research/structure_mutator.py`、`fuzz/mutation.py`、`learned_mutator.py` | **仍孤岛**：是 Python 侧变异器，不产生可编译的 C `LLVMFuzzerCustomMutator`；本轮走"语法/LLM 种子 + libFuzzer 内置变异"路径，未接。 |
| `research/guided_seeds.py`、`fuzz/seed_proposal.py`、`coverage_seed.py`、`reach_seed.py`、`fuzz/guidance.py`、`directed_fuzzer.py`、`energy_scheduler` | **仍孤岛**：面向 crash 后定向调度（M13），属下一波 miniaudio/cgltf/LIEF 长时实跑；本轮未接。 |
| `research/mutator_corpus.CorpusStore` | **已复用**（W3）：跨轮共享语料 / effective_ancestors 调度父输入。 |
| `research/negative_memory.py` | **已接入**（E）：种子无增益时写分维条目。 |

## 2. 每条接入 caller -> consumer（file:行）

| 改进 | caller | consumer |
|---|---|---|
| A 字典接入 | `episode_runner.py` `_round_cmd` 在 `dict_path` 存在时追加 `-dict=<path>`、`max_len` 时 `-max_len=`；`discovery.py:739/756` 传 `dict_path=dict_container_path, max_len=max_len` | libFuzzer 命令行（冒烟实测 `Dictionary: 10 entries`） |
| A dict 清洗 | `discovery.py:418 sanitize_libfuzzer_dict` 重写提升视图 dict | 修复实测 bug：harness 生成的 `"{\\n"` 条目令 libFuzzer `ParseDictionaryFile` 退出 1 |
| B 语法种子 | `discovery.py:388 synthesize_grammar_seeds(fmt, n=24)` | 写 `/workspace/corpus/seed-000..`，首轮 libFuzzer 变异起点 |
| C LLM 引导种子 | `discovery.py:394 llm_guided_seeds(seed_gen,...)`（经既有 `_HarnessModel.generate`，不直连厂商） | 落 corpus；`:400 book_stage("model", calls, tokens)` |
| E 模型成本入账 | `discovery.py:400 task_budget.book_stage("model",...)` | `campaign_summary.json` cost_ledger.stage_calls.model |
| E negative memory | `discovery.py:667 session.remember_failure("seed_no_coverage_gain",...)` | 后续轮次/同目标重跑 `should_skip_episode` |
| 种子调度/老化 | 沿用 W3 `CorpusStore.effective_ancestors`（`discovery.py` 语料入库块） | 下轮父输入选择 |

## 3. 前沿机制对应（M9/M13/M14）

- **M9（覆盖切片提问→BaseLLM 定向种子→seed gate 入库）**：`llm_guided_seeds` 经注入模型按 ProgramIndex 入口生成合法/半合法种子；接受性由 W4 既有 seed gate（同构建同预算）判定，无增益入 negative memory。
- **M14（语料老化 + 差一步输入进共享语料）**：grammar 合法种子 + LLM 半合法种子进共享 corpus，CorpusStore 按 effective_ancestors 调度；老化清理留待长时实跑波次。
- **M13（crash 后有向调度）**：本轮不做（无 crash 目标短冒烟），`directed_fuzzer.py` 仍孤岛。

## 4. 验证命令与结果

```
python -m pytest tests/research/test_seed_synthesis.py tests/architecture/test_w345_research_wiring.py -q
# 10 passed
python -m pytest tests/research tests/contracts tests/architecture tests/unit/test_automation_discovery_verifier.py -q
# 341 passed
```

新增测试节点：
- `tests/research/test_seed_synthesis.py`：格式探测、grammar 种子 json round-trip、LLM 种子解析+call 入账、dict sanitizer（坏 token hex 转义 / 不可解析行丢弃）。
- `tests/architecture/test_w345_research_wiring.py::test_dict_and_seed_corpus_reach_the_fuzz_command`：捕获真实 round 命令，断言含 `-dict=/workspace/harness/libx.dict` 与 `-max_len=`，seed_corpus 阶段落盘。

## 5. mujs 真实 docker 冒烟（--rounds 15,15）

路径：`artifacts/p3_mujs_smoke2/runs/18876f9909df40918e68/workspace/`

- 命令行：`/workspace/build/mujs_fuzzer /workspace/corpus/ -max_total_time=15 ... -dict=/workspace/harness/mujs.dict -max_len=4096 ...`，**`Dictionary: 10 entries`，退出码 0**。
- 语料：corpus 文件 **311 个**（1 bootstrap + 24 grammar + LLM 种子 + libFuzzer 自发现），非 64 零字节。
- 成本账本：`stage_wall.run=30.0`，**`stage_calls.model=1`（LLM 种子调用已入账，不再是 W3 冒烟的 llm_calls=0）**，wall_cap=30 用完。
- 覆盖：turn 记录 `coverage_delta=712`（ft 增长）；无崩溃、无假 CONFIRMED、termination=budget_exhausted。

## 6. 剩余限制（如实）

1. 未实现可编译的 C `LLVMFuzzerCustomMutator`；结构化变异走 grammar/LLM 种子 + libFuzzer 内置变异。`structure_mutator.py` 等 Python 变异器仍孤岛。
2. 语料老化/低频淘汰未做显式清理（只调度 effective_ancestors）。
3. 本波短冒烟未触发 crash 后有向调度（M13）；`directed_fuzzer.py`/`energy_scheduler` 仍孤岛。
4. LLM token 数经同步文本包装拿不到结构化 usage，记 calls=1、tokens=0（不臆造 token 数）。
5. 格式探测是按 target 名启发式（mujs→json）；miniaudio/cgltf/LIEF 等容器格式的 grammar 未生成，留下一波。
