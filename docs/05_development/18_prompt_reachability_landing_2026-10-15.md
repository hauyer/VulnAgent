# LLM Seed Generator Prompt 修复与可达面过滤落地记录

日期：2026-10-15　分支 `feature/0day-harness`　提交 `0e82575`

## 背景

pugixml n=3 配对实验（`3d68cfa`）暴露两个阻塞覆盖增益的根因：

1. **7b 脚本成功率 0/6**：qwen2.5:7b-instruct-q4_K_M 在原 prompt 下产出的种子脚本全部被 host AST 门拒（`unterminated string literal`，raw_len≈2900，撞 max_tokens=640 截断）。零注入、零存活，"llm 组"实际等于 no-llm。
2. **可达面未过滤**：`llvm_cov.uncovered` 列出的是 `cJSON_GetObjectItem`/`cJSON_Print`、pugixml `xml_writer::~xml_writer`/`xml_attribute::as_int` 等 harness 入口（Parse/Load）路径上根本不会调到的对外访问器/serializer。7b 被要求覆盖结构不可达函数。

## 本批改动

### (a) Prompt 与 max_tokens

- `src/vulnagent/llm/input_script_generator.py`：`max_tokens` 默认 640→**2048**。
- prompt 注入 `_FEWSHOT_TEMPLATE`（~25 行），给一个完整的 `def generate() -> list[bytes]: return [b"...", ...]` 示例，硬约束：
  - 单 return 语句、无 if/for/while、无嵌套 helper、无 json/os import、无字符串拼接、注释 ≤2 行。
- `experiments/research/run_llm_seed_loop.py`：`--max-tokens` 默认 1024→2048。

### (b) 可达面粗过滤

- `src/vulnagent/research/coverage_gaps.py` 新增 `filter_uncovered_for_llm(names)`：按子串 `Get/Set/Print/Duplicate/Init/Destroy/Delete/Create/as_/xml_writer/xml_tree_walker` 去掉 harness-only 访问器；过滤后为空则降级返回原列表（不滤空）。
- `run_llm_seed_loop.py` 在 LLM 调用前对 `gap.uncovered_functions` 跑该过滤。

### 测试

- `tests/unit/test_input_script_generator.py`：+`TestFewShotPrompt`，断言 prompt 含 few-shot bytes 字面量、含 `return [b`、默认 max_tokens=2048。
- `tests/research/test_coverage_gaps.py`：+4 过滤用例（cJSON 列表滤到 `["cJSON_Parse"]`、保留 parser/lexer、全滤光降级、空输入）。
- 全量：`pytest tests/research -q` → **195 passed**。

## 冒烟结果（真实 Ollama，qwen2.5:7b-instruct-q4_K_M）

10 次 generate()（xml/pugixml 上下文）：**10/10 通过 host AST 门**，raw_len 426–758 字节（之前 ~2900 截断），零语法错。完整记录 `artifacts/research/script_success_smoke_2026-10-15.json`。

| 指标 | 修前 | 修后 |
|---|---|---|
| 脚本成功率 | 0/6 (0%) | 10/10 (100%) |
| 典型 raw_len | ~2900（截断） | 426–758 |
| 主要失败原因 | unterminated string | 无 |

## 可达面过滤前后对比

pugixml 风格名单：

- 前 (9)：`load_string`、`xml_parser::parse`、`xmlLexer::next_token`、`xml_attribute::set_value`、`xml_node::attribute`、`xml_node::child`、`xml_tree_walker::for_each`、`xml_writer_file::write`、`xml_parse_result::description`
- 后 (7)：保留 parser/lexer/entry/result；滤掉 `xml_tree_walker::for_each`、`xml_writer_file::write`。

## 已知局限（如实）

1. **粗过滤大小写敏感**：`Set/Get/Print` 大写才命中。pugixml 小写 `set_value`/`attribute`/`child` 漏网。下一轮改大小写不敏感或接 `program_model.call_graph` 做真正可达性闭包。
2. **冒烟只在 xml/pugixml 上下文跑了 10 次**，json/yaml 目标迁移效果未单独量化。
3. **脚本内容同质化**：10 次几乎都在产"嵌套标签深度递增 + 一个未闭合"的同构输入。形状合规 ≠ 输入多样；多样性要靠真实 uncovered 反馈撬动，光改 prompt 解决不了。
4. **粗过滤不是精确 call graph**：按函数名启发式，可能误删 parser 路径上名字带 `Set` 的内部函数，也可能漏留访问器。
