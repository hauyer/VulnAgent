# 阶段6 实证：LLM 真正回到发现主回路（cjson 端到端，三个真实缺陷的定位与修复）

日期：2026-10-13（UTC-7）
分支：`feature/0day-harness`
相关提交：`74852ae`（P0-1 空 content 回退）、`b51d2f7`（本轮 T1/T2 分层 + T2 关推理）
镜像：`research-base:m1`（`sha256:8bbb12c1…`）；宿主真实 DeepSeek（key 已配置，不入文档/不回显）

> 诚实声明：本文证明"LLM 假设现在能端到端进板"，**不证明挖到了洞**。验证 episode 仍 0 崩溃。进板是发现力的必要条件，不是发现本身。

---

## 1. 问题链（三层，逐层定位）

阶段4 longhaul 中 cjson/yajl 每一集都退回确定性假设（`h-fallback-cwe617`）。逐层实查后确认不是单一原因，而是**三个串联缺陷**：

| 层 | 缺陷 | 证据 | 修复 |
|---|---|---|---|
| 1 | LLM 适配器只读 `message.content`，reasoner 把输出放 `reasoning_content`、content 为空时直接抛"empty content" | round-2 cjson 全 `h-fallback` | `74852ae`：content 空依次回退 `reasoning_content`/`reasoning` |
| 2 | T1 reasoner 与 T2 standard 共用**同一个**注册 adapter；T1 的 model 覆盖（`deepseek-reasoner`）把 T2 也改写成 reasoner，T2 本应是标准 chat 模型 | 诊断打印 `T2 … model: deepseek-reasoner`，且 T2 输出时好时坏 JSON 解析失败（`Expecting property name… char 1`） | `b51d2f7`：`with_model()` 派生独立 reasoner 实例，注册别名 `deepseek-reasoner`，T1 指别名、T2 保留标准模型 |
| 3 | T2 标准模型 `deepseek-v4-flash` 是推理模型；`json_object` 仍先推理，输出预算被推理链耗尽时 `finish_reason=length`、content 为空 | 真实 API 探针（max_tokens=16000）：`finish_reason=length`，`completion_tokens_details.reasoning_tokens=16000`，**content 为空**，模型陷入"反斜杠转义"循环推理 56485 字符未作答 | `b51d2f7`：T2 结构化调用带 `thinking={"type":"disabled"}` |

## 2. 关键探针（真实 API，决定修复方向）

对 `deepseek-v4-flash` 的结构化 JSON 请求实测：

| 变体 | finish_reason | content | reasoning tokens | 结论 |
|---|---|---|---|---|
| 默认（推理） | `length` | **空** | 16000（耗尽） | 无法解析 |
| `thinking: {"type":"disabled"}` | `stop` | 474 字符合法 JSON | 0 | **采用**，仅 105 tokens |
| `reasoning_effort: "off"` | HTTP 422 | — | — | 该字段不接受 `off`（合法值 none/minimal/low/medium/high/…） |
| `reasoning_effort: "low"` | `stop` | 607 字符 | 11049 | 可用但仍浪费 2850 tokens |
| 非推理模型 `deepseek-chat` | `stop` | 601 字符合法 JSON | 0 | 同样可行（未改用户 `.env` 的模型选择） |

工程结论：T2 是"把 T1 笔记结构化成 JSON"的**结构层**，不应再推理；关闭 thinking 后直接、稳定、极省。T1 仍用 `deepseek-reasoner` 产自由文本笔记。

## 3. 端到端验证（容器 `--network none`，宿主 LLM）

cjson-1.7.18，单 episode（`--total-seconds 90 --episode-seconds 60 --max-episodes 1`），真实 program map（`program_map_scanned=true`）：

- **run_id：`run-a05f3c2f4c5b`**
- hypothesis：`h-lead-1`（**真实 LLM 假设**，非 fallback）
- cwe：`CWE-125`，标题"cJSON 解析错误位置越界读风险"
- `llm_error=''`（无任何回退/解析错误）；通过 OutputGuard 与符号接地门（source/sink 必须在 program map 真实命中，否则根本进不了板）
- tokens：11467（修复前同目标失败路径浪费 18250 tokens）
- fuzz：ft=6123、runs=295504、**0 崩溃、0 harness 自崩**

对照：修复前（`run-ebeaba67bc71`）cjson 第 1 集是 `h-fallback-1-cwe617`（"parse-path hypothesis"），`llm_error=JSONDecodeError`；更早的 round-2 是每集 `deepseek returned empty content`。

## 4. 测试与回归

- 新增 `tests/research/test_tier_model_separation.py`（3 项）：同 provider 时 T1/T2 是不同实例、模型分别为 reasoner/standard；T2 请求带 `response_format=json_object` 与 `thinking=disabled`（httpx MockTransport 捕获）。
- `tests/unit/test_llm_adapters.py` 新增 `with_model` 不串改原实例/Kimi 子类保留 wire 特性（1 项）。
- `tests/research` + `tests/llm` + `test_llm_adapters` 合计 201 项通过。

## 5. 局限

- 进板的假设 60s 内未产出崩溃，"假设是否引导到新覆盖/新崩溃"仍需 P1-1 的多目标 n≥10 长程复测（阶段 M1）。
- 关闭 thinking 是针对 DeepSeek 标准模型的开关；Kimi 不支持该开关（`omit_thinking=True`，改用其 `reasoning_effort`），当前 T2 未配 Kimi，未在本次展开。
- 未修改用户 `.env` 的模型选择；仅在调用层按"结构化任务不推理"的语义正确设参。
