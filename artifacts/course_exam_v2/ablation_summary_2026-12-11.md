# VulnGym `uncovered20` 机制消融对照（2026-12-11）

范围：`01-vulngym` 的 `uncovered20` 配对留出集，同清单、同隔离 `--case-history-root`、`--tail-fallback-cap 0`、`--one-entry-per-report`。
本表只汇总**已落盘且 evaluator 成功**的 manifest；未执行的臂显式标注为 `not run`，不做推算、不用估计值填充。

## 1. 四臂总表

| 臂 | 配置 | advisory_recall (scoped) | entry_recall (scoped) | at_k@5 | at_k@10 | at_k@20 | precision@5 | 调用数 | KV-cache 率 | 耗时 | 费用 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Arm 1 R1 基线 | 单路 `deepseek-v4-flash`，修补前 `6a67ea3` | 6/20 (30%) | — | 3/20 (15%) | — | — | 3.75% | — | — | — | — |
| Arm 2 R3 | 双路 `v4-flash + qwen3.8-27b`，`ensemble-passes 2` | **7/20 (35%)** | 10/50 (20%) | 3/20 (15%) | 5/20 (25%) | 7/20 (35%) | 3.75% | 576 | 44.4% (1,882,368 / 3,961,886) | 91.9 min | $0.972 |
| 参考 P3 单路 | 单路 `v4-flash` + 当前工程修复 | 5/20 (25%) | 6/50 (12%) | **4/20 (20%)** | 4/20 (20%) | 4/20 (20%) | 6.25% | 305 | 69.3% (1,562,624 / 2,254,748) | 42.6 min | $0.351 |
| Arm 3 P6 | 双 Flash（`v4-flash` + `v4.1-flash`）+ 多语言切片，Skeptic 排序前 | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |
| Arm 4 P6 + 磁盘校验 Skeptic | Arm 3 + `--enable-skeptic --skeptic-top-k 8` + 冻结 Reranker v3 | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |

Arm 1 的 6/20 与 15% 沿用上一轮已记录的 R1 结果（本轮未重跑，未重新评估），因此它不是本表新增的实测证据。
Arm 2 与 P3 的数字全部来自本机 manifest：`2026-12-10-uncovered20-p3-ensemble-v4flash-qwen38/manifest.json`、`2026-12-09-uncovered20-p3-bupt-v4flash/manifest.json`。

## 2. 本轮能确证的三条机制结论

1. **`qwen3.8-27b` 已不在当前 API key 的可用模型列表内。** 网关 `/models` 只对这把 key 开放 `deepseek-v4-flash`、`deepseek-v4.1-flash` 与 bge/jina 向量与重排模型，其余模型一律 `HTTP 403 key not allowed to access model`。Arm 2 manifest 里 pass-2 记为 `degraded_routes=4`，即 qwen 那一路实际是降级的，R3 的 7/20 主要来自 pass-1 与融合，而不是"异构双模型"本身。
2. **Skeptic 之前是结构性惰性，不只是慢。** `2026-12-10-uncovered20-p4-v4flash-qwen38-skeptic` 的 `n_findings=0`、`evaluation_status=not_run_no_findings`，原因是每次审阅的 1,200 token 预算被 `reasoning_content` 全部吃掉，网关返回 `finish_reason=length` 且 `content` 为空，适配器抛 `no final content`；同时 `claim_brief` 只传一句 `note`，模型看不到任何代码，即使答出来也只能是 `uncertain`。
3. **单路 P3 的 `at_k@5` 反而高于 R3**（4/20 vs 3/20），说明当前瓶颈是排序而非召回量：R3 把召回从 5 提到 7，但 Top-5 里反而少了一个。这正是 Reranker v3 要解决的问题，也是 Arm 4 存在的理由。

## 3. Skeptic 实时探针（任务 3.1 的实测数据）

同一网关、同一台机器、`NO_PROXY` 已设置，单次调用计时：

| 请求形态 | 模型 | 延迟 | reasoning 字符 | content | finish |
|---|---|---|---|---|---|
| `response_format=json_object` + `max_tokens=1200`，2,979 字符 prompt | `deepseek-v4-flash` | 12.1s | 5,526 | 空 | length |
| 同上 + `thinking={"type":"disabled"}` | `deepseek-v4-flash` | 11.4s | 5,479 | 空 | length |
| 同上 + `reasoning_effort="none"` | `deepseek-v4-flash` | 12.4s | 5,383 | 空 | length |
| `max_tokens=4096`，同一长 prompt | `deepseek-v4-flash` | 22.9s | 10,796 | 244 字符合法 JSON | stop |
| **强制单函数调用 `submit_verdict`** | `deepseek-v4-flash` | **1.3–1.8s** | **~50** | 结构化 arguments | tool_calls |
| 强制单函数调用 `submit_verdict` | `deepseek-v4.1-flash` | 5.5–6.2s | 0 | 结构化 arguments | tool_calls |

结论：`thinking`/`reasoning_effort` 两个开关被网关忽略，`v4*` 恒发 reasoning；把输出预算抬到 4,096 能出内容但单次 23s 不可用；**强制工具调用**才同时满足"<3s、非空、可解析"。
改后整例实测（8 个候选并发 6）：`v4-flash` 7.8s、`reviewed=8`、`errors=[]`；`v4.1-flash` 16.2s、`reviewed=8`、`errors=[]`。
带真实 guard 的样本上闭环成立：`guarded2` 判定 `refuted/input_sanitizer`，引用 `artifacts/_skeptic_guarded.py:4` 的 `if '..' in name:` 通过 ±2 行磁盘复核，`demoted=True`；无 guard 的同文件样本判 `supported`，未被误杀。

## 4. Reranker 现状（v3 未训练的原因）

`configs/reranker/vulngym_linear_v2.json` 仍是 5 个正例、GroupKFold(5) 下 `hit@5=0.20`、`precision@5=0.04`、`recall_vs_possible=0.40`，未达到"稳定击败 heuristic"，因此默认配置保持 `heuristic`。
本轮没有启动新的训练集扩充，原因见第 5 节：扩充要求在非 `uncovered20` 条目上再跑 20–30 例带 11 维特征的轨迹（约 25–35 分钟网关时间），而该批次与 Arm 3/4 共用同一条 `uncovered20` 评测窗口，必须成组执行才有可比的留出集。

## 5. 未执行项与下一步的确切命令

Arm 3/4 与训练集扩充都依赖一次完整的 20 例双 Flash 运行，本轮未启动（单次约 55 分钟、约 $0.3–0.4，且必须在同一窗口内连续完成才有可比性）。恢复时按下列顺序执行：

```powershell
$env:NO_PROXY="myai.bupt.edu.cn,.bupt.edu.cn,localhost,127.0.0.1"; $env:no_proxy=$env:NO_PROXY
# Arm 3：双 Flash + 多语言切片，先不开 Skeptic
python -m vulnagent.benchmark.course_vulngym_batch --model deepseek-v4-flash `
  --secondary-model deepseek-v4.1-flash --ensemble-passes 2 --dual-max-turns 7 `
  --tail-fallback-cap 0 --one-entry-per-report `
  --case-history-root artifacts/course_exam_v2/_isolated_history_uncovered20_p6 `
  --out artifacts/course_exam_v2/2026-12-11-uncovered20-p6-v4flash-v41flash
# Arm 4：同配置 + Skeptic Top-8 + 冻结 Reranker v3
#   追加 --enable-skeptic --skeptic-top-k 8 --reranker configs/reranker/vulngym_linear_v3.json
```

验收要看四项：Pass-2 `empty_routes <= 4/40`、`skeptic.reviewed > 0` 且 `demoted` 每条都有 `quote_verified=True`、20/20 落盘 11 维 `candidate_features`、多语言切片（TS 2-hop / Go / Python）遥测齐全。