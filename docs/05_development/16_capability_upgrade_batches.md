# VulnAgent 系统性能力升级（批次 1–6）

日期：2026-10-15　分支 `feature/0day-harness`　本轮提交 `f4c69cf → 4ba0026`
口径：见 `docs/current/status.md`（同页更新）。课程三测试集/Benchmark 全程未启动；冻结契约未改；Verification 独占 CONFIRMED/REJECTED。

## 批次总览

| 批次 | 内容 | 提交 | 结果 |
|---|---|---|---|
| 1 P0 调用点来源身份 | 可解析调用点带 file/line/col/enclosing+快照 hash；缺来源标 unresolved | `f4c69cf` | +3 验收单测（已实现，补测试） |
| 2 P0 ExperimentSpec↔入口接线 | 假设执行带入口身份；探索运行另记不冒充；**修了一个真 bug** | `31e08cd` | +3 e2e 测试；修 run_class 漏传 |
| 3 P0 正式验证端独立重放 | 仅模型摘要不 CONFIRMED；独立重跑+修复对照才 CONFIRMED；**修了一个真 bug** | `d99f9b9` | +2 e2e 测试；env-failed replay 降级 UNCERTAIN |
| 4 P1 连续决策环 | Observation→Decision→Input→新Observation 三轮，轨迹 JSON 可回读 | `daa554e` | +1 序列化回读测试 |
| 5a 覆盖缺口反馈演化 | fuzz 后提取 ft 饱和信号+corpus 谱系作缺口代理，喂回 LLM prompt；多代 GenerationRecord 累积存活/失败记忆 | `10bb91c` | +8 mock 单测；prompt 含缺口+进化历史；真实函数级覆盖接口预留但不伪造 |
| 5a+ llvm-cov 函数级覆盖 | harness 链 `-fprofile-instr-generate -fcoverage-mapping`；fuzz 后 `llvm-profdata merge`→`llvm-cov export`，未覆盖函数名写进 manifest `function_coverage`/`llvm_cov.uncovered` | `f4805f4` | cjson 实跑 112 函数/83 未覆盖（真实 cJSON API 名）；+4 单测；12 passed |
| 批次4 真目标长程佐证 | pugixml-1.14 Docker 实跑 6×30s LLM 模式 | `4e905c5` | ft=[6419,6448,6411,6645,6685,6522]，LLM 调 2 次/失败 1，注入 16/存活 16，0 crash；**诚实发现 parent-hash 链未接进生产 loop** |
| 5b 前沿 grammar/结构变异 | XML PCDATA-only 结构保持变异器（补 JSON） | `4ba0026` | +3 属性测试（200 seed 全 well-formed） |
| 5c FuzzBench 配对实验 | 多次独立重复 + Mann-Whitney U，真实 p 值 | （脚本已提交） | cjson 基线中位 5617 vs LLM 5408，U=2.0，p=0.275，**不显著** |

回归：`tests/unit tests/research` **1070 passed, 1 failed**——唯一失败是 P1-D `test_wp2_lifecycle_facts.py::test_oob...`（用户进行中对象绑定 WIP，与本轮无关）。`leak_audit` 无泄漏（`{"leaks":[]}`）。

## 批次 2 修的真 bug（值得记）
`run_spec()` 的两个提前返回分支（spec 不可测、callsite 未解析）用的是 `ExperimentObservation` 默认值，`run_class` 默认 `hypothesis_test`——一条无入口的探索性跳过会被标成"假设测试"。已在两处返回显式传 `run_class`，探索运行永不冒充假设验证。

## 批次 3 修的真 bug（值得记）
`ReplayBackedVerifier` 原先：无 replay verifier → 降级 UNCERTAIN；**但 replay verifier 存在却返回 UNCERTAIN（工具链/沙箱失败）时仍保留 CONFIRMED**——口径不一致。已改为 env-failed replay 一律降级 UNCERTAIN 并标 `harness_env_fault`。正式服务路径上，CONFIRMED 必须建立在"被实际独立重跑观察到"之上。

## 批次 5c 诚实结论
同预算（3 repeats × 3 episodes × 25s，cjson-1.7.18）：

| | ft 重复值 | 中位 |
|---|---|---|
| 无 LLM 基线 | 5733, 5617, 5510 | **5617** |
| LLM seed loop | 5408, 5676, 5392 | **5408** |

Mann-Whitney U=2.0，双侧 p≈0.275（>0.05）。**结论：在 cjson 已饱和的 ~5500–5900 ft、25s/集短预算下，7b 产的 JSON seed 没有统计显著的覆盖提升。** 环的机械流程是通的（脚本生成→AST 门→容器物化→存活选择，见 `15_llm_seed_script_loop.md`），但要出真实覆盖增益需要：更长预算、按未覆盖边反馈改写生成器（5a）、grammatinator 合法语料，以及 pugixml（Introspector 实测只覆盖 45% 函数）这类**远未饱和**的目标，而不是已经撞顶的 cjson。不凑数。

## 未做项（如实）
- **parent-hash 轨迹接进生产 loop**：`run_llm_seed_loop.py` 不 import `input_recipe`，字节级 `input_hash/parent_hash` 链只在单测里（`tests/unit/test_input_recipe.py`）。pugixml 长程（`4e905c5`）跑通了 ft 层面的 Observation→Decision→Input→NewObservation，但生产 JSON 没有 parent-hash 字段。下一步把 `driver.next_feedback_input` 接进 seed loop 的每轮。
- **llvm-cov 跑在长程里**：`f4805f4` 已在 cjson smoke 上证明 llvm-cov export 出真实未覆盖函数名，但 pugixml 长程（`4e905c5`）跑的是旧无 coverage 编译。下一轮长程需用 `run_holdout_track.run_track(coverage=True)` 路径，让 LLM 真看到未覆盖函数名。
- **符号执行 / AFLGo 定向**：按要求只做调研与接口预留，未落地。
- **5c 更大样本**：n=3 是功率极低的演示；要真判显著需 n≥10–20 并选未饱和目标（如 pugixml Introspector 只覆盖 45% 函数）。
- **P1-D lifecycle 红灯**：用户 WIP，未动。

## 复现
```powershell
# 配对实验
.\.venv\Scripts\python.exe experiments\research\run_paired_seed_experiment.py `
  --target cjson-1.7.18 --repeats 3 --episodes 3 --seconds 25 --mode-llm
# 回归
$env:LLM_PROVIDER="mock"; $env:REASONER_PROVIDER="mock"; $env:REASONER_MODEL=""
.\.venv\Scripts\python.exe -m pytest tests/unit tests/research -q
```
