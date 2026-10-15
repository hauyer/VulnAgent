# 批次4 连续决策环 — 真目标长程佐证（pugixml-1.14）

日期：2026-10-15
分支：`feature/0day-harness`
run_id：`llmseed-692f7e815e`
目标：`pugixml-1.14`（XML 解析器 holdout 目标，source-only，ASan/UBSan 构建）
模式：`--mode llm`（真实本地 LLM 决策，非 no-llm 降级）

## 1. 环境确认（实跑前）

| 组件 | 状态 |
|---|---|
| Docker Desktop | 在跑（`docker ps` 正常返回） |
| 镜像 `research-base:m1` | 存在（image id 8bbb12c11ae1） |
| Ollama | 在线（`GET /api/tags` 返回） |
| 模型 | `qwen2.5:7b-instruct-q4_K_M` 已拉取（4.68 GB） |
| venv | `.\.venv\Scripts\python.exe`，`import vulnagent` 成功 |

未自行启动任何后台服务；Docker 与 Ollama 均为用户环境已就绪状态。

## 2. 运行命令

```powershell
.\.venv\Scripts\python.exe experiments\research\run_llm_seed_loop.py `
    --target pugixml-1.14 --episodes 6 --seconds 30 --mode llm
```

- `--stall-k 2 --min-growth-pct 0.02 --max-tokens 640`（脚本默认值，未人为调参）。
- 容器 fuzz 与 seed-materialize 两条 docker 路径均 `--network none`（`container_policy.DEFAULT_POLICY.network_disabled=True`，`run_full_track.py:91` 与 `run_llm_seed_loop.py:146` 硬编码）。CPU 2 / 内存 4g / pids 512。
- 控制台日志：`artifacts/holdout/llm_seed_loop/run_console_pugixml_2026-10-15.txt`。

## 3. 每轮 ft 序列与动作

| ep | ft | crashes | extra_seeds | 本轮动作 |
|----|----|---------|-------------|----------|
| 1 | 6419 | 0 | 0 | 计划 fuzz（无 prior observation） |
| 2 | 6448 | 0 | 0 | 计划 fuzz（growth +0.45%，仍在观察窗内） |
| 3 | 6411 | 0 | 0 | **停滞判定触发**（窗 [6419,6448,6411]，对基线 6419 两轮均 <2%）→ 调 T2 写 seed 脚本 → host AST 校验通过 → 容器内 materialize 16 个种子（network none）→ probe episode：baseline 6411 → probe **6720（+309）** → **存活，种子入 corpus** |
| 4 | 6645 | 0 | 1 | 携带存活种子继续 fuzz |
| 5 | 6685 | 0 | 1 | 携带存活种子继续 fuzz |
| 6 | 6522 | 0 | 1 | **第二次停滞触发**（窗 [6645,6685,6522]）→ 调 T2 → host AST 校验**拒绝**（`syntax error: unterminated string literal, line 33`，completion 撞到 max_tokens=640 截断）→ 不落脚本、不 materialize、不 probe，失败计数 |

`ft_series = [6419, 6448, 6411, 6645, 6685, 6522]`

注意：ep3 probe 测得 6720，但 ep4 新一轮 30s fuzz 回到 6645——libFuzzer 单次时间盒内的 ft 有运行间随机波动；存活判定严格按脚本逻辑取 probe_ft 对 baseline_ft 的瞬时比较（6720 > 6411 → survived），不做平滑。

## 4. LLM 调用结果

| 项 | 值 |
|---|---|
| `llm_script_calls` | 2（ep3、ep6，均为真 Ollama T2 调用，token 用量已记录） |
| ep3 调用 | `source=llm`，prompt 246 / completion 452 tokens，code_len 1200，host 校验 ok，materialize 16 seeds / 13799 bytes，probe +309 ft，**存活** |
| ep6 调用 | `source=llm`，prompt 340 / completion 640 tokens（撞顶），code_len 1532，host 校验**拒绝**（未闭合字符串，line 33），未 materialize |
| `llm_script_failures` | 1（如实计数，未被调参掩盖） |
| `seeds_injected` / `seeds_survived` | 16 / 16 |
| `crashes` | **0**（本长程无崩溃，如实报 0，不包装成发现） |

LLM 产出的 ep3 脚本与种子落盘：
`artifacts/holdout/work/pugixml-1.14/llm_seeds/llmseed-692f7e815e/gen3/gen.py`（1239 B）+ `seeds/llm-seed-000..015`（共 16 个文件，73–11551 B 不等）。ep6 因 host 门拒绝，未生成 gen6 目录。

## 5. 轨迹证据路径

- 闭环主 JSON：`artifacts/holdout/llm_seed_loop/llmseed-692f7e815e.json`（2291 B）。
- 该 JSON 字段：`run_id/target/format/mode/episodes/seconds/stall_k/min_growth_pct/rounds[]/ft_series/llm_script_calls/llm_script_failures/seeds_injected/seeds_survived/crashes/generations[]`。每个触发 LLM 的 round 含 `coverage_gap`、`script{ok,reason,meta}`、`materialize{seeds,bytes_total,errors}`、`survival{baseline_ft,probe_ft,survived,n_seeds}`。
- evolution memory：`generations[]` 记录 gen3（n_seeds=16, survived=true, baseline=6411, probe=6720, delta=+309, note="kept in corpus"）。

## 6. 诚实结论：闭环到底串了几轮

**（a）在 ft / 容器闭环层面——真目标上跑通：**
- ep3 构成一次完整的 Observation→Decision→Input→NewObservation：观测到 ft 停滞（obs: 6411 对运行最大 6448，-0.57%）→ 决策（停滞 → 向 T2 请求 seed 脚本，host AST 门通过）→ 输入（容器 network-none 内 materialize 16 个 XML 形态种子）→ 新观测（probe ft 6720，+309 新边，种子存活入 corpus）。
- ep6 构成 Observation→Decision→host 门拒绝：观测到第二次停滞 → 决策请求 T2 → 输入被 host AST 门拦下（未到容器、未到新观测）。失败被如实记录。
- ep1/ep2/ep4/ep5 是计划内 fuzz 步（携带或不携带额外种子）。

**（b）批次4 的 parent-hash 字节级因果链——本次真目标未复现，如实记录为缺口：**
- `daa554e` 引入的 `Observation→Decision→Input→新Observation` 三轮 parent-hash 链由 `src/vulnagent/research/input_recipe.py` 提供（`Observation.input_hash`、`FeedbackDecision.parent_hash`、`InputProvenance.content_hash/parent_hash`），其 JSON 序列化字段为 `{round, input_hash, parent_hash, mode, length, observation}`。
- 但 `experiments/research/run_llm_seed_loop.py` **不 import input_recipe**，本 run 产出的 `llmseed-692f7e815e.json` 中**没有 `input_hash` / `parent_hash` / `mode` / `length` 字段**。grep 全仓确认：`select_next_input` / `InputProvenance` 的生产封装在 `research/driver.py::next_feedback_input`，而本次长程脚本不调用它；parent-hash 链目前只在 `tests/unit/test_input_recipe.py::test_three_round_trace_round_trips_through_json` 中以内存对象 + JSON round-trip 形式被证明。
- 因此：**本次真目标长程在 ft/LLM-seed 层面证明了"观测→决策→输入→新观测"闭环跑通（1 次完整 + 1 次被 host 门拒绝的决策），但没有在真目标上产出 ≥3 条 parent_hash 串联的字节级轨迹 JSON。** status.md 中"生产长程仍需一次真目标佐证"对 ft 闭环部分已补证据；对 parent-hash 序列化是否进入生产主链，本次运行结论是**尚未接入**，这是下一个待接线项，本次未顺手改代码。

## 7. 越界与边界

- 未修改任何生产代码；未碰 `.env`；未启动课程测试集 / Benchmark / P1-D 红灯测试。
- 容器全程 `--network none`；LLM 仅作为本地 Adapter 提供 seed 脚本，host 侧只做 AST 白名单校验，不 exec。
- 0 崩溃如实记录为 0；未编造崩溃、未编造 parent-hash 链。
- 本文不含 CVE id、已知答案或 expected-function 类提示。
