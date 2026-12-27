# S2 反馈演化 seed-loop（ELFuzz 式）首轮实验 — 2026-10-15

目标：把 `experiments/research/seed_loop.py` 的"一次性静态 LLM seed"闭环升级为 coverage 反馈多轮演化 seed-loop，并在真实容器 fuzz 上跑出"有反馈 vs 无反馈"的配对对比证据。

## 1. 闭环设计

新脚本：`experiments/research/seed_loop_evolve.py`（不覆盖旧 `seed_loop.py`，保留作对照）。

三阶段：

1. **Baseline 臂（无反馈）**：固定 seed corpus，容器内独立跑 N=5 次，每次 60 s，记录 `fuzz.ft`。
2. **反馈演化臂**：从 7b 一次性写的初始 generator 开始，R=3 轮：
   - 用当前 generator 产出 ~15 个 JSON bytes seeds，合并进 corpus 跑一轮 60 s fuzz；
   - 从 manifest 的 `llvm_cov.uncovered`（目标库源码内未覆盖函数名，来自本轮真实 llvm-cov export）提取结构缺口，喂给 7b；
   - 7b 按骨架模板改写 `generate()`，过 `seed_loop.validate_script` 的 AST 白名单（禁 open/exec/eval/file IO，只许 string/random/struct/math/json/itertools）；
   - 容器内物化新 generator 的 seeds，再跑一轮 60 s fuzz；
   - **精英主义**：只有 revised 单轮 ft 严格优于 incumbent 才保留新 generator，否则回退。
3. **最终配对**：演化出的最优 generator 再独立跑 N=5 次，与 Phase 1 的 baseline 5 次配对，用 `experiments/research/fuzz_stats.compare()` 给 Vargha-Delaney A12 + 单边 Mann-Whitney U。

容器调用全部走 `docker run --rm --network none -v <repo>:/repo -w /repo --entrypoint python3 research-base:m1 ...`。LLM 走 host 本地 Ollama `qwen2.5:7b-instruct-q4_K_M`（`LLMRouter + ModelTier.T2`），无外网。

**Leak discipline**：prompt 里只出现 (a) 当轮 ft 数字，(b) llvm-cov 实际输出的未覆盖函数名（结构覆盖缺口）。没有 CVE id、没有"expected function"、没有触发形状暗示、没有"该崩在哪"。

## 2. 实验结果（cjson-1.7.18，60 s/run，5 repeats/arm，3 evolution rounds）

总耗时 20.3 min。证据落盘 `artifacts/seedloop_evolve_2026-10-15/`。

### 2.1 演化轮次（每轮单跑 ft）

| round | incumbent ft | revised ft | elite 决策 |
|------:|-------------:|-----------:|------------|
| 0     | 5580         | 5677       | kept（新最佳） |
| 1     | 5586         | 5633       | reverted（revised 未超历史最佳 5677） |
| 2     | 5449         | 5683       | kept（新最佳） |

每轮未覆盖函数列表长度 25，三轮完全相同（见 `paired_comparison.json` 的 `uncovered_sample`）。

### 2.2 最终配对对比

| 指标 | baseline（无反馈） | evolved（反馈演化） |
|---|---|---|
| 5 次 ft | 5644, 5654, 5546, 5746, 5627 | 5666, 5596, 5533, 5522, 5768 |
| median | **5644** | **5596** |

统计（`fuzz_stats.compare`，单边 B>A）：

- n_a = n_b = 5
- Vargha-Delaney A12 = **0.40**（< 0.5，方向反了：evolved 比 baseline 还差）
- Mann-Whitney U = 10.0，z = -0.63，one-sided p = **0.735**
- effect_size = "small"，`significant_b_better_at_alpha = false`
- `low_power_warning = true`（n<10）

**结论：在 60 s/run、n=5 的预算下，反馈演化臂没有显著覆盖提升；中位数反而低 48 ft。诚实判定 = 反馈无效（在本配置下）。**

## 3. 为什么是负结果 — 真实原因分析

1. **反馈信号选错了粒度**。`llvm_cov.uncovered` 列出的 25 个函数三轮完全相同，全是 `cJSON_GetObjectItem`、`cJSON_AddItemToObject`、`cJSON_PrintBuffered`、`cJSON_InitHooks` 这类**库对外 API 访问/构造函数**。当前 harness `fuzz_cjson.c` 只调 `cJSON_Parse` + `cJSON_Delete`，从不调这些访问器——它们对本 harness 是**结构性不可达**，再怎么写 JSON seeds 也触发不到。7b 被要求去"覆盖"一批 harness 根本不会调到的函数，反馈信号本质是噪声。
2. **近饱和 corpus**。cJSON 1.7.18 在 60 s 内 baseline ft 已经稳定在 5550–5750 区间（旧 120 s 实验到 5922），libFuzzer + 内置 JSON dictionary 已经把 parse 路径的大部分边摸到了。追加 14 个 LLM 写的合法 JSON seed 对 edge 覆盖的边际贡献被 fuzz 自身的 mutations 淹没。
3. **精英主义基于单跑 ft，方差大**。baseline 5 次的极差是 5746-5546=200 ft；r2 incumbent=5449 本身是个偏低的 outlier，所以 revised=5683 看起来"提升了 234"，但把最优 generator 拿去独立跑 5 次后 median 只有 5596，并不优于 baseline median 5644。这就是 FuzzBench 要求 ≥10 repeats 的原因。
4. **7b 能力有限**。它按骨架填的 14–15 个 JSON bytes 虽然合法，但和默认 seed corpus（`experiments/research/seeds/json/`）的结构多样性高度重叠，没有打开新的分支组合。

## 4. 局限与下一步

- **预算短**：60 s/run 偏短，n=5 统计功效低（`low_power_warning=true`）。要下"无效"结论需要 n≥10、120 s/run 才能真正压住 run-to-run 方差。
- **反馈源要换**：下一轮应该把缺口信号从"整个 cJSON.c 的未覆盖函数"换成 (a) harness 实际 parse 路径上的**未覆盖基本块/边**（libFuzzer `-use_value_profile=1` 或 llvm-cov 的 branch level），或者 (b) 直接读 libFuzzer corpus 的 `coverage/` 目录变化，再或者 (c) 用 `entrypoint_coverage`/`coverage_gaps` 模块筛掉 harness 不可达的 API 函数。
- **generator 搜索空间**：15 个静态 bytes literal 太死。ELFuzz 真正的威力在让 LLM 改 **mutator/grammar** 而不是只写 seed；当前骨架（`out.append(b'...')` ×15）没有随机变异空间，7b 填什么就是什么。
- **扩展到 miniz-3.0.2**：本轮时间预算（20 min/cjson × 2 = 40 min）内未跑，留作下一轮；miniz 的 harness 调用面比 cJSON 窄，同样的"不可达 API"问题可能更严重。

## 5. 复现

```powershell
cd D:\课程设计小学期\VulnAgent
.\.venv\Scripts\python.exe experiments\research\seed_loop_evolve.py `
    --target cjson-1.7.18 --seconds 60 --repeats 5 --rounds 3
```

证据：
- `artifacts/seedloop_evolve_2026-10-15/paired_comparison.json`（含 A12、p、每臂 ft、rounds_log）
- `artifacts/seedloop_evolve_2026-10-15/{baseline,rounds,final_evolved}/**/manifest.json`
- `artifacts/seedloop_evolve_2026-10-15/best_generator.py`（演化三轮后保留的最优 generator）
- `artifacts/seedloop_evolve_2026-10-15/run_stdout.log`

测试：`tests/experiments/test_fuzz_stats.py`、`tests/experiments/test_holdout_track.py` 共 20 passed，未改 `src/vulnagent/contracts/`，未碰 ReplayBackedVerifier。
