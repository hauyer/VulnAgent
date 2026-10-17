# W8 统计方法修正：FuzzBench 级、可解释的能力对照

日期：2026-10-16。范围严格限定在统计对照链，未触碰 automation/、verification/、report/、research/cve_lookup.py、bootstrap.py、harness 相关文件。

## 1. 改了什么

### 1.1 正式权威实现 `src/vulnagent/fuzz/stats_report.py`

旧实现的三处已确认缺陷全部修复：

1. **错误 p 值公式**。旧第 101 行 `p = 2*(1-min(|z|,3)/3)` 在 z=0 时得到 p=2，不是合法概率。删除手写 z/p，改为调用 `scipy.stats.mannwhitneyu(..., alternative="two-sided")`；scipy 自动选择 exact/asymptotic 并做 tie/rank 校正与连续性校正。p 统一 clamp 到 [0,1]；全相等（零方差）时 scipy 返回 NaN，归 1.0（无任何差异证据）。
2. **ties 未按秩处理**。旧 `u = wins` 只数严格胜出。现在 A12 按定义逐对计算：treatment>control 记 1、== 记 0.5、< 记 0，除以 n1*n2；这与 scipy 的 U_treatment/(n1*n2) 恒等。ties 方差校正由 scipy 完成。
3. **小样本假效应量**。n<10 或空臂时，`a12/mann_whitney_u/p_value_approx` 返回 **None**（不再写 0.0 造成“明显更差”的错觉），新增 `computable: bool=False` 字段区分“不可计算/探索性”与“计算出 p=1.0（无差异证据）”。中位数、失败率和由中位数推出的方向仍作为描述量返回。

新增内容：

- `a12_effect_size(control, treatment)`：公开的精确 Vargha-Delaney A12。
- `compare_paired(baseline, treatment, ...)`：配对设计入口，用 `scipy.stats.wilcoxon`，报告中位数差 `median_difference`；配对数据不再塞进两组接口。
- `a12_ci`：n 足够时用固定种子（seed=20261016）的 2000 次 percentile bootstrap 给 A12 的 95% 区间，不可计算时为 None。
- `MIN_PER_ARM=10`（FuzzBench 门槛）。
- 方向 `direction` 在可计算时由 A12 相对 0.5 决定；**禁止看到 A12<0.5 后反转检验方向**。`significant` 只用双侧 p。
- docstring 明确独立性语义：一次 campaign 的多个 episode 不是多个独立样本，调用方须先把一次 campaign 折叠成一个数再比较；本函数不主动聚合 episode。

### 1.2 实验入口薄转发 `experiments/research/fuzz_stats.py`

删除文件内第二套手写 MWU/z/p 算法，改为转发正式实现：

- `vargha_delaney_a12(a, b)` → `stats_report.a12_effect_size(control=a, treatment=b)`（P(B>A)+0.5P(B==A)，空输入仍抛 ValueError）。
- `mann_whitney_u(a, b)` → `stats_report._twosided_mwu` 取 U_B 与双侧 p；返回的 z 仅为 tie 校正后的展示量，显著性一律用 p。
- `median_sorted/median` 保留（标准中位数，非争议算法）。
- `compare(a, b, alpha=0.05)` 保持旧 dict 键（`a12_b_gt_a`/`one_sided_p`/`verdict` 等）供 `seed_loop_evolve.py` 消费，但数字全部来自 scipy 权威实现；`significant_b_better_at_alpha = (p<alpha) and (a12>0.5)`，A12<0.5 永远不能被转写成 B 更好（cJSON 负结果保留）。
- `load_samples`/manifest 提取/CLI `main` 保持不变（数据装载，不是统计算法）。
- docstring 删除“no scipy / stdlib-only”说法。

### 1.3 消费者同步

- `src/vulnagent/agent_runtime/transcendence_tools.py::_stats_compare`：输出新增 `computable`、`direction`；注释说明 a12/u/p 在门槛下为 null（JSON null），调用方不得当 0.0。
- `src/vulnagent/runtime/longhaul_runner.py`：仅透传 StatsReport，无字段格式化，核对后无需改动（其 10 次合成运行 n=10，a12=1.0）。

## 2. SciPy 版本与依赖分组

- 安装版本：**scipy 1.18.1**（拉入 numpy 2.5.4），cp313 win_amd64。
- pyproject.toml 位置：放入**主 `[project] dependencies`**（不是 extras）。理由：`stats_report.py` 在主运行路径上（`agent_runtime/transcendence_tools.py` 与 `runtime/longhaul_runner.py` 导入），且 scipy 是 MWU/Wilcoxon 的**计算引擎**而非仅交叉核对工具——按计划 W8 开发要求第 2 条“用 SciPy 正确计算”，不满足“仅统计对照用可入 extras”的前提。约束写法：`"scipy>=1.14,<2"`。模块导入仍做了 try/except 防御性降级（scipy 缺失时 computable=False）。

## 3. 与 SciPy 交叉核对结果

参数化测试 `tests/unit/test_stats_report.py::TestSciPyCrossCheck` 在以下数据上逐对比对：

- 完全分离组 [100]*10 vs [200]*10；
- 全相等组 [7]*10 vs [7]*10（scipy p=NaN → 归 1.0）；
- 组内含重复值的混合数据；
- 不等组（12 vs 10，均过 n>=10 门槛）。

断言：本实现的 `mann_whitney_u` 与直接 `scipy.stats.mannwhitneyu(treatment, control, alternative="two-sided").statistic` 一致；`p_value_approx` 与 scipy 双侧 p 一致（容差 rel=1e-9/abs=1e-12）；`a12 == U_treatment/(n1*n2)`；`significant == (p<0.05)`。

边界断言：

- p∈[0,1]，且 p 永不为 2（旧 bug 回归）；
- ties 用例 U 与 scipy midrank U 一致（treatment=[5]*10 vs control=1..10：U=45.0、A12=0.45，证明 ties 计半权而非严格胜场）；
- 空臂/空两侧臂：computable=False、效应量 None；
- n<10：computable=False、a12/p 为 None、不显著，但中位数与方向保留；
- 配对接口 compare_paired 与 `scipy.stats.wilcoxon` p 一致；配对时 a12=None（A12 是非配对效应量）。

## 4. 消费者兼容性

- `tests/unit/test_longhaul_runner.py`（n=10、a12>0）通过；
- `tests/unit/test_transcendence_integration.py::test_stats_compare_callable`（a12>0.5、n=10）通过；
- `tests/integration/test_transcendence_closed_loop.py`（a12>0.5）通过；
- `tests/unit/test_wp6_campaign_convergence.py::TestSingleStatsImplementation`（中位数/方向/失败率，小样本不显著）通过；
- `tests/experiments/test_fuzz_stats.py`（A12 严格占优/0.5/0.875、分离组 p<0.01、同组 p>0.4、cJSON 中位数 6769.0/6591.5 与 A12=0.20 不显著、低功率警告、空输入 ValueError）通过；
- `tests/research/test_batch_f_stats.py`（偶数中位数、cJSON v2 重算）通过。

## 5. 测试命令与结果（本次）

- `pytest tests/unit/test_stats_report.py tests/unit/test_wp6_campaign_convergence.py tests/unit/test_longhaul_runner.py tests/unit/test_transcendence_integration.py tests/integration/test_transcendence_closed_loop.py tests/experiments/test_fuzz_stats.py tests/research/test_batch_f_stats.py` → **61 passed**。
- `pytest tests/contracts tests/architecture` → **46 passed**。
- 全量 `pytest`（独立 `--basetemp`）：见回复结论。

## 6. 剩余限制

1. `experiments/research/run_paired_seed_experiment.py:43` 仍自带一份局部 `mann_whitney_u`（未 import fuzz_stats，也不在本次 owning 范围），属待收敛的第二处局部统计；未改以免与并行代理冲突。
2. bootstrap CI 为固定种子的 percentile 区间，样本量极大时区间偏窄；n 不足时为 None。
3. scipy 缺失时 `compare_arms/compare_paired` 优雅降级为 computable=False（不崩溃），但课程环境已安装 scipy 主依赖，此分支仅 stripped install 触发。
4. 配对效应量目前报告中位数差，未报告 rank-biserial 相关；如需可后续补。
5. 未启动课程测试集/Benchmark（遵守 AGENTS.md 第 11 节与用户暂缓安排）。
