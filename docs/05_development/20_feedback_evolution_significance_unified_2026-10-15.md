# Feedback 演化显著性统一结论（cjson n=10 + pugixml n=3/5）

日期：2026-10-15　分支 `feature/0day-harness`

## 一句话结论

**在已饱和的 cjson 上，LLM 反馈演化臂不仅没提升覆盖，反而显著更差（中位 6603 vs 基线 6796，A12=0.2，单侧 p≈0.02）。** 这不是"没测出来"，是"测出来有反作用"。未饱和目标 pugixml 的 post-fix n=5 配对实验因 CPU 排队尚未跑完，是下一个判定点。

## 三次配对实验汇总

| 实验 | 目标 | n | 预算 | 脚本成功率 | 基线中位 | LLM 中位 | A12(LLM>base) | Mann-Whitney p | 结论 |
|---|---|---|---|---|---|---|---|---|---|
| 旧 seed-loop cjson | cjson-1.7.18 | 3 | 25s×3 ep | — | 5617 | 5408 | — | 0.275（双侧） | 不显著（饱和目标） |
| pugixml pre-fix | pugixml-1.14 | 3 | 30s×5 ep | 0/6 (0%) | 6486 | 6420 | 0.222 | 0.40（精确双侧） | 不显著，但 llm 组零注入 |
| **cjson v2_routesAB** | cjson-1.7.18 | 10 | 120s/run | ~80%（3 轮中 1 轮 AST 拒） | **6796** | **6603** | **0.20** | **z=-2.31，单侧 p=0.011** | **LLM 臂显著更差** |

## cjson v2_routesAB 原始数据

**基线（no-LLM）10 次**：[6894, 7222, 7016, 6869, 6660, 6622, 6742, 6621, 6559, 6796]，中位 6796。

**演化臂（LLM feedback + few-shot + reachable filter）10 次**：[6578, 6624, 6580, 6771, 6748, 6603, 6488, 6402, 6552, 6664]，中位 6603。

统计：Mann-Whitney U=20，z=-2.306，A12(B>A)=0.20（效应量大），`significant_b_better_at_alpha=false`。脚本生成：3 轮演化中 r0 revision 被 AST 门拒、r1 revised 涨 167 ft（6522→6689）、r2 revised 跌 250 ft（6771→6521）；最终 best generator 在 10 次独立复跑里稳定产出 ft≈6600，低于基线 6796。

reachable_uncovered 从 raw_uncovered=65 粗滤到 **3**——粗过滤在 cjson 上把几乎所有函数都滤掉了，LLM 实际只看到 3 个候选函数。

## 为什么 LLM 臂反而更差（诚实分析）

1. **cjson 已饱和**：基线 120s 能到 6600-7200 ft，边际收益递减。LLM 产的 ~14 个种子不贡献新边，却占了初始 corpus 位置和部分预算。
2. **reachable filter 太狠**：65→3，LLM 几乎没东西可瞄准；3 轮演化中只有 r1 revision 涨了一次，r2 还跌了。
3. **脚本内容同质化**：冒烟已发现 7b 在 few-shot 下产的都是"嵌套深度递增 + 一个未闭合"同构输入，多样性不足。
4. **cjson harness 入口窄**：harness 只调 `cJSON_Parse` + `cJSON_Delete`，reachable surface 本来就小，LLM 能贡献的新边空间有限。

## 对 pugixml 的预期与下一步

pugixml 之前 ft~6500 还在涨（未饱和），reachable surface 比 cjson 大（XML parser 状态机更深）。post-fix（few-shot + max_tokens=2048 + reachable filter）的 pugixml n=5 配对实验在 CPU 排队后启动，是判定"LLM feedback 是否在未饱和目标上真有用"的关键。

**如果 pugixml post-fix 仍不显著或更差**：结论就是 7b 本地模型 + 120s 预算下，LLM seed 生成器在本系统里不产生可测量覆盖增益，应把精力转向 (a) 真实 call graph 可达性（替代粗过滤）、(b) 更长预算 / 更未饱和目标（如 wasm3、QuickJS）、(c) 结构感知 mutator 而非 LLM 产种子。

## 证据路径

- cjson v2：`artifacts/seedloop_evolve_2026-10-15/v2_run2.log`、`v2_routesAB/final_evolved/rep*/`、`v2_routesAB/best_generator.py`
- pugixml pre-fix：`artifacts/holdout/llm_seed_loop/llmseed-{03f8f0c8e7,59dfb2a1a4,b29170ac33,...}.json`（commit `3d68cfa`）
- 代码：`0e82575`（few-shot + filter）、`b4616c7`（parent-hash）、`f4805f4`（llvm-cov）
