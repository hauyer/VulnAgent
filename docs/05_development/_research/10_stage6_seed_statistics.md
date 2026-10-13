# 阶段6 实证：合法种子库对 libyaml 边覆盖的提升（FuzzBench 口径重复实验）

日期：2026-10-13（UTC-7）
分支：`feature/0day-harness`
镜像：`research-base:m1`（digest `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`）
网络：容器 `--network none`；Sanitizer：`-O1 -fsanitize=address,undefined`（clang-18）
工具：`experiments/research/fuzz_stats.py`（Vargha–Delaney Â₁₂ + Mann–Whitney U 单侧 p，纯 stdlib）

> 诚实声明：本文只证明"把结构化目标准确格式的合法种子喂进去"能显著提升边覆盖与吞吐；**不声称发现任何新漏洞**。10 次 campaign 均 0 崩溃。覆盖提升是"破撞顶"的必要非充分条件。

---

## 1. 问题与改动

阶段4 longhaul 实测发现：libyaml 的 `seed_dir` 在配置中被错误映射到 `seeds/json`（`holdout_targets.yaml` 原第 125 行），且 `seeds/yaml/` 目录根本不存在。JSON 形态种子在 YAML 状态机入口大量被拒，后期 ft 从 40879 掉到 ~29000（见 `07_longhaul_round2_results.md`）。

阶段6 改动（纯只读数据 + 一行配置 + 一个统计工具，不碰冻结契约）：

1. 新建 `experiments/research/seeds/yaml/` 16 个合法 YAML（map/seq/嵌套/标量样式/锚点别名/标签/流式/多文档/注释/深嵌套/转义 unicode/数字边界/大序列 19.7KB/长标量/多键 6.4KB/锚点链），全部经 PyYAML FullLoader 解析通过。
2. 扩充 `seeds/json` 6→14（深嵌套/转义 unicode/数字边界/空原子/重复键/大数组/大对象/长字符串）。
3. 扩充 `seeds/xml` 4→10（DOCTYPE 实体/命名空间/PI+CDATA/深嵌套/多属性/大文本）。
4. 扩充 `seeds/zip` 3→7（新增 4 个真实 `PK\x03\x04` zip：hello/多文件/大成员/STORED，原 3 个为 raw deflate）。
5. `configs/research/holdout_targets.yaml` 中 libyaml-0.2.5 的 `seed_dir` 由 `seeds/json` 改为 `seeds/yaml`。
6. 新增 `experiments/research/fuzz_stats.py` + `tests/experiments/test_fuzz_stats.py`（7 单测）。

## 2. 实验设计（配对重复）

- 同一 harness（`fuzz_yaml.c`）、同一 libyaml-0.2.5 源码、同一 `fuzz_target` 二进制（两臂文件大小一致 6545248 B）、同一 `-max_len=65536`、同一 token 字典、同一机器同一镜像。
- 唯一变量：初始语料。基线臂 = 旧映射的 `seeds/json`（6 条）；改进臂 = 新 `seeds/yaml`（16 条）。
- 每臂 5 次独立 campaign（libFuzzer 随机种子），每次 `-max_total_time=60`，每次使用全新空输出语料 + 对应只读种子语料，保证重复独立。
- 指标：`ft`（libFuzzer 边覆盖特征数，最终统计 `ft:`）、`runs`（`stat::number_of_executed_units` 执行次数）。

原始数据（gitignored 工件 `artifacts/holdout/work/_seed_cmp_{baseline,improved}/.../rep_1..5/rep.log`）：

| rep | baseline ft | improved ft | baseline runs | improved runs |
|---|---|---|---|---|
| 1 | 30002 | 37825 | 36103 | 55968 |
| 2 | 30470 | 37178 | 39138 | 60931 |
| 3 | 28974 | 37033 | 33580 | 58235 |
| 4 | 30514 | 37919 | 43236 | 64064 |
| 5 | 29438 | 37270 | 34004 | 53209 |

10 次 campaign 全部正常 DONE，**0 个 ASan/LSan/UBSan 报告、0 个 harness 自崩**。

## 3. 统计结果（`fuzz_stats.py`，n=5/臂）

边覆盖 ft：

```
median baseline 30002 -> median improved 37270
A12(B>A) = 1.0000   Mann-Whitney U = 25.0   z = 2.5067
one-sided p = 0.006093   effect = large   significant = true
```

吞吐 runs：

```
median baseline 36103 -> median improved 58235
A12(B>A) = 1.0000   Mann-Whitney U = 25.0   z = 2.5067
one-sided p = 0.006093   effect = large   significant = true
```

- 两臂分布**完全不重叠**：基线最大 ft=30514 < 改进最小 ft=37033，故 Â₁₂=1（任意一次改进臂都优于任意一次基线臂）。
- 边覆盖中位数 +24.2%（30002→37270）；吞吐中位数 +61.3%（36103→58235）。
- 单侧 p=0.0061。
- 工具如实标注 `low_power_warning=true`（n=5 < FuzzBench 推荐的 10），这是小样本限制；但完全分离使该效应在 n=5 下仍稳健（该样本量下理论最小单侧 p 即 0.004）。

## 4. 机理解释

合法 YAML 种子能被解析器接受，直接进入 block/flow 映射、序列、锚点/别名、多文档、标量状态机等更深路径；JSON 形态种子要么在语法层被拒、要么只触发少量错误处理分支。合法种子同时提高吞吐（解析成功路径比报错路径更快、更易产生新特征），故 runs 与 ft 同向上升。

## 5. 局限与下一步

1. n=5 为小样本；M1 按 FuzzBench 口径补到 n≥10（当前结论方向已明确、完全分离）。
2. 覆盖提升尚未转化为崩溃——合法种子解决"打到代码"，"触发缺陷"还需结构保持变异（grammaringator custom mutator）与可达性驱动 seed（P1/P2）。
3. 只对 libyaml 做了严格配对；json/xml/zip 语料扩充做了同一 harness 120s 冒烟（改进臂 ft=40923、runs=133651，0 崩溃/0 自崩），未做配对重复，按数据而非显著性采信。
4. 本实验不含任何答案信息（仅公开合法格式语料），不触发 holdout 泄漏。
