# 18 · 函数级未覆盖反馈 LLM seed loop 配对实验（pugixml-1.14，n=3）

日期：2026-10-15  ｜  分支：`feature/0day-harness`  ｜  代码版本：包元数据 `0.4.0`
运行身份：本机 Windows + Docker Desktop，容器 `research-base:m1`，fuzz 一律 `--network none`。

## 1. 目的

commit b4616c7 把 parent-hash 轨迹和 llvm-cov 未覆盖函数名接进了
`experiments/research/run_llm_seed_loop.py` 的 LLM prompt。本实验做一次 n≥3 的
FuzzBench 风格配对实验，比较两组在同一预算下的最终 edge coverage（ft）：

- **no-llm 基线**：`--mode no-llm`，纯 libFuzzer，无 LLM 介入。
- **llm 反馈组**：`--mode llm`，stall 时把真实 llvm-cov `uncovered` 函数名喂给本地
  Ollama 7b，由它写 `generate() -> list[bytes]` 种子脚本，宿主 AST 校验后在隔离容器里
  物化种子、跑探测 episode，ft 上涨才存活进语料。

## 2. 方法与参数

直接复用 `run_llm_seed_loop.py`（不使用旧的 `run_paired_seed_experiment.py`，那个脚本
是硬编码 cJSON prompt、max_tokens=512 的老路子，不经过新的 llvm-cov 反馈路径）。

每个 repeat 串行跑两组，共 3 repeats：

```
.\\.venv\\Scripts\\python.exe experiments\\research\\run_llm_seed_loop.py \
    --target pugixml-1.14 --episodes 5 --seconds 30 --mode no-llm
.\\.venv\\Scripts\\python.exe experiments\\research\\run_llm_seed_loop.py \
    --target pugixml-1.14 --episodes 5 --seconds 30 --mode llm
```

- 模型：Ollama `qwen2.5:7b-instruct-q4_K_M`。
- stall 判定：`--stall-k 2 --min-growth-pct 0.02`（连续 2 个 episode 相对此前最大 ft
  增长 <2% 即判 stall，触发一次 LLM 调用）。
- `--max-tokens 1024`（脚本默认；旧值 640 曾把 7b 生成截断在 `generate()` 中途）。
- 每组每 repeat 的指标 = 最后一个 episode 的 `ft_series[-1]`。
- 墙钟：17:10:02 → 17:38:55（本机 +08:00），约 29 分钟。

每个 episode 是一次独立的 30s libFuzzer 运行（`ep_workdir` 每次新生成，语料不跨
episode 累积，仅经 LLM 存活种子桥接），因此 ft 序列本身带运行间噪声，这是设计使然。

## 3. 原始结果（3×2）

| repeat | no-llm ft | no-llm 系列 | llm ft | llm 系列 | delta(llm−no) | llm 调用/失败/注入/存活 |
|---|---|---|---|---|---|---|
| r1 | 6486 | [6404,6497,6298,6361,**6486**] | 6355 | [6438,6547,6425,6418,**6355**] | −131 | 3 / 3 / 0 / 0 |
| r2 | 6366 | [6468,6353,6233,6465,**6366**] | 6420 | [6440,6393,6626,6613,**6420**] | +54 | 1 / 1 / 0 / 0 |
| r3 | 6523 | [6678,6471,6579,6437,**6523**] | 6466 | [6427,6540,6648,6570,**6466**] | −57 | 2 / 2 / 0 / 0 |

- no-llm 组 ft：[6486, 6366, 6523]，中位数 **6486**。
- llm 组 ft：[6355, 6420, 6466]，中位数 **6420**。
- 崩溃数（所有 6 个 run 合计）：**0**。
- LLM 脚本调用合计 **6** 次（3+1+2），失败 **6** 次，物化种子 **0**，存活 **0**。

run JSON（均在 `artifacts/holdout/llm_seed_loop/`，被 .gitignore 不入库）：

- r1 no-llm `llmseed-9548d48a2f.json`
- r1 llm   `llmseed-03f8f0c8e7.json`
- r2 no-llm `llmseed-230874fdbf.json`
- r2 llm   `llmseed-b29170ac33.json`
- r3 no-llm `llmseed-72eb6734e7.json`
- r3 llm   `llmseed-59dfb2a1a4.json`

## 4. 统计（双侧 Mann-Whitney U）

把 no-llm 记为 A、llm 记为 B：

- 合并秩：6355(B)=1, 6366(A)=2, 6420(B)=3, 6466(B)=4, 6486(A)=5, 6523(A)=6。
- `rankSumA=13`，`rankSumB=8`；`U_A=7`，`U_B=2`，`U_min=2`。
- 小样本精确双侧 p（n1=n2=3，枚举 C(6,3)=20 种秩分配，极端 8/20）：**p = 0.40**。
- 正态近似双侧 p：z=1.091，**p ≈ 0.275**。
- Vargha-Delaney A12(B>A) = 2/9 ≈ **0.222**（llm 在 9 对里只赢 2 对）。

**结论：p > 0.05，不显著。** 而且点估计方向是 llm 中位数略低于 no-llm（6420 vs
6486，−66）。这不是“反馈无效但方向中性”，而是“llm 组根本没吃到任何种子”——见下节。

## 5. 反馈管线是否真的把未覆盖函数名喂进了 prompt

是。两个 llm run 的 `round_rec` 里都非空，是真实的 pugixml C++ mangled 符号，例如
（来自 `llmseed-03f8f0c8e7.json` 与 `llmseed-59dfb2a1a4.json`）：

```
_ZN4pugi10xml_writerD2Ev                       # pugi::xml_writer::~xml_writer()
_ZN4pugi15xml_writer_fileC2EPv                 # pugi::xml_writer_file::xml_writer_file(void*)
_ZN4pugi15xml_writer_file5writeEPKvm            # pugi::xml_writer_file::write(const void*, unsigned long)
_ZN4pugi17xml_writer_streamC2ERSo              # pugi::xml_writer_stream::xml_writer_stream(std::ostream&)
_ZN4pugi15xml_tree_walkerC2Ev / D2Ev            # pugi::xml_tree_walker 构造/析构
_ZN4pugi15xml_tree_walker5beginERNS_8xml_nodeE # pugi::xml_tree_walker::begin(xml_node&)
_ZNK4pugi13xml_attribute6as_intEi             # pugi::xml_attribute::as_int(int) const
_ZNK4pugi13xml_attribute9as_stringEPKc          # pugi::xml_attribute::as_string(const char*) const
```

每条 stall 记录同时带 `coverage_gap` 一行摘要，例如
`"edge features = 6425 (running max 6547), recent growth -1.86% — saturated."`。
说明 `extract_uncovered_functions` 从容器 manifest 的 `llvm_cov.uncovered` 取到了
真实函数名、经 `summarize_gap` → `EvolutionContext.render_feedback` 进了 prompt；
块缺失时返回空列表、不造名，这一行为符合契约。

## 6. 诚实的异常 / 现象（未改生产代码）

6 次 LLM 生成**全部**被宿主 AST 门拦下，一次都没物化出种子：

- 报错集中为 `syntax error: unterminated string literal (detected at line 1/3)`
  和 `syntax error: invalid syntax (line 1)`。
- `meta.raw_len` ≈ 2924–3080 字符，`code_len` 与 `raw_len` 相等——输出在字符串
  字面量中途截断，不是完整脚本。

因为 `seeds_injected=0`、`seeds_survived=0`，llm 组实际等于“no-llm + 额外墙钟”，
两组的 ft 差异纯粹是运行间噪声。本实验因此**不能**对“函数级反馈能否带来覆盖增益”
下肯定结论；它只证明了两件事：(a) 反馈管线端到端能把真实未覆盖函数名送到 prompt；
(b) 在当前 7b + `max_tokens 1024` + 该 prompt 模板下，模型产出合法 Python 种子
脚本的成功率是 0/6。这是待排查的真实现象（疑似输出长度/截断或模板引导问题），
按任务要求本次只记录、不顺手改 `run_llm_seed_loop.py`。

## 7. 与旧 cjson 结果对比

| 目标 | n/组 | 预算 | no-llm 中位数 | llm 中位数 | 双侧 p | 显著？ |
|---|---|---|---|---|---|---|
| cjson-1.7.18（旧，硬编码 prompt） | 3 | 6×25s | — | — | ≈0.275 | 否 |
| pugixml-1.14（本次，llvm-cov 反馈） | 3 | 5×30s | 6486 | 6420 | 精确 0.40 / 正态 0.275 | 否 |

两次都不显著。但本次的不显著有明确技术原因（6/6 脚本被拒），不能等同于“反馈
无效”；也不能反过来因为管线打通就宣称有效。

## 8. 局限

1. **n=3 功率极低**：FuzzBench 惯例要每组 ≥10 次；n=3 时双侧检验最小可能 p 也
   只有 0.1（最极端 1/20 的双侧），基本检测不出中小效应。
2. **pugixml 是否真未饱和**：30s×5 的短预算下 ft 在 6233–6678 之间抖动，看不到
   长程饱和曲线；本实验的“stall”是相对 30s 短窗判出的，不是全局饱和。
3. **max_tokens=1024 的影响**：从 512/640 提到 1024 后，raw_len 仍卡在 ~3000
   字符截断，问题没解决；这是当前最主要的失败模式。
4. **背景噪声**：实验期间有另一个进程在 churn 独立的 holdout fuzz 容器（cjson/yajl），
   各容器虽有 `--cpus 2` 限制，但仍可能抬升运行间方差。
5. 未启动课程测试集 / Benchmark / 符号执行 / 公网扫描，符合当前安排。

## 9. 一句话结论

函数级未覆盖反馈的**数据通路已验证可用**（真实 pugixml 函数名进了 prompt），但本次
 n=3 配对实验**未观察到覆盖增益，p=0.40（精确）/0.275（正态），不显著**；且 llm 组
6/6 次种子脚本被宿主语法门拒绝、零注入，差异纯属噪声。在修好 7b 脚本生成成功率
之前，不应声称该反馈带来覆盖提升。
