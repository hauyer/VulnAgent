# AUD-27 泛化修复报告

日期：2026-11-06。范围：修“换库就 0 路径”的预算记账与 sink 登记问题，并用 AUD-26 同一冻结配置复跑盲测。
结论先行：**T2 的预算记账修复生效（libxml2 不再卡在 `max_global_flows`），但两个目标仍为 0 lead、`miss`、无名次。** T3 经证据纠正：真值写点不是宏，而是头文件 inline 函数里的字段写；按 fail-closed 本轮不登记。

## T1 预算消耗计数证据

用默认 caps 重跑同一冻结配置，只在 tracer 外部加观测（`diagnose_budget.py`，不改生产规则）。

### libxml2（1 入口 / 2 源：data、size）

| 全局流 | 耗时 | per_source 路径 | write | read | walks |
|---|---|---|---|---|---|
| 16,384 | 441.8 s | 4,959 | 1,053 | 3,906 | 3,867 |
| 81,920 | 455.4 s | 25,453 | 5,393 | 20,060 | 20,641 |
| 163,840 | 471.8 s | 55,314 | 11,642 | 43,672 | 46,751 |
| 245,760 | 484.5 s | 88,932 | 17,952 | 70,980 | 79,066 |
| 262,143（触发 cap） | ~487 s | — | — | — | — |

- 增长近似线性、无平台期：单个源每 24,576 次流约新增 1,800 条 write 路径（≈0.073 write/流、0.36 总路径/流）。
- `max_edges=32`，长链同时顶到 `max_path_len`。
- 判定：**单源扇出爆炸 + 单链过深，两者都占**；入口只有 1 个，排除“入口太多”。

### quickjs（1 入口）

- `max_path_len` 触发时仅 453 次 walk、1,205 次全局流；`max_edges=32`、函数跨度 33。链的实际构成是 `fuzz_eval.LLVMFuzzerTestOneInput → JS_NewContextRaw → js_mallocz_rt → js_malloc_rt → js_malloc → JS_ThrowOutOfMemory → … → JS_RunGC → gc_free_cycles`。
- 重要细节：链上每个函数跳变通常占 **2 个 step**（`global` + `call_arg`），所以 32 个 edge 约等于 16 个真实调用跳。`max_path_len` 计的是传播步数，不是函数跳数。
- 判定：**纯单链过深**，工作量很小；且深度被“每跳两次计费”放大。

## T2 修复与实测

### 改了什么（`src/vulnagent/research/taint.py`，1 处语义中性改动）

全局流预算改为按 `(function, global)` 每源 trace 去重计费：同一函数重复读取同一全局只计 1 次。taint 命中、`used_global` 标记、路径集合均不变；只改资源记账。

### 否决了什么、为什么

- **调大 cap**：否决，是推迟不是修复。
- **只保留“能到达 sink”的函数（反向裁剪）**：实现后测试暴露语义漏洞——全局变量不是调用图边，`load_global(g_cur) → store_global(g_cur)` 会被误裁，`max_global_flows=0` 的契约测试不再触发。已完整回退，未留在代码里。
- **cap 命中时保留已产路径**：与 `max_paths_per_source=1`、`max_path_len=1` 的既有契约测试冲突，也违反 `budget_exhausted ⇒ paths==()` 红线。

### 实测（同一冻结配置，sha256 未变）

| 目标 | 修复前 | 修复后 | paths | leads | 耗时 |
|---|---|---|---|---|---|
| libxml2 | `max_global_flows` | `max_path_len` | 0 | 0 | 557.73 s（parse 68.21 s） |
| quickjs | `max_path_len` | `max_path_len` | 0 | 0 | 29.44 s |

libxml2 的预算瓶颈已从全局流推进到深度上限；**没有触达第二个 cap 的调参**。仍因 `budget_exhausted` 而 `paths==()`，契约未变。

## T3 “宏内 sink”证据纠正

`t3_quickjs_probe.json` 显示：

- `list.h` 已被正常索引（`__list_add`、`list_add`、`list_add_tail` 均有函数事实），不是“头文件不解析”。
- 真值行 `list.h:51` 位于 `static inline void __list_add`，**不是 `#define` 宏**。
- 该赋值事实为 `kind="assignment"`、`write_targets[0].kind="field"`、`index=null`（`prev->next = el`）。现有 sink 目录只登记 `kind="index"` 的写入；字段写只传播、不产生路径。

所以漏检根因是 **字段写 sink 未登记**。登记它会把所有 `obj->field = expr` 变成 lead，整体改变 lead 集，属于新 sink 规则；本轮按 fail-closed 不登记。

**当前必然漏（明确清单）**

- 所有字段写：`list.h:51-54`（`__list_add`）、`quickjs.c:5574-5575`（`add_gc_object` 的 `h->mark` / `h->gc_obj_type`）。
- 头文件 inline 函数中的字段写（即使该函数已被索引）。
- 未进入 `write_targets` 的写入形态（函数式封装、联合体/位域、汇编）。

## T4 盲测复跑（同一冻结配置）

- 配置：`artifacts/blind_recall_2026-11-06/blind_config.json`，sha256 `DC3B0335BE31395A913D9023CCFE559B36E8B327776AA8ACAB8BC3915415CFFA`（与首轮一致，未改）。
- libxml2：lead 0，`miss`，名次无（0 lead）；`budget_exhausted:max_path_len`。
- quickjs：lead 0，`miss`，名次无；`budget_exhausted:max_path_len`。
- 比对产物：`artifacts/blind_recall_2026-11-06/verdict.json`（round1 / round2 并列）。

**如实报 0，没有放松判定。**

## 回归

- libarchive baseline：`path_found`，**369 leads**，与 AUD-25 的 lead 数一致；改动只涉及预算计数器，路径构造与排序未触碰。
- 开卷 4/4 `exact`：ghostscript-44034（1019 路径/73 lead）、ghostscript-44034-real-entry（114/27）、libmspack-2004-chmd（323/47）、vvdec-3.1.0-rbsp（375/43），均 `exact_at_lead=True`。
- 全量 `tests/research` + `tests/architecture`：**718 passed, 1 skipped**（146.86 s）；`test_taint_budget.py` 的 caps fail-closed 断言全部保持。
- `budget_exhausted ⇒ paths==()` 与三态契约保持不变。

## 剩余限制与下一步（不在本轮静默做）

1. **深度 cap**：libxml2/quickjs 都停在 `max_path_len=32`。继续修需要契约层决定（例如区分“搜索被裁剪但已有路径”的新状态），不能在不改契约测试的前提下偷偷放宽。
2. **字段写 sink**：需要独立 spec，登记 `obj->field = expr` 并接受 lead 集整体变化；本轮 fail-closed 未做。
3. 盲测召回仍为 0：**当前引擎在换库场景下还不能把真实漏洞行放进 lead 集**，根因已从“全局流预算”收敛到“深度上限 + 字段写 sink”两个具体缺口。
