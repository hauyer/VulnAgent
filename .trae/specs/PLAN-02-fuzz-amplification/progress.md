# PLAN-02 进度（progress.md）

> 更新：2026-11-05（过夜批）。只记录已发生的事实；每个 T 一个 commit，未提交项单独标注。

## 1. 已完成的 T（按提交顺序，commit sha 可供 `git log` 核对）

| T | 内容 | commit |
|---|---|---|
| F01.1 + F01.2 | `workers` 默认 8、独立进程编排、每 worker 独立 `corpus/w<id>` 与 `crashes/w<id>/`、种子派生、崩溃分组 | `7ad3813` |
| F03.1 | `dict_extract.py` 真实语料字典 + 出处校验，无出处即丢并计数 | `289bdb8` |
| 看门狗批次 | `-timeout=0` + 单调时钟进度停滞看门狗；关闭时 argv 与 golden 逐字符一致 | `60771a0` |
| F01.3 | 最小实测：W=1 5,255.8 exec/s、W=8 22,053.0 exec/s、ratio 4.57 ≥ 1.3 → `parallel_verified=true`；cov 相同，只证吞吐；`hang_detected=0`、`exit 70=0` | 实测产物不入库（`artifacts/native_parallel_f013_2026-11-04/`），spec 已回写 |
| F01.4 | longhaul 合并不变量（`merge_invariant_violated`）与 `stop_reason` 映射 | `83ad91d` |
| F02.1 | `TaintSummary → FocusPlan` 确定性映射（唯一取值来源，不重算污点） | `ebe8539` |
| F02.2 | `FocusPlan` 接进真实 argv；三种关闭态 argv 与 golden 完整列表相等；顺序逐项保持、不去重不排序 | `bd19d4b` |
| F02.3 | `focus_unavailable` 落盘到 `metadata["focus"]` / `metadata["native"]["focus"]`，含 `degraded` | `f86260a` |
| F02.4 | 污点不可用时显式降级：`focus_plan_from_loader` 吞 loader 异常；`degraded_reason` 限定三值 | `c48eccc` |
| F03.2 | `-dict` 接线，默认关闭；不存在/相对路径拒绝（`native_dict_missing`） | `600fded` |
| F03.3 | `-use_value_profile` 三条件门（显式开启 + 探针未报 unrecognized + replay 基线落盘）；仅-VP 崩溃隔离 `value_profile_only_repro=true`，不进候选、不交 Verification | `7541c66` |

## 2. 未完成的 T 与原因

| T | 状态 | 原因 |
|---|---|---|
| F03.4 | **待独占窗口** | A/B 实测需同机同二进制 60 s 两档并独占 CPU；今晚只做代码不占核。脚本与身份校验测试未写。 |
| F04.4 | **待独占窗口** | 重放基线需要 Linux 构建 + 真实运行，需独占核；今晚不做。 |
| F06.1 | 未做（阻断） | spec 指定落点 `tests/unit/cases/test_replay_manifest.py` 与 `src/vulnagent/cases/`，超出今晚允许提交路径（`src/vulnagent/fuzz/*`、`src/vulnagent/fuzz/engines/*`、`tests/unit/fuzz/*`、`tests/architecture/*`）。 |
| F06.2 | 未做（阻断） | 同上；且 `src/vulnagent/cases/case_ledger.py`、`tests/unit/test_case_ledger.py` 已有另一条工作线未提交改动，强行修改会覆盖他人工作。 |
| F06.3 | 未做（阻断） | 落点 `tests/report/*` 与 `src/vulnagent/report/*`，同属非授权路径且已有未提交改动（`generator.py`/`html.py`/`pdf.py`）。 |
| F04.1–F04.3 | 未开始 | 不在今晚授权清单内，由语料线另行推进。 |
| F05.1–F05.4 | 未开始 | 不在今晚授权清单内。 |

## 3. 过夜纪律执行记录

- 每个 T 独立 commit，未 `push`、未 `amend`，未触碰 `artifacts/`、`cases/`、`report/`、`discovery.py`。
- 定向 pytest：F02.4 58 passed；F03.2 51 passed；F03.3 8 passed；全量 `tests/unit/fuzz` 188 passed（1 次）；`tests/architecture/test_native_isolation.py` 6 passed。
- 未为变绿放宽任何断言；F02.4 修正了 `no_path` 的降级口径（`degraded=true` 但 `degraded_reason=""`），理由写在 `focus_plan.py` 与测试注释。

## 4. 遗留口径

- `requested` 只能取 `applied + rejected`（`FocusPlan` 不保留截断前候选数）。
- `-focus_function` 重复传参在真实 libFuzzer 可能只保留最后一个；当前按 spec 逐函数多次传递，未实测。
- F02.1 `reason=taint_summary:budget_exhausted` 与 F02.4 `degraded_reason=taint_budget_exhausted` 双字段并存，前者保持 F02.1 形式，后者限定三值。
- F03.3 的探针与 replay 基线以 metadata 记录事实（`value_profile_probe_output`、`value_profile_replay_baseline_ready`），实际 60 s 探针与 F04.4 落地前门不会打开。
- F06.1–F06.3 需在允许提交 `src/vulnagent/cases/`、`tests/unit/cases/`、`report/`、`tests/report/` 的窗口补做，并先与另一条工作线的未提交改动对齐。
