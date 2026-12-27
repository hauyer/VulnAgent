# PLAN-02 验收清单（checklist.md）

> 用法：每个 T 开始前勾 §1；提交前勾 §2；每组交付前勾 §3-§8 对应对应章；最后填 §9 汇报模板。
> **任一项打 `☐` 未勾即不得标记完成，也不得进入下一批。**

## 1. 前置检查（每批开跑前一次）

- [ ] 已确认没有 60 分钟 campaign 在跑（`Get-Process` 无 fuzz/7z/rar5 进程）。
- [ ] 已确认本 T 不标 `⛔核`，或已拿到独占窗口。
- [ ] 已确认不涉及 `docker run` / pull / 安装依赖 / 网络下载。
- [ ] 已确认改动范围只在 `spec.md §3 复用矩阵` 允许的落点。
- [ ] 已读取 `AGENTS.md` §7（状态权限）与 §8（Evidence First），确认不越权。
- [ ] `tests/architecture` 当前为绿（作为改动前基线）。

## 2. 每个 T 的通用验收（5 项）

- [ ] 落点与 `tasks.md` 表内 `file:function:line` 一致。
- [ ] 定向测试名一致且 PASS。
- [ ] **反向验收已实际执行**，结果 JSON 已落 `artifacts/`，含 `verify_command`、`exit_code`、`verdict`。
- [ ] 默认关闭时 argv/行为与改动前逐字节一致（golden 或 sha 断言）。
- [ ] `py_compile` 通过；`tests/architecture` 仍绿。

## 3. F01 并行放大

- [ ] F01.1：`workers=0/-1/非整数` 被拒；`workers=1` 的 argv 与现状 SHA 相同。
- [ ] F01.2：同 sha 跨 worker 只留 1 条；同名不同内容留 2 条并按内容 sha 重命名；`crash_manifest.json` 含 `first_seen_worker`。
- [ ] F01.3：三项判据（进程数 / 吞吐比 / loadavg）全部落 JSON；Windows `Get-Counter` 不可用时明确写 `loadavg_source=unavailable`，**没有伪造负载**。
- [ ] F01.3：`workers_max` 受内存护栏约束（`min(16, floor(可用GB/2.5))`）。
- [ ] F01.4：merge 后 corpus 单元数严格不增；`stall` 触发写 `stop_reason=stall`，未写 `completed`。
- [ ] 反向：`workers=2` 吞吐比 <1.3 时输出 `parallel_verified=false` + `throughput_ratio_below_floor`（已实跑）。

## 4. F02 定向 fuzz

- [ ] F02.1：`focus_functions_from_taint` 为纯函数，无 I/O、无全局状态。
- [ ] F02.1：只读 `TaintSummary.status` / `TaintPath.sink`，**文件内不出现字符串 `taint_status`**（`grep` 自查为空）。
- [ ] F02.1：排序键 `(tier_rank, sink.function, path_id)` 已写入代码注释，两次调用逐字段相等。
- [ ] F02.1：`read` / `unknown` 档从不进入 focus。
- [ ] F02.2：默认 `focus_functions=()` 时 argv 与 golden 相等。
- [ ] F02.3：`native.focus = {status, reason, requested, applied, taint_digest, index_digest}` 全部落盘。
- [ ] F02.4：污点不可用时 `degraded=true` 且 reason ∈ 三个固定码；报告投影同步标注。
- [ ] 反向：`status=no_path` 时 `functions==()`、`applied==0`、argv 无 `-focus_function`（已实跑）。
- [ ] `pytest tests/architecture/test_taint_is_annotation_only.py -q` 仍绿（未改其豁免表）。

## 5. F03 字典与值剖面

- [ ] F03.1：`dict.txt` 每个 token 都能在 `dict_provenance.json` 追到 `source_file + offset + sample_sha256`。
- [ ] F03.1：无出处 token 被丢弃并计数；`dict.txt` 为合法 libFuzzer 字典格式。
- [ ] F03.2：`dict_path=None` 时无 `-dict`；坏路径 `native_dict_missing` 拒绝启动。
- [ ] F03.3：开启条件三条全部满足才允许 `-use_value_profile`；默认 False。
- [ ] F03.3：仅 VP 下崩的输入 `value_profile_only_repro=true` 且不进正式 crash 清单、不送 Verification。
- [ ] F03.4：A/B 身份（platform、binary_sha、seed、max_len、时长）全等才允许出结论。
- [ ] 反向：A/B 中 B 更低时 `verdict=regressed` 且 `keep=false`（已实跑）。

## 6. F04 真实语料

- [ ] F04.1：`.uu` 解码用标准库，无新依赖；manifest 每条 `origin="libarchive_test"`。
- [ ] F04.1：`build_corpus.py --verify` 重算 sha 全部一致（篡改检测已实跑）。
- [ ] F04.2：上限生效（单格式 ≤200 / 全池 ≤512 / ≤32 MiB），`truncated` 记录完整。
- [ ] F04.2：同 sha 只留 1 单元；裁剪两次运行结果一致。
- [ ] F04.3：`real_primary` 在 `real_units=0` 时拒绝启动；`synthetic_only` 标 `degraded=true`。
- [ ] F04.4：`corpus_replay.json` 含 `platform`、`binary_sha`、`corpus_sha`；**无**跨平台比较结论。
- [ ] 反向：`corpus_mode=real_primary` + 空真实池 → `real_primary_requires_real_samples`（已实跑）。
- [ ] 口径：报告里"0 崩溃"写成 `no_observation`，未写"无漏洞"。

## 7. F05 换矿与深层分支

- [ ] F05.1：候选表含 `{format, fixtures, parser_lines, audited_here, current_campaign_covered, upstream_traffic}`。
- [ ] F05.1：`upstream_traffic` 全部为 `unverified`，**无**"人流少/多"的断言。
- [ ] F05.2：构建复用 `build_native_campaign`，未新增构建器；smoke `-runs=1` 已跑并落 sha。
- [ ] F05.3：`llvm-cov --version` 为 14.x；版本不符走 `coverage_unavailable`。
- [ ] F05.3：未把 `cov:` 数字写成行覆盖率；未新增计数器。
- [ ] F05.4：`uncovered_sinks` 全部来自 `sink_catalog`；`unknown_functions` 单列，未被硬匹配。
- [ ] 反向：空 profdata → `coverage_unavailable` 而非 `0.0%`（已实跑）。

## 8. F06 交付通道

- [ ] F06.1：manifest 的 `authority` 仅 `local_replay` / `local_differential_patch`；schema 拒绝 `official`。
- [ ] F06.1：缺 `input_sha256` / `build_sha256` / `exit_codes` 任一项即拒绝。
- [ ] F06.2：本地补丁对照只用 `fix_status=fixed_compared_local_patch`、`review_status=replay_confirmed`。
- [ ] F06.2：`notes` 含补丁出处、范围（文件:行）、两侧 exit code。
- [ ] F06.2：`count_course_eligible()` 仍为 0；vvdec 条目 `not_eligible_low_severity`。
- [ ] F06.3：`official_run=null`、`benchmark_official=false`、`course_judge_status ∈ {local_only, not_run}`。
- [ ] F06.3：报告 `status_authority` 无 `official`；无"官方 judge 通过"文案。
- [ ] 反向：注入 `official_run.status="official"` 被拒绝（已实跑）。

## 9. 交付汇报模板（每组一份，必须贴原文而非概述）

```text
1) 组号 / T 数 / 实际完成 T：
2) 复用清单（引用了哪些现成实现，未新增什么）：
3) 每 T 的：落点(file:function:line) / 测试名(PASS) / 验证命令(原样) / 输出摘要(JSON 路径)
4) 反向验收：命令 + 输入 + 实际输出 + verdict（逐条）
5) 默认关闭回归：argv/行为 golden 对比结果
6) 口径声明：本组产生的 no_observation / unknown / unavailable 分别是什么
7) 未完成项与阻塞原因（不得用"基本完成"表述）
8) 与 PLAN-01 的重叠处置确认
```

## 10. 全域红线（每次提交前逐条打勾）

- [ ] 未把 `no_observation` / `unknown` / `unavailable` 折算成 0 / 通过 / 干净。
- [ ] 未新增第二份危险名单（sink 只认 `research/sink_catalog.py`）。
- [ ] 未新增第二份覆盖统计（边只认 `parse_final_stats`/`CoverageReporter`，行覆盖只认 `llvm-cov`）。
- [ ] 所有开关默认关闭且"关闭即回到现状"已用 golden 证明。
- [ ] 未放宽 severity 门槛；`count_course_eligible()` 未变。
- [ ] 未做跨平台 cov/ft 横比（22053 vs 5474 不可比）。
- [ ] 未 `docker run` / pull / 装依赖 / 下载。
- [ ] 未做 git 写操作。
- [ ] 未在 `src/` 新增 `taint_status` 字面量出现点。
- [ ] 未把本地复现/本地补丁差分标成 official。
