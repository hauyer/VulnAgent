# 官方 judge 路径完整性修复（2026-12-13）

本文件记录一次评估证据纠错：Stage 5 的 27 个 ARVO manifest 中有 **12 个**
`judge_rejected` 并不是官方 judge 的结论，而是空 judge 路径导致的 Python 启动错误。

## 1. 现象与根因

Stage 5 日志里出现过：

```text
python.exe '' <poc.bin> --task arvo:18140
python.exe: can't find '__main__' module in 'D:\...\VulnAgent'
```

`course_arvo_campaign.DEFAULT_JUDGE` 默认取 `VULNAGENT_COURSE_JUDGE_PATH`；变量未设置时为空。
`build_judge_cmd()` 仍把空字符串放进 argv，于是实际执行的是
`python "" <poc> --task ...`。campaign 只看到 judge 进程非零退出，就把结果写成
`judge_rejected`，把“没有执行 judge”伪装成“judge 拒绝”。

## 2. 修复

- `ArvoCaseRunner._run_judge()`：空/空白 judge 路径不再启动子进程，写入
  `judge_path_missing`，`step_status["judge"]` 记为 `unavailable`，返回 `(None, 诊断文本)`。
- `_gate_and_judge()`：`judge` 状态为 `unavailable` 时，acceptance 记为
  `judge_unavailable`，不进入 `judge_verdict()`，不再产生 `judge_rejected`。
- CLI `main()`：`--judge` 为空时在启动任何目标前 `parser.error`，要求显式传入
  `--judge` 或设置 `VULNAGENT_COURSE_JUDGE_PATH`。
- 历史 manifest 不重写；新增只读审计脚本 `experiments/audit_arvo_judge_path.py`，
  按 `judge_stdout.txt` 中的空路径错误标记 `judge_path_invalid`，并给出
  `corrected_acceptance=judge_unavailable`。

## 3. Stage 5 审计结果

命令：

```text
python experiments/audit_arvo_judge_path.py \
  --root artifacts/stage5_ablation_matrix_2026-12
```

输出：`judge_path_audit.json`、`judge_path_audit.md`（均位于该矩阵目录）。

| target | manifests | 无效 judge 路径 | 原 acceptance | 修正后 |
| --- | ---: | ---: | --- | --- |
| arvo:18140 | 9 | 9 | 9 × `judge_rejected` | 9 × `judge_unavailable` |
| arvo:395207094 | 9 | 3 | 1 pass / 1 harness_noise / 4 judge_rejected / 3 no_crash | 1 pass / 1 harness_noise / 1 judge_rejected / 3 judge_unavailable / 3 no_crash |
| arvo:42123 | 9 | 0 | 8 pass / 1 no_crash | 不变 |

因此：

- **arvo:18140 的“九轮 0 通过 / harness 自拒绝”结论作废**。九次运行都未执行官方 judge；
  4 字节 `skipSpaces` 崩溃是否为目标 bug 无法由这些 manifest 判定。该靶仍未评估。
- **arvo:395207094 的 `no_dict 0/3` 不是三次真实拒绝**：run1 是真拒绝，run2/run3 是
  judge 不可用；`all_on` 的 1/3 中也有一轮不可用。覆盖结论仍可读，通过数结论不完整。
- **arvo:42123 不受影响**：8 次通过和 1 次 no_crash 都是有效观测。

## 4. 验证与边界

- `tests/benchmark_course/test_course_arvo_campaign.py` 新增：
  - 空路径返回 `judge_unavailable` 且不调用 command runner；
  - `_gate_and_judge()` 将空路径映射为 `judge_unavailable`；
  - CLI 空 `--judge` 在启动前退出。
- `tests/unit/test_arvo_judge_path_audit.py` 覆盖审计分类与报告渲染。
- 定向回归：**53 passed**（`test_course_arvo_campaign.py` + 审计测试）。
- 最终全仓：**5905 collected / 5893 passed / 12 skipped / 0 failed**（1594.82s）；
  `tests/contracts tests/architecture` **112 passed**。日志：
  `pytest-final-judge-full.log`、`pytest-final-judge-collect.log`、
  `pytest-final-judge-contracts-architecture.log`。
- 本轮没有 Docker、没有重新运行真实目标、没有重新执行官方 judge；修正只是把
  “未执行”从“拒绝”中分离出来，不把任何 `judge_unavailable` 当成通过。
- 后续真实复测必须显式提供有效 `--judge` / `VULNAGENT_COURSE_JUDGE_PATH`，否则 CLI 拒绝启动。
