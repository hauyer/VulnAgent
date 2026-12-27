# 未跟踪/未提交项清单与处置（2026-11-07）

本文件回答三件事：仓库里现在多出什么、哪些已经提交、哪些故意不提交以及为什么。
所有数字来自 `git ls-files -o --exclude-standard` 逐文件统计，明细见
[UNTRACKED_SUMMARY.txt](UNTRACKED_SUMMARY.txt)（同目录，含 2,121 个三级路径分组）。

## 0. 口径与快照

| 项 | 值 | 来源 |
|---|---|---|
| `git status --porcelain` 的 `??` 条目数 | 1,239（整目录被折叠成一条） | `git status --porcelain` |
| 未跟踪文件（逐文件展开） | **376,797**（00:54 复核；快照 375,925） | `git ls-files -o --exclude-standard` |
| 未跟踪文件总字节 | **9,690,133,192**（≈ 9.69 GB，按快照） | 同上 + `os.stat` |
| 其中 `.md/.json/.txt/.csv/.log` 文本文件 | 19,945 | 同上 |
| `stat_missing` | 180（Windows 长路径/权限无法 stat，按 0 字节计） | 同上 |
| 已修改的 tracked 文件 | 6（含本清单的源数据 `UNTRACKED_SUMMARY.txt`） | `git diff --name-only` |

两点必须说明：

1. 用户消息里的 "1259 个 untracked" 是 **`git status` 折叠后的条目数**，不是文件数；
   真实文件数是 376,797，本清单按文件数统计。
2. 快照（375,925）与 00:54 复核（376,797）相差 872 个文件，全部来自两个**今天仍在写入**
   的 fuzz 目录（见 §4），属于 `in_flight`，不是遗漏。

## 1. 分组总表（二级前缀，按字节降序）

`文本文件数` 只统计 `.md/.json/.txt/.csv/.log`；`.c/.h/.ts/.py` 源码不计入文本列。

| 路径前缀 | 文件数 | 字节 | 文本 | 内容 | 处置 |
|---|---|---|---|---|---|
| `artifacts/research_runs`（43 个 run） | 97,311 | 3,478,872,389 | 2,007 | libarchive 等源码树 + 构建产物（`.o/.d/.bin`） | 不提交（可再生/二进制） |
| `artifacts/course_exam`（4 个 run） | 64,166 | 1,452,577,786 | 8,374 | VulnGym 实测仓库与逐题产物 | 不提交（大目录） |
| `artifacts/case_factory_2026-11-06` | 22,669 | 670,246,726 | 399 | `arvo.db`(162MB) + 三例 `source/`、`work/`、`poc.bin` | 文本记录已提交，大件不提交 |
| `artifacts/cluster_unresolved_2026-11-06` | 37,295 | 457,309,311 | 109 | `media/` 语料（`.dat/.7z/.rar`） | 不提交（二进制语料） |
| `artifacts/overnight_20261105_20261106` | 140 | 413,169,223 | 140 | LONGHAUL_FIX 等长跑 JSON 时间线 | 不提交（体积大、可由运行重建） |
| `artifacts/research` | 39,893 | 394,833,914 | 2,148 | workspace 语料与构建中间物 | 不提交 |
| `artifacts/vulngym` | 16,352 | 352,063,107 | 679 | benchmark 仓库，含 `.pb/.onnx` 权重 | 不提交（二进制） |
| `artifacts/native_asan_probe_2026-11-03` | 5,604 | 306,891,245 | 252 | 编译后的探针与镜像内产物 | 不提交 |
| `artifacts/replay_job_e2e_2026-10-15` | 58 | 216,130,094 | 12 | 重放用构建产物 | 不提交 |
| `artifacts/native_fuzz` | 8,129 | 152,873,227 | 32 | 本机 fuzz 语料/crash | 不提交 |
| `artifacts/p3_miniaudio3` | 1,154 | 111,281,699 | 46 | 构建+语料 | 不提交 |
| `artifacts/fuzz_feedback_2026-11-06` | 14,560 | 106,309,927 | 26 | 反馈语料 | 不提交 |
| `artifacts/course_autonomous` | 512 | 104,105,512 | 236 | 自主运行产物 | 不提交 |
| `artifacts/native_ab_2026-11-04` | 745 | 99,334,272 | 11 | A/B 构建产物 | 不提交 |
| `artifacts/e2e_test_lexbor_2026-10-16_v3` | 2,180 | 98,893,772 | 204 | 构建树 | 不提交 |
| `artifacts/longhaul_libyaml_2026-10-15` | 4,205 | 78,845,171 | 22 | 构建树 | 不提交 |
| `artifacts/vvdec_local_diff_2026-11-04` | 721 | 69,362,709 | 17 | 构建产物 | 不提交 |
| `artifacts/seedloop_evolve_2026-10-15` | 6,787 | 66,653,604 | 303 | 语料/产物 | 不提交 |
| `artifacts/e2e_test_lexbor_2026-10-16_v2` | 1,382 | 52,837,277 | 109 | 构建树 | 不提交 |
| `artifacts/e2e_test_lexbor_2026-10-16` | 1,092 | 52,700,614 | 101 | 构建树 | 不提交 |
| `artifacts/uavs3d_longhaul_2026-10-15` | 821 | 49,865,528 | 33 | 构建树 | 不提交 |
| `artifacts/aud18_t42_cov_smoke11_2026-11-05` | 13 | 39,541,834 | 13 | 镜像内构建快照 | 不提交 |
| `artifacts/aud18_t42_cov_smoke12_2026-11-05` | 13 | 39,528,714 | 13 | 同上 | 不提交 |
| `artifacts/aud18_t42_fix_smoke9_2026-11-05` | 13 | 39,419,038 | 13 | 同上 | 不提交 |
| `artifacts/aud18_t42_fix_smoke8_2026-11-05` | 13 | 39,418,746 | 13 | 同上 | 不提交 |
| `artifacts/dbg_replay` | 10 | 39,294,744 | 2 | 重放构建产物 | 不提交 |
| `artifacts/aud18_t42_fix_smoke7_2026-11-05` | 13 | 39,265,254 | 13 | 同上 | 不提交 |
| `artifacts/aud18_t42_cov_smoke10_2026-11-05` | 13 | 39,205,600 | 13 | 同上 | 不提交 |
| `artifacts/aud18_t42_fix_smoke5_2026-11-05` | 13 | 39,095,614 | 13 | 同上 | 不提交 |
| `artifacts/libarchive_linux_build_2026-11-04` | 18 | 38,874,978 | 13 | 镜像内构建 | 不提交 |
| `artifacts/aud18_t42_fix_smoke6_2026-11-05` | 13 | 38,433,136 | 13 | 同上 | 不提交 |
| `artifacts/overnight_fuzz_2026-11-07` | 6,767 | 36,003,188 | 12 | 正在运行的 fuzz campaign | **in_flight，不提交** |
| 其余 147 个分组（含 `docs/current`、`.trae/specs`、`docs/05_development`、`(root)`） | 43,255 | 476,895,239 | 4,554 | 小型运行产物/文档/脚本 | 见 §5/§6 |
| **合计（179 个分组）** | **375,930** | **9,690,133,192** | **19,945** | | |

合计行比表头 `untracked_files=375925` 多 5 条，原因是 5 行路径被引号包裹且字节为 0，
未计入按前缀聚合；两者以表头为准。

`artifacts/target_switch_2026-11-06` 只聚合到 5 条（28,672 字节）：`git` 只报目录占位，
实际磁盘上是 `build/`（386 文件 / 718,295,370 字节）与 `src/`（16,583 文件 / 375,377,300 字节）
两份镜像内提取树，**没有任何根目录文本文件**，因此不提交（见 §4）。

## 2. 已提交（全部按显式路径，未使用 `git add -A/-u`）

| 提交 | 文件数 | 内容 |
|---|---|---|
| `1e1d18b` | 72 | `artifacts/delivery_2026-11-07/` 9 个交付文本；`artifacts/case_factory_2026-11-06/` 根目录文档/脚本/JSON + `cases/` + `audit_three` 等 63 个审计记录 |
| `5de789a` | 1 | `artifacts/course_cases_ledger.json`：+130/−1。提交信息已写明：由 2026-11-06 case_factory 会话写入，新增 arvo 65393/1972/395207094 三条记录、44034 的 `execution_profile` 改为 `sealed-image-replay+local-judge`，目的是让复跑产物可复核；review/eligibility 未改（仍 pending），`count_course_eligible` 仍为 0 |
| 本次提交 | 3 | 本清单 `UNTRACKED_MANIFEST.md`、刷新后的 `UNTRACKED_SUMMARY.txt`、`artifacts/case_factory_2026-11-06/fix_local_65393/fixed_binaries.sha256`（248 字节文本，65393 修复后二进制哈希，补齐该例修复证据） |

`artifacts/delivery_2026-11-07/` 的 9 个文件：`FINAL_REPORT.md`(25,331)、`EVIDENCE_INDEX.md`(9,552)、
`REPORT.md`(4,332)、`PENDING_CHANGES.md`(3,150)、`ledger_snapshot_2026-11-07.txt`(2,217)、
`git_status_2026-11-07.txt`(2,472)、`fuzz_units_sum_2026-11-07.txt`(702)、
`workspace_status_2026-11-07.txt`(96)、`UNTRACKED_SUMMARY.txt`(179,220)。

三例案例的运行记录（`new_case_*/run_record.json`、`audit.json`、`verdict.json`、`run_identity.json`、
`vul_*/fixed_*` 日志）在本次提交前就已是 tracked 且工作区干净，`git ls-tree HEAD` 已确认，
因此不产生新的 staged 条目。

## 3. 不提交的二进制语料与大目录（可直接删除后重建）

| 路径 | 字节 | 来源 | 重建命令（存在脚本则写，未复跑验证） |
|---|---|---|---|
| `artifacts/case_factory_2026-11-06/arvo.db` | 162,656,256 | ARVO 案例数据库本地副本 | `python artifacts/case_factory_2026-11-06/run_arvo_batch.py`（依赖该库与镜像） |
| `artifacts/case_factory_2026-11-06/cases/*/poc.bin` | 3 个，均 < 8 KB | ARVO 公开复现输入 | 由 `new_case_factory.py` / `prepare_new_case_65393.py` 生成 |
| `artifacts/case_factory_2026-11-06/new_case_1972/{source,work}` | 8,509 文件 / 69,905,246 | 镜像内提取的 libxml2 源码树 + 构建目录 | `python artifacts/case_factory_2026-11-06/new_case_factory.py`（未复跑） |
| `artifacts/case_factory_2026-11-06/new_case_44034/{source,work}` | 14,050 文件 / 419,985,385 | Ghostscript 源码树 + 构建目录 | 同上 |
| `artifacts/case_factory_2026-11-06/new_case_65393/{source,work}` | 94 文件 / 18,206,806 | quickjs 源码树 + 构建目录 | 同上 |
| `artifacts/target_switch_2026-11-06/{build,src}` | 16,969 文件 / 1,093,672,670 | 7zip/ffmpeg/imagemagick/libheif/libraw 的镜像内提取树 | 无顶层重建脚本，`unknown` |
| `artifacts/cluster_unresolved_2026-11-06/media` | 37,291 文件 / 457,243,092 | 待判聚类的归档语料（`.dat/.7z/.rar`） | `bash artifacts/cluster_unresolved_2026-11-06/run_clusters.sh`；另有 `run_round2_rar5.sh`、`run_round2_rar5_b2.sh`、`run_round2_7z_b3.sh`、`run_round2_b4.sh`（未复跑） |
| `artifacts/vulngym/repos` | 16,348 文件 / 326,549,300 | 课程 benchmark 仓库（含 `.pb/.onnx` 权重） | 无脚本，`unknown` |
| `artifacts/course_exam/2026-10-26-vulngym-real-ten-pro-r1` | 56,886 文件 / 1,019,372,199 | VulnGym 十题真实运行产物 | 无脚本，`unknown` |
| `artifacts/course_exam/2026-10-22-vulngym-batch-offline` | 79 文件 / 348,571,621 | 离线批量运行产物 | 无脚本，`unknown` |
| `artifacts/research/workspaces` | 39,865 文件 / 394,610,235 | 研究 workspace（含 3,508 个 `.bin` 语料） | 由研究回合重建，无固定命令，`unknown` |
| `artifacts/research_runs/*` | 97,311 文件 / 3,478,872,389 | 43 次 libarchive 运行：源码树、`.o/.d/.bin` | 每次运行按 `run_*` 目录内记录重建，`unknown` |
| `artifacts/overnight_20261105_20261106/*` | 140 文件 / 413,169,223 | 长跑时间线与修复记录 | `unknown` |
| `artifacts/native_asan_probe_2026-11-03/*` | 5,604 文件 / 306,891,245 | 本机 ASan 探针与编译产物 | `artifacts/native_asan_probe_2026-11-03/blind_spot_2026-11-04/run_probe.ps1` / `run_probe.sh` |
| `artifacts/native_fuzz/*`、`artifacts/fuzz_feedback_2026-11-06/*` | 8,129 + 14,560 文件 | 本机 fuzz 语料与反馈 | `python -m vulnagent.automation native-preflight` + campaign，`unknown` |
| `crash-da39a3ee5e6b4b0d3255bfef95601890afd80709`（仓库根） | 0 | fuzz 空输入产物（文件名为空内容 SHA-1） | 2026-11-07 验证后已删除：size=0、`git log --all` 无记录、`git grep` 仅本清单提及 |

明确排除的类型：镜像内提取源码树、corpus、fuzz 产物、`*.bin`、`*.7z`、`*.rar`、`.poc`、
`arvo.db`、模型权重（`.pb/.onnx`）。这些不进仓库，交付复现依赖 §3 的脚本/命令与
`FINAL_REPORT.md` 中的 run_id。

## 4. in_flight（其他会话正在写，跳过）

| 路径 | 观察 | 处置 |
|---|---|---|
| `artifacts/overnight_fuzz_2026-11-07` | 最新写入 **2026-11-07 00:56:13**；6,670 文件（统计时） | 不提交、不删除 |
| `artifacts/overnight_fuzz2_2026-11-07` | 最新写入 **2026-11-07 00:54:26**；17,229 文件（统计时），`campaign/`、`corpus/` 持续增长 | 不提交、不删除 |

两者 `crashes/` 目录为空（`overnight_fuzz_2026-11-07/crashes` 0 文件），不构成交付证据。
01:05 复核：两目录仍在写入（最新文件 01:05:57 前后），因此未跟踪文件数仍在增长。

## 5. 文本类改动的裁定与提交（2026-11-07）

用户逐项裁定后，以下 5 个文件已按显式路径提交于 `14ddf0b`（staged 清单逐条可见，
未 amend、未 `-A/-u`、未批量 add 目录）：

| 路径 | 变更 | 内容 | 判决 |
|---|---|---|---|
| `artifacts/cluster_unresolved_2026-11-06/AUDIT_ROUND2.md` | +35/−3 | 四态口径校正：作废旧行 121/73，改为 `confirmed_reached 124`、`undetermined 73`，并给出 124+73+0+65=262 的加总校验 | 提交——修正报告自身引用的数字（改错） |
| `docs/current/status.md` | +8 | 新增 2026-11-04 限制：Windows/MSVC-target clang ASan 看不见 `_aligned_malloc` 越界 | 提交——交付报告引用的能力边界 |
| `docs/05_development/22_capability_and_evidence_status_2026-11-03.md` | +8 | 同上，§5.4 盲区说明 | 提交——同上 |
| `.trae/specs/AUD-16-observation-driven-loop/progress.md` | +2 | 补记 2026-11-05 带 `--basetemp` 复跑 5/5 通过 | 提交——过程记录 |
| `.gitignore` | +1 | 新增 `/artifacts/_quarantine/` 忽略规则；只新增忽略项，不影响既有跟踪文件 | 提交——按用户要求于 message 写明 |

其余 4 项亦已于 2026-11-07 处理完毕，当前没有未决的文本项：

| 路径 | 变更 | 内容 | 处置 |
|---|---|---|---|
| `.trae/specs/`（18 个未跟踪 md） | 文本 | AUD-16 checklist/tasks、AUD-17 progress、HARNESS-BUILD-UNBLOCK progress、NATIVE-01 四件、PLAN-01 两件、PLAN-02 四件、REACH-JUDGE 四件 | 已提交 `a30f9d7` |
| `docs/05_development/23_frontier_alignment_2026-11-04.md` | 新增 83,604 | 前沿对齐文档 | 已提交 `a30f9d7` |
| `experiments/lead_poc_rar5_mutate.py`、`experiments/lead_poc_uu_decode.py` | 新增 3,570 字节 | 本地 fixture 改写/解码脚本（无网络、无凭据） | 已提交 `a30f9d7` |
| `artifacts/course_cases_ledger.json.lock` | 新增 1 字节 | 台账锁文件 | 2026-11-07 验证后已删除：无进程持有、mtime 2026-10-22、台账读取正常（15 条 / eligible 0） |

## 6. 复核方法

```text
git ls-files -o --exclude-standard | Measure-Object -Line    # 未跟踪文件数
git status --porcelain | Measure-Object -Line                # 折叠条目数
git diff --name-only                                         # 已修改 tracked 文件
python -c "..."  # 见 UNTRACKED_SUMMARY.txt 头部，逐文件 os.stat 汇总字节
```

`UNTRACKED_SUMMARY.txt` 是上述统计的原始输出，本清单所有分组数字均来自它；
两次统计间隔内只会因 §4 的 in_flight 目录增长而变化。
