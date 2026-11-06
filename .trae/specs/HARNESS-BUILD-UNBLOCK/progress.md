# HARNESS-BUILD-UNBLOCK — 暂停点进度（2026-11-05 21:00 Asia/Shanghai）

状态：**已暂停**。不再启动任何新的构建 / 容器 / 冒烟；无提交、无测试、无新实现。
harness 构建阻塞已解开，60 秒 campaign 已真实跑通（下面贴原始输出）。

---

## 1. 已确认的事实

### 1.1 镜像里有什么、缺什么

| 镜像 | 压缩库开发件 | 结论 |
|---|---|---|
| `research-base:m1` | 只有运行时 `.so`，缺头文件与 `.a` / 无 `libz.so` 符号链接 | cmake 找不到 zlib/bzip2/xz/lz4/zstd → 配置阶段失败 |
| `research-base:libarchive-2026-10-23-deps` | `zlib.h` `bzlib.h` `lzma.h` `lz4.h` `zstd.h` 及 `libz.a` `libbz2.so` `liblzma.a` `liblz4.so` `libzstd.a` 均在位 | 可用；本次冒烟全部使用该 `-deps` 镜像 |

判定依据：容器内逐项 `test -f` 头文件 + `ls` 库文件（只读探测，无 `docker pull`）。
备注：`-deps` 镜像里的 `.so` 是开发件形态（带符号链接），不是 m1 那种仅运行时的裁剪副本。

### 1.2 完整源码树怎么来

- 准入（TargetIngestor）只复制"源码形状"文件，libarchive 的 `build/version`、`build/cmake/*.cmake` 被裁掉，所以 `cmake -S /workspace/src` 直接失败。
- 但快照保留了 `.git`。因此构建脚本用**本地对象库离线还原**，不联网、不下载：

```sh
git -c safe.directory="$SRC" -C "$SRC" ls-tree --name-only HEAD   # 找缺失顶层条目
git -c safe.directory="$SRC" -C "$SRC" archive HEAD | tar -x -C /tmp/vulnagent-build/src-full
```

还原后把 `SRC` 指向 `/tmp/vulnagent-build/src-full`，构建目录也放 `/tmp`（`/tmp/vulnagent-build/cmbuild`），最后只把
`src_fuzzer` 与 `CMakeCache.txt` 写回 `/workspace/build`。

### 1.3 为什么此前 tar harness 能成功

`artifacts/libarchive_linux_build_2026-11-04/run_cmake_build.sh` 当时是**先生成完整树**（`git archive HEAD`，libarchive `03b4260`），再在含开发库的环境里 cmake 构建，因此 `zlib/bzip2/lzma/lz4/zstd` 全部 `found=true`。
也就是说差异不在工具链，而是两点：**(a) 源码树是否完整；(b) 镜像是否有压缩库开发件**。准入快照同时破坏了 (a)，`m1` 破坏了 (b)。

### 1.4 另外两个已量化的事实

- Windows bind mount 上的构建极慢：configure **1380s**（mount）vs **126s**（容器本地 `/tmp`），build 102s vs 61s，约 11x。→ 还原树与 build dir 必须放 `/tmp`。
- 目标被准入后名字是 `src`（目录名），curated 的 `libarchive-focused` profile 按 name 匹配不到 → 回落到非法模板（`archive archive_ctx`）。改为按 `name + source_url` 匹配 `libarchive` 后，才启用 `archive_static` 与 `pkgconfig` 的 `Libs.private` 链接集。
- 预算：330s / 510s 都不足以容纳"准备+构建+探针+60s round+回读"；实测 **780s** 才能完整跑完一轮 60s。

---

## 2. 已手动跑通、可直接复制重跑的命令与原始输出

工作区（本次成功冒烟产物所在）：

```
D:\课程设计小学期\VulnAgent\artifacts\research\workspaces\6c9ba52eff6945aea888\workspace
```

### 2.1 构建（容器内跑修复后的 build.sh）

```powershell
docker run --rm --network none --cpus 2 --memory 2G --entrypoint /bin/sh `
  -v "D:\课程设计小学期\VulnAgent\artifacts\research\workspaces\6c9ba52eff6945aea888\workspace:/workspace" `
  research-base:libarchive-2026-10-23-deps /workspace/harness/build.sh
```

产物已存在：`workspace\build\src_fuzzer`（6,076,848 字节）。

### 2.2 60 秒 round（与引擎实际执行完全一致的 argv，取自 `rounds\round_0.log` 第 1 行）

```powershell
docker run --rm --network none --cpus 2 --memory 2G --entrypoint /bin/sh `
  -v "D:\课程设计小学期\VulnAgent\artifacts\research\workspaces\6c9ba52eff6945aea888\workspace:/workspace" `
  research-base:libarchive-2026-10-23-deps -c "/workspace/build/src_fuzzer /workspace/corpus/ /workspace/seed_corpus/by_format/rar5/ -max_total_time=60 -print_final_stats=1 -dict=/workspace/harness/src.dict -max_len=1024 -artifact_prefix=/workspace/crashes/ >/workspace/fuzz-0.log 2>&1"
```

### 2.3 原始输出片段（`workspace\rounds\round_0.log`，第 10 / 798 行及文件尾）

```
#66	INITED cov: 3433 ft: 9333 corp: 43/19Kb exec/s: 66 rss: 53Mb
#32317	DONE   cov: 4199 ft: 13709 corp: 397/165Kb lim: 1024 exec/s: 521 rss: 154Mb
Done 32317 runs in 62 second(s)
stat::number_of_executed_units: 32317
stat::average_exec_per_sec:     521
stat::new_units_added:          769
stat::slowest_unit_time_sec:    0
stat::peak_rss_mb:              154
```

smoke gate（12s，`workspace\fuzz-0.log` 第 17 行）：

```
#714	INITED cov: 4279 ft: 14004 corp: 363/125Kb exec/s: 89 rss: 135Mb
```

`campaign_summary_final.json`：`requested_budget_seconds: 780`、`wall_seconds: 413.9`、
`stage_wall: {build: 247.7, probe: 22.8, run: 143.5}`、round 命令 exit code 0（`Job 0 exited with exit code 0`）。

**关于 `cov: 1186 ft: 1317`**：这条片段在本机今日 `artifacts\research\`、`artifacts\aud18_t42_fix_smoke5_2026-11-05`、`%TEMP%\*.log` 中检索均无命中（`Grep` 0 命中），应是先前另一会话的产物。请勿把它当作本次证据；本次可回查的数字是上表 `cov: 4199 ft: 13709` 与 `executions 32317`。

---

## 3. 已改文件（均**未提交**）

| 文件 | 改动 | 位置 | 提交状态 |
|---|---|---|---|
| `src/vulnagent/automation/harness_gen.py` | +58 / −9 | `_is_libarchive_target` @805（改为接受 `TargetSpec`，按 `name`+`source_url` 匹配）；新增 `_snapshot_restore_sh` @820；`_build_sh` 调用点 @874、插入 @1012/1014；`_build_cov_sh` 调用点 @1091、插入 @1162 | **未提交** |
| `tests/unit/test_harness_lifecycle.py` | +24 / −0 | 新增 `test_directory_admitted_libarchive_snapshot_keeps_focused_build` @238 | **未提交** |

另：`src/vulnagent/automation/harness_lifecycle.py` 的同源 hunk（按 `spec.name + spec.source_url` 匹配 project family）已被**并行工作线**带入提交
`228bac993622fc1ba3d2287528576a11f1d5c6db`（`feat(research): 污点投影增加格式源文件作用域`），因此该文件对 HEAD 是干净的。
**该 commit 不是本次会话的提交**，不能当作本次改动计入。

未提交范围严格为这两行（`git status --short`）：

```
 M src/vulnagent/automation/harness_gen.py
 M tests/unit/test_harness_lifecycle.py
```

---

## 4. 下一步第一个动作（恢复后）

1. **先验证再提交**：`python -m pytest tests/unit/test_harness_lifecycle.py -q`（定向单文件，不跑全量），确认新增用例 `test_directory_admitted_libarchive_snapshot_keeps_focused_build` 通过。
2. 只按显式路径提交这两个文件（提交前先 `git diff --cached --name-only` 贴出），得到 commit hash 后补进本文件。

如继续功能线，第一个功能动作是：
**`src/vulnagent/automation/harness_gen.py` 的 `_build_cov_sh`（插入点 1162 行）之后**，确认 cov 构建产物 `build/src_fuzzer_cov` 是否真实生成并被 `coverage.cov_sets` 消费——当前 780s 冒烟只证实了 ASan 版 `src_fuzzer` 的 round 数据，coverage sets 是否可用**未验证**，不要在报告里写成已通过。

---

## 4.1 恢复后的正式链路复测（2026-11-05 22:33–22:45，已完成并提交）

- 入口命令（正式装配链，非手工）：
  `.venv\Scripts\python.exe -m vulnagent.automation --target "...\workspace\src" --out "artifacts\aud18_t42_fix_smoke9_2026-11-05" --profile research --provider mock --no-generate-harness --no-llm-guided-seeds --execute --rounds 60,60,90,120,180,270 --image research-base:libarchive-2026-10-23-deps`
- 新 run_id `fa93e2acba1f45239741`；task `task-adf1e376-c100-450d-b64f-bbf5cc79aad2`，status `completed`、`execution_failed=false`
- 三轮全部 `verdict: clean`、15 次 Runner 调用 `returncode=0`：
  round_0 `41283` execs / `cov 4299` / `ft 13698`；round_1 `46299` / `4377`；round_2 `52755` / `4416`
- 对照手工基线 `32317 / cov 4199`：正式链路更高（+28% executions），固化未降级
- 定向测试：`tests/unit/test_harness_lifecycle.py` **15 passed**
- 提交：`b01cc1742204c90cb53267d0005218f554ebb79e`（仅 `harness_gen.py` + `test_harness_lifecycle.py`，82 insertions / 9 deletions）

## 5. 本次冒烟用到的入口参数（供复现对齐）

来自 `artifacts\aud18_t42_fix_smoke8_2026-11-05\task.json`：

- target path：`...\research_runs\libarchive-03b4260-static-2026-10-20\runs\71ecf5339da54b7aab4c\workspace\src`
- `analysis_mode=research`、`execute=true`、`local_authorized=true`、`fuzz_authorized=true`
- `rounds=[60,60,90,120,180,270]`、`time_budget_seconds=780`
- `image=research-base:libarchive-2026-10-23-deps`
- `taint_entry_names` / `taint_scope_files`（rar5 / 7zip / xz 三个源文件）
- 模型：`--provider mock`（上一次用真实 Provider 触发了 `api.deepseek.com` 调用，违反"不联网"，已中止并改用 mock）
- 产物目录：`artifacts\aud18_t42_fix_smoke8_2026-11-05`；工作区 run_id `6c9ba52eff6945aea888`

硬约束遵守情况：未 `docker pull`、未联网、未装包；未改 `src/vulnagent/research/`、`report/*`、`docs/*`；未 `git add -A/-u`、未 amend；未跑全量 pytest。
