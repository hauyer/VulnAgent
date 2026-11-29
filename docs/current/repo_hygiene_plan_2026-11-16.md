# 仓库治理盘点与分级清理方案（2026-11-16）

状态：**只读盘点完成，未执行任何删除、移动、重命名或 git 写操作。**

本文件回答三个问题：仓库现在乱在哪里、哪些"看起来是垃圾"其实被引用、以及批准后如何按风险分级安全执行。

---

## 0. 边界与前提

盘点期间的实测事实，任何后续执行都必须先复核这些前提：

| 项 | 实测值 |
|---|---|
| 当前分支 | `baseline-2026-11-02` |
| 工作树已修改未提交文件 | 35 个（`AGENTS.md`、`README.md`、`src/vulnagent/*`、`tests/benchmark_course/*` 等，属其他并行会话） |
| 未提交新增脚本 | `scripts/_fig2_new.py`、`build_examples.py`、`list_vulngym_candidates.py`、`make_report_figures.py`、`make_stage_report_docx.py`、`run_vulngym_batch.py` |
| `git status` 条目 | 1,664 条 = 35 个已修改 + 约 1,629 个未跟踪（其中 `artifacts/agent_model_calls` 1,172 条） |
| 仓库受控文件总数 | 15,098 |
| 其中 `artifacts/` 下受控文件 | 12,959（占 86%） |
| `.git` 目录体积 | 58.5 MB（pack 7.5 MB，13,196 对象） |
| 磁盘总体积（含第三方与虚拟环境） | 约 31.2 GB |

两条硬约束：

1. **`artifacts/README.md` 是仓库自己的产物契约**，其中写明："大部分内容未纳入 Git；未跟踪不等于无用或可删除"、"相似目录可能记录不同源码或预算，不能只留'最新'一份"。任何"保留最新 N 个"的做法都与该契约冲突，只能作为分级方案中的**待批准选项**，不能当默认动作。
2. **`.tmp_analysis/` 正在被其他会话使用**：最新写入 `backend.out.log` 为 2026-11-16 15:26。任何清理都必须先排除该目录与其他会话的活动工作区。

---

## 1. 目录地图

### 1.1 顶层目录

体积为本机实测（递归含隐藏文件）。"Git 状态"一列：`受控` = 已 tracked；`未跟踪` = 未 tracked 且未被忽略；`已忽略` = 命中 `.gitignore`。

| 路径 | 用途（核实依据） | 体积 | 文件数 | Git 状态 |
|---|---|---|---|---|
| `src/` | 主源码，`vulnagent` 包（bootstrap/runtime/agents/…） | 14.9 MB | 1,271 | 受控 603 |
| `tests/` | 单元/契约/架构/组合测试 | 21.2 MB | 1,199 | 受控 547 |
| `frontend/src/` | React 前端源码（仅 `src`，无 `node_modules`/`dist`） | 0.6 MB | 33 | 受控 24 |
| `docs/` | 当前文档、评审、历史归档 | 4.1 MB | 247 | 受控 234 |
| `experiments/` | 实验运行器脚本与配置（被 `scripts/`/文档引用） | 2.0 MB | 342 | 受控 299 |
| `benchmarks/` | 基准清单与用例定义，非二进制材料 | 2.0 MB | 228 | 受控 221 |
| `samples/` | 演示样例（部分二进制被 `.gitignore` 排除） | 10.2 MB | 491 | 受控 30 |
| `configs/` | 提示词模板、审计规则 schema、工具配置 | <0.1 MB | 17 | 受控 17 |
| `docker/` | `research-base` 镜像构建材料与 supervisor | <0.1 MB | 8 | 受控 8 |
| `deploy/` | docker-compose 与 k8s 部署描述 | <0.1 MB | 2 | 受控 2 |
| `scripts/` | 运维/报告脚本（含 6 个未提交新脚本） | 0.4 MB | 46 | 受控 27 + 未跟踪 6 |
| `vendor/` | `VulnGym`、`exploitgym` 上游拷贝与 tar | 2.6 MB | 20 | 受控 19 |
| `third_party/` | 上游源码树/补丁树（quickjs×3、wasm3×3、mujs、libbf、microtar、exploitgym） | 393.1 MB | 12,862 | 已忽略 |
| `artifacts/` | 全部本机运行产物、证据、报告 | **29,266 MB** | **1,212,661** | 受控 12,959 + 大量未跟踪 |
| `tools/` | 单文件 `make_7z_corpus.c`（C 源码，非第三方二进制） | <0.1 MB | 1 | 已忽略（`/tools/`）但内容为手写源码 |
| `seed_cache/` | ghostscript Fuzz 种子缓存（pdf.dict、pdf.pdf、image_seeds） | 0.9 MB | 3 | 受控 3 |
| `knowledge/patterns/` | 空目录（0 文件） | 0 | 0 | 未跟踪（空目录不入 Git） |
| `public/terminal.html` | 前端静态入口，与 `dist/terminal.html` **字节相同** | 0.1 MB | 1 | 受控 1 |
| `dist/` | 前端构建产物（`index.html` + assets + terminal.html） | 0.7 MB | 4 | 已忽略 |
| `BOOT-INF/lib/jimubi-spring-boot4-starter-2.5.6.1.jar` | **JeecgBoot 目标运行时残留**（见 §2.4） | 19.3 MB | 1 | 未跟踪 |
| `config/jeecg/code-template-online` | 同上，Jeecg 代码模板（非本项目配置） | 1.2 MB | 202 | 未跟踪 |
| `cache/` | 同上，`.ehcache-diskstore.lock`、`report%0043ache.data` | <0.1 MB | 2 | 未跟踪 |
| `logs/` | 同上，`aj-report.log`、`sys-console.log`、`OBS-SDK.*.log`（Spring 启动日志） | 0.4 MB | 7 | 未跟踪 |
| `tmp_zip/r1.xlsx` | 单个 xlsx（来源待确认） | <0.1 MB | 1 | 未跟踪 |
| `makes/*.docx` | 团队协作规范手册（交付文档，非产物） | 0.1 MB | 1 | 受控 1 |
| `_shots/` | 10 张 PPT 对比截图 | 3.9 MB | 10 | 已忽略 |
| `.tmp_analysis/` | **其他会话的活动草稿**（216 个 `.py`、日志） | 0.6 MB | 221 | 未跟踪 |
| `.trae/specs/` | 审计规格与实施记录（大量 artifact 路径引用来源） | 0.9 MB | 83 | 受控 83 |
| `.sessions/` | 会话快照 | 212.7 MB | 23,693 | 已忽略 |
| `.venv/` | Python 虚拟环境 | 1,095.8 MB | 20,146 | 已忽略 |
| `node_modules/` | 前端依赖 | 109.6 MB | 6,854 | 已忽略 |
| `.preview/`、`.screenshots/`、`__pycache__/`、`.tmp/` | 预览/截图/pyc/临时 | <1 MB | 少量 | 已忽略 |
| `.agents/`、`.github/`、`.vscode/` | Agent 技能、CI、编辑器配置 | <0.1 MB | 6 | 受控/未跟踪混合 |

### 1.2 `artifacts/` 前 20 大目录

| # | 目录 | 体积 | 文件数 | 受控文件 | 判断 |
|---|---|---|---|---|---|
| 1 | `course_exam` | 9,854.1 MB | 462,946 | 601 | 课程测试主档案；其中 `vulngym_batch/source_cache`（3.5 GB）已被 `.gitignore` 排除 |
| 2 | `research_runs` | 4,414.6 MB | 160,902 | 0 | 研究运行主输出，`docs/current/status.md` 多次引用 |
| 3 | `cnvd_hunt_java_2026-11-07` | 1,877.4 MB | 9,941 | 0 | Java/JeecgBoot 定向挖掘，含完整源码树 |
| 4 | `cnvd_hunt_ofd3_2026-11-07` | 1,677.5 MB | 44,694 | 0 | OFD 第三轮 |
| 5 | `research` | 1,263.8 MB | 82,160 | 1 | 研究过程日志/检查点 |
| 6 | `case_factory_2026-11-06` | 1,187.3 MB | 28,283 | 173 | 案例工厂，受控的 MD/JSON 是交付物 |
| 7 | `target_switch_2026-11-06` | 1,084.4 MB | 17,115 | 0 | 目标切换实验 |
| 8 | `cnvd_hunt_fwweb_2026-11-08` | 612.3 MB | 8,040 | 0 | 固件 Web 方向 |
| 9 | `cluster_unresolved_2026-11-06` | 441.2 MB | 37,439 | 144 | 未决聚类复核，受控 MD 为报告 |
| 10 | `cnvd_hunt_ofd_2026-11-07` | 436.6 MB | 1,589 | 0 | OFD 首轮 |
| 11 | `cnvd_hunt_php2_2026-11-07` | 432.6 MB | 26,966 | 0 | PHP 第二轮 |
| 12 | `holdout` | 427.1 MB | 55,106 | 0 | 已忽略；31 处文档/脚本引用 |
| 13 | `overnight_20261105_20261106` | 396.6 MB | 179 | 39 | 通宵批次，体积集中在少数大文件 |
| 14 | `native_fuzz` | 367.4 MB | 9,235 | 0 | 原生 Fuzz 输出，22 处引用 |
| 15 | `vulngym` | 335.9 MB | 16,387 | 0 | `--out artifacts/vulngym` 的默认落盘 |
| 16 | `native_asan_probe_2026-11-03` | 310.6 MB | 5,883 | 0 | ASan 探针，28 处引用 |
| 17 | `cnvd_hunt_php3_2026-11-08` | 274.2 MB | 8,422 | 0 | PHP 第三轮 |
| 18 | `cnvd_hunt_ofd2_2026-11-07` | 246.4 MB | 1,582 | 0 | OFD 第二轮 |
| 19 | `cnvd_hunt_php_2026-11-07` | 243.9 MB | 8,072 | 0 | PHP 首轮 |
| 20 | `replay_job_e2e_2026-10-15` | 243.6 MB | 66 | 0 | 重放 E2E（大文件集中） |

`artifacts/course_exam` 内部体积分布（决定 L2 归档粒度）：`vulngym_batch` 3,540 MB、`2026-11-14-vulngym-big20` 1,390 MB、`2026-10-26-vulngym-real-ten-pro-r1` 1,044 MB、`20261115T043320Z-vulngym` 909 MB、`2026-11-14-vulngym-fresh10` 673 MB、`2026-11-15-vulngym-next5b` 479 MB、`2026-11-15-vulngym-next5` 473 MB、`2026-11-14-vulngym-fresh5` 244 MB。

---

## 2. 重复与冗余清单

### 2.1 `aud18_*` 系列（19 个目录）

| 目录 | 体积 | 外部引用 | 说明 |
|---|---|---|---|
| `aud18_t41_e2e` | 10.0 MB | 仅清单 | t41 E2E 产物 |
| `aud18_t42_e2e` | 10.3 MB | `.trae/specs/AUD-18-*` | 验收 E2E，**有依赖** |
| `aud18_t42_fix_smoke2` / `4` / `6` / `7` | 10.7 / 10.8 / 36.7 / 37.4 MB | 仅清单 | 同名递进 smoke |
| `aud18_t42_fix_smoke5` / `8` / `9` | 37.3 / 37.6 / 37.6 MB | `.trae/specs/HARNESS-BUILD-UNBLOCK/progress.md` | 有依赖 |
| `aud18_t42_cov_smoke10` / `11` / `12` | 37.4 / 37.7 / 37.7 MB | 仅清单 | 覆盖率 smoke |
| `aud18_t42_fix_smoke_2026-11-05` | 0 | — | **空目录** |
| `aud18_t42_fix_smoke3_2026-11-05` | 0 | — | **空目录** |
| `aud18_scope_e2e_2026-11-05` | 10.6 MB | 仅清单 | 与 `_sample` 近似 |
| `aud18_scope_e2e_sample_2026-11-05` | 10.6 MB | `.trae/specs/AUD-18-*` | 有依赖，**保留** |
| `aud18_sinks_2026-11-05` / `aud18_sink_audit_2026-11-05` | 0 | `.trae/specs/AUD-18-*` | 单文件报告，**保留** |
| `aud18_abandoned_cache` | 0 | `.trae/specs/AUD-18-*` | 内含 24 KB 补丁，**保留** |

数量合计 19 个，其中 12 个是 smoke/cov 变体，体积约 230 MB。这批是**最典型的"一次性调试残留"**，但 4 个有 `.trae/specs` 依赖。

### 2.2 `e2e_*` 版本族（18 个目录，约 286 MB）

`e2e_real_uavs3d_2026-10-16` + `_v2`…`_v6`（v6 最大）、`e2e_test_lexbor_2026-10-16` + `_v2`/`_v3`、`e2e_libdeflate_2026-10-16` + `_v2`/`_v3`、`e2e_mujs_2026-10-16` + `_v2`/`_v3`、`e2e_oniguruma_2026-10-16` + `_v2`、`e2e_duktape_2026-10-16`。

**这 18 个全部有引用**：`docs/07_review/course_readiness_audit_2026-10-16.json` 逐个列出，`docs/current/course_readiness_and_top_score_plan_2026-10-16.md:424-425` 与 `docs/current/reproducible_materials_2026-10-16.md:74` 点名 v6，`.trae/specs/AUD-01`/`AUD-12` 引用 v4/v1 的 harness，`experiments/research/closed_loop_verify_2026-10-16.py:124` 硬编码 v2 路径，`tests/unit/test_harness_validity.py:262` 以注释引用 v4。→ **不能按"留最新版"删除**。

### 2.3 其他重复

| 重复项 | 位置 | 结论 |
|---|---|---|
| quickjs 5 份 | `third_party/quickjs-2023-12-09`、`quickjs-fixed`、`quickjs-git`（含 `worktrees/quickjs-fixed`）、`artifacts/_blind_src_2026-11-06/quickjs`、`artifacts/case_factory_2026-11-06/new_case_65393/source/src/quickjs`、`artifacts/experiments/p1-hint-ablation/quickjs` | 用途不同（上游/修复对照/盲测源码/案例源），**全部 L3** |
| wasm3 3 份 | `third_party/wasm3`(93.9 MB)、`wasm3-fixed`、`wasm3-vuln` | 漏洞/修复对照，L3 |
| `terminal.html` 2 份 | `public/terminal.html` 与 `dist/terminal.html`，均 83,166 字节 | `dist/` 是构建输出，`public/` 是源；只删 `dist/` |
| `dist/` | 根 `dist/`（构建产物，已忽略） | 可重建 |
| `tmp*` 4 个 | `artifacts/tmp80p1sszo`、`tmpaap800xz`、`tmpul_35chx`、`tmp_1_xb62u`，骨架同为 `benchmark/tasks/00-demo` + `run/{prepare,discover,export}` + `.db` | 同一脚本的重复 scratch，L1 |
| `quarantine_2026-11-04` vs `_quarantine` | 前者 1 个 CMake 文件且未忽略；后者已被 `.gitignore` 排除 | 前者 L1 |
| JeecgBoot 残留 4 处 | 根 `BOOT-INF/`、`config/jeecg/`、`cache/`、`logs/` | 同一次目标运行（2026-11-07 13:43–2026-11-08 13:45）的 cwd 污染，见 §2.4 |
| `course_exam` 内近似批次 | `2026-10-22-nltk-*`（8 个变体）、`2026-11-15-vulngym-rwqc1`…`rwqc12`、`token3`…`token3i`、`pchc`/`pchc2`/`pchc3`、`fresh10`/`fresh10-v2`/`fresh10-v3`，每个都带 `*-history` 侧车 | 归档候选，但 `course_exam` 是 CLI 默认历史根，**不能整目录动** |
| 空目录 | `artifacts/arvo_pulls`、`artifacts/aud18_t42_fix_smoke*`（2 个）、`artifacts/closed_loop_verify`、`knowledge/patterns` | L0 |
| `artifacts/vulnagent.db` | 323.3 MB，已被 `artifacts/*.db` 忽略 | 运行库，非删除对象；体积问题另议 |

### 2.4 `BOOT-INF` 到底是什么（已核实，不是"垃圾"也不是本项目代码）

- `BOOT-INF/lib/jimubi-spring-boot4-starter-2.5.6.1.jar`（19.27 MB）与 `artifacts/cnvd_hunt_java_2026-11-07/runtime/jars/jimubi-starter.jar` **SHA-256 完全一致**（`C2CE47F1…C2F3`）。
- `config/jeecg/code-template-online` 是 JeecgBoot 代码模板；`cache/report%0043ache.data` 是 ehcache 磁盘缓存；`logs/` 是 Spring Boot 启动日志（`AjReportApplication`、Hibernate Validator）。
- 四者时间戳集中在 2026-11-07 13:43 至 2026-11-08 13:45，即 `cnvd_hunt_java_2026-11-07` 的运行时段。
- 结论：这是把 JeecgBoot 目标**解压并直接在仓库根目录运行**留下的残留。仓库内没有任何代码、测试、文档、脚本引用这四个路径（`git grep -E "jimubi|BOOT-INF|jeecg"` 在 `src/tests/docs/scripts/experiments/configs/benchmarks` 零命中）。

→ 可清理，但**必须先确认 `artifacts/cnvd_hunt_java_2026-11-07/` 未被其他会话移动或删除**（该目录本身也未跟踪，删除它会导致根目录 jar 成为唯一副本）。

---

## 3. 分级清理方案

所有命令均为 PowerShell 5 语法，**当前未执行**。执行前必须先跑 §4 的引用复查和 §5.1 的清单快照。

通用安全前置（每一级都适用，不可跳过）：

```powershell
# 0) 记录本次执行前的身份
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
New-Item -ItemType Directory -Force "artifacts/_hygiene/$stamp" | Out-Null
git status --porcelain > "artifacts/_hygiene/$stamp/git_status.txt"
git ls-files > "artifacts/_hygiene/$stamp/git_ls_files.txt"
```

回滚能力说明：以下对象**全部未受 Git 跟踪**，`git checkout` 无法恢复。因此分级方案一律采用"先清单 + 再归档 + 最后才删、且删除走回收站"的顺序，不提供"直接 `Remove-Item -Recurse`"的动作。

### L0 绝对安全（不影响可复现性，可当天执行）

**包含**：`.gitignore` 补漏、纯缓存与构建产物、空目录。

| # | 动作 | 为什么安全 |
|---|---|---|
| L0-1 | 给未跟踪的巨型产物目录补 `.gitignore` | 只影响未跟踪文件；已 tracked 的 12,959 个文件仍受控、仍显示修改。当前最大风险是有人 `git add -A` 把 29 GB 提交进去 |
| L0-2 | 关闭空的 `__pycache__/`、`.pytest_cache/`、`artifacts/.pytest-tmp-r17-final`（1,006 文件 pytest scratch） | 可重建 |
| L0-3 | 删除根 `dist/`（构建产物，`npm run build` 可重建） | 已忽略，源在 `frontend/src` + `public/terminal.html` |
| L0-4 | 移除空目录（Git 不记录空目录，删除无任何影响） | 无内容 |

L0-1 建议新增的 `.gitignore` 条目（追加，不修改已有行）：

```gitignore
# --- 2026-11-16 仓库治理：本机产物，禁止误提交 ---
/artifacts/agent_model_calls/
/artifacts/research_runs/
/artifacts/research/
/artifacts/cnvd_hunt_*/
/artifacts/case_factory_2026-11-06/
/artifacts/target_switch_2026-11-06/
/artifacts/cluster_unresolved_2026-11-06/
/artifacts/overnight_*/
/artifacts/fuzz_feedback_*/
/artifacts/discovery_fuzz_*/
/artifacts/native_fuzz/
/artifacts/native_*/
/artifacts/vulngym/
/artifacts/vulngym_smoke*/
/artifacts/test_runs/
/artifacts/_blind_src_2026-11-06/
/artifacts/.pytest-tmp-*/
/artifacts/tmp*/
/artifacts/_archive/
/artifacts/_hygiene/
# JeecgBoot 目标运行时残留（2026-11-07/08 在仓库根目录直接运行所留）
/BOOT-INF/
/cache/
/config/jeecg/
/logs/
/tmp_zip/
/.tmp_analysis/
```

**注意两处不能加进忽略**：`/artifacts/course_exam/`（含 601 个受控交付文件与 CLI 默认历史根）和 `/artifacts/submission_2026-11-07/`（用户指定必须保留的证据）。对 `course_exam` 应逐个子目录精确忽略，而不是整目录。

`config/` 需谨慎：`.gitignore` 里写 `/config/jeecg/` 而不是 `/config/`，因为根 `config/` 与 `configs/` 都可能被后续误用，且当前 `config/` 下只有 jeecg 模板。

命令：

```powershell
# L0-1：只在末尾追加，先备份
Copy-Item .gitignore "artifacts/_hygiene/$stamp/gitignore.bak"
Add-Content .gitignore -Encoding UTF8 -Value $newRules   # $newRules 为上面块
git check-ignore -v BOOT-INF config/jeecg artifacts/research_runs   # 应全部命中

# L0-3：删构建产物（可重建）
Remove-Item -Recurse -Force dist

# L0-4：删空目录（先确认确实为空）
Get-ChildItem artifacts -Directory -Force |
  Where-Object { (Get-ChildItem $_.FullName -Recurse -Force | Measure-Object).Count -eq 0 } |
  ForEach-Object { $_.FullName }
```

**回滚**：`.gitignore` 用备份文件覆盖恢复；`dist/` 用 `npm run build` 重建；空目录无需回滚。

### L1 低风险（一次性残留，删除或挪走不损失证据）

**包含**：

| 对象 | 体积 | 判定依据 |
|---|---|---|
| `artifacts/tmp80p1sszo`、`tmpaap800xz`、`tmpul_35chx`、`tmp_1_xb62u` | 各 0.1 MB | 骨架完全相同的 demo scratch，无代码/文档/测试引用 |
| `artifacts/_cm_probe`（CMakeLists + probe.cpp） | ~0 | 探针源码，仅 `delivery_2026-11-07` 清单提及 |
| `artifacts/_mujs_probe`（6 个 tar.gz + tree.json） | 0.1 MB | 上游 tarball 探测，仅清单提及 |
| `artifacts/quarantine_2026-11-04`（CMake 文件） | ~0 | 单文件隔离残留 |
| `artifacts/dbg_replay`（`.exe/.dll/.pdb/.lib` 各 2） | 37.5 MB | 重放构建产物，仅清单提及；源码与日志在别处 |
| `artifacts/aud18_t42_fix_smoke_2026-11-05`、`aud18_t42_fix_smoke3_2026-11-05` | 0 | 空目录 |
| `BOOT-INF/`、`cache/`、`logs/` | 19.7 MB | JeecgBoot 运行残留；jar 与 artifacts 内副本哈希一致 |
| `config/jeecg/` | 1.2 MB | 同上；**但先做与 jar 内容比对再删**（§5.2） |

命令（采用"先搬到隔离区，观察一周再删"）：

```powershell
$q = "artifacts/_archive/_pending_delete_2026-11-16"
New-Item -ItemType Directory -Force $q | Out-Null

foreach ($p in @('artifacts/tmp80p1sszo','artifacts/tmpaap800xz','artifacts/tmpul_35chx',
                 'artifacts/tmp_1_xb62u','artifacts/_cm_probe','artifacts/_mujs_probe',
                 'artifacts/quarantine_2026-11-04','artifacts/dbg_replay',
                 'BOOT-INF','cache','logs','config/jeecg')) {
  robocopy $p "$q/$($p -replace '[\\/]','_')" /E /MOVE /NFL /NDL /LOG+:"artifacts/_hygiene/$stamp/move.log"
  if ($LASTEXITCODE -ge 8) { Write-Error "move failed: $p" }
}
```

`robocopy` 退出码 0–7 为成功（1 = 有文件复制），≥8 才算失败——这是它与 `Move-Item` 的关键差别，必须检查。

**回滚**：`robocopy` 反向搬回；因原目录未受控，回滚依赖 `$q` 下的完整副本。上一周后若确认无引用，再删 `$q`（走回收站：`Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($q,'OnlyErrorDialogs','SendToRecycleBin')`）。

### L2 中风险（归档到 `artifacts/_archive/`，不删除）

**包含**：

| 对象 | 体积 | 前提 |
|---|---|---|
| `artifacts/aud18_t42_cov_smoke10/11/12`、`fix_smoke2/4/6/7`、`aud18_t41_e2e`、`aud18_scope_e2e_2026-11-05` | ~250 MB | 保留 `fix_smoke5/8/9`、`t42_e2e`、`scope_e2e_sample`、`sinks`、`sink_audit`（有 `.trae/specs` 依赖） |
| `artifacts/agent_model_calls` 中 2026-11-08 之前的分片（1,378 个哈希目录，6.4 MB） | 6.4 MB | 该目录是 `bootstrap.py:640` 的活跃写入路径，只能动旧分片；且 824 个已 tracked，删除会造成 tracked 文件消失，需 `git rm --cached` 配合（另案批准） |
| `artifacts/cnvd_hunt_ofd*/php*/fw*`（7 个，约 5.1 GB） | 5.1 GB | 除 `delivery_2026-11-07` 清单外无依赖；**但可能支撑 `submission_2026-11-07` 的提交材料，必须先与用户确认对应关系** |
| `artifacts/overnight_fuzz*`、`fuzz_feedback_*`、`discovery_fuzz_*`、`native_tar_harness_*`、`tar_longrun_*`、`longhaul_libyaml_*` | ~520 MB | 仅清单引用 |
| `artifacts/course_exam` 内被取代批次（`2026-10-22-nltk-*` 8 个、`rwqc1..rwqc12`、`token3..token3i`、`pchc`/`pchc2`） | 数十 MB | 每个目录都保留同名 `*-history` 侧车；`course_exam` 是 CLI 默认历史根，归档前必须更新 `scripts/list_vulngym_candidates.py` 的默认根与 `.vulngym-case-history.sqlite3` |
| `artifacts/_quarantine`（64.3 MB） | 64.3 MB | 已被忽略，本就隔离；仅建议移入 `_archive` 统一管理，无紧迫性 |

命令（`_archive` 保持可检索，不动 `artifacts/` 顶层结构）：

```powershell
$dst = "artifacts/_archive/2026-11-16"
New-Item -ItemType Directory -Force $dst | Out-Null
foreach ($p in $l2List) {
  robocopy $p "$dst/$([IO.Path]::GetFileName($p))" /E /MOVE /NFL /NDL /LOG+:"artifacts/_hygiene/$stamp/archive.log"
  if ($LASTEXITCODE -ge 8) { Write-Error "archive failed: $p" }
}
```

归档后必须同步的引用（否则文档断链）：

- `docs/07_review/course_readiness_audit_2026-10-16.json`、`docs/current/*` 中对 `e2e_*` 的路径（若归档 e2e，需改链接；本方案默认**不归档 e2e**）。
- `.trae/specs/AUD-18-*/{spec,tasks,progress}.md` 中被归档的 aud18 目录名。
- `experiments/taint_recall_cases.json`、`experiments/ablation/r8_baseline_0_80.json`（路径是数据契约）。

**回滚**：反向 `robocopy /MOVE`；归档目录保留原文件名与相对路径，回滚是幂等的。

### L3 高风险 / 不建议动

**一概不动**，包括：

1. `third_party/`（393 MB，quickjs/wasm3/mujs/libbf/microtar/exploitgym 源码树与对照树）、`vendor/`（VulnGym/exploitgym 上游拷贝）、`benchmarks/`（用例定义）、`configs/`（提示词与规则 schema，被 `settings`/agent 消费）、`deploy/`、`docker/`（镜像构建材料）。
2. 全部被**代码**引用的产物路径：
   - `src/vulnagent/automation/cli.py:759` → `artifacts/case_import`
   - `src/vulnagent/automation/cli.py:1056` → `artifacts/course_runs`
   - `src/vulnagent/bootstrap.py:640` → `artifacts/agent_model_calls`
   - `src/vulnagent/automation/discovery.py:6467,7252` → `artifacts/`
   - `tests/experiments/test_fuzz_stats.py:56` → `artifacts/seedloop_evolve_2026-10-15/v2_routesAB`
   - `tests/upload`/`harness`/`compaction` 等测试用 `artifacts/uploads`、`artifacts/crashes`、`artifacts/fuzz`
   - `scripts/analyze_rerun_2026-11-03.py`、`scripts/README_rerun.md` → `*_longhaul_2026-10-15`、`rerun_2026-11-03`
   - `scripts/run_vulngym_batch.py` → `artifacts/course_exam/...`
   - `scripts/export_case_pack.py` → `artifacts/case_packs`
   - `experiments/research/closed_loop_verify_2026-10-16.py:124` → `artifacts/e2e_real_uavs3d_2026-10-16_v2/...`
   - `experiments/taint_recall_cases.json` → `artifacts/taint_recall_2026-11-05/src/ghostscript`
   - `experiments/ablation/r8_baseline_0_80.json` → `artifacts/vulngym/{findings,eval,localize_manifest}`
3. 用户指定的证据边界：`artifacts/submission_2026-11-07/`（11 个目标家族 + 提交表单，3.2 MB）、`artifacts/autonomous/`、`artifacts/course_suite/`、`artifacts/course_exam/`、`artifacts/case_factory_2026-11-06/`、`artifacts/cluster_unresolved_2026-11-06/`。
4. 并发会话活动区：`.tmp_analysis/`（今日 15:26 仍在写）、`.sessions/`、工作树里 35 个已修改文件与 6 个未提交脚本。
5. 12,959 个已 tracked 的 `artifacts/` 文件：其中 `seedloop_evolve_2026-10-15` 占 10,598 个、`agent_model_calls` 824 个、`course_exam` 601 个。**取消跟踪是 git 写操作**，需单独批准，且只能 `git rm --cached`（保留磁盘文件），不可 `git rm`。

---

## 4. 引用检查结果

方法：对每个候选目录，用 `git grep` 在**全部受控文件**中搜索路径字符串（`artifacts/<name>`）与裸目录名，分三个来源：`src/tests/scripts/experiments/configs/benchmarks`（代码与配置）、`docs/.trae`（文档与规格）、`artifacts/` 内部受控文件（清单与判据）。

### 4.1 关键陷阱：清单式引用会污染统计

`artifacts/delivery_2026-11-07/UNTRACKED_SUMMARY.txt` 与 `UNTRACKED_MANIFEST.md` 是**对全部未跟踪目录的清单**，逐行列出了几乎每个 `artifacts/` 子目录及其体积。结果是：223 个 `artifacts` 子目录中，172 个能"被引用"，其中约 90 个的引用**只来自这两份清单**。

判据分层：

| 引用类型 | 是否构成删除障碍 | 例子 |
|---|---|---|
| 代码硬编码路径 | **是** | `closed_loop_verify_2026-10-16.py:124` → `e2e_real_uavs3d_2026-10-16_v2` |
| 测试断言/注释引用 | **是**（注释也表达设计依据） | `tests/unit/test_harness_validity.py:262` |
| `.trae/specs` 验收记录 | **是**（课程交付的可追溯性） | `AUD-18` 引用 9 个 aud18/taint 目录 |
| 文档正文链接 | 视情况，需同步改链 | `docs/current/reproducible_materials_2026-10-16.md:74` |
| 清单式枚举 | **否** | `delivery_2026-11-07/UNTRACKED_SUMMARY.txt` |
| 目录内自引用 | 否（但目录本身可能是交付物） | `case_factory_2026-11-06/INVENTORY.md` |

### 4.2 "看起来该删、其实有引用"清单

| 候选 | 表面上像什么 | 实际引用位置 |
|---|---|---|
| `artifacts/e2e_real_uavs3d_2026-10-16_v2` | 旧版本，可只留 v6 | `experiments/research/closed_loop_verify_2026-10-16.py:124`（硬编码日志路径）；`artifacts/closed_loop_verify_2026-10-16/CLOSED_LOOP_VERDICT.md` |
| `artifacts/e2e_real_uavs3d_2026-10-16_v4` | 旧版本 | `.trae/specs/AUD-01-harness-type-origin/spec.md:19`；`tests/unit/test_harness_validity.py:262` |
| `artifacts/e2e_real_uavs3d_2026-10-16_v6` | 最新版，看似可留 | 反向：它是 `docs/current/course_readiness_and_top_score_plan_2026-10-16.md:424` 点名的正式证据 |
| 全部 18 个 `e2e_*` | 版本噪音 | `docs/07_review/course_readiness_audit_2026-10-16.json` 逐个列为审计对象 |
| `artifacts/aud18_t42_fix_smoke5/8/9` | 与 smoke2/4/6/7 同族 | `.trae/specs/HARNESS-BUILD-UNBLOCK/progress.md:131,141,149` |
| `artifacts/aud18_abandoned_cache` | 名字含 "abandoned"（废弃） | 内含 24,510 B 补丁，`.trae/specs/AUD-18-taint-cost-compat/spec.md:103` 与 `tasks.md:18` 引用 |
| `artifacts/_blind_src_2026-11-06` | 下划线前缀像临时目录 | `artifacts/blind_recall_2026-11-06/blind_config.json`、`run_*.json`（8 处 `source_dir`）、`artifacts/aud27_2026-11-06/inspect_quickjs_macro.py:17`；且 `PAUSED.md:41` 明确要求"不要带入/删除" |
| `artifacts/seedloop_evolve_2026-10-15` | 名字像一次性循环 | `tests/experiments/test_fuzz_stats.py:56` 引用其 `v2_routesAB`；且 10,598 个文件已 tracked |
| `artifacts/taint_recall_2026-11-05` | 单次召回实验 | `.trae/specs/AUD-19/20/21/22/23/24` 共 27 处引用；`experiments/taint_recall_cases.json` 指向其 `src/ghostscript` |
| `artifacts/holdout` | 已忽略，像临时 | 31 处 `src/tests/scripts/experiments/docs/.trae` 引用（holdout 轨是实验设计的对照组） |
| `artifacts/vulngym` | 单次运行输出 | `experiments/ablation/r8_baseline_0_80.json` 依赖其 `findings.jsonl`/`eval.json` |
| `artifacts/case_factory_2026-11-06` | 批量中间产物（1.2 GB） | 内部 173 个受控 MD/JSON 本身就是交付报告（`CASE_DOSSIERS.md`、`PROOF.md`、`REPRODUCE.md`） |
| `artifacts/submission_2026-11-07` | 未被任何文档引用 | 用户明确指定为必须保留的课程交付证据，**零引用不等于可删** |
| `artifacts/native_fuzz` | 体积大、命名泛 | 22 处引用，含代码默认输出路径 |
| `artifacts/research_runs` | 4.4 GB，未跟踪 | `docs/current/status.md` 等 88 处引用 |
| `third_party/quickjs-fixed`、`wasm3-fixed`/`wasm3-vuln` | 与主树重复 | 是漏洞/修复对照实验的唯一源码，删除会使对照无法复现 |
| `tools/make_7z_corpus.c` | 被 `/tools/` 忽略，像下载遗留 | 是手写 C 源码（非二进制），删除会丢失语料生成逻辑 |

### 4.3 可以确认"零依赖"的目录（仅作 L1/L2 依据，不直接等于可删）

除 §3 L1/L2 已列对象外，以下目录在 `src/tests/scripts/experiments/configs/benchmarks/docs/.trae` 中**零命中**，且只被清单提及：

`aud18_t42_cov_smoke10/11/12`、`aud18_t42_fix_smoke2/4/6/7`、`aud18_t41_e2e`、`aud18_scope_e2e_2026-11-05`、`w1_onig_debug`、`w1_oniguruma_2026-10-16b/c`、`w2_smoke_onig_20261016_2110`、`w2_smoke2`、`p3_miniaudio2`、`p3_cgltf_probe`、`_libbf_gencheck`、`test_runs`（仅测试内用 `tmp_path` 同名，非此目录）、`hunt_ops_2026-11-08`、`reach_judge_2026-11-06`、`cnvd_package_2026-11-06`、`frontend_smoke_2026-11-12`、`native_dict_2026-11-04`、`report_assets`、`tar_longrun_2026-11-05`、`native_tar_harness_2026-11-05`、`wsl_toolchain_probe_2026-11-04`、`git_inventory_2026-11-05`、`morning_brief_2026-11-07`、`validity_2026-11-02`、`case_account_2026-11-03`、`case_eligibility_audit_2026-11-04`、`mining_candidates_2026-11-04`、`round2`（仅清单）、`wp0f_*`（3 个）。

注意：`artifacts/README.md` 对这些目录有"按目标与轮次保留原始日志，不能只留最新一份"的通用规定。零依赖只说明"没有程序会因路径消失而报错"，不说明"证据已无价值"。

---

## 5. 建议执行顺序与验证

### 5.1 顺序

| 阶段 | 动作 | 前置 | 验证 |
|---|---|---|---|
| P0 | 只读快照：`git status`/`git ls-files`/目录体积清单落到 `artifacts/_hygiene/<stamp>/` | 无 | 文件存在且非空 |
| P1 (L0-1) | 追加 `.gitignore` | 与并行会话确认无人正在改 `.gitignore` | `git check-ignore -v` 逐条命中；`git status --porcelain` 条目从 1,664 显著下降；`git ls-files` 行数仍为 15,098 |
| P2 (L0-2/3/4) | 删 pytest scratch、`dist/`、空目录 | P1 完成 | `npm run build` 能重建 `dist/`；`git status` 不再出现这些路径 |
| P3 (L1) | 搬 JeecgBoot 残留 + 探针 + dbg_replay 到 `_archive/_pending_delete_*` | 确认 jar 副本仍在；确认无会话使用 | 每条 `robocopy` 退出码 <8；`_archive` 内文件数与源一致 |
| P4 | 观察 ≥7 天，跑 `python -m pytest tests/contracts tests/architecture -q` | P3 | 无新增失败 |
| P5 (L2) | 归档零依赖的 aud18 变体与 cnvd 冗余 | 用户确认 cnvd 与 submission 的对应关系 | `git grep` 复查无新增断链 |
| P6 (L3 另案) | `git rm --cached` 取消跟踪 seedloop 语料（保留磁盘） | **单独批准** | `git ls-files` 行数变化可解释；磁盘文件仍在 |

P1 是唯一"收益立刻最大、风险最低"的动作：它把"误提交 29 GB"从可能变为不可能，同时不改动任何文件内容。

### 5.2 每步验证命令

```powershell
# 引用复查（任何移动/删除前后都要跑）
git grep -n -I -E "artifacts/(e2e_|aud18_|seedloop_|taint_recall_|holdout|vulngym)" -- src tests scripts experiments docs .trae configs benchmarks

# 确认没有把受控文件带进忽略（数量必须仍为 15098）
(git ls-files | Measure-Object -Line).Lines

# 确认工作树没有被清理动作波及（35 个修改 + 6 个新脚本仍在）
git status --porcelain | Where-Object { $_ -notmatch '^\?\? artifacts/' }

# 归档完整性（源=0，目标=原数量）
Get-ChildItem $src -Recurse -File | Measure-Object
Get-ChildItem $dst -Recurse -File | Measure-Object

# Jeecg 残留删除前的哈希校验
(Get-FileHash BOOT-INF/lib/*.jar).Hash -eq (Get-FileHash artifacts/cnvd_hunt_java_2026-11-07/runtime/jars/jimubi-starter.jar).Hash
```

### 5.3 明确不做

- 不对 `artifacts/` 做整目录 `git clean` / `git add -A` / `git rm -r`。
- 不移动 `third_party/`、`vendor/`、`benchmarks/`、`configs/`、`deploy/`、`docker/`。
- 不触碰 `.tmp_analysis/`、`.sessions/`、`.venv/`、`node_modules/`。
- 不删除任何 `*_history` 侧车、`*.sqlite3` 台账、`artifacts/course_cases_ledger.json` 及其 `.bak-*`。
- 不在未更新文档链接的情况下移动 `e2e_*`、`stage_*`、`reports/`、`engineering_gates/`。
