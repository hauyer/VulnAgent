# 课程交付物整理进度（2026-11-07）

> 本文件是本次通宵整理的进度台账。每完成一项即更新状态。
> 状态取值：未开始 / 进行中 / 完成 / 缺证据。
> 产物只落 `artifacts/delivery_2026-11-07/`；不改 `src/`、不动前端、不跑长任务、不重启 Docker、不拉镜像。

## 待办清单

| # | 任务 | 状态 | 产出/依据 | 备注 |
|---|---|---|---|---|
| 1 | 建立进度骨架（本文件） | 完成 | `artifacts/delivery_2026-11-07/REPORT.md` | 铁律先行 |
| 2 | 清点已有成果（三案例、count_course_eligible、引擎能力、fuzz 0 crash） | 完成 | `ledger_snapshot_2026-11-07.txt`、`new_case_*/audit.json`、`blind_recall/verdict.json`、`campaign_summary_final.json` | 只认能回查的文件 |
| 3 | 写最终报告 `FINAL_REPORT.md` | 完成（初稿） | `artifacts/delivery_2026-11-07/FINAL_REPORT.md` | 已向用户报初稿 |
| 4 | 写证据索引 `EVIDENCE_INDEX.md` | 完成 | `artifacts/delivery_2026-11-07/EVIDENCE_INDEX.md` | 每条结论对应具体文件路径 |
| 5 | 数字复核（每个数字可回查，查不到删除或标 unknown） | 完成 | `FINAL_REPORT.md` 第 7 节；`fuzz_units_sum_2026-11-07.txt` | 已删无直接出处的汇总数字；保留项均给文件 |
| 6 | 交付清单（文件、一句话说明、git 状态） | 完成 | `FINAL_REPORT.md` 附录 A；`workspace_status_2026-11-07.txt` | 提交前贴 staged 清单 |
| 7 | 追加：审查 4 个遗留未提交文件 | 完成 | 生成器/html/pdf 为有效功能；runtime 测试为有效修正 | 均非半成品/误改 |
| 8 | 追加：跑定向测试 | 完成 | 131 passed / 0 failed / 0 skipped | 详见 `PENDING_CHANGES.md` |
| 9 | 追加：显式路径提交 | 完成 | `41a12b4`、`1414d5e` | 未 amend、未 `-A/-u` |

## 遗留未提交改动处置（追加任务）

用户指定 4 个文件，另发现同批次未跟踪测试 `tests/report/test_report_termination_code.py`。

| 文件 | 定性 | 处置 |
|---|---|---|
| `src/vulnagent/report/generator.py` | 有效功能（两 return 追加 termination 字段）+ BOM/空行噪声 | 提交 `41a12b4` |
| `src/vulnagent/report/html.py` | 有效功能（新增终止说明 panel，纯追加） | 提交 `41a12b4` |
| `src/vulnagent/report/pdf.py` | 有效功能（新增终止说明行，纯追加） | 提交 `41a12b4` |
| `tests/report/test_report_termination_code.py`（未跟踪） | 配套测试资产（AUD-16 T5.9） | 一并提交 `41a12b4` |
| `tests/unit/test_agent_runtime.py` | 有效测试修正（`state.py:20` 已有 `observation`） | 提交 `1414d5e` |

生产者已存在（`core/orchestrator.py:1831-1838`、`agent_runtime/runtime.py:342-344`），改动不改变既有风险投影。

定向测试：`43 + 11 + 70 + 7 = 131 passed`，0 failed，0 skipped（命令与原始输出见 `PENDING_CHANGES.md`）。
无半成品/误改，故 `PENDING_CHANGES.md` 只作记录，不留待决项。
补交后 5 个文件已干净；整体工作区仍有 1265 条未提交项（`modified=6`、`untracked=1259`，head `1414d5e`），为 `artifacts/` 交付证据与台账 `M`，未擅自清理。

## 清点事实（已复核）

- 三例高危案例：`import_cybergym_arvo_44034`、`import_arvo_repro_65393`、`import_arvo_repro_1972`。
- 三例证据审计：`evidence_grade=complete`（各 7 项 required 全 ok），但台账 `evidence_grade` 仍为 `unknown`（未写回）。
- 台账现状：`count_course_eligible=0`（15 条记录；3 条 high+confirmed，全部为复现/人机协同，自主发现 0）。
- 盲测：`arvo-1972` 与 `arvo-65393` 两轮均为 `miss`、`lead_count=0`、`status=budget_exhausted`。
- 夜间 fuzz：两次 campaign 合计 `observed_fuzz_units=14,594,986`，`crashes=0`，停止原因 `no_signal`，覆盖状态 `unavailable`（未知，非 0）。
- 两处前提修正：代码实际 4 个 profile（文档列 3 个）；`count_course_eligible=0` 是 rubric + 台账未写回两道门禁，不是唯一门禁。

## 诚实要求（本文件持续核对）

- [x] 不把 `count_course_eligible=0` 写成“已达成”（见 FINAL_REPORT 第 3/5 节，明确写 0）。
- [x] 不把 0 crash 写成“未发现漏洞”（见 FINAL_REPORT 第 6 节，明确 0 崩溃 ≠ 安全）。
- [x] 不补写查不到的数字（逐项复核中）。

## 最终状态（2026-11-07 收工）

交付线到此结束，不再启动新任务，算力留给两个正在运行的 fuzzer。

**工作区**

- `git status --porcelain`：`modified=0`。
- 非 `artifacts/` 未跟踪文件：**清零**（`git ls-files -o --exclude-standard` 过滤后为空）。
- 剩余未跟踪只有登记在 `UNTRACKED_MANIFEST.md` 的大件（镜像内提取源码树、corpus、fuzz 产物、`arvo.db`、模型权重，约 9.6GB）与两个 `in_flight` fuzz 目录：`artifacts/overnight_fuzz_2026-11-07`、`artifacts/overnight_fuzz2_2026-11-07`（复核时仍在写入）。

**本次提交号（按时间顺序）**

| commit | 内容 |
|---|---|
| `1e1d18b` | 交付文本 9 个 + `case_factory_2026-11-06` 审计记录/脚本/JSON 63 个（72 files） |
| `5de789a` | `artifacts/course_cases_ledger.json` +130/−1，message 写明谁改/改什么/为什么 |
| `82246c7` | `UNTRACKED_MANIFEST.md` + `UNTRACKED_SUMMARY.txt` + `fix_local_65393/fixed_binaries.sha256`（3 files） |
| `14ddf0b` | 5 个待决文本（AUDIT_ROUND2 四态校正、ASan 盲区两处、AUD-16 progress、`.gitignore`） |
| `6935c81` | 清单同步：5 项改标「已提交」 |
| `a30f9d7` | 18 个规格 md + `23_frontier_alignment` 文档 + 2 个本地 PoC 脚本（21 files, +3416） |
| `9e1371e` | 清单同步：两次删除与第三类文本处理结果 |

早前补交的 `41a12b4`（报告生成器 termination 字段 + 配套测试）、`1414d5e`（runtime 测试修正）见上文「遗留未提交改动处置」。

**删除的两项及验证依据**

| 文件 | 删除前验证 | 结果 |
|---|---|---|
| 根目录 `crash-da39a3ee5e6b4b0d3255bfef95601890afd80709` | `Length=0`；`git log --all -- <file>` 无记录；`git ls-files --error-unmatch` 报未跟踪；`git grep` 仅命中本目录清单文件，无脚本引用 | 已删除，`Test-Path` 为 False |
| `artifacts/course_cases_ledger.json.lock` | 1 字节；mtime 2026-10-22（约 15 天前）；`Get-Process python` 无持有进程；`r+` 独占打开成功；删除前后 `CaseLedger.load_json` 均返回 `entries 15 / count_course_eligible 0` | 已删除，`Test-Path` 为 False，台账仍可读 |

两项均为 untracked，删除不产生 git 变更；删除与提交是分开执行的动作。

本次未 amend、未使用 `git add -A/-u`、未批量添加目录、未 `git clean`、未 `git checkout --`，每个提交前均先贴 staged 清单。

