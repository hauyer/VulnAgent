# 本机产物目录索引

`artifacts/` 同时包含历史运行结果、工程门禁、案例/复核材料与本机生成工作区。大部分内容未纳入 Git；未跟踪不等于无用或可删除。删除、覆盖或清理前应先确认其来源、引用和是否为唯一原始证据。

## 常见类别

| 路径 | 用途 |
|---|---|
| `engineering_gates/` | pytest、架构/契约门禁日志与命令身份记录；历史日志需与对应源码指纹一起解读。 |
| `engineering_gates/legacy_root_outputs/` | 从根目录归档的历史门禁/pytest 输出；每个文件按原字节保留，迁移身份见对应归档记录。 |
| `independent_verify/` | 当前独立复核输出。旧根目录 `verify-*` 临时目录已保留在 `independent_verify/legacy_root_runs/`；本机生成复核目录由 `.gitignore` 排除。 |
| `legacy_root_runs/` | 经引用审计后从 `artifacts/` 根目录归位的历史课程/实验日志；不代表当前课程验收或最新源码通过。 |
| `local_scratch/pytest_cache/`、`local_scratch/pytest_tmp/` | Pytest 可复用缓存、默认 scratch 与本机历史临时目录；Pytest 根配置输出到此处，保留但不进版本控制。 |
| `stage_*`、`stage_g_increment_*` | 按阶段保存的交付、实现记录和测试证据；引用时核实日期、选择器与运行边界。 |
| `course_*`、`benchmark*`、`vulngym*`、`e2e_*`、`w*`、`p*` | 课程/历史工程实验材料；不代表本次获准执行课程测试或当前版本通过。 |
| `seedloop_evolve_2026-10-15/`、`*_longhaul_*`、`research/` | 长周期研究运行、过程日志、检查点和输出。保留原始身份与输入关系。 |
| `delivery_*`、`case_packs/`、`controlled-poc.json` | 交付、案例包和受控演示材料；遵守各自授权与证据状态。 |

## 常用材料导航

| 材料组 | 当前位置 | 使用边界 |
|---|---|---|
| 当前工程门禁 | `engineering_gates/` | 每个增量的交付说明、原始 pytest 输出和机器记录应彼此链接；机器记录绑定代码、文档与日志的 SHA-256。 |
| 历史根目录门禁输出 | [`engineering_gates/legacy_root_outputs/README.md`](engineering_gates/legacy_root_outputs/README.md) | 历史根级测试/门禁日志归档；已链接文件留在原位，未链接的历史输出按原哈希搬入。 |
| 历史根目录实验日志 | [`legacy_root_runs/`](legacy_root_runs/README.md) | 端到端、课程试跑与杂项输出按类别归档；原文件内容未修改，清单和哈希见[归档记录](reports/root_outputs_reorganization_2026-10-20.md)。 |
| 报告归档 | [`reports/`](reports/README.md) | G7–G21 交付报告已按主题归档；G1–G6 暂留根目录以维持 2026-10-20 审查快照中的原路径身份。 |
| Stage A–F 记录 | `stage_a_identity_2026-10-18/` 至 `stage_f_coverage_report_2026-10-18/` | 保留阶段当时的工作区材料。Stage E 案例矩阵被 `experiments/course/` 的现有生成器读取，路径是稳定接口，不要单独改名。 |
| Stage G 交付报告 | [`reports/README.md`](reports/README.md) | G1–G6 的历史报告暂留根目录，因为 10 月 20 日课程复审快照引用其原路径；G7–G18 按引用审计归入 `reports/stage_g/`，G19–G21 新报告也归入该目录。报告内部的工程门禁链接已同步更新。 |
| 仓库文档整理 | [2026-10-20 文档归位记录](reports/document_organization_2026-10-20.md)及 [`engineering_gates/document_organization_2026-10-20.json`](engineering_gates/document_organization_2026-10-20.json) | 记录四份资料的引用审计、移动前后 SHA-256、索引更新和本地链接检查；不代表业务代码或课程状态变化。 |
| 课程/本地判题材料 | `course_*`、`course_tasks/`、`vulngym*`、`case_import*/` | 这些是已有本地工作产物，不表示当前获准执行课程集、Benchmark 或目标。 |
| VulnGym 上游源码展开缓存 | `course_exam/vulngym_batch/source_cache/` | 既有本地缓存保留原地；`.gitignore` 排除该生成目录，避免误提交整份上游源码及 Windows 长路径遍历。不要为此重复下载或解压。 |
| 定向端到端记录 | `e2e_*`、`w*`、`p*`、`round2/` | 按目标与轮次保留原始日志、输入和产物；相似目录可能记录不同源码或预算，不能只留“最新”一份。 |
| 长时研究记录 | `*_longhaul_*`、`research/`、`seedloop_evolve_2026-10-15/` | 检查点、语料和逐轮决策可能互相引用；移动前先验证身份链和恢复路径。 |
| 临时输出 | `local_scratch/` | 只放可重建的缓存、pytest 临时目录和暂存文件，已加入本机忽略规则。它不用于保存唯一案例证据。 |

上表是路径导航，不是对目录内每项产物的重新验收。每项结论仍应绑定自己的运行身份、原始证据和复核状态。

## 新产物的落盘约定

从本次整理起，新运行不要再新增不带类别的顶层目录。优先使用：

```text
artifacts/
  engineering_gates/<change-id>_<date>/{record.json,pytest.log,notes.md}
  experiments/<topic>/<run-id>/{run.json,stdout.log,outputs/}
  cases/<target-id>/<case-id>/{case.json,evidence/}
  reports/<task-id>/{report.json,report.html,report.pdf}
  local_scratch/<tool>/<run-id>/
```

旧运行保留在原路径，直到确认没有生产脚本、报告、恢复协议或哈希清单依赖它。迁移必须同时更新生成器/消费者、文档链接和身份记录；仅复制文件并不等于完成迁移。

## 归档与忽略规则

2026-10-20 将旧根日志 `arch_out.txt`、`full_baseline.txt`、`test_out.txt` 移至 `engineering_gates/legacy_root_outputs/`，将根级 `verify-*` 和 `.pytest-tmp*` 移入分类目录。移动不改变原始内容；相关文档链接应指向新位置。

本机本轮对 `artifacts/` 根目录的 82 个文件重新做了源码、文档和机器记录引用审计；保留所有已引用文件、报告、脚本及 Harness 源码，将 46 个无消费者引用的旧 `.log`/`.txt` 输出按门禁、端到端、课程试跑和杂项分类归档。`artifacts/` 根目录现有 36 个文件；完整迁移清单、移动前后 SHA-256 与引用审计范围见[根级运行输出归档记录](reports/root_outputs_reorganization_2026-10-20.md)及其机器记录。该归档不改变任何测试结论，也没有执行课程测试、Benchmark、目标或 Docker 容器。

`.gitignore` 排除本机独立重放和 pytest scratch 目录。它们仍留在磁盘上，避免把易变/体积大的本机输出混入源码变更。正式证据需按 `AGENTS.md` 记录 task/run/target/build 身份、原始输出位置及工作区指纹，不能只保留摘要。
