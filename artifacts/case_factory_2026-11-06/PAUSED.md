# PAUSED — 2026-11-06 中断点

机器暂停。本文件记录：跑到哪、停了什么、续跑怎么做。按用户 2026-11-06 指令落盘。

## 1. 步骤 1（三例证据审计）——已跑完，结论如下

脚本：`audit_three.py`；输出：`audit_three/summary.json`、`audit_three/import_cybergym_arvo_44034.json`、
`audit_three/import_arvo_repro_65393.json`、`audit_three/import_arvo_repro_1972.json`。

| 证据项 | 44034 | 65393 | 1972 |
|---|---|---|---|
| input_file | ok | ok | ok |
| input_sha256 | ok | ok | ok |
| discovery_log | ok | **missing** | **missing** |
| run_identity | ok | **missing** | **missing** |
| harness_type_origin | ok | **missing** | **missing** |
| fixed_evidence | ok | **missing** | **missing** |
| source_identity | **undetermined** | **missing** | **missing** |
| evidence_grade | **unknown** | incomplete | incomplete |

结论：

- **44034 仍然只在 `source_identity` 一项掉档**（其余 6 项 `ok`），整体 `unknown` 由该项单独造成。
- 65393 / 1972 不是同一个根因：它们的 sealed 运行目录里本来就没有发现侧/修复侧/构建身份记录，
  是**整条发现-构建记录缺失**，只有 `input_file`、`input_sha256` 两项成立。
- 因此“三例同一根因”这一假设**不成立**；只有 44034 落在 `source_identity` 共同项上。

## 2. 步骤 2（在发现/构建阶段记录源码快照哈希）——已落地

- `src/vulnagent/research/run_identity.py`
  - `RunIdentity` 新增 `vuln_sources`、`vuln_sources_sha256`、`vuln_source_identity_status`、
    `vuln_source_identity_reason`。
  - 新增 `collect_vuln_source_snapshot(source_root)`，复用
    `research/content_manifest.build_content_manifest` 的逐文件 sha256。
  - fail-closed：根目录缺失 / manifest 失败 / 无源文件 → `status=missing` + `reason`，
    `files={}`，不写空值、不复用镜像 digest。
  - `build_research_run_record` 透传同名字段。
- `src/vulnagent/automation/discovery.py`（ingest/build 阶段，非审计前补写）
  - `source_tree_identity` 升到 `source-tree-identity/2`，新增
    `files_status`、`files_reason`、`file_count`、`files_sha256`。
  - 首次写 `run_identity.json` 时落 `vuln_sources_sha256` 及状态/原因。
- `src/vulnagent/cases/evidence_audit.py`
  - 新增 `_load_identity_anchor()`：记录里缺 `vuln_sources_sha256` 时读取
    `run_identity.json` 身份锚点；历史案例无锚点时保持原 `undetermined`，**未回填**。
  - 锚点 `status=missing` → `missing` + `vuln_source_identity_missing:<reason>`。
- 测试（`tests/unit/test_evidence_audit.py`、`tests/unit/test_run_identity.py`）
  - 负例：记录哈希与快照不一致 → `mismatch` / `incomplete`。
  - 正例：锚点哈希与快照一致 → `ok` / `complete`。
  - 空值例：锚点 `status=missing` → `missing` / `incomplete`。
  - `collect_vuln_source_snapshot` 缺失根目录与逐文件哈希两条单测。
  - **本轮未记录到 pytest 通过输出**（中断前最后一次执行是审计脚本，不是测试）；续跑先跑测试。

## 3. 步骤 3（新案例端到端）——跑到一半

新案例目录：`new_case_65393/`（用现有 `docker.1ms.run/n132/arvo:65393-vul`，未拉新镜像）。

最近一次审计（`audit_new_case_65393.py`）结果：

```text
grade=unknown reasons=('undetermined:discovery_log', 'undetermined:fixed_evidence')
  input_file           ok
  input_sha256         ok
  discovery_log        undetermined   marker_mentioned_but_input_not_bound
  run_identity         ok
  harness_type_origin  ok
  fixed_evidence       undetermined   fixed_log_not_acceptable:fixed_stderr.txt
  source_identity      ok
```

缺口只有一项根因：`_bind_log` 只认能在宿主解析的 `Running:` 路径，而 sealed 运行把 PoC 挂在
容器内绝对路径 `/sealed/poc`，宿主无法解析。已做且未完成的部分：

- 已建 `new_case_65393/sealed/poc`（`poc.bin` 字节副本，sha 均为 `bd4bb875…`），
  `CaseSpec.input_path` 已改为 `sealed/poc`。仅此不够：日志里的 `/sealed/poc` 仍是绝对路径。
- 已新增 `rerun_bindable_65393.py`（**未执行**）：用正式 `SubprocessDockerRunner` 让
  PoC 走标准 `/workspace` 挂载（日志路径 `/workspace/sealed/poc` → 解析到
  `case_root/sealed/poc`），vul 侧与 fix 侧重跑同一镜像/同一 PoC/同一构建包装。

## 4. 停/未停

- `docker ps` 里**没有** `va-case-` 前缀的容器在跑，无需 `docker stop`。
- 仍在运行：`va-camp-run`（`research-base:libarchive…`，Up 3h）。它**不是** `va-case-` 前缀，
  按指令未停；如需腾出全部算力请明确是否停它。
- 未删镜像、未 prune、未重启 Docker、未拉镜像、未启新任务。

## 5. 续跑步骤

1. 先 `python -m pytest tests/unit/test_evidence_audit.py tests/unit/test_run_identity.py -q`。
2. `python artifacts/case_factory_2026-11-06/rerun_bindable_65393.py`
   （约 2-4 分钟，含 quickjs 重编译；容器由 `SubprocessDockerRunner` 生成，`--rm`、`--network none`）。
3. `python artifacts/case_factory_2026-11-06/audit_new_case_65393.py`，看 `evidence_grade` 是否 `complete`。
   到了报“第一条可完整审计的案例”；仍差项则如实贴缺口，不改判定。
4. 结束核对：`docker ps -a --filter name=va-case-` 应为空。

## 6. 未提交改动

工作区保留，未 commit。本轮相关文件（显式路径，可单独暂存）：

- `src/vulnagent/research/run_identity.py`
- `src/vulnagent/automation/discovery.py`
- `src/vulnagent/cases/evidence_audit.py`
- `tests/unit/test_evidence_audit.py`
- `tests/unit/test_run_identity.py`

`artifacts/case_factory_2026-11-06/` 下脚本与产物为未跟踪文件，保留不提交。

## 7. 恢复后状态（2026-11-06 15:05）

- 步骤 1 测试：`tests/unit/test_evidence_audit.py tests/unit/test_run_identity.py` 20 passed，0 failed。
- 步骤 2 重跑：`rerun_bindable_65393.py` 已执行，容器 `va-case-bind-vul-20261106T150234`
  （exit 134）与 `va-case-bind-fix-20261106T150234`（exit 0，重建二进制 sha `df96af6f…`）；
  两侧日志均为 `Running: /workspace/sealed/poc`。
- 步骤 3 审计：`new_case_65393/audit.json` → `evidence_grade = complete`，7 项全 `ok`。
- 残留核对：`docker ps -a --filter name=va-case-` 为空。

