# WP3 落地记录：统一实验 ACI / backend 与证据产物（2026-10-13）

> 《VulnAgent_能力与推理升级开发文档_2026-10-13.md》WP3 实施记录（提交基点：fcc1813，分支 feature/0day-harness）。

## 1. 交付内容

### 1.1 `src/vulnagent/harness/run_manifest.py`（新）

- `RunManifest`（ContractModel）：manifest_id / task_id / created_at / snapshot_ref(快照 id+sha256) / image / harness_ref(harness 路径+sha256) / inputs(产物→sha256) / argv / limits(网络/内存/CPU/PID/只读) / mounts / run_budget / provider。
  - `fingerprint`：身份字段（snapshot/image/harness/inputs/argv/limits/mounts/budget）的确定性 sha256——**同一 manifest 必产生同一 digest，重启可验证重建一致性**。
  - `verify_rebuild(other)`：重建 diff，返回不一致字段列表（完成标准"同一 run manifest 能重建目标快照、镜像、Harness、输入、命令参数和限制"）。
- `RunBudgetTracker`：run 级（kernel_actions / wallclock / tokens / cpu）+ 任务级累计（`merge_into_cumulative`）；每次计量记录来源标签（`sources`，如 "aci_counter"/"time.monotonic"），`snapshot_for_report()` 输出 run+累计+来源+exhausted（完成标准"统一计量真实来源"）。
- `stack_signature(stderr)`：崩溃栈去重键——取前 4 帧函数名序列做 sha256[:12]，忽略地址（ASLR）；无可解析帧时回退 sanitizer summary 行；无特征返回 None。`dedupe_crashes` 按根因分组（完成标准"跨 episode 对堆栈签名和原因去重"）。
- `AdmissionPolicy`（fail-closed）：任一必需 limit 缺失 / 网络非 none / 需要只读未给 / GT 路径出现在挂载或互为父子 → deny 并附原因；**检查缺省即拒绝，绝不放行**。

### 1.2 `src/vulnagent/harness/experiment.py`（新）

- `assert_gt_isolated(workspace, gt_paths)`：双向校验 GT 在 workspace 内、workspace 在 GT 树下均拒绝。
- `CourseExperiment`：课程实验规范布局 `root/{snapshot, outputs, harness}`；`prepare()` 先校验 GT 隔离再建目录（根已存在默认拒绝，显式 wipe_existing 才清）；`copy_target()` 拷贝授权源码进 snapshot/；`admission_verdict()` 用 AdmissionPolicy 复检（完成标准"把 GT 放在授权实验 runner 不挂载的位置后，Agent 无法从代码工作目录读取"）。

### 1.3 `src/vulnagent/harness/backends/wsl_docker.py`（执行层完成）

- M0 命令层保留（DockerRunSpec/build_run_argv 隔离化参数）。
- WP3 新增真实执行：`start`（inspect 探活——容器已存在直接拒绝，不遮蔽；`docker run -d` 失败报 class）、`exec_python`（`docker exec -i … python -c`，stdin 传码）、`exec_shell`（AciGuard.vet 前置——denylist/网络命令拒绝 → policy_kill）、`close`（kill+rm -f 强清，防进程组泄漏）。
- **硬超时强停**：`asyncio.wait_for` 包裹，超时 → `docker kill -f`，返回 status=timeout + killed_by_policy（完成标准"start/exec/timeout/close 全程可用"）。
- **失败分类** `classify_failure`：container / build / instrumentation / target / harness / policy_kill / timeout / target_unknown，写入 KernelObservation.metadata["failure_class"]（完成标准"失败时区分 build、Harness、coverage instrumentation、目标退出和容器故障"）。

## 2. 验证

- 新测试 `tests/research/test_wp3_run_manifest.py`（27 用例，无需 daemon）：
  - manifest：fingerprint 确定性/敏感性、verify_rebuild 全等与差异检测、JSON roundtrip；
  - budget：run 级计数、exhausted、累计合并、来源报告；
  - stack：ASAN 帧解析、ASLR 地址不变性、None 回退、summary 回退、分组去重；
  - admission：通过 / GT 挂载拒绝 / GT 在挂载目录内拒绝 / 缺 limit 拒绝 / 非 none 网络拒绝；
  - course experiment：布局+隔离通过、GT 在 workspace 内拒绝、workspace 在 GT 下拒绝、存在根目录拒绝与显式 wipe；
  - docker backend：run argv 隔离化、start 无 daemon 时显式失败、denylist shell 拒绝（policy_kill）、未 start 时 exec 报 harness 错误、失败分类各桶。
- 既有 `tests/unit/test_sandbox_backend.py`、`test_windows_job_backend.py`、`tests/harness/` 全通过（36 passed, 1 skipped）——无回归。
- 全量回归见提交记录。

## 3. 完成标准对照（文档 WP3）

| 标准 | 状态 |
| --- | --- |
| 同一 run manifest 可重建快照/镜像/Harness/输入/参数/限制 | ✅ fingerprint + verify_rebuild |
| start/exec/timeout/close 全程可用 | ✅ 真实 docker CLI 执行层 + 硬超时强停 |
| GT 不挂载、Agent 无法从代码工作目录读取 | ✅ assert_gt_isolated + CourseExperiment + admission 复检 |
| 网络隔离、资源上限、只读源码、进程组清理、admission；配置不全 fail-closed | ✅ run argv（none 网络/只读/cap-drop/pids/ulimit）+ inspect 拒绝 + policy_kill + fail-closed 检查 |
| 统一 artifact hash、时间、CPU/wallclock/token/actions 计量与来源 | ✅ inputs→sha256、RunBudgetTracker sources |
| run 级与任务级累计预算、跨 episode 堆栈去重 | ✅ merge_into_cumulative + stack_signature |
| 失败分类 build/harness/instrumentation/target/container | ✅ classify_failure |

## 4. 遗留

- `exec_python` 目前以 `docker exec python -c` 执行（非持久 IPython 内核）；kernel_supervisor 的持久内核接入仍属 harness 运行层后续（WP3 聚焦统一协议与安全边界）。
- RunManifest 尚未接入 `run_full_track` 的发布物（WP4/WP6 报告包时接入 run 级 manifest 存档）。
