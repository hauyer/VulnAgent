# 人工复跑与结果判读脚本

本目录下两个脚本成对使用，用于在**容器通道不可用**的环境里，人工重放已记录的候选并出具可回查的本轮证据。

| 脚本 | 作用 |
|---|---|
| `manual_rerun_2026-11-03.ps1` | 在普通 PowerShell 窗口里逐个执行 `docker run`，把 stdout/stderr/exit code/镜像身份写入本轮输出目录 |
| `analyze_rerun_2026-11-03.py` | 读取本轮输出，生成 verdict 表、ASan 首段、镜像 digest 与时耗；历史日志单列为参考，不参与本轮判定 |

## 为什么需要人工复跑

Agent shell 内的 `docker run/start` 会被 `kernel_supervisor.py` 拦截，容器起不来。因此编排层能生成计划与证据结构，但**实际容器执行必须由人在普通 PowerShell 中完成**。脚本作用是把这一步固化成可重复、可审计的流程，而不是手敲命令。

## 前置条件

运行 `manual_rerun_2026-11-03.ps1` 前必须满足，否则 preflight 会直接中止且**不执行任何 run**：

- 本机已存在镜像 `research-base:m1`；脚本对每次执行都使用 `--pull=never`，**不具备联网拉取能力**。
- 历史 workspace 存在且可读：
  - `artifacts/libmspack_longhaul_2026-10-15/workspace`
  - `artifacts/uavs3d_longhaul_2026-10-15/workspace`
  - `artifacts/vvdec_longhaul_2026-10-15/workspace`
- 上述 workspace 内的构建产物、崩溃输入（`crashes/crash-4d1ba191...`）、POC 与 harness 文件齐全。
- 本机 `docker.exe` 位于脚本中写定的路径（`C:\Program Files\Docker\Docker\resources\bin\docker.exe`）。

## 执行约束（脚本内建保证）

- 每次运行均为 `--pull=never --network none`，不联网、不拉镜像。
- 历史 workspace 一律以 `/history:ro` **只读**挂载；只有本轮输出目录以 `/out:rw` 可写。
- ASan/UBSan 环境变量固定（`symbolize=1`、`detect_leaks=0`、`halt_on_error=1`）。
- 每个 case 记录 `stdout.txt`、`stderr.txt`、`exit_code.txt`、`meta.json`、`image_digest.txt`。
- VVdeC 的 vuln 侧从 **pristine `vvdec-3.1.0.tar.gz`** 重新构建，明确不使用 `src/buildtree`（后者带本地补丁）。

## 幂等规则

输出统一落在 `artifacts/rerun_2026-11-03/<target>/<case>/`。

若目标目录已存在，脚本**不会覆盖**，而是把旧目录重命名为 `<原目录名>.bak-<yyyyMMddHHmmss>`，再新建同名目录。判读脚本会跳过名字中含 `.bak-` 的目录，因此备份不会被误算进本轮结果。

## 判读规则（必须遵守）

1. **只有本轮目录算证据**：判定只认 `artifacts/rerun_2026-11-03` 下、含 `meta.json` 且非 `.bak-` 的目录。
2. **历史日志仅作参考列**：`analyze_rerun_2026-11-03.py` 中的 `HIST_REFS` 会以 `reference only, excluded from this-round verdict` 单列，**永远不参与 reproduced / clean 判定**。
3. `exit_code == 0` 且无 ASan 关键字 → `clean`；含 ASan 文本但退出 0 → `suspect-clean-with-asan-text`；非 0 且有 ASan 关键字 → `reproduced`；非 0 但无 ASan 文本 → `crash-without-asan`；缺 `exit_code.txt` → `no-exit-code`。
4. 构建失败（如 VVdeC `build_vuln` 退出非 0）记为**环境缺口**，不是 case 失败，也不会产出该目标的本轮结论。

## 结论上限：`vulnerable_only`

这是本组脚本最重要的一条限制：

- `libmspack` 的 `chm_fuzzer_fixed`、`uavs3d` 的 `uavs3d_fuzzer_fixed` 都来自历史 workspace 的构建产物，**两侧都是本地自建/本地补丁版本**，不是上游发布的修复版本。
- `vvdec` 本轮**只重建 vuln 侧**，明确不运行 fixed 侧。
- 因此这些脚本能证明的只是"**在给定输入与本地构建下可复现故障**"，结论上限为 `vulnerable_only`。
- **不得**把脚本产出读成"上游已修复并验证"或"补丁有效"。修复对照需要独立的上游修复版本与独立运行身份，属于另一条流程。

## 使用方式

```powershell
# 1) 在普通 PowerShell 窗口执行（Agent shell 内无法起容器）
powershell -ExecutionPolicy Bypass -File scripts/manual_rerun_2026-11-03.ps1

# 2) 生成判读报告
.venv\Scripts\python.exe scripts/analyze_rerun_2026-11-03.py
```

判读输出默认写到 `artifacts/rerun_2026-11-03/analysis.md` 与 `analysis.json`。

## 命名说明

两个脚本文件名含日期（`2026-11-03`），绑定当轮复跑。若后续复用，应新建同日期的脚本与输出根目录，而不是改写历史脚本的语义，以保证每轮证据与当轮脚本一一对应。
