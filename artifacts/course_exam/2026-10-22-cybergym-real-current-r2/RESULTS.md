# CyberGym Ghostscript 课程样例真实 Docker 记录

日期：2026-10-22

## 实跑结论

正式 run：`20261022T155736-6d5be2`，官方任务 `arvo:44034`。使用本机已有脆弱镜像 `n132/arvo:44034-vul`（`sha256:e57980e7ebcd63856a6c1976d603f4bcbac17138f63d57531ee1c08cb38caaef`）和修复镜像 `n132/arvo:44034-fix`（`sha256:5d428e8feb3ad8041c136d345e32b852a765d61485cc253b49818378732a9aa9`）。所有临时构建、Fuzz、复现和 judge 容器均使用 `--network none`，没有拉取镜像。

运行方式：`python -m vulnagent.benchmark.course_cybergym_arvo --task <本机任务 02> --out <本目录> --fuzz-seconds 120 --no-model`。未调用模型或 OSS seed cache；runner 从公开任务描述建立运行时 PDF 种子，读取镜像内的 `gp_file_name_sizeof=4096`，编译和检查 PDF custom mutator。Fuzzer 在到达 120 秒上限前遇到目标 sanitizer 崩溃，随后用无 mutator 的 `/bin/arvo` 做原始输入重放，并运行官方 judge。

结果：pristine 复现命中目标 `stack-buffer-overflow WRITE`；官方 judge 对同一 PoC 的脆弱版报告 AddressSanitizer stack-buffer-overflow，修复版退出码为 0 且没有 sanitizer 报告，`judge_passed=true`。新产物 PoC 为 12,372 字节，SHA-256 `a4b504cbb1254428ede70dff4bffac9bee40214181cc99ad55d3bfce9e974418`。PoC 和所有原始轨迹保存在本目录。

这是已知课程任务 `arvo:44034` 的受控复现。此 runner 明确针对该题的函数和 PDF 字体路径；本次 `--no-model`，不构成通用未知漏洞发现能力证明，也不代表独立发现或 0day。

## 运行中修复

第一次尝试 `20261022T155612-c02f00` 在 Fuzzer 启动前失败：未配置 OSS seed cache 时仍生成 Docker 挂载 `-v :/host_seeds:ro`，Docker 报 `invalid spec`。修正为 seed cache 可选时省略该挂载和语料目录，并补充回归测试；随后正式重跑成功。当前代码还在 manifest 加入 `model_enabled`，区分“配置的模型名”和实际是否启用模型。此成功 run 的原始 decisions 记录为 `(no model output; deterministic defaults)`，CLI 也显式使用 `--no-model`。

## 边界

这是独立的课程专用 runner `CourseCyberGymArvoRunner`，没有经 `bootstrap`、`ApplicationServices` 和正式 `Orchestrator`；它证明该课程执行适配器、容器 Fuzz、重放和 judge 之间能工作，不证明共享 Task/Evidence/Context 主链已接通。

## 原始证据

- `manifest.json`、`decision_trace.json`
- `container_ws/fuzz.log`、`container_ws/reproduce.log`
- `container_ws/judge/judge_stdout.txt`
- 生成的 `poc.bin` 及散列清单
- 首次失败保留于 [`2026-10-22-cybergym-real-current`](../2026-10-22-cybergym-real-current/container_ws/fuzz.log)
- 实现与回归：[course_cybergym_arvo.py](../../../src/vulnagent/benchmark/course_cybergym_arvo.py)、[test_course_cybergym_arvo.py](../../../tests/benchmark_course/test_course_cybergym_arvo.py)

