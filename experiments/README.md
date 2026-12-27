# Experiments

实验运行器输出 `labelled_results.json`、`metrics.json`、`metrics.csv` 和带输入 SHA-256 的 `run_manifest.json`。分类指标包含 Wilson 95% 区间；运行指标包含时间、Agent 步数、证据链覆盖率、Token usage/估算 Cost、覆盖代理、Crash 数和跨试验去重后的 Crash 签名数。Fuzz 行与运行清单还保存 `sandbox_profiles`，区分 enforced 与 unsupported 控制。供应商未返回 usage 或未配置费率时保持 `null`，不会伪造为零。

当前可直接复现：

```bash
python -m experiments.run_source_ablation --manifest benchmarks/manifest.json --output-dir artifacts/experiments/source-ablation
python -m experiments.run_binary_benchmark --manifest benchmarks/binary/manifest.json --output-dir artifacts/experiments/binary-benchmark
python -m experiments.run_elf_benchmark --manifest benchmarks/elf/manifest.json --output-dir artifacts/experiments/elf-benchmark
python -m experiments.run_fuzz_ablation --manifest benchmarks/fuzz/manifest.json --output-dir artifacts/experiments/fuzz-ablation --trials 10 --mutation-count 8
python -m experiments.audit_protected_samples --manifest benchmarks/packed/manifest.json --manifest benchmarks/obfuscated/manifest.json --output-dir artifacts/experiments/protected-readiness
```

配置 `DEEPSEEK_API_KEY`、`GLM_API_KEY` 与 `KIMI_API_KEY` 后，可运行会产生真实 API 调用和费用的三模型对比：

```bash
python -m experiments.run_llm_comparison --manifest benchmarks/manifest.json --providers deepseek glm kimi --output-dir artifacts/experiments/llm-comparison
```

该脚本显式关闭模型的深度思考模式，使短 JSON 分类预算尽量一致；Kimi K2.6 由 Adapter 按官方约束固定为 `temperature=0.6`，并通过 21 秒最小间隔及有界 429 退避适配低 RPM 账户。脚本保存解析后的公开结论、原始响应 SHA-256、供应商 usage 和版本化费率估算，不保存密钥、原始响应或私有推理，也不把模型自然语言当作证据。无密钥时应明确失败，禁止生成占位成绩。2026-09-11 的当前 manifest 真实运行已完成 60 次成功请求，产物位于 `artifacts/experiments/llm-comparison/`。

三组实验分别回答：

- 相同发现输入下 Verification ON/OFF 的 Verdict 差异，以及完整运行时是否保持一致；
- Binary Reverse、Logic、Obfuscation、Verification 是否能通过统一运行时形成证据链，以及保留/去除编译符号如何改变可观测性、误报与漏报；
- 在完全相同的执行预算下，静态风险引导能否提高受控路径触达率和覆盖代理。
- 两个或更多 Single-LLM 基线与 Evidence-First Full 在 Precision、Recall、证据覆盖、耗时、Token 和 Cost 上的差异。

2026-09-11 的本机基线结果见 `docs/04_evaluation/reproducible_evaluation.md`。V0.4 已扩展到 20 个 Source 与 14 个 Binary 样本，并将 `family_id`/`difficulty` 写入 labelled rows 和 run manifest；Binary labelled rows 还记录调用点语义来源与数量。DeepSeek/GLM/Kimi 已在当前 20 样本 manifest 上重跑并记录真实 usage。这些结果只能证明机制可行，不能外推为真实世界漏洞检测能力。

Windows 上的 Fuzz 规范快照使用 Job Object 资源后端：活动进程数、Job CPU、进程/Job 内存和关闭回收已强制；网络、文件系统和文件大小限制仍明确为 unsupported。该后端不是虚拟机，也不能用于未知或未授权程序。

`audit_protected_samples` 是闭源加壳/混淆材料的只读准入门禁，不是检测成绩 runner。它要求每类至少 2 个不同软件均通过来源、条款/授权、哈希、格式和路径校验后才把 `strict_requirement_met` 设为 true；`--require-complete` 可在材料未齐时用退出码 2 阻止验收流水线继续。

## 内部研究实验协议

研究对照使用版本化 JSON 协议 [experiment_protocol.schema.json](research/experiment_protocol.schema.json)，报告器为 [experiment_report.py](research/experiment_report.py)。协议包含带时区的注册时间；每条 run 需分别记录状态、目标/构建/Runner 身份、预算、原始指标和产物 SHA-256；`null` 表示未知，不会被补成 0。`case_ledger` 保留案例运行前是否 unseen、是否已授权、是否被选中，以及运行后是 selected、consumed 还是 excluded。要求 fresh case 的实验会拒绝把此前已消耗或身份未知的案例登记为 unseen。

`run_fuzz_ablation` 已接入该协议：执行前写下成对 seed、mutation budget、目标/seed corpus/代码/manifest 身份与完整 run 计划；每个 arm 启动前重新核对输入身份，再记为 running 并将 case 标为 consumed；完成后再次核验身份，原子保存 run 结果和哈希，再更新协议。中断后留下的 running/failed/skipped 状态不会被重新计成零。`--output-dir` 是结果根目录，每次运行会建立独立的实验子目录，避免覆盖历史结果。

WP0-D 本地助手四臂对照使用 [run_helper_ablation.py](research/run_helper_ablation.py)，每臂调用正式 `automation.cli.run_pipeline` 与共享 Task/Orchestrator 主链：main-only、+3B facts、+7B critic、门控双助手。每臂单独配置 workspace、snapshot 与 memo 路径；目标树、预算、seed、镜像和主 Provider 固定。可以提供已有案例登记 JSON，或让 CLI 根据明确确认与授权凭据引用，在输出根创建新登记；两种方式都会保存同一格式：

```json
{
  "schema_version": "vulnagent.case-ledger-entry/1",
  "case_id": "fresh-local-case-001",
  "target_tree_hash": "<build_content_manifest 得到的完整 SHA-256>",
  "prior_status": "unseen",
  "authorization_status": "authorized",
  "selected": true,
  "authorization_evidence": "<本机授权记录或课程授权编号>"
}
```

登记前需先按本地案例台账核实案例未消费、目标路径和授权范围。自动登记需要 `--fresh-case-confirmed`、`--execute` 和 `--authorization-evidence`；它计算目标树哈希并将登记 JSON 创建在 `<output-root>/case_records/`。执行器仍会核对目标树哈希、case id、unseen/authorized 状态和登记文件 SHA-256，检查已配置的历史正式运行目录与本实验输出根，并在 canonical case registry 中原子预留 case ID，拒绝已登记案例/已知目标树和并发重复启动。任一 arm 启动即将案例标为 consumed；失败后保留失败臂并跳过剩余臂，不允许静默重跑。中断留下的 reservation 需要人工核对运行产物后处理，不会自动释放。运行器无法检查任意自定义目录中的所有历史实验，fresh-case 确认仍须依据完整本机台账。

示例（会调用真实模型并动态执行授权目标；只有准备好 fresh case 登记和本机依赖后才运行）：

```bash
python experiments/research/run_helper_ablation.py \
  --target /path/to/authorized/fresh-target \
  --case-id fresh-local-case-001 \
  --fresh-case-confirmed --execute \
  --authorization-evidence local-authorization-record-2026-10-22 \
  --output-root artifacts/experiments/research-helper-ablation \
  --rounds 60,60,90,120 --random-seed 741 --max-total-seconds 1800 \
  --image research-base:m1 --provider deepseek --model deepseek-flash
```

默认四臂合计 Task 预算上限为 1,800 秒；`--max-total-seconds` 可显式调高，但最多 18,000 秒。该值限制四个 Task 的预算总和，不含少量本地装配开销。产物包括原子更新的总 manifest、各正式 Task 导出、模型调用 usage/延迟摘要和三份复用 main-only 基线的配对协议报告。只有报告器核对出的身份/预算字段全部可知且一致时才具备对照资格；单案例仍只作描述，低于 10 个有效独立样本不做推断。finding count 不是 recall、precision 或无漏洞证明。正式 `SubprocessDockerRunner` 使用 `docker run --pull=never`；缺失的本地镜像会失败，不会隐式下载。Runner 的替代执行器合成验收不调用模型、Docker 或目标。

`protocol.design=independent` 表示每个独立 campaign 只贡献一个样本；`paired` 需要相同 `pair_id` 的两臂，并按 `controlled_fields` 核对身份和预算。`variant_fields` 明示预期变化。控制身份未知、对照间不一致或缺少产物哈希时，报告仍保留描述统计，但会将 `causal_comparison_eligible` 设为 false。失败、跳过和主指标缺失都留在运行分母中。每臂不足 10 个有效独立样本时，显著性/效应量保持 unknown，报告也不会把因果结论标为合格；paired 试验使用配对检验，不能把 campaign 内 episode 当作独立样本。

从已完成的协议生成 JSON 与可读 Markdown：

```bash
python experiments/research/experiment_report.py path/to/experiment.json \
  --json-out path/to/report.json \
  --markdown-out path/to/report.md
```

输出中的 ft、libFuzzer 自报 cov 与独立 llvm-cov 保持独立列。统计差异只说明预注册指标上的运行结果，不代表漏洞已发现或确认。该报告器的合成协议回归不启动目标、模型或容器；真实 engine/Harness baseline、随机波动及第二执行器取舍仍需使用新鲜且明确授权的案例完成测量。

## VulnGym 端点质量诊断

官方 VulnGym evaluator 只报告 recall。batch runner 会额外保留 relation filter/canonicalization 前的候选快照。对已完成的 blind-public batch，可在模型/源码定位结束后运行独立评分器，用同一批候选对比关系处理前后结果，并分别报告 pair precision、entry/sink 单侧 recall、双端点 joint hit、行范围解析率、模型响应可用率和候选截断：

```bash
python -m experiments.course.score_vulngym_endpoints \
  --run-dir artifacts/course_exam/<completed-vulngym-run>
```

正式 CourseTask 也支持对已完成工件做只读后评分。评分器会从 `artifacts/course_exam` 自动匹配唯一的 Task export；同一 task/run 存在多个导出时用 `--course-export-dir` 指定。输出写入独立 sidecar，不覆盖课程报告：

```bash
python -m experiments.course.score_vulngym_endpoints \
  --run-dir artifacts/course_runs/<task-id>/vulngym \
  --course-export-dir artifacts/course_exam/<task-export> \
  --out artifacts/course_exam/<task-export>/post_run_endpoint_diagnostics.json
```

CourseTask 路径要求 Task/Evidence 与 ArtifactRef 身份、路径、大小和 SHA-256 全部匹配，并用本地官方 evaluator 重算封存报告；缺失、歧义或篡改时 fail closed。该路径固定输出 `fresh_case_eligible=false`，只表示已完成运行的诊断，不会把非盲或重复任务变成 fresh-case 证据。

评分器校验 run-state、选样、manifest、findings、pre-relation 候选、decision trace、官方评测和 evaluator/数据集摘要，并重算官方 evaluator 结果。若运行明确完成且 findings 为空、manifest 记录 `not_run_no_findings` 并且没有 evaluator 输出，评分器会在运行完成后单独重算官方零发现结果；这种路径会明确标为 `postrun_recomputed_empty_findings`，不会回写原始 manifest。其他 evaluator 缺失或失败仍不能评分。TypeScript relation Adapter 在 Node/TypeScript 不可用时保留 unknown；实际版本、源码身份和关系 Evidence 写入原 decision trace。误定位恢复、Python 空池回退和 TypeScript/JavaScript 空池回退都会写入同一 pre-relation 输入工件；评分器分别报告来源子集描述性指标，但不声称估计候选生成逻辑的独立因果收益。标签只在发现运行完成后读取，不会传回发现系统；重复或非 blind 样本只会被标为诊断数据。同一运行内的差异只说明该轮变换效果；fresh-case eligible 不等于已经证明跨案例改进，仍需多例受控对照。模型传输成功和最终结构化 content 可用率分开报告。参阅 [2026-10-27 缓存样本记录](../artifacts/course_exam/wp0e-fresh-cache-conditioned-20261027/run_observation.md) 与 [2026-10-28 新通道盲测](../artifacts/course_exam/wp0e-channel-final-content-offline-20261028/run_observation.md)。

ELF runner 要求 Linux/WSL 或显式 ELF cross-compiler，固定生成 Symbol-Rich、Stripped 与 PIE 三个 Profile，并在分析前验证 ELF magic。当前已使用固定版本 Zig 0.16.0 的 `x86_64-linux-gnu` 目标完成 6 个 Fixture × 3 Profile = 18 行真实 ELF 静态实验；规范结果位于 `artifacts/experiments/elf-benchmark/`，目标执行次数为 0。
