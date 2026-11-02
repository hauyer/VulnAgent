# 自主研究方向探测与选择

更新：2026-10-21。本文记录 `AutomationDiscoveryEngine` 中第一轮方向选择能力的实现边界；它不是目标安全结论，也不代表课程 Benchmark 已执行。

## 正式链路

```text
授权目标准入 / 固定源码快照
  → ProgramIndex / bounded hypotheses / lifecycle Harness
  → 现有种子收集与范围过滤
  → BaseLLM 预执行风险排序与证据引用校验
  → 同一 Harness 构建及 smoke gate
  → RAR5、7z、xz 各自进行一次有界 pilot
  → BaseLLM 根据实际 pilot 指标选方向
      ↘ 模型不可用或输出不合约：确定性排序降级
  → 选中格式的只读语料进入现有 EpisodeRunner / LonghaulCampaign
  → 现有 Candidate → VerificationAgent → Reviewer / Report 链
```

没有创建第二个 Task、Orchestrator 或 fuzz 生命周期。方向选择只在现有 Discovery Task 内部执行，并将产物作为 `autonomous_direction.json` 文件及 `autonomous_direction` Evidence 写回该 Task。

2026-10-21 增加了试探前的核心推理阶段：在 seed harvesting 得到每格式种子数后，Discovery 把 ProgramIndex 中与 RAR5、7z、xz 模块相符的源码文件、危险调用点及有限源码片段交给已配置的 `BaseLLM`。模型先给简短排序摘要，再由结构化调用产出三个方向的次序和调用点引用；校验器拒绝未知方向、重复方向和不存在的 callsite ID。决策保存到 `pre_execution_direction_triage.json`，并写入现有 `DecisionTrace` 和 Evidence。预排序会改变 pilot 执行顺序，并作为后续选择的弱 tie-break 信息；实测 sanitizer 信号和 pilot 覆盖增量仍优先。

当 CLI 显式指定 `--provider deepseek` 时，成功的结构化核心推理是继续进入构建和动态阶段的前置条件；模型不可用、超时或输出校验失败会记录原因并阻断执行。其他配置保留明确标记的确定性降级。RunIdentity 记录实际请求模板、模型标签、参数与 provider；对无法提供本地摘要的托管模型如实记录 digest unavailable。只持久化决策摘要、理由、证据引用和预算，不持久化模型私有推理文本。

## 探测与选择规则

- 适用范围由固定 allowlist 限定为 `rar5`、`7z`、`xz`。ZIP parser 和 ZIP 样本不进入本能力。
- 每个格式使用独立 working corpus、crash 目录和已过滤种子目录。默认 pilot 上限是每格式 12 秒、256 次执行；每个容器动作的外层超时为 pilot 秒数加 10 秒。运行消耗从现有 `RunBudget` 扣除。
- 模型输入只包含实际测得的执行数、coverage edge/feature、pilot 首末覆盖差、单位时间新增 feature、crash signal 和种子数量。速率优先使用 libFuzzer 日志中的实际运行秒数，日志缺失时才用容器调用墙钟；增量需要至少两条覆盖观测，缺少基线时保存为 `null`，不能当成零增长。输出必须是 JSON，且方向必须属于本次有可用 pilot 证据的候选集合。
- 如果观测到 ASan/UBSan 信号，模型候选会限制在产生信号的方向；单个方向产生信号时无需额外调用模型。模型超时、不可用或结构无效时，确定性策略优先崩溃信号，其次比较新增 coverage feature / 秒与新增 feature 数，再参考总覆盖、执行吞吐和种子数量；缺测字段保留 unknown 并靠后排序。
- 选择的方向会切换后续阶段的只读种子路径。所有授权方向 pilot 产生的崩溃输入都会按 SHA-256 校验、长度限制后加入后续语料并记录来源；方向排名不能丢弃未选方向的崩溃信号。它们交给原有正式 fuzz / Candidate / 独立复核路径重放。
- Longhaul 计划在预探测与构建完成后按 Task 剩余预算重新定长，防止启动前的构建、模型和 pilot 成本被忽略。

pilot 中的崩溃只是研究优先级信号。它不创建 `CONFIRMED`，也不改变 Verification 的唯一判定权限。没有测得覆盖数据时保持 `null` / unavailable，不把工具失败解释为零覆盖或无漏洞。

## 当前证据与限制

工程回归覆盖了方向 allowlist、命令隔离和预算限制、指标解析、覆盖增量/速率、模型输出校验、崩溃信号优先级、确定性降级，以及正式 Discovery 入口将所选语料交给后续 EpisodeRunner。合成 Runner 组合测试不等于真实 Docker / libarchive pilot。

Qwen r3（task `task-d588901b-d332-43f5-bb3e-1e24cc303af0`，run `eb8c7ded9c724022ad34`）在修复前启动，未执行本方向选择代码。最终 `campaign_summary.json` 记录 `episode_count=0`、11 次执行、0 次 probe、0 次 crash，Longhaul 首段因不支持的参数和缺失 crash 目录失败；该次结果不能作为目标安全证据。

Qwen r4（task `task-fff7a889-6eaf-4c31-ad9c-280bf354d47a`，run `8cae10e404dc46b48b66`）于 2026-10-21 11:21 +08:00 启动，生成八个预执行假设和 RAR5=63 / 7z=57 / xz=5 的分格式种子，目标 fuzz binary 构建成功。真实 DecisionTrace 随后记录 `defer_research_direction_selection`，说明 smoke gate 未通过。旧命令传入单个种子文件 `/workspace/corpus/bootstrap`；本轮 smoke 的完整 stdout/stderr 与执行量没有持久化，故具体失败原因不可确认。因此 r4 没有运行三路 pilot，也没有生成 `autonomous_direction.json`；它转而使用默认混合语料进入 Longhaul。停止前日志到 1,312 秒、5,267,616 次执行、`cov=28253`、`ft=40046`、0 crash；这些是默认语料观测，不是方向对照结果。

发现该接线问题后，当前源码已将 bootstrap 种子复制到独立 `/workspace/smoke_corpus/` 目录再运行 smoke，避免将文件路径误作目录或让 smoke 修改正式 fuzz corpus；正式 Discovery 组合测试同时验证 staging 命令。随后补充覆盖增量/速率记录及确定性评分，保留所有授权 pilot 方向的崩溃输入；selector + Discovery 定向回归 **21 项通过**。r4 加载的是旧代码，不会热更新，因此这些修复没有被真实任务验证。详见[运行索引](../../artifacts/research_runs/libarchive-overnight-2026-10-20/RUN_INDEX.md)与[操作日志](../../artifacts/research_runs/libarchive-overnight-2026-10-20/OPERATIONS_LOG.md)。

## r4 停机结论

本次 r4 于约 12:00 +08:00 被中断；CLI、唯一任务容器和临时 11435 Ollama listener 均已清理，恢复、18:00 模型切换和停机自动化已暂停。没有最终 Task/verdict 导出或 Longhaul checkpoint。未形成候选或独立验证；0 crash 不是目标安全结论。此前用户把报告截止改为 2026-10-20 22:00，实际停机和报告生成都晚于该时间；运行材料还列有 2026-10-21 06:00 停止点，该时间同样已错过。完整证据和工程优先级见[实战最终报告](../../artifacts/research_runs/libarchive-overnight-2026-10-20/FINAL_REPORT_2026-10-21.md)、[反思](../../artifacts/research_runs/libarchive-overnight-2026-10-20/REFLECTION_2026-10-21.md)与[r4 部分状态记录](../../artifacts/research_runs/libarchive-overnight-2026-10-20/local-qwen7b-focused-r4-2026-10-21/ATTEMPT_STATUS.json)。

一次性的启动前选择仍有局限：小样本 pilot 的覆盖增长受种子质量和运行时间影响，不能代表长时间收益；覆盖增量指标改善了对比口径，但仍需后续真实运行验证其稳定性。本实现不会在 Longhaul 的每个 chunk 边界重新比较三种格式。下一步先证明真实 smoke → 三路 pilot → 选择 → 选中语料挂载 → Longhaul 消费的完整链，再建设 chunk 边界的动态预算重分配；动态阶段必须复用同一 `RunBudget`、checkpoint identity、语料隔离和 Verification 边界，并保留每次重分配的依据与回退结果。

从本次运行起，实战成功标准也明确为系统能力改进，不要求必须产出 0day。重点记录方向选择是否依赖真实观测、选择结果是否改变后续输入、失败是否保留原因并受控恢复、发现是否经过独立复现。没有发现漏洞只表示本轮没有证实候选，不能推导目标安全。
