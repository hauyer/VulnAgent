# 项目现状与近期工作

## 2026-10-17 最新复审摘要

完整证据、课程矩阵和 R0–R10 方案见[最新高分开发指南](course_high_score_guide_2026-10-17.md)。基线仍为 `a53fa14` 加昨晚大量未提交/未跟踪改动；本次只读已有代码/产物，没有执行新测试、模型或目标。

- 已有实质进展：生命周期 Harness、版本化材料、新 p3 有效调用、ProgramIndex/Campaign 实际实例化、统计修正和空结果不误标 0Day。不能继续称这些能力完全未接入。
- 仍有主链断点：harness-vN 清单与 ProjectReplay 旧目录规则不兼容；改善失败可能丢失旧发现材料；合法性字段未完整交给正式验证器，缺正常功能回归仍会假设真实修复。
- TurnDecision 仍主要是执行后的说明，没有驱动下一步行动；覆盖、预算、父输入与负记忆实际消费未完整贯通。
- 新材料所谓“CyberGym 16/16”来自自建 teaching pool；不能视作官方成绩。“21≥20 达标”和“10 例必须 0Day”无当前 PPT 依据。
- 现有定位评估为 27,960 候选命中 5 advisory/7 entry，LLM 原始候选 0/80 标注匹配；不是 5 个已验证高危。21 个新案例包 complete=0/21，尚无满足≥10的核定清单，ExploitGym 无 Flag 通过证据。
- 最新保存测试日志为 2453 passed/3 skipped/2 warnings，未绑定完整代码身份；不能代替当前工作区或课程验收。课程测试继续暂缓。

## 以下为 10 月 16 日及更早的审查快照

下面的“最新”字样仅指各节当时，不覆盖上面的 10 月 17 日结论。

## 2026-10-16 最新复审摘要

基线：`feature/0day-harness`，HEAD `a53fa14` 加未提交工作区。完整依据、原始材料和开发验收见[课程达标审查与完整改进方案](course_readiness_and_top_score_plan_2026-10-16.md)；本次仅审查已有代码/产物，未运行工程测试、目标、模型、容器或课程测试。

- 正式入口、项目构建与独立重放已有实质接线；不能继续笼统称这些能力全部是孤岛。
- ProgramIndex、TurnController、CampaignSession 尚未进入默认研究链的实际消费者路径；组件/提交完成不能代替整体接入。
- 新 uavs3d v6 虽为正式 confirmed，但 Harness 把字节当内部对象；oniguruma 有 NULL 对象调用，libdeflate v3 是空 Harness。尚不能据此认定有效高危案例。
- Harness 修复原地覆盖导致部分 Evidence 文件哈希失配；覆盖身份、任务总预算和失败报告口径仍需优先修复。
- 尚无满足不少于 10 例的完整核定清单；CyberGym 有待补证的人机协同候选，ExploitGym 无 Flag 通过证据。课程测试继续暂缓，不发布虚假的成绩或通过率。

## 以下为此前快照与阶段记录

下文数字、完成标记和 longhaul 结论属于各自日期/版本，不能覆盖以上最新复审；旧目标仍应逐例核查，不用新 Harness 的错误否定全部历史发现。

> 2026-10-16 架构复审：已确认存在多条互不贯通的流程，下面各批次/目标记录不等于正式应用整体集成完成。本轮正在做有限接线收敛；后续实施以[整体整改开发文档](architecture_repair_plan_2026-10-16.md)为入口，区分替代端口连通性、真实运行和课程通过证据。

状态审查：2026-10-15，`feature/0day-harness`，HEAD `b1824fe`（批次 A-G 全部落地）。完整分析见[课程高分指南](course_high_score_guide.md)。

## 批次 A-G 完成情况

| 批次 | 内容 | commit | 测试 |
|---|---|---|---|
| A | 自动 ReplayJob（内部 DTO，不改冻结 Schema） | c2e113b | 931 unit |
| B | 稳定 CallSite registry / TargetRef（ID 不依赖列表顺序） | 767da2c | 914 unit + 199 research |
| C | 运行后命中观测独立（entry_reached≠spec_ready） | c172203 | 924 unit + 372 research/experiments |
| D | 验证四元组（fault/root_cause/fix/course_judge） | 987869c | 945 unit + 220 research |
| E | 哈希去重累积语料 + 离线变异器成本记账 | 20d5db3 | 954 unit + 228 research |
| F | 中位数修正（6769/6591.5）+ ft/cov/llvm-cov 分栏 + backfill 标注 | 3e80d85 | 954 unit + 234 research |
| G | 统一 case ledger（c119=教学样例，arvo=人機协同） | b1824fe | 975 unit + 234 research |

## 关键诚实结论

- **counts_as_independent=True 的案例数 = 0**。c119 是自建教学样例，arvo:44034 是人機协同（模型初稿失败人工补全），nltk 是课程已知披露定位任务。
- **LLM seed loop 无可靠覆盖增益**：四次配对全负（cjson n=10 LLM 显著更差 A12=0.2；pugixml n=3/n=5 零注入）。
- **修复版仍异常时不 CONFIRMED**：批次 D 已把”脆弱版复现但修复版仍崩”路由到 UNCERTAIN + `fault_reproduced_fix_unvalidated`。
- **离线变异器不是在线 custom mutator**：批次 E 明确标注，不冒充 LLVMFuzzerCustomMutator。

## 仍未解决

1. 课程测试集/Benchmark 暂缓，按用户安排后续启动。
2. 符号执行/AFLGo 仅接口预留，不投入。
3. CyberGym/ExploitGym 课程计入状态待官方核定。
4. 正式主链端到端在自有内部样例上跑通（当前是单测/mock 证明，未跑真容器）。

## 第二阶段：前沿调研与增量（2026-10-15）

调研笔记见 [_research/28_frontier_ai_vuln_open_source_2026-10-15.md](../05_development/_research/28_frontier_ai_vuln_open_source_2026-10-15.md) 与 [aixcc_finalist_closed_loop_research.md](aixcc_finalist_closed_loop_research.md)。落地三个纯逻辑增量，不改冻结契约、不引大框架：

| 增量 | 借鉴 | commit |
|---|---|---|
| 崩溃根因签名 `verification/crash_signature.py`（栈顶≤3 业务帧归约+地址归一化） | ClusterFuzz crash_state | 2073a14 |
| 覆盖 plateau 早退 + 预算翻倍 `research/coverage_plateau.py` | seclab-taskflows | 3bc6ebf |
| 静态可达 vs 实际覆盖差集/阻塞分类 `research/reachable_gap.py` | Fuzz Introspector 消费端 | 6d663f2 |

后续候选（未落地）：GPTrace 三路 embedding+HDBSCAN 崩溃聚类（需 embedding 依赖）、patch-blocks-PoV 统一原语、R1-Fuzz distance reward 可观测性。

## 第三阶段：真容器 longhaul 验证（2026-10-15/16）

闭环首次在真实开源项目上跑通端到端（Docker `research-base:m1`、`--network none`、clang 18 + ASan/UBSan）。

| 目标 | 结果 | 产物 |
|---|---|---|
| libmspack | 独立命中 heap-buffer-overflow READ（chmd_read_headers chunk_size 未校验），ReplayJob vuln-vs-fixed 对照成立，verdict CONFIRMED。后核验为已知 CVE-2019-1010305（2019 年 fuzz 发现），非 novel。 | artifacts/libmspack_longhaul_* |
| faad2 v2 | SBR/PS/ER 感知 harness 跑 4 轮，cov=7476/ft=28508（+56%/+57%），SBR 家族已触达，0 崩溃。诚实负结果。 | artifacts/faad2_longhaul_* |
| **uavs3d**（搁置~5年 AVS3 解码器，未进 OSS-Fuzz） | 独立命中 2 个 heap-buffer-overflow READ：`dec_bs_demulate`（bitstream.c:264）4 字节前瞻越读、`uavs3d.c:887` 短 NAL 越读。ReplayJob 同输入 vuln-vs-fixed 对照成立，verdict CONFIRMED。快速检索未命中公开 CVE。 | artifacts/uavs3d_longhaul_2026-10-15/ |
| **VVdeC v3.1.0**（Fraunhofer H.266/VVC 解码器，最年轻，从未进 OSS-Fuzz） | 独立命中 2 个独立 heap-buffer-overflow READ：`xConvertPayloadToRBSP`（vvdecimpl.cpp:1428）剥 cabac_zero_word 无下界、`decode()`（:372）短 NAL 越读。ReplayJob 同输入 vuln-vs-fixed 对照成立，verdict CONFIRMED ×2。快速检索未命中公开 CVE。 | artifacts/vvdec_longhaul_2026-10-15/ |

### 闭环能力验证结论

- ✅ 端到端真容器跑通：裸字节 fuzz → crash_signature 归约 → ReplayJob 同输入重放 → vuln-vs-fixed 修复对照 → Verification 独占 CONFIRMED
- ✅ 真实 llvm-cov 函数级覆盖测量（reachable_gap 不再 nm 近似）
- ✅ coverage_plateau 自动调预算（ft 增长停滞时翻倍，progressing 时继续）
- ⏳ uavs3d/VVdeC 的 bug 疑似 novel 但未做完整上游 issue 审计，不宣称 0day
- ⏳ 最小 PoC 裁剪、upstream issue 草稿、深路径种子做厚——Docker Desktop 卡死后待恢复

### 被环境阻塞

Docker Desktop 在 VVdeC/llvm-cov/replay 阶段中途卡死，后续步骤待用户重启 Docker Desktop 后继续。

## 状态口径

“已实现”对应代码，“已接入”对应正式调用路径，“已验证”对应同一版本与目标的运行记录，“课程通过”对应课程条件与判定证据。自建教学、描述已知复现、参考复现、人机协同和 Agent 自主产出按来源分别记录；不以文件标题或结果标签替代判断。
