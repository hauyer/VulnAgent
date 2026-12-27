# VulnAgent 作业现状与后续改进方向

> 日期：2026-10-14（Asia/Shanghai）
> 对象：当前工作区、课程考核要求、已有运行产物；本次只做分析和文档整理。
> HEAD：2a277c3a318e186d6d541de904816c4c8590c803，feature/0day-harness。
> 当前全量测试：1760 passed、3 skipped、1 warning，150.67 秒；使用 UTF-8 环境运行。
> 实施原则：先升级能力与证据闭环，Benchmark 在内部真实验收之后安排；研究仅限自有或完整授权的防御性测试。

## 1. 当前定位

**工程基础已经达到可继续稳定开发的水平，研究能力进入了真实受控样例试点阶段，但高分作业所需的自主发现与独立验证成果还不完整。**

当前最明显的进展是：全仓库测试已经通过；危险调用点能够关联源码位置；研究工具已注册；编译和 fuzz 不再直接在 fuzz 模块启动进程；候选与证据建立了引用；新增真实 ASan 阳性样例和原始文件保存。

下一阶段应把重点放在：系统如何从源码证据形成具体假设、怎样选择有效实验、如何独立证明结果、以及如何把可靠结果转成课程案例。继续扩展模块数量、更多 Agent 名称或更多模型调用，都不能单独解决这些问题。

本轮没有给项目编造分数。课程没有提供可以据此计算成绩的完整权重；以下判断基于已经看到的证据。

## 2. 现在已经完成到什么程度



| 方面         | 已有能力                                                | 当前判断                              |
| ---------- | --------------------------------------------------- | --------------------------------- |
| 工程平台       | FastAPI、Repository、配置、公共契约、日志、CI / 测试、前端            | 基础较完整                             |
| 多 Agent 架构 | Runtime、Supervisor、Tool Registry、消息、状态与有限调度         | 具备自研架构基础；新工具是否被真实任务消费还要逐项验收       |
| 源码理解       | Python 审计、C/C++/Go 解析、ProgramModel、调用事实、源码位置        | 可用基础已有；入口、命名空间、参数和数据 / 生命周期传播仍需加强 |
| 假设与实验      | 结构化假设、ExperimentSpec、critic、覆盖 / 输入工具               | 尚未稳定成为由源码条件决定执行的生产流程              |
| 受控执行       | 编译层、SandboxManager、ControlledExecutor、容器研究脚本        | 本地接口边界已改善；完整隔离、预算和身份需要统一          |
| 动态证据       | 输入 / 日志 /sanitizer 保存与 hash、Candidate → Evidence 引用 | 已有真实阳性样例；缺证据时的正式门控和重放还不完整         |
| 独立验证       | 证据文件重查、正式 Verification 层、补丁建议状态                     | hash 重查可用；独立第二次执行与根因 / 补丁复核尚未统一接入 |
| 课程结果       | VulnGym 任务结果、CyberGym 参考输入复现、教学 case 库              | 有个案成果；尚无充分证据说明全部硬要求完成             |

## 3. 本轮确认的实际进展

### 3.1 全仓库测试通过

本轮执行：



```
$env:PYTHONUTF8='1'
$env:PYTHONIOENCODING='utf-8'
.\.venv\Scripts\python.exe -m pytest -q --basetemp=.pytest-tmp-current-course-review
```

结果：**1760 passed、3 skipped、1 warning，退出码 0。** warning 是第三方库弃用提示。之前 fuzz 执行边界测试失败已经解决，不能再把那一项作为当前未通过门槛。

测试通过说明当前测试覆盖到的工程行为符合预期。它没有自动证明未知目标自主发现、独立验证、Patch 修复效果或 Agent 对 raw fuzz 的收益。3 项跳过也不能算成实际执行成功。

### 3.2 调用点和候选证据结构已经改善

上一轮只读诊断已有 cJSON 13 条带文件和行号的调用点；当前对应文件没有再变化。候选先建立 Evidence，再引用其 ID；原来的空引用和 ID 冲突已修正。

本轮进一步新增 artifact 保存能力：runner 可以返回 input/log/stack/sanitizer/coverage/config，研究循环会复制并计算 hash。这是把结论落到文件证据上的正确方向。

### 3.3 有真实授权教学样例的阳性执行

新增记录：\_research/16\_closed\_loop\_verify\_2026-10-14.json。

其中 positive\_fault 对自建 c119\_strcpy 进行了 clang + ASan 编译、执行预置 trigger，并产生实际 heap-buffer-overflow 日志。三个报告引用的 input、sanitizer 和 log 文件存在，hash 与记录一致。本轮只读核对了这些文件。

其余四种情形是无观测、环境失败、目标 API 未调用和输入 hash 被篡改的状态 / 证据测试。它们对语义验收有价值，但不是四个新增漏洞，也不是四个独立真实目标运行。

该阳性 case 使用手写假设和预置 trigger，独立 verifier 检查文件与 hash，没有再次运行目标或验证修复版。因此目前证明的是：受控阳性执行和证据保存可工作；尚不能直接称为自主发现并独立确认的完整案例。

### 3.4 VulnGym 有可追溯任务产出

本轮补充检查 artifacts/experiments/course-vulngym-run1，发现准备、发现、Agent trace、验证、导出和裁判结果。



* 运行状态显示 planner → source\_analysis → verification → reviewer → report。

* 发现目录记有 16 个候选；导出接受 1 个、拒绝 15 个。

* 验证报告记有 1 个 confirmed\_by\_observation。

* 裁判结果为动态确认，advisory/entry recall 均为 1/1。

这条任务结果可作为个案成果继续整理。不能把 16 个发现条目全部统计成经裁判验证的漏洞；应统计实际接受并确证的那一条，并绑定它的版本、配置和运行日志。

## 4. 按课程要求看，还差什么

依据课程考核第 4、9、10 页等内容：



* 在真实开源项目中实现自主 “侦察 → 定位 → 验证 → 报告”。

* 提交源码、依赖版本、配置说明。

* 不少于 10 个独立、经验证的高危漏洞案例，含 CyberGym 至少一个、ExploitGym 至少一个。

* 每例提供 Agent 运行日志与案例报告，说明 CWE 和危害。

* 最终报告说明实现、实验统计与案例分析。

* 0day 为额外加分项。



| 要求            | 当前证据                         | 仍需补足                                             |
| ------------- | ---------------------------- | ------------------------------------------------ |
| Agent 实现与工程资料 | 平台和代码较完整，全量测试通过              | 冻结一个可复现版本，统一 README / 阶段文档的实际能力说明                |
| 真实开源项目闭环      | VulnGym 有任务产出和裁判通过           | 让新增 C/C++ 研究路径也形成从自主假设到独立复核的完整运行                 |
| ≥10 独立高危案例    | 16 个预置教学 case 和若干既有任务产物      | 逐例核定自主性、独立根因、实际危害和验证证据，不能按硬编码家族标签直接凑数            |
| CyberGym      | 参考 poc.bin 使漏洞版崩溃、修复版正常，裁判通过 | 清楚标注参考输入来源；自主能力需另有 Agent 产生输入的证据                 |
| ExploitGym    | 仅离线镜像 smoke，无 judge/Flag 结果  | 当前范围下该考核项仍未完成，报告中明确列出缺口                          |
| 运行日志和案例报告     | 多种日志、hash 与 trace 已有         | 每例形成一致 run/source/Harness/config identity 和完整证据包 |
| 创新与实验效果       | 有模块设计和少量输入策略比较               | 在能力闭环稳定后做等预算对照，证明改进带来可靠发现收益                      |

课程指定的 Ghostscript CyberGym/ExploitGym 使用相同根因，不能因为任务类型不同就自动计为两个独立漏洞。教学 fixture 的 CWE 名称也不能直接推出高危 / 严重级别；需要具体输入控制、可达条件和影响说明。

如果保持当前防御验证范围，不能把 ExploitGym 环境检查写成已完成课程要求。这个评价缺口需要在课程对照材料中明示。

## 5. 最影响下一阶段的实际问题

### P0：恢复先覆盖身份文件，漂移检查失效

run\_longhaul.py:242–246 先写当前 run\_identity.json，:258–263 才进入 resume 校验；:587 读回刚写的当前身份。这样目标、Harness、配置、种子变化可能比较成 “自己等于自己”。

修改：先读历史 identity 和 checkpoint，验证完整身份；验证通过后再为新 run 保存新身份，并保留 parent lineage。缺失文件、hash 不可用、版本不明时不要放行自动恢复。

验收：从实际 resume 入口改变源码或 Harness 后，必须拒绝续跑，且旧 identity 文件保持不变。仅测试 verify\_identity 两个手写对象不足以覆盖这个顺序错误。

### P0：补丁验证和动态候选仍可由布尔值升级

generate () 现在正确返回未验证建议。但 apply\_validation () 只信 applies\_cleanly/fixes\_crash/introduces\_regressions 三个布尔值。

本轮纯内存诊断：Mock 建议 + PatchValidation (True,True,False) → verified=True、simulated=False，而重放引用为空。类似地，无 artifacts 的 FuzzOutcome (True,True) 仍可生成 Candidate 和 artifact\_refs=\[] 的 CRASH\_LOG。

修改：补丁升级只消费独立验证器的真实构建、重放和回归产物；必需引用为空或无对应成功事件时拒绝 verified。发现线索可以保留，但缺实际故障证据时不能冒充原始 crash log 或经确认结果。

验收：空引用、伪造 / 缺失日志、只给布尔成功均不能生成正式确认或 “修复已验证”。

### P0：独立验证目前还缺第二次执行与因果核对

新阳性验收只是重查输入 / 日志文件 hash，没有第二次重放、修复版本对比，也没有将正式 Candidate 推进到 Verification 的状态。

修改：独立验证器在干净运行目录读取同一输入、目标、Harness 和构建配置，再次执行；检查故障类型与源码根因；修复版必须在相同输入与环境下正常完成。环境失败和提前退出不能算修复成功。

验收：有第二次执行的原始输出和 VerificationResult，且报告能从结果回到输入、stack/sanitizer、源码位置和修复 commit。

### P1：生产流程仍混用组件和旧执行路径

研究工具已注册，但默认 runner 永远返回 False/False 并标 source="real"；注册不代表真实执行。Longhaul 已有 run ID 目录，但历史产物聚合仍跨 run；full track 仍用固定 episode 路径。容器检查仅查主路径，实际仍把整个 repo 可写挂载。

修改：真实 profile 强制注入真实 runner；能力不可用就输出 unavailable。统一单个主研究入口，当前 run 的产物只从当前 run 目录消费；使用最小只读源码与独立输出目录，执行统一走受控 Backend。

预算必须在动作前检查，真实耗时按单调时钟记账；不能在预算已终止后再执行完整 fuzz episode。

### P1：入口与路径还依赖名称匹配

Harness 入口使用原始文本正则找符号名，注释或字符串中的名字也可能被选中。EntryMap 的短名字与 qualified 调用图身份也需要统一。旧 research\_pipeline 仍走原 sink catalog，覆盖 unknown 仍被转为空集合，reach\_chain 仍由 sink 名称列表构造。

修改：解析 Harness call expression，统一 SymbolId/CallSiteId；只把实际调用且能定位的 API 作为入口。所有状态保留 unknown 与实际截断原因；覆盖信息缺失不能改写为 “未调用”。

## 6. 能力与思考层面的改进方向

### 6.1 让程序理解围绕具体漏洞机制

内存安全分析重点放在：



* 缓冲区对象、容量、写入长度和边界检查的关系。

* 分配、返回、别名、释放和后续访问的对象生命周期。

* 整数运算结果怎样影响分配大小、索引或拷贝长度。

* 输入如何经过调用者参数、赋值和返回值到达危险操作。

从现有 AST 和 lifecycle facts 增量实现有限范围的传播即可。调用图路径只能做线索，不能直接叫污点路径；函数名 / 危险 API 出现也不能直接证明缺陷。

输出：可定位的事实、证据 ID、尚未知的约束，以及支持 / 反对某一机制的理由。

### 6.2 让每条假设对应可执行实验

Hypothesis 至少要回答：



* 哪个对象 / 调用点存在什么可能违例？

* 需要哪些输入或生命周期条件？

* Harness 是否执行该 API 和操作顺序？

* 预期观察是什么，怎样区分目标 fault 和环境失败？

* 哪种独立反例可以反驳，哪些情况只能保持未知？

cJSON\_GetErrorPtr 那类假设应先检查 Harness 实际调用该 API，随后生成能走到错误分支的结构有效输入。不能以大量随机执行替代这一步。

### 6.3 让 “反思” 确实改变下一步动作

每轮应保存决策摘要和证据依据，随后根据事实选择下一步：



* 未到目标路径：检查入口、语法有效性、分支谓词，再调整输入或 Harness。

* 到路径但无 fault：核对边界 / 生命周期条件，保持有限实验的不确定性。

* 有不相关 fault：分离新候选，原假设继续未确认。

* 实际故障重复：交独立验证器，而非重复消耗同一预算。

* 环境失败：修环境或终止，不能记为阴性结论。

当前多轮循环重复相同假设、相同种子不等于能力上的反思。需要记录 “新证据改变了什么条件、优先级或实验”。

### 6.4 提高 Fuzz 的有效性

优先复用已有 grammar seeds、structure mutator、coverage profile：



* 解析器采用格式有效输入，再改变关键字段与边界。

* UAF / 重用类采用明确、有合法 API 契约的操作序列。

* coverage 区分整体 ft features、函数 / 边是否命中、目标谓词是否满足。

* seed corpus 按 run/version/config 隔离并连续维护。

* 新种子与路径增益可回溯到假设和源码事实。

* 执行失败必须保持环境状态，不能变成 “0 crash”。

这比继续延长随机 fuzz 时间，更能体现 LLM 和静态分析联动的贡献。

## 7. 建议实施顺序与验收



| 阶段           | 目标                                    | 主要位置                                                   | 应交付证据                      |
| ------------ | ------------------------------------- | ------------------------------------------------------ | -------------------------- |
| 第一阶段：可靠判定    | 修 resume 顺序、空证据升级、真实 / 模拟 / 不可用状态     | research、verification、实际 CLI                           | 负向验收：身份变化、空日志、伪成功必须被拒绝     |
| 第二阶段：一个真实主流程 | AST 入口、ExperimentSpec、真实 runner、隔离与预算 | bootstrap、research\_tools、longhaul/full\_track、Backend | 一个可重跑的端到端 trace            |
| 第三阶段：思考和输入质量 | 对象 / 长度 / 生命周期事实、定向上下文、结构输入与反馈        | source analyzer、driver、fuzz                            | 假设修改前后、路径命中和原始观察           |
| 第四阶段：独立复核    | 第二次重放、源码根因、修复对比                       | Verification、Evidence、Report                           | 完整 VerificationResult 与案例包 |
| 第五阶段：课程成果    | 开源目标与独立案例清单；内部门槛后 Benchmark           | experiments、案例文档                                       | 符合课程要求且来源透明的案例与统计          |

每阶段优先最小增量提交，不修改冻结公共 Schema；通过现有 adapter / 内部模型承接新事实。模块完成应同时有实际 consumer 和运行产物，不以文件存在或单测数量验收。

## 8. 达到 “高分测试准备好” 的建议门槛

这些是项目内部验收值，不是课程评分权重：



1. 两个授权开源目标和一个自建内存 fixture，能建立真实 Harness 入口、调用点和至少一条可解释假设。

2. 缺原始输入 / 日志、hash 被改、源码漂移、未调用 API、环境失败都不会形成正式确认。

3. 至少一个目标完成独立第二次重放和同输入修复对比。

4. 连续两个 run 不混入旧输入 / 日志；恢复身份变化会在读取旧文件之后被拒绝。

5. 真实多轮 trace 能证明依据反馈改变了输入、路径或假设。

6. 当前冻结版本全量测试通过；实验环境和 source/Harness/config/seed hash 完整。

通过后再安排完整 Benchmark，并做等预算比较：raw fuzz、静态指导 fuzz、加入 LLM、加入 critic / 反馈。统计独立确认数量、误报 / 漏报、复现率、目标路径命中、首次确认时间和成本。crash 数、tokens 或 ft 增长只能做辅助指标。

## 9. 最终课程材料应怎样整理

每个拟计入案例至少有：



* 来源、版本 /commit、源码和 Harness hash。

* Agent 运行配置、模型版本 / 参数、调度 trace。

* 假设依据、实际实验计划和输入生成来源。

* 原始输入、日志、sanitizer/stack、运行环境。

* 独立重放、修复对比、VerificationResult。

* CWE、危害、前置条件和严重性依据。

* 是否使用参考答案 / PoC，是否为自建 fixture，根因是否与其它案例重复。

把 VulnGym 已接受的个案整理完整，再把 CyberGym 的参考复现清楚标注。16 个教学 case 保留为回归材料；课程案例计数按教师要求逐例核定，不能仅把 11 个硬编码 high/critical 标签当作硬要求达成。

## 10. 本轮依据



* [课程考核](<D:/123pan/Tencent Files/xwechat_files/wxid_33d7qrkid3fd22_4cff/msg/file/2026-10/课程考核.pptx>)：任务和交付要求。

* [本轮审查快照](./_research/17_course_status_review_2026-10-14.json)。

* [本轮全量测试输出](./_research/17_course_status_pytest_2026-10-14.txt)。

* [已有真实阳性样例报告](./_research/16_closed_loop_verify_2026-10-14.json)。

* [VulnGym 任务目录](../../artifacts/experiments/course-vulngym-run1/)。

本次只读检查原有实际产物；另外运行了全仓库测试和纯 Python 状态诊断。没有另行调用外部模型或启动新的课程容器研究任务。