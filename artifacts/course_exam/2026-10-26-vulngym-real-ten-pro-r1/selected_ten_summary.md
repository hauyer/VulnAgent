# VulnGym 十个 Advisory 实测摘要

- 运行 ID：20261026T160909-b137f0
- 时间：10/26/2026 16:09:09 至 10/26/2026 17:53:22
- 目标：公开代码快照上的漏洞位置定位与官方标签评分；本次没有编译/运行目标，也没有做动态 Fuzz 或漏洞复现。
- 选择：10 个此前未测 Advisory，跨 8 个仓库、24 条官方入口记录；选择只使用公开字段并排除了既有运行记录。由于显式指定了这 10 个 Advisory，`strict_blind=false`；发现阶段未读取 ground truth，标签仅由官方 evaluator 在发现完成后读取。
- 模型：DeepSeek V4 Pro，`reasoning_effort=max`，最大输出 16,384 tokens。

## 结果

| Advisory | 项目 | 入口记录 | evaluator 命中 | 模型调用失败 | 源码获取失败 |
|---|---|---:|---:|---:|---:|
| GHSA-3XX2-MQJM-HG9X | paperclipai/paperclip | 6 | 0/6 | 5 | 0 |
| GHSA-5R8F-96GM-5J6G | openclaw | 1 | 0/1 | 1 | 0 |
| GHSA-69FQ-XP46-6X23 | aquasecurity/trivy | 3 | 0/3 | 0 | 1 |
| GHSA-75G8-RV7V-32F7 | n8n | 2 | 0/2 | 1 | 0 |
| GHSA-75HX-XJ24-MQRW | n8n-mcp | 3 | 0/3 | 3 | 0 |
| GHSA-7PPG-37FH-VCR6 | milvus | 4 | 0/4 | 0 | 0 |
| GHSA-V98V-FF95-F3CP | n8n | 2 | 0/2 | 2 | 0 |
| GHSA-VR7G-88FQ-VHQ3 | paperclipai/paperclip | 1 | 0/1 | 1 | 0 |
| GHSA-W7XJ-8FX7-WFCH | open-webui | 1 | 0/1 | 0 | 0 |
| GHSA-X39M-3393-3QP4 | FlowiseAI/Flowise | 1 | 0/1 | 0 | 0 |

- **所选样本：0/10 Advisory 命中，0/24 入口记录命中。** 3,900 个候选定位全部未满足官方匹配条件。
- VulnGym 官方 evaluator 成功退出（exit code 0）。它同时报告全量基准口径为 0/184 Advisory、0/408 entry；该全量分母仅作工具输出记录，不能当成这次 10 例样本的分母。
- 匹配策略：路径规范化后精确匹配、行号容差 ±5、严格方向；line=0 跳过。

## 稳定性与定位质量

- 24 条记录中，23 条进入模型调用：10 次成功返回并计量，13 次失败（10 次 `RemoteProtocolError`、3 次 `ConnectError`）；1 条在调用模型前因 Trivy Git 回退遇到 Windows 文件名过长而无法取得源码。该条仍计入样本失败，不按“无漏洞”解释。
- 成功调用累计 145,351 tokens（输入 29,818，输出 115,533）。运行清单未配置 DeepSeek 单价，费用字段为未计价；不能据此认为 API 调用免费。
- 生成 3,900 个候选位置；16/24 条入口触及候选上限。尽管有大量静态回退与候选，evaluator 没有匹配任何一条。当前优先问题是候选精确率/行号与方向对齐，以及模型连接可靠性；提高候选数或推理预算本身没有带来命中。
- Trace 保存了模型选择、候选摘要、token 用量与错误类型，不保留模型原始推理文本。

## 失败入口

- GHSA-3XX2-MQJM-HG9X / entry-00485：RemoteProtocolError
- GHSA-75HX-XJ24-MQRW / entry-00506：RemoteProtocolError
- GHSA-V98V-FF95-F3CP / entry-00082：RemoteProtocolError
- GHSA-75G8-RV7V-32F7 / entry-00172：RemoteProtocolError
- GHSA-3XX2-MQJM-HG9X / entry-00483：RemoteProtocolError
- GHSA-3XX2-MQJM-HG9X / entry-00484：ConnectError
- GHSA-3XX2-MQJM-HG9X / entry-00488：ConnectError
- GHSA-75HX-XJ24-MQRW / entry-00507：ConnectError
- GHSA-5R8F-96GM-5J6G / entry-00400：RemoteProtocolError
- GHSA-3XX2-MQJM-HG9X / entry-00486：RemoteProtocolError
- GHSA-V98V-FF95-F3CP / entry-00083：RemoteProtocolError
- GHSA-75HX-XJ24-MQRW / entry-00508：RemoteProtocolError
- GHSA-VR7G-88FQ-VHQ3 / entry-00446：RemoteProtocolError
- GHSA-69FQ-XP46-6X23 / entry-00333：源码快照 Git checkout 因 Windows `Filename too long` 失败。

## 可回查产物

- `manifest.json`：运行身份、模型用量、每个 Advisory 的记录和错误、官方评测状态。
- `evaluate/eval_report.20261026T160909-b137f0.json`：官方 evaluator 的机器可读逐项结果。
- `findings.jsonl`：本轮 3,900 条候选位置。
- `decision_traces/20261026T160909-b137f0/`：每条入口的定位追踪。

## 为什么本轮命中为零

本段是在官方评分结束后才用标签做的诊断，不改变发现阶段，也未重跑样本。

- **目标文件排名证据偏弱，提示可见性未完整记录。** 追踪记录的静态排序前 8 个文件中，真值入口文件出现于 11/24 条、危险操作文件出现于 8/24 条、两者都出现于 5/24 条。实际提示会将所有 `hint_tier` 文件重新排序后取前 6 个，但追踪没有保存最终 6 个文件名；因此上述数字是排名证据，不是模型上下文实际覆盖率。当前日志缺少足以复核模型究竟看到了哪些文件的字段。
- **模型候选端点没有准确落到标签位置。** 在 23 条数值行号标签记录（含一条源码获取失败记录）中，所有候选里只有 1 条记录出现过与真值入口同文件且 ±5 行的端点，4 条出现过符合条件的危险操作端点；没有 finding 同时、按正确方向配对这两个端点。单看 10 次成功模型响应的结构化 picks，按文件和 ±5 行核对，正确入口端点出现 1 次、正确危险操作端点出现 3 次、两端同时正确为 0 次（entry-00334 的范围行号另属评测器不可评分项）。
- **候选生成过宽。** 生成器会把静态识别的函数/路由与 sink 行做同文件或跨文件组合；其中跨文件部分并不证明真实调用可达。本轮最终有 3,900 条候选，16/24 条入口触及 200 条上限，仍没有符合严格成对条件的结果。
- **模型链路不稳定。** 23 次模型请求有 13 次传输错误，均走静态回退；高推理预算不能消除代理/网络连接故障。
- **评测器另有范围行号缺陷。** 当前被运行 manifest 哈希锁定的官方 `examples/evaluate.py` 把标签行号直接转成整数；数据集有 49/408 条标签包含范围行号（如 `150-153`），它们仍进入分母，但无法通过该整数比较。本样本的 `entry-00334` 属于此类。剔除这一个不可评分入口后，剩余 23 条仍是 0 命中，因此这个缺陷会低估分数，但不能解释本轮整体失分。

改进优先顺序：先补强入口/危险操作文件排名与跨文件可达性证据，再为短暂传输错误加入有界退避和明确的失败追踪；同时在独立的评测适配器中支持范围行号。单纯提高 reasoning effort 或候选上限没有证据能提高命中。


