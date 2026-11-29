# VulnGym 端到端批量：抽样与跑法（2026-11-27）

本轮只准备选样与脚本，不启动 Docker、不跑模型、不读 `benchmark/answers/`、不改默认配置。

## 1. 抽样框与规则

- **总体**：本地已缓存源码的 53 条 VulnGym entry / 21 条 advisory / 8 个 repo（Flowise、n8n、WeKnora 等），全部来自 `artifacts/course_exam/2026-11-14-vulngym-big20/source_cache`，可离线跑，不需要下载。
- **分层**：按真值机制分三层——缺失控制 28 条、数据流 14 条、sandbox/other 11 条；每层按固定配额抽 7 / 4 / 3，共 **14 条**。
- **防挑过**：不按 L2/L3/是否通过、不看 entry_point / critical_operation / 任何答案材料。层内用 `sha1(seed|slot_key)` 排序取前 N，advisory 内用 `sha1(seed|entry_id)` 取第一条；seed 固定为 `vulnagent-e2e-2026-11-27`，可复现。
- **一条 advisory 只抽一条 entry**，避免同一漏洞的多个入口重复计入。

## 2. 抽中的 14 条

| # | entry | 分层 | 子类 / 机制 | advisory | repo |
|---|---|---|---|---|---|
| 1 | entry-00064 | 缺失控制 | A 路由认证/白名单缺失 | GHSA-V5W9-PRXF-W882 | Flowise |
| 2 | entry-00269 | 缺失控制 | D IDOR 组织归属校验缺失 | GHSA-CWC3-P92J-G7QM | Flowise |
| 3 | entry-00262 | 缺失控制 | E MIME 白名单欺骗 | GHSA-J8G8-J7FC-43V6 | Flowise |
| 4 | entry-00186 | 缺失控制 | F `.git` 路径过滤缺失 | GHSA-X2MW-7J39-93XQ | n8n |
| 5 | entry-00105 | 缺失控制 | G TOCTOU 竞态 | GHSA-GFVG-QV54-R4PC | n8n |
| 6 | entry-00466 | 缺失控制 | H Mass Assignment | GHSA-48M6-CH88-55MJ | Flowise |
| 7 | entry-00277 | 缺失控制 | I SSRF deny-list 缺失 | GHSA-FVCW-9W9R-PXC7 | Flowise |
| 8 | entry-00189 | 数据流 | 存储型 XSS（模板/响应头/CSS 输出） | GHSA-2P9H-RQJW-GM92 | n8n |
| 9 | entry-00085 | 数据流 | Stored XSS（`res.send`/`stream.pipe`） | GHSA-58JC-RCG5-95F3 | n8n |
| 10 | entry-00113 | 数据流 | SQL 注入 / 任意文件写入 | GHSA-HV53-3329-VMRM | n8n |
| 11 | entry-00184 | 数据流 | SQL 驱动的 JavaScript 代码注入 | GHSA-WXX7-MCGF-J869 | n8n |
| 12 | entry-00176 | sandbox | Python 沙箱绕过 | GHSA-MMGG-M5J7-F83H | n8n |
| 13 | entry-00180 | sandbox | 表达式沙箱逃逸 | GHSA-VPCF-GVG4-6QWR | n8n |
| 14 | entry-00511 | sandbox | VM 表达式引擎沙箱逃逸 | GHSA-6CQR-8CFR-67F8 | n8n |

固定顺序与元数据见 [sample.json](file:///d:/课程设计小学期/VulnAgent/artifacts/vulngym_e2e_2026-11-27/sample.json)。

**必须披露的三点**：

1. 抽中 `entry-00113`、`entry-00184` 是此前离线测量中已通过 L2 的条目（8/53 里的 2 条），另外 `entry-00262`、`entry-00466` 属于“池内有覆盖候选但没进 12 槽”。这是固定哈希排序的结果，不是按“能过”挑的；如果换 seed，会换掉它们，但那等于按通过状态重抽，不做。
2. 缺失控制只抽了 7/9 个子类，B（`x-request-from` 头授权绕过）和 C（External Secrets 授权绕过）未入选；数据流未抽到 OS 命令注入和 AlaSQL 沙箱逃逸；sandbox 未抽到 JJPJ（JS task runner）。这是 14 个名额的配额结果，不是按难度筛的。
3. 样本集中在 Flowise 和 n8n 两个 repo（WeKnora 未抽到），跨仓库代表性有限；扩充名额时应优先补 WeKnora、B/C 子类和 OS 命令注入。

## 3. 端到端口径（四个阶段）

| 阶段 | 做什么 | 失败记为 |
|---|---|---|
| 定位 | `python -m vulnagent.benchmark.course_vulngym_batch`，按 advisory 跑默认配置（不传 model/provider/localization-mode），产出 `findings.jsonl` | `localization` |
| harness | 该条目是否有可回放的动态靶机（官方 01 judge 的 `dynamic_oracle`） | `harness` |
| 判分 | 官方 `vendor/VulnGym/examples/evaluate.py`，按 `report_id` 收窄分母，得到 advisory / entry recall | `judge` |
| 环境 | Docker、模型 API、超时、依赖缺失 | `environment` |

通过判据与官方 judge 一致：**dynamic CONFIRMED 且 advisory recall > 0**。

### 硬约束：动态阶段对这批条目不存在

官方 `benchmark/tasks/01-vulngym/judge.py` 第 81–142 行的动态 oracle 写死了课程题：镜像 `vulngym/nltk-wordnet:40d0bc1d`、回放 `/SHUTDOWN%20THE%20SERVER`、答案来自 `benchmark/answers/01-vulngym/answer.json`（唯一一条 nltk advisory）。本地 53 条 entry 里**没有任何一条有对应的靶机镜像或回放脚本**（镜像清单见 `docs/current/course_datasets_scale_2026-11-17.md` §2.1）。

所以这 14 条的 end-to-end 结果会是：

- 14 条全部停在 `harness`，`dynamic_oracle = NOT RUN`，`passed = 0/14`；
- 能真实测到的只有“定位 → advisory/entry recall”。
- 这不是脚本缺陷，是判分材料边界；把 `harness` 记成通过就是伪造。要得到真正的 dynamic CONFIRMED，只有两条路：给条目补靶机/回放脚本（相当于自建 harness），或只对课程 nltk 题做动态（该条不在 53 条里）。

另：这批跑法**不需要 Docker**（`jobs_with_harness=0`，脚本不会调 Docker）。等 CyberGym 的 900 秒任务结束并非必要；如果要做动态正例，才需要确认 Docker 与 nltk 镜像。

## 4. 跑法（可重复）

脚本：[run_vulngym_e2e_batch.py](file:///d:/课程设计小学期/VulnAgent/scripts/run_vulngym_e2e_batch.py)

```bash
# 1) 只出计划，不跑任何子进程（已验证）
python scripts/run_vulngym_e2e_batch.py \
  --sample artifacts/vulngym_e2e_2026-11-27/sample.json \
  --out artifacts/vulngym_e2e_2026-11-27/plan

# 2) 真跑（等确认后）
python scripts/run_vulngym_e2e_batch.py \
  --sample artifacts/vulngym_e2e_2026-11-27/sample.json \
  --execute
```

- 每条 job 一个独立目录：`jobs/<entry_id>/{job.json, localize/, scoring/, logs/, result.json}`；共享只读输入，不共享输出。
- 结果：`results.json`（逐条耗时、findings 数、advisory/entry recall、dynamic、`stop_stage`）+ `results.md`（表格 + 阶段分布）。
- 同一套默认配置；不按单条调参；不读 `benchmark/answers/`；判分只按 report_id 收窄分母（官方 judge 同款做法）。
- 计划阶段已核验：`vendor` / `evaluate.py` / 离线源码缓存均存在，14 条 job，`jobs_with_harness=0`。

## 5. 运行结果（2026-11-27，已执行）

- 运行目录：`artifacts/vulngym_e2e_2026-11-27/run-20261127T064409Z/`（`results.json` / `results.md` / `jobs/<entry>/`）
- 配置：`deepseek-chat` / `deepseek` / `localization_mode=window`；模型、provider、模式全部未显式传参，走代码默认。
- 墙钟 4226.66s；14/14 完成定位并产出 findings（无 `localization` / `environment` 失败），单条 55.17–559.83s。

| entry | 分层 | findings | advisory recall | entry recall | dynamic | 停在哪 |
|---|---|---:|---:|---:|---|---|
| entry-00113 | 数据流·SQL 注入 | 292 | 100% | 1/2 | NOT RUN | harness |
| entry-00184 | 数据流·SQL-to-JS | 270 | 100% | 1/2 | NOT RUN | harness |
| entry-00180 | sandbox·表达式逃逸 | 866 | 100% | 1/6 | NOT RUN | harness |
| entry-00189 | 数据流·存储型 XSS | 296 | 0% | 0 | NOT RUN | harness |
| entry-00085 | 数据流·Stored XSS | 98 | 0% | 0 | NOT RUN | harness |
| entry-00176 | sandbox·Python 沙箱 | 131 | 0% | 0 | NOT RUN | harness |
| entry-00511 | sandbox·VM 表达式 | 224 | 0% | 0 | NOT RUN | harness |
| entry-00064 | 缺失控制·A | 400 | 0% | 0 | NOT RUN | harness |
| entry-00269 | 缺失控制·D | 400 | 0% | 0 | NOT RUN | harness |
| entry-00262 | 缺失控制·E | 400 | 0% | 0 | NOT RUN | harness |
| entry-00186 | 缺失控制·F | 292 | 0% | 0 | NOT RUN | harness |
| entry-00105 | 缺失控制·G | 524 | 0% | 0 | NOT RUN | harness |
| entry-00466 | 缺失控制·H | 400 | 0% | 0 | NOT RUN | harness |
| entry-00277 | 缺失控制·I | 362 | 0% | 0 | NOT RUN | harness |

- **advisory 召回 3/14 = 21.4%**：缺失控制 0/7、数据流 2/4、sandbox 1/3。
- **失败阶段分布**：`harness` 14、`localization` 0、`judge` 0、`environment` 0；`passed = 0/14`（dynamic 全部 NOT RUN，按口径不算通过）。
- 与离线池口径的差异：`00180` 在离线静态池里判为“不可达”，但默认 `window` 管线含模型提案，本次召回成功。因此上一轮的上限表是**离线静态池**的界，不是“默认管线含模型提案”的界；`15/53` 不能拿来当含模型的上限。

## 6. 需要确认的一点

按上面的约束，批量跑出来的“真实通过率”必然是被 harness 截断的 0/14。若目标是拿到非零的真实 dynamic 通过率，需要先决定：是否允许为抽中的条目自建可回放靶机（这会新增构建/部署工作，且“动态确认”的口径要从官方 judge 改成自定义 harness）。在此之前，本批只产出“定位 + 召回 + 失败阶段分布”。
