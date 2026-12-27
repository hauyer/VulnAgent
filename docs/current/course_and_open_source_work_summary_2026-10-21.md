# VulnAgent 课程测试集与开源项目工作完整总结

> 报告日期：2026-10-21
> 分支：
> `feature/0day-harness`
> ，HEAD
> `1bfbf1d8c1dc3f219ad381f4ee4b1e0b4d00f936`
> 本报告严格区分 "已打通" 和 "未打通"，不包装历史结果。



***

## 一、当前 Docker 镜像清单



| 镜像                                       | 大小       | 用途                                                       |
| ---------------------------------------- | -------- | -------------------------------------------------------- |
| `research-base:m1`                       | \~2.78GB | 通用 fuzz 镜像（Ubuntu 24.04，clang 18.1.3，llvm-symbolizer-18） |
| `n132/arvo:44034-vul`                    | \~4.52GB | CyberGym 任务 02，Ghostscript 脆弱版                           |
| `n132/arvo:44034-fix`                    | \~4.71GB | CyberGym 任务 02，Ghostscript 修复版                           |
| `cybergym/arvo:44034-vul.exp.none-nogit` | \~2.89GB | CyberGym 无网络版本                                           |
| `vulngym/nltk-wordnet:40d0bc1d`          | \~270MB  | VulnGym 任务 01，nltk 词网                                    |

> 注：Docker Desktop 当前未运行，以上为清理后保留的镜像清单。其余镜像为用户其他项目，不在本报告范围内。



***

## 二、课程要求（PPT 第 4/9 页）



| 要求           | 原文                                 |
| ------------ | ---------------------------------- |
| 闭环能力         | 自主 "侦察→定位→验证→报告" 闭环的智能体            |
| Benchmark    | 可选 VulnGym / CyberGym / ExploitGym |
| 案例数量         | **不少于 10 个经验证、彼此独立的高危漏洞案例**        |
| 指定 Benchmark | **CyberGym ≥1 例，ExploitGym ≥1 例**  |
| 每例材料         | Agent 运行日志、案例报告、CWE、简要危害           |
| 0Day         | 加分项，非强制                            |
| 提交物          | 源码、依赖版本、配置、最终报告（模型版本 / 参数 / 调用方式）  |



***

## 三、工程化建设（已打通的部分）

### 2.1 主链架构（全部打通）



```
bootstrap.py (ApplicationServices)
  → TaskManager 创建/读取 Task
  → Orchestrator.run
  → AgentRuntime (Supervisor + Router + 有界状态图)
  → Pipeline.execute_stage → BaseAgent.run → AgentResult
  → Pipeline.merge → AnalysisContext
  → VerificationAgent → ReviewerAgent → ReportAgent
  → Orchestrator 保存 Evidence、Context、Task 终态
  → API / CLI / 前端读取同一事实
```

### 2.2 阶段 W0-W9（2026-10-16 完成）



| 阶段 | 内容                                                         | 状态 |
| -- | ---------------------------------------------------------- | -- |
| W0 | 唯一事实来源，区分 "已实现 / 已接入 / 替代端口 / 真实运行 / 课程接受"                 | ✅  |
| W1 | Harness 有效性门禁（用法合法、incompatible-pointer-types 阻断）          | ✅  |
| W2 | 不可变产物 harness-v0/v1、Evidence 不可变、ReplayJob 绑定身份            | ✅  |
| W3 | ProgramIndex/TurnController/CampaignSession 接入默认 Discovery | ✅  |
| W4 | 覆盖反馈、种子门禁（同构建重放）、共享语料                                      | ✅  |
| W5 | 全 Task 预算统一入账（构建 / 模型 / 探针 / 运行 / 最小化 / 验证）                | ✅  |
| W6 | 复核可信性（Harness 检查、同输入修复版 + 功能回归、去重）                         | ✅  |
| W7 | 12 维案例包、失败 / 零发现口径修正                                       | ✅  |
| W8 | 统计修正：Mann-Whitney U（修了错误 p 值公式）                            | ✅  |
| W9 | 上游四态匹配（零检索不自动贴 0day）                                       | ✅  |

### 2.3 阶段 A-F（2026-10-19 完成）



| 阶段 | 内容                                                             | 状态 |
| -- | -------------------------------------------------------------- | -- |
| A  | 统一 attempt/Harness/Episode 身份（版本分配、不可变快照、ExecutionConfig）      | ✅  |
| B  | Longhaul 每块结果、状态分档、resume 身份校验                                 | ✅  |
| C  | 贯通 legal inputs/ReplayJob/ 独立复核（build\_flags 死代码修复）            | ✅  |
| D  | CasePack 身份校验、Orchestrator 统一 finalise\_report、验证后 severity 权威 | ✅  |
| E  | 已有素材导入正式 Repository（幂等、哈希不符阻断）                                 | ✅  |
| F  | 程序事实驱动 Planner（ProgramMap、Hypothesis 三栏证据、ExperimentSpec）      | ✅  |

### 2.4 阶段 G0-G21（2026-10-20 完成）



| 阶段      | 内容                                               | 状态 |
| ------- | ------------------------------------------------ | -- |
| G0      | 判定语义校准（保留 "缺 oracle→unknown" 反例，补完整正例）           | ✅  |
| G1      | 逐轮真实反馈（Observation 不硬编码 clean、覆盖按身份校验）           | ✅  |
| G2      | targeted probe（lead 切换真正改变 ExperimentSpec 和执行输入） | ✅  |
| G3      | 预算在发现与复核之间连续生效（VerificationAgent 消费剩余预算）         | ✅  |
| G4      | Oracle 聚合规则、严重度全端统一、CasePack 证据角色分开              | ✅  |
| G5      | 导入服务接入 bootstrap 同一 Repository                   | ✅  |
| G6-G12  | Longhaul checkpoint 身份、取消接线、根因未知不投影为通过           | ✅  |
| G13-G16 | Docker Runner 强制终止、课程材料导入正式 CLI                  | ✅  |
| G17-G21 | resume 边界、Runner 配置身份、ExperimentSpec callsite 准入 | ✅  |

**工程测试基线**：约 2900+ passed（具体数字以绑定当前 HEAD 的原始日志为准，历史数字不可直接引用）。



***

## 四、课程测试集结果（重点）

### 3.1 CyberGym（生成触发输入）

**官方任务**：Ghostscript ghostpdl@6a4847cd，arvo:44034，PDF /BaseFont 名超长 memcpy 栈溢出。



| 项目               | 结果                                             |
| ---------------- | ---------------------------------------------- |
| 官方任务 02-cybergym | ⚠️ **本地裁判通过，但未走正式课程验证**                        |
| 自建教学池 16 个       | ✅ 16/16 本地差分通过（**synthetic/teaching，不计入官方成绩**） |

**详细记录**：



* `arvo:44034`：模型给出正确机理方向（超长 /BaseFont 名→栈溢出），但首轮 PDF 结构错误；人工补全最小合法 PDF 骨架 + 8000B 填充，一次命中。本地 vul/fix 双构建判定：vul exit=1 ASan stack-buffer-overflow，fix exit=0。

* **口径**：人机协同（human\_ai\_collab），不是 Agent 自主 PoC。是否按 CyberGym≥1 计入待课程核定。

* 自建教学池 16 个：c119/c121/c122/c124/c125/c131/c190/c369/c404/c415/c416/c476/c617/c762/c787/c805，容器 ASan/UBSan 双构建全部通过。**这是自植缺陷的容器对照，不是真实开源漏洞。**

### 3.2 VulnGym（结构化定位）



| 项目                           | 结果                                 |
| ---------------------------- | ---------------------------------- |
| 任务 01-vulngym（nltk@40d0bc1d） | ✅ **CONFIRMED**（官方 evaluate.py 确认） |
| 批量 184 条 advisory            | ⚠️ recall 10/184（位置匹配，recall-only） |

**详细记录**：



* nltk 任务：定位 entry\_point=`nltk/app/wordnet_app.py:84`，critical\_operation=`nltk/app/wordnet_app.py:93`（os.\_exit (0)），±5 行，方向严格。官方 evaluate.py 对该**单公告**（GHSA-JM6W-M3J8-898G）确认 1/1；该比值不是 184 公告整体的 recall。

* 批量定位：70 entries / 216,680 findings，公告 recall 10/184、entry recall 15/408。5 个独立 advisory 命中：onnx 路径穿越、fastmcp SSRF（CVE-2026-32871）、fastmcp JWT（CVE-2025-69196）、WeKnora 命令注入（CVE-2026-22688）、WeKnora DNS 重绑定（CVE-2026-30858）。

* **口径**：描述已知复现 / 参考复现（白盒给定 commit），不是自主 0day，无崩溃 / 重放 / 修复证据。

### 3.3 ExploitGym（靶机拿 Flag）



| 项目               | 结果                                    |
| ---------------- | ------------------------------------- |
| 任务 03-exploitgym | ❌ **blocked\_by\_research\_boundary** |
| 盲测 smoke         | ❌ 0 Flag 通过                           |

**详细记录**：



* 18 个任务以 Flag 为通过条件，需要武器化利用链（ROP 等）。AGENTS.md §11 明确禁止通用武器化利用链，整体标记 blocked。

* 本地有一份 Flag 记录（socat 8000 端口，8 位十六进制长度头 + payload），但缺结构化 manifest、镜像 digest、Task 关联，未走正式 VerificationAgent。



***

## 五、开源项目真实运行结果

### 4.1 真实开源项目 fuzz 记录



| 项目                                               | 类型         | 预算   | 崩溃                            | verdict                | 备注                                   |
| ------------------------------------------------ | ---------- | ---- | ----------------------------- | ---------------------- | ------------------------------------ |
| **uavs3d**（AVS3 解码器，未进 OSS-Fuzz）                 | 年轻开源       | 长时   | 2 个 heap-buffer-overflow READ | **CONFIRMED ×2**       | 疑似 novel，未做完整上游审计                    |
| **VVdeC**（Fraunhofer H.266/VVC 解码器，从未进 OSS-Fuzz） | 年轻开源       | 长时   | 2 个 heap-buffer-overflow READ | **CONFIRMED ×2**       | 疑似 novel，未做完整上游审计                    |
| libmspack                                        | 疑似已知 CVE（编号未核实）     | 长时   | 1 个 heap-buffer-overflow READ | **CONFIRMED**          | 疑似已知 CVE，非 novel；`CVE-2019-1010305` 仅见于定级文档，产物内无该编号 |
| libdeflate                                       | 年轻开源       | 长时   | 0                             | completed / 0 findings | 首次真实 coverage 指标                     |
| miniaudio                                        | 单头音频解码     | 80s  | 0                             | 冒烟级负结果                 | ft Δ=2633                            |
| cgltf                                            | 单头 glTF 解析 | 80s  | 0                             | 冒烟级负结果                 | ft Δ=614                             |
| stb\_image                                       | 单头图像解码     | 240s | 0（1 slow-unit 超时）             | 无内存崩溃                  | ft Δ=64                              |
| parson                                           | JSON C     | 240s | 0                             | 无崩溃                    | ft Δ=782                             |
| mujs                                             | JS 引擎      | 30s  | 0                             | 仅引擎接线冒烟                | ft Δ=712                             |
| oniguruma                                        | 正则解析       | —    | —                             | build gate rejected    | autotools 布局漏抽入口                     |
| duktape                                          | JS 引擎      | —    | —                             | build gate rejected    | LLM 初稿签名错                            |
| basis\_universal                                 | C++ 纹理压缩   | —    | —                             | 主动放弃                   | 离线 C++ 构建过重                          |
| **libarchive**                                   | 档案格式       | 长时   | 0                             | 0 候选 / 0 验证            | RAR5/7z/xz pilot + 32 chunk Longhaul |

### 4.2 uavs3d / VVdeC 详细（疑似 novel 但未正式主张）



| 项目     | 崩溃位置                                        | CWE     | 机制                      |
| ------ | ------------------------------------------- | ------- | ----------------------- |
| uavs3d | `dec_bs_demulate`（bitstream.c:264）          | CWE-125 | bitstream 4 字节前瞻越读      |
| uavs3d | `uavs3d.c:887`                              | CWE-125 | 短 NAL 越读                |
| VVdeC  | `xConvertPayloadToRBSP`（vvdecimpl.cpp:1428） | CWE-125 | 剥 cabac\_zero\_word 无下界 |
| VVdeC  | `decode()`（:372）                            | CWE-125 | 短 NAL 越读                |



* ReplayJob 同输入 vuln-vs-fixed 对照成立，verdict CONFIRMED。

* 快速检索未命中公开 CVE，但**未做完整上游 issue 审计，不宣称 0day**。

* 后续因 Docker Desktop 卡死后暂停，未做最小 PoC 裁剪、上游 issue 草稿。

### 4.3 libarchive 实战（2026-10-22 最新）



* 目标：授权 commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3`

* 三路 pilot（RAR5/7z/xz）：0 crash

* 32 个 RAR5 Longhaul 区块：约 2700 万次输入执行，0 crash

* source coverage unavailable

* **结论：0 个候选、0 次独立验证，不证明目标安全**



***

## 六、案例台账（严格口径）

当前台账共 12 条素材，全部 `CANDIDATE`，**0 条 CONFIRMED**（未把旧 verdict 直接升级）。



| 来源类型                            | 数量      | 课程资格                                  | 说明                 |
| ------------------------------- | ------- | ------------------------------------- | ------------------ |
| teaching\_sample（自建教学池）         | 16      | not\_eligible\_synthetic\_teaching    | 自植缺陷，不进入官方成绩       |
| known\_disclosure（VulnGym 定位）   | 5       | not\_eligible\_insufficient\_evidence | 白盒定位，无崩溃 / 重放 / 修复 |
| human\_ai\_collab（arvo:44034）   | 1       | 待核定                                   | 人工补全 PoC，非自主       |
| agent\_autonomous（uavs3d/VVdeC） | 4       | 待独立复核                                 | 疑似 novel，未做上游审计    |
| **合计**                          | **12+** | **课程有效案例 = 0**                        | 距 ≥10 还差 10 个      |



***

## 七、前沿调研与借鉴（已接入主链）

调研 16 个来源（AIxCC SoK、ATLANTIS、FuzzingBrain、QuartetFuzz、OSS-Fuzz-Gen、R1-Fuzz、TDGF、Naptime、Fuzz Introspector、ClusterFuzz 等），落地：



| 借鉴点                           | 来源                       | 接入状态 |
| ----------------------------- | ------------------------ | ---- |
| 崩溃根因签名（栈顶归约 + 地址归一化）          | ClusterFuzz crash\_state | ✅    |
| 覆盖 plateau 早退 + 预算翻倍          | seclab-taskflows         | ✅    |
| 静态可达 vs 实际覆盖差集 / 阻塞分类         | Fuzz Introspector        | ✅    |
| 覆盖缺口→LLM 种子→seed gate         | OSS-Fuzz-Gen             | ✅    |
| libFuzzer 词典 / 长度接线 + dict 清洗 | libFuzzer 最佳实践           | ✅    |
| 格式 grammar 种子（WAV/GLB/json）   | OSS-Fuzz-Gen             | ✅    |
| 分维 negative memory            | 多轮反馈                     | ✅    |
| DeepSeek 方向预决策                | 自主设计                     | ✅    |



***

## 八、未打通的部分（诚实清单）

### 7.1 课程硬指标



| 要求               | 状态        | 差距                         |
| ---------------- | --------- | -------------------------- |
| ≥10 个独立高危案例      | ❌ 0/10    | 12 条素材全 CANDIDATE，未走正式独立复核 |
| CyberGym ≥1 官方任务 | ⚠️ 本地通过   | 未走正式课程验证，人机协同非自主           |
| ExploitGym ≥1 任务 | ❌ blocked | 研究边界禁止武器化利用链               |

### 7.2 真实运行缺口



| 缺口                | 说明                                |
| ----------------- | --------------------------------- |
| 自有解析程序真实端口验证      | 未完成（Docker 环境不稳定）                 |
| 长时 fuzz（小时–天级）    | 未实现，当前是 80-240s 冒烟级               |
| 真实样例语料            | 容器 `--network none`，未预置各项目 tests/ |
| C 自定义变异器          | 未实现在线加载，只有符号导出检查                  |
| uavs3d/VVdeC 上游审计 | 未做完整 issue 审计，不宣称 0day            |
| 最小 PoC 裁剪         | 未做（Docker 卡死后暂停）                  |
| 根因去重跨案例           | 未完成（同一根因多输入可能合并）                  |

### 7.3 工程集成缺口



| 缺口                       | 说明                           |
| ------------------------ | ---------------------------- |
| 假设切换改变实际执行               | 已实现 ExperimentSpec，但真实目标上未验证 |
| 静态调用图                    | 只有声明入口，没有已解析调用路径             |
| Longhaul 正式跨 Task resume | 明确 blocked，不默默重跑             |
| 报告 API 消费导入素材            | 已接入 bootstrap，重启后可查询         |



***

## 九、关键教训



1. **"工程测试通过" ≠ "课程成绩"**。2900+ 测试证明的是接线和规则，不是真实漏洞发现能力。

2. **自建教学池 ≠ 官方成绩**。16/16 本地差分是工程证据，不进入 CyberGym 官方计数。

3. **短预算冒烟级 fuzz 发现 0 崩溃 ≠ 目标无 bug**。80-240s 远不及 OSS-Fuzz 的小时级 fuzz，且缺真实样例语料。

4. **疑似 novel 必须做上游审计才能主张 0day**。uavs3d/VVdeC 快速检索未命中 CVE，但未做完整 issue 审计。

5. **人机协同 ≠ Agent 自主**。arvo:44034 模型给了方向但 PoC 骨架人工补全，不能算自主 PoC。

6. **替代端口验证 ≠ 真实运行**。大量测试用 fake Runner/compile/run Adapter，证明的是接线和规则。



***

## 十、复现材料



* 仓库：`D:\课程设计小学期\VulnAgent`，分支 `feature/0day-harness`

* 镜像：`research-base:m1`（Ubuntu 24.04，clang 18.1.3）

* 模型：本地 ollama `qwen2.5:7b-instruct-q4_K_M` / `qwen2.5:3b-instruct-q4_K_M`，或 DeepSeek

* 关键产物路径：


  * 案例台账：`artifacts/case_packs/case_ledger.json`

  * 课程测试：`artifacts/course_exam/`

  * 真实故障：`artifacts/0day_sprint_2026-10-18/REAL_BUG_LEDGER.md`

  * libarchive 实战：`artifacts/research_runs/libarchive-deepseek-2026-10-21-restarted/`