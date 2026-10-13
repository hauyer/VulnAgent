# VulnAgent M3 工程件落地记录（2026-10-12）

> 对应 `VulnAgent_0day_M3_持出集协议与试点_2026-10-12.md`（协议）与开发方案 §8.5 / §10。
> 本记录只记**事实与验证方式**；对"发现的是否已知漏洞"的判断一律留到解禁后（持答案侧），此处不做任何新颖性结论。

## 1. 本轮交付（M3 工程件 1–5 + 试点实验）

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| 持出集协议文档 | `docs/05_development/VulnAgent_0day_M3_持出集协议与试点_2026-10-12.md` | 已提交 |
| 目标注册（零答案） | `configs/research/holdout_targets.yaml` | 已提交；隔离契约由测试断言 |
| 泄漏审计 | `experiments/research/leak_audit.py` + `configs/research/leak_{black,allow}list.yaml` | 已提交；run 侧全扫通过 |
| 无答案持出轨道 | `experiments/research/run_holdout_track.py` | 已提交；三个目标实测跑通 |
| harness ×3 | `experiments/research/harness/fuzz_{cjson,miniz,pugixml}.{c,cpp}` | 已提交 |
| 种子语料 | `experiments/research/seeds/{json,zip}`（JSON 模板 + 合法 deflate 流） | 已提交 |
| 测试 | `tests/experiments/test_holdout_track.py`（13 项） | 已提交 |
| 试点运行 | `artifacts/holdout/work/<target>/manifest.json`（git 忽略，磁盘留存） | 完成 |

## 2. 试点实验结果（无答案轨道，libFuzzer+ASan+UBSan，容器禁网）

| 目标 | 版本 | 预算 | execs | 崩溃 | unique |
| --- | --- | --- | --- | --- | --- |
| cjson | 1.7.18 | 180s | 2,398,380 | 0 | 0 |
| pugixml | v1.14 | 60s | 286,464 | 0 | 0 |
| miniz | 3.0.2 | 60s | 22,758 | 0 | 0 |

- 三个目标均为当前 release（2026-10 视角）、维护中、无已知未修漏洞预期；短预算下 0 崩溃符合预期。
- 该结果即 **B0 裸基线参考**（方案 §10.2："AFL++/libFuzzer 裸跑 + ASan，同 CPU 时间"）：**没有 AI、没有 harness 自主性时，这些健壮目标在 1–3 分钟预算内发现力为 0**。完整研究轨（LLM+harness 自主性+长预算）对它们的增益是本轮**未验证**项（缺真实 T1 模型 key，见 §4）。
- 诚实刻度：本轮**无发现**，不构成 L1 成绩；持出协议与轨道本身为 L1 正式评测铺路。

## 3. 开发中发现并修复的问题（工程教训）

1. **目标源码完整性**（真实上游状态，非自研问题）：
   - miniz 3.0.2 tag 缺失 `miniz_export.h`（miniz.h 引用但 tag 未含；master 有，纯 DLL 导出宏）→ 创建等价补丁文件（内容镜像 master，provenance 写入文件头），配置不视为源码变更。
   - pugixml 需要 `pugiconfig.hpp`（初版只下载了 cpp/hpp）→ 补下载。
2. **C++ harness 必须 `extern "C"`**：`fuzz_pugixml.cpp` 初版无 extern "C"，链接报 `undefined reference to LLVMFuzzerTestOneInput`（C harness 默认 C 链接不受影响）；对照 `fuzz_xml.cpp` 修正。这是 harness 写法契约：**C++ harness 一律 extern "C"**（补进 harness 注释）。
3. **leak_audit 自伤与自抓**：①审计词表含泛词 "vulnerab" 会误伤契约注释本身 → 词表移除泛词、注释改中性表述；②leak_audit 自身加入排除清单；③**leak_audit 实测抓到了我自己写的注释**（`run_cve_repro.py` 编译注释里 "pugixml" 与 "overflow" 共现）——审计有效，问题已修正。这证明泄漏审计能在开发期拦截"目标名+机制词"泄漏。
4. PowerShell `Set-Content -Encoding utf8` 写 BOM：JSON 种子开头 BOM 会被解析器拒绝 → 改用 `[IO.File]::WriteAllText` 无 BOM 写入。

## 4. 未闭合项（事实）

1. **正式持出集未封存**：§2 名单（cjson/miniz/pugixml + 替补）由开发侧自选并已跑试点，**不算正式持出成绩**；正式名单须由非开发成员按协议 §1.1 抽取、GT 封存（`configs/research/holdout_gt.yaml`，当前为空）后另行评测。GT 封存后 `verify_holdout.py` 才可判定 known/novel。
2. **CodeQL/Ghidra 顺延**（M1 遗留）：静态域跨过程污点与二进制语义分析未上线。
3. **完整研究轨 vs 基线对比未跑**：需真实 T1 模型 key（当前 settings `reasoner_provider=mock`）。T1 可用后：长预算（时间盒 4h 上限内分档）× 同目标对比 B0（libFuzzer 轨与 AFL++ 轨 manifest 均已就绪，stack-hash 口径一致），验证"新增 unique 崩溃或显著覆盖提升"（方案 §8.5 验收口径）。
4. 20 张模式卡已补齐（12 张新增）；**情景记忆跨任务检索（episodic memory）未落地**（M3 工作项 6 后半）。

## 5. 后续追加轮（2026-10-12 第二轮）交付

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| 模式卡补 12 → **20 张** | `src/vulnagent/knowledge/patterns/cwe-{415,191,121,122,124,20,369,193,195,89,22,502}-*.yaml` | 已提交；覆盖方案 §6.5 清单（C/C++ 内存安全 16 + Python 4） |
| 持答案侧核对 | `experiments/research/verify_holdout.py`（known/novel/unknown 分级 + 台账追加） | 已提交；GT 未封存时恒 unknown（诚实） |
| GT 封存文件（空） | `configs/research/holdout_gt.yaml` | 已提交；**由非开发成员封存**，leak_audit 排除 |
| 0day 台账（自动生成） | `experiments/research/zero_day_claim_ledger.md` | verify_holdout 解禁时首次生成 |
| **AFL++ 基线轨** | `experiments/research/baseline_aflpp.py` + `docker/research-base/Dockerfile.m3`（镜像 research-base:m1，afl++ 4.09c + libclang-rt-17-dev） | 已提交；cJSON 实测跑通 |
| 测试 | `tests/experiments/test_verify_holdout.py` + `test_baseline_aflpp.py` | 已提交；experiments 84 passed |

- execs：**3,238**（53.9/s；ASan + 文件 IO 模式慢于 libFuzzer）
- corpus：96（新发现 90，覆盖 21.83%）
- 崩溃：0（与 libFuzzer 轨同目标 0 崩溃一致；当前 release 健壮目标短预算无发现符合预期）

### 5.2 本轮修复的问题

1. **afl++ 包绑定 clang-17，缺 17 的 ASan runtime** → 镜像补 `libclang-rt-17-dev`（首次 apt install 曾 exit 100，重跑成功）。
2. **容器继承宿主 `|`-prefixed core_pattern** → AFL++ 拒绝启动；按官方提示加 `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1`（崩溃仍由 ASan 退出码 + waitpid 检测，非静默）。
3. **leak_audit 默认 targets 含练习目标 tinyxml2 造成误报** → 默认目标改为从 holdout 注册表动态读取（持出目标语义），run 侧全扫 exit 0。
4. verify_holdout 与轨道 manifest 结构对齐（unique_groups 增补 stack_head 前 3 帧，供解禁比对函数名）。

## 6. 后续追加轮（2026-10-12 第三轮）交付：研究内核学习/编排件

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| **variant 剧本** | `src/vulnagent/knowledge/variant_playbook.py`（5 类变体模板：同函数族/边界翻转/编码进制分支/长度字段复用/错误路径；每条建议带 falsification_criteria 满足契约准入） | 已提交；VARIANT 态种子生成器 |
| **情景记忆 episodic** | `src/vulnagent/knowledge/episodic.py`（sqlite WAL + FTS5 bm25 检索，无 FTS5 退化 LIKE；4 类：falsified_hypothesis/harness_pitfall/false_positive_pattern/success_path；检索结果=建议非结论） | 已提交；方案 §6.5 落地，禁网 |
| **L1 验收编排** | `experiments/research/run_l1_acceptance.py`（libFuzzer 轨 vs AFL++ 轨 vs 完整轨 manifest 的 stack-hash 差分；完整轨未跑时诚实声明、只出 B0-B0 矩阵） | 已提交；cJSON 实测：B0 双轨 0 崩溃、无差分，full track pending |
| 测试 | `tests/knowledge/test_variant_playbook.py` + `test_episodic.py` + `tests/experiments/test_l1_acceptance.py` | 已提交；knowledge 新增 15 passed |

### 6.1 设计要点（诚实与防泄漏）

1. variant 剧本**只消费模式卡 + 调用方提供的同族函数名**，源码零持出目标名/CVE 号（leak 测试断言）；变体建议是"假设种子"，由 Lead 转成可准入 HypothesisRecord（须再带 plan 的 falsification_criteria）。
2. episodic **检索结果语义为"建议先看"，非结论**；提供 clear() 防错误经验污染；禁网（无外部嵌入 API）。
3. L1 编排在完整轨未跑时**明示 T1 key pending 且不做任何 0day/novel 声明**（输出原文：`full research track has not run (T1 model key pending)`）。

## 7. 后续追加轮（2026-10-12 第四轮）交付：研究内核端到端装配验证

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| 内核端到端测试（mock 策略） | `tests/research/test_loop_e2e_mock.py`（RECON→…→EVIDENCE_PACKAGE→DONE 全路径 + journal 纪律每步校验 + checkpoint save/resume + 契约层拒绝不可证伪 plan） | 已提交；3 passed |
| 内核真实 RUN 冒烟 | `experiments/research/run_research_smoke.py`（loop 状态机 + RUN 态真调无答案轨 libFuzzer） | 已提交；容器实测跑通 |

### 7.1 容器实测（cjson 1.7.18，60s，m1 镜像，禁网）

- 状态路径完整走通：recon→surface→hypothesize→plan→build→**run（687,878 execs）**→observe→triage→evidence_package→done
- 9 条 journal（require_journal_before_action 每步通过）；预算记账正确（61s/2 actions）
- 0 崩溃 → triage **诚实 closed_unresolved**（内核不伪造 CONFIRMED）
- checkpoint + smoke_report.json 落盘验证

### 7.2 意义（事实）

研究内核**装配已验证**：状态机转移、HypothesisBoard 准入（falsifiable）、journal 纪律、checkpoint 恢复、真实 fuzz 执行粘合全部可用。T1 key 到位后，同一机器换 LLM 填充 payload（roles.py）即可跑完整研究轨——**本轮冒烟证明的正是"T1 前最后一块拼图已就位"**。smoke 明确标注"no T1 model; no 0day/novel claim"（诚实）。

## 8. 后续追加轮（2026-10-12 第五轮）交付：研究轨 LLM 驱动（T1 接入）

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| **完整研究轨驱动** | `src/vulnagent/research/driver.py`（唯一 LLM 调用点：Lead(T1) 生成假设 → ParsedHypothesis 严格校验 → HypothesisBoard 准入；任何 LLM 失败/mock/不可解析/OutputGuard 违规 → 确定性 fallback 假设；tokens 计入 loop 预算） | 已提交 |
| .env.example 研究轨字段 | `REASONER_PROVIDER / REASONER_MODEL / RESEARCH_*` 区块 | 已提交 |
| 测试 | `tests/research/test_research_driver.py`（mock 回退 / 失败回退 / 答案泄漏 payload 回退 / 完整路径；OutputGuard 语义） | 已提交；research 59 passed |

### 8.1 设计要点（诚实与隔离）

1. driver 是**研究内核里唯一调用 LLM tier 的地方**——角色 prompt（roles.py）+ 状态机（loop.py）+ 预算纪律全由内核强制，LLM 只填结构化 payload（AGENTS.md 2.1 "不允许顺序 prompt 充当多智能体"红线守住）。
2. **答案隔离**：Lead prompt 只给"构建面上下文 + 模式卡提示"，零 CVE/零预期函数/零触发形状；sanitizer 拒收含 `0day/CVE-/CONFIRMED/exploit` 的 payload（测试覆盖）。
3. **回退纪律**：T1 不可用（无 key/mock/报错/JSON 解析失败）一律走确定性 fallback，**不许弱模型硬挖**（方案 §8.5 停止条件）。
4. RUN 仍走无答案轨（容器禁网）；LLM 调用只发生在宿主进程。

### 8.2 T1 启用路径（待用户 key）

```
.env: DEEPSEEK_API_KEY=sk-...   REASONER_PROVIDER=deepseek
可选 REASONER_MODEL=deepseek-reasoner（推理）或 deepseek-chat（省钱）
→ LLMRouter.from_settings 自动注册 DeepSeekAdapter（已实现）→ T1=deepseek
→ 跑完整研究轨 vs B0（run_l1_acceptance.py 已就绪）
```

## 9. 后续追加轮（2026-10-12 第六轮）交付：T1 真实接入 + 完整研究轨首跑

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| **完整研究轨运行器** | `experiments/research/run_full_track.py`（宿主 LLM + 容器禁网 fuzz + full_track_manifest 同口径落盘） | 已提交 |
| **T1 真实启用** | `.env`：`REASONER_PROVIDER=deepseek` + `REASONER_MODEL=deepseek-chat`（key 由用户提供；.env 已 gitignored） | 已启用 |
| driver 工程修复 | ①`reasoner_model` 字段首次生效（覆盖 T1 provider 模型）；②reasoner 超时 30→120s；③`_ask_json` 空 content 有界重试 1 次；④max_tokens 按 reasoner 上限 8192；⑤模式卡 5→3 张控制 prompt 长度；⑥OutputGuard 字符集修复（原 ASCII-only 误伤中文假设，`\w`+中文标点；路径穿越仍拒）；⑦track 标签动态取真实 provider/model | 已提交 |

### 9.1 完整研究轨首跑实测（cjson 1.7.18，60s，真实 T1）

```
hypothesis: h-lead-1（LLM 生成，非 fallback）| tokens: 900 | llm_error: 无
假设质量：CWE-122 堆越界写候选 + 4 条可执行证伪标准（0x7fffffff / size+1 / 插桩分配-拷贝 / 溢出前错误返回）
RUN：容器禁网 fuzz 316,711 runs / 0 crashes → TRIAGE 诚实 closed_unresolved
L1 对比：full(t1-deepseek:deepseek-chat) vs B0 libFuzzer vs B0 AFL++
  → 三轨均 0 崩溃，无差分，verdict="no unique crashes beyond baselines (honest: no claim)"
```

### 9.2 T1 模型实测问题（诚实记录）

1. **deepseek-reasoner content 输出不稳定**：长中文假设 prompt 下 5 次尝试中 4 次空 content（推理链占满 max_tokens 800/1600/4096/8192 后 content 为空），1 次 30s ReadTimeout；短 prompt 下曾成功（5 条证伪标准）。已记录调优（8192+3 卡+120s+重试）仍不可靠 → **当前切 deepseek-chat**（输出稳定、质量足够：CWE-122 假设含 4 条可执行证伪标准），reasoner 问题留档，后续可回切再验证。
2. **诚实声明**：本对比为链路验证（同口径 0 崩溃无差分），**不是发现**；known/novel 分级仍待 GT 封存后 verify_holdout 执行。

## 10. 后续追加轮（2026-10-12 第七轮）交付：研究轨多轮 episodes 循环（PIVOT 真实闭环）

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| driver PIVOT 决策 | `src/vulnagent/research/driver.py`：①TRIAGE 按崩溃证据分支（crashes>0→confirmed→EVIDENCE_PACKAGE；0 崩溃+预算余→closed_unresolved→**PIVOT**；0 崩溃+预算尽→EVIDENCE_PACKAGE）；②hypothesis id 递增（h-lead-N / h-fallback-N-{cwe}，board 唯一性）；③模式卡窗口按轮旋转（card_offset）；④BLOCKED_BUDGET→EVIDENCE_PACKAGE 转移 | 已提交 |
| 多轮运行器 | `experiments/research/run_full_track.py` 加 `--episodes N`（总 fuzz 预算与 B0 同口径均分到各轮；episodes 数组落盘；for-else 诚实收尾 BLOCKED_BUDGET） | 已提交 |
| 测试 | `tests/research/test_research_driver_multi_episode.py`（PIVOT 循环至预算耗尽、id 唯一、崩溃→confirmed 路径） | 已提交；research 61 passed |

### 10.1 多轮首测（miniz 3.0.2，总预算 180s = 3×60s，真实 T1）

```
episodes=3 | 假设 h-lead-1 → h-lead-2 → h-lead-3（id 递增，PIVOT 真实触发）
ep1: CWE-122 堆越界写（写入长度<=剩余容量插桩证伪）
ep2: CWE-125 堆越界读（PIVOT 换卡窗口生效：写→读）
ep3: CWE-125 索引边界细化（0x7fffffff / -1 / len+1）
llm_tokens 2405 | 三轮均 0 崩溃 → closed_unresolved | final_state=done
L1 对比：full(3×60s) vs B0 libFuzzer(180s) → 0 差分，verdict no claim（诚实）
```

### 10.2 意义（事实）

多轮循环是方案 §6"假设驱动状态机"PIVOT 的**首次真实运行**：0 崩溃不再直接 DONE，而是旋转模式卡窗口生成新假设继续实验，直到预算耗尽——LLM 的假设方向随轮次真实演化（写→读→边界细化）。至此研究内核（loop 状态机 + HypothesisBoard 强制可证伪 + 预算纪律 + checkpoint）+ 真实 T1（DeepSeek）+ 多轮 PIVOT + 容器禁网 fuzz + 与 B0 同口径对比的全部闭环已就位；发现力验证（已知 CVE 目标上多轮撞出崩溃、GT 封存后 known/novel 分级）是下一优先级。

## 11. 后续追加轮（2026-10-12 第八轮）交付：假设定向种子生成（LLM 指导 fuzz 输入）

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| **定向种子生成器** | `src/vulnagent/research/guided_seeds.py`：从假设 falsification_criteria 提取边界值 → 按目标格式（json/zip/xml）生成模式化边界输入（超长字符串/字段、0x7fffffff、-1、len+1、伪造 zip 头、deflate 动态 Huffman 超限、XML 实体/CDATA 边界等）；隔离契约：只用 cwe+格式+数字边界，不点名函数/CVE | 已提交 |
| 容器种子注入 | `run_holdout_track.py --extra-seeds DIR`（合并进 corpus、track 标签 `+guided[N]` 诚实披露、report.guided_seeds 列出） | 已提交 |
| 运行器集成 | `run_full_track.py`：ep1 保持 B0 公平基线（无 guided），ep≥2 按该轮假设生成 guided seeds 注入容器；episodes 记录 guided_seeds + 每轮 llm_error（fallback 可审计） | 已提交 |
| 测试 | `tests/research/test_guided_seeds.py`（边界提取/三格式生成/隔离契约：无函数名无 CVE/落盘） | 已提交；research 68 passed |

### 11.1 实测（miniz 3.0.2，3×60s，真实 T1 + guided）

```
ep1: h-lead-1 CWE-122   guided=0（B0 公平基线轮）  runs 37,436  0 崩溃
ep2: h-lead-2 CWE-125   guided=6（deflate/zip 边界种子）runs 38,695  0 崩溃
ep3: h-lead-3 CWE-125   guided=6                     runs 44,215  0 崩溃
三轮 llm_error 均为空（无 fallback）；0 崩溃 → closed_unresolved（诚实 no claim）
```

### 11.2 工程坑位（记录）

1. **Windows 路径 → 容器路径**：`relative_to()` 产生 `\` 反斜杠，Linux 容器内是字面文件名，glob 静默匹配 0 个 → guided_seeds 空。修复 `rel.as_posix()`。
2. **episode 级 LLM 错误快照**：`driver._last_llm_error` 是"最近一次"，跨轮会覆盖；每轮 hypothesize 后立即快照进 episodes（fallback 可审计）。上一轮实测中 ep2 曾出现 h-fallback-2（LLM 偶发失败），本轮 3 轮全部 h-lead-* 成功。
3. **每轮容器 workdir 复用**：fuzz-out/seeds 跨轮累积（libFuzzer 继续跑旧 corpus），属预期行为（同口径内更接近真实长跑）；guided 种子文件名带 `guided-` 前缀可追溯。

## 12. 后续追加轮（2026-10-12 第九轮）交付：miniz harness 面扩展（zip 容器解析）+ B0 manifest 隔离 + 900s 同口径实测

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| harness 面扩展 | `experiments/research/harness/fuzz_miniz.c`：PK\x03\x04 签名 → `mz_zip_reader_*`（zip 头/central dir/首条目 extract_to_heap），否则 raw deflate（mz_uncompress）；guided zip 种子自此可达 | 已提交 |
| B0 manifest 隔离 | `run_full_track.py`：每轮容器 RUN 独立 workdir `ep-runs/epN`（不再覆盖 `work/<target>/manifest.json`；修复"full 容器 RUN 覆盖 B0 manifest 导致对比错位"bug） | 已提交 |

### 12.1 900s 同口径实测（miniz 3.0.2，zip 增强 harness，真实 T1）

```
B0 libFuzzer 900s：483,086 runs / 0 崩溃（manifest.json 正确保留：budget=900、无 guided）
full 3×300s（总 900s，同口径）：ep1 CWE-122 guided=0 / ep2 CWE-125 guided=6 / ep3 CWE-125 guided=6，0 崩溃
L1 对比（B0 900s vs full 900s）：0 差分，verdict="no unique crashes beyond baselines (honest: no claim)"
```

### 12.2 判断（诚实）

900s 盲测下持出目标仍 0 崩溃——这些库是长期 fuzz 目标，900s 级预算撞不出属正常（真实 0day 挖掘需小时级+定向构造）。本轮工程价值：**zip 容器面已可达**（guided zip 种子从"无效"变为"有效"），**对比基准正确化**（B0/full 同 900s 同 harness 同口径）。发现力实证的下一步是小时级长跑或换更高价值目标面（如 miniz zip 加密路径 mz_zip_reader_entry_read、pugixml XPath 面）。

## 13. M4 长跑稳定性工程件 + 三目标 900s 矩阵补全（2026-10-12 收尾轮）

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| M4 长跑编排器 | `experiments/research/run_longhaul.py`：多轮 episodes + 每轮 `save_checkpoint`（断点续跑） + 崩溃即停 + 证据包（`_package_evidence`） + 预算/轮次有界；容器 RUN 依赖注入 `run_fuzz_fn` 可单测 | 已提交 |
| 编排器测试 | `tests/experiments/test_longhaul.py`：零崩溃跑满 / 首轮崩溃即停带证据 / 预算耗尽提前收尾 | 已提交 |
| driver DONE 幂等守卫 | `src/vulnagent/research/driver.py`：`step()` 在 `state==DONE` 时直接 return——修复"RUN 后 charge 耗尽 → transition 强制 BLOCKED_BUDGET → step 序列错位 → DONE 后重复 step → KeyError"（M3 run_full_track 同样受益，此前预算宽松从未暴露） | 已提交 |
| 三目标 900s 矩阵 | cjson B0 900s + cjson full 3×300s；AFL++ B0（miniz/pugixml，180s 容器内） | 已提交 |

### 13.1 三目标 900s 同口径矩阵（全部 0 崩溃，诚实 no claim）

| 目标 | B0 libFuzzer 900s | full 3×300s（真实 T1） | AFL++ B0 | L1 差分 |
| --- | --- | --- | --- | --- |
| cjson 1.7.18 | 5,231,456 runs | ep1 CWE-122 / ep2 CWE-125 / ep3 CWE-125 | 60s（早前提交） | 0 |
| miniz 3.0.2 | 483,086 runs（zip 面 harness） | ~135k/133k/139k runs | 180s（本轮） | 0 |
| pugixml 1.14 | 5,186,532 runs | 1.49M/849k/1.21M runs | 180s（本轮） | 0 |

全部对比 `verdict="no unique crashes beyond baselines (honest: no claim)"`；GT 封存前不得将任何 0-crash 结果解读为"无漏洞"或"发现力差"。

### 13.2 复现

```text
# M4 长跑（小档验证；真实 24h 档 --total-seconds 86400 --episode-seconds 3600）：
.\.venv\Scripts\python.exe experiments\research\run_longhaul.py --target miniz-3.0.2 --total-seconds 900 --episode-seconds 300 --max-episodes 16
# 测试：
.\.venv\Scripts\python.exe -m pytest tests\experiments\test_longhaul.py
```

## 14. M4 真实容器端到端 + harness 发现面扩展（2026-10-12 续）

| 产物 | 路径 | 状态 |
| --- | --- | --- |
| longhaul 真实容器 E2E | cjson 3×300s：编排器每轮真实容器 RUN（非 mock）、LLM 假设演化、guided 注入、checkpoint 落盘、崩溃即停+证据包路径验证 | 已提交 |
| miniz zip 流式面 | `fuzz_miniz.c`：extract_to_heap 之外增加 `mz_zip_reader_entry_open/read/close` 按块读取（块式解压器 + 归档读游标 + 加密/异常 flag 条目） | 已提交 |
| pugixml XPath 面 | `fuzz_pugixml.cpp`：parse+walk 之外增加 8 条固定 XPath 查询的编译+求值+节点集遍历（XPath 引擎在攻击者可控 XML 形状上执行） | 已提交 |

### 14.1 验证结果（诚实）

- longhaul cjson 3×300s：episodes_run=3、final_state=done、0 崩溃、2538 tokens；ep2/3 guided 种子 7 个/轮；checkpoint 目录落盘 `longhaul-checkpoints/`。
- 增强 harness 编译 + 容器 30s + guided 快速验证均通过（0 崩溃；miniz 流式面 runs 6655/30s，面更宽速度略降属预期）。
- 面扩展的意义：zip 块式读取与 XPath 求值是**此前不可达**的两类状态机路径，是小时级长跑与 24h 档的更高价值目标面；盲测结果照旧留待 GT 解禁判定。

### 14.2 复现

```text
.\.venv\Scripts\python.exe experiments\research\run_longhaul.py --target cjson-1.7.18 --total-seconds 900 --episode-seconds 300 --max-episodes 3
docker run --rm --network none --entrypoint python3 -v <repo>:/repo -w /repo research-base:m1 \
  experiments/research/run_holdout_track.py --target pugixml-1.14 --workdir artifacts/holdout/work --seconds 30 --extra-seeds artifacts/holdout/work/pugixml-1.14/guided_ep2_seeds
```

## 5. 复现方式

```text
# 1) 下载目标源码（cjson/miniz/pugixml，已下载至 artifacts/cve_repro/src/，git 忽略）
# 2) 轨道运行（容器禁网）：
docker run --rm --network none --entrypoint python3 \
  -v <repo>:/repo -w /repo research-base:m0 \
  experiments/research/run_holdout_track.py \
  --target cjson-1.7.18 --workdir artifacts/holdout/work --seconds 180
# 3) 泄漏审计（应 exit 0）：
python experiments/research/leak_audit.py --roots configs/research experiments/research
```
