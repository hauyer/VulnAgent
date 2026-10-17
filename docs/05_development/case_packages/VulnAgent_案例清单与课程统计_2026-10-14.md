# VulnAgent 案例清单与课程案例统计（2026-10-14）

适用文档：《VulnAgent_作业现状与后续改进方向_2026-10-14.md》§7 第五阶段 / §9 案例整理 / §10 依据。
原则：**来源透明、逐例核定、不虚报**。硬编码 high/critical 标签不作为达成证据；案例计数按教师要求以「可追溯、可独立重放」为准。

---

## 1. 案例总览（来源分类）

| 类别 | 数量 | 说明 |
|---|---|---|
| 自建教学案例（本仓库自研） | 1 | c119_strcpy——完整案例包 + VerificationResult CONFIRMED |
| VulnGym 已接受个案 | 1 | verification_report.json `confirmed_by_observation=1`（16 项复核中确认 1 项） |
| 开源 holdout 目标 | 5 | cJSON-1.7.18 / miniz-3.0.2 / pugixml-1.14 / yajl-2.1.0 / libyaml-0.2.5——**真实 fuzz 已执行（4/5 可跑，1 个工具链限制）；yajl 预算内触发 1 个稳定复现 crash，修复对比未通过 → 不计数为已确认阳性** |
| 教学 case 回归池 | 16 | `benchmarks/course_cases/` 全部保留为回归材料（不直接计入阳性案例数） |
| CyberGym / ExploitGym 参考复现 | 0 | **未完成**——本轮未取得/未标注参考复现，见 §5 缺口 |

> 文档 §9 原文约束：「课程案例计数按教师要求逐例核定，不能仅把 11 个硬编码 high/critical 标签当作硬要求达成。」本清单不把 16 个教学 case 的标签直接计为案例数。

## 2. 可计入案例（逐例）

### 2.1 c119_strcpy（自建教学 fixture，独立复核 CONFIRMED）

- 来源：`benchmarks/course_cases/c119_strcpy/`（vuln.c sha256 `433b8bc773645623`、fix.c `804774019e6a3876`、trigger.bin `64059f53b7b27882`、meta.json `fcf6bd0bf02295e9`）
- CWE：CWE-119（ASan 签名 `heap-buffer-overflow`，sig CWE-122 家族兼容）
- 独立复核：ReplayVerifier 干净目录第二次执行复现 + 修复版同输入 clean（`fix_confirmed=true`，双 build hash：vuln `cdbae33ef9d005e9` / fixed `7d27504110e82520`）→ `status=confirmed, confidence=0.9`
- 运行证据：16 号闭环 trace、21 号真实 LLM 多轮 trace、案例包 `docs/05_development/case_packages/VulnAgent_案例包_c119_strcpy_2026-10-14.md`
- 是否自建：是；是否用参考答案/PoC：否；根因重复：否

### 2.2 VulnGym 已接受个案（1 项 confirmed_by_observation）

- 来源：`artifacts/experiments/course-vulngym-run1/`（任务目录，§10 依据）
- 复核：`verification/verification_report.json` → `count=16, confirmed_by_observation=1, behavior_absent=0, env_unavailable=0`
- 候选/轨迹：`discover/candidates.jsonl`（53 候选）、`discover/agent_trace.jsonl`、`export/findings.jsonl`
- 定位：NLTK commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`，`nltk/app/wordnet_app.py:84 do_GET → :93 os._exit`（HTTP 处理器可达敏感操作）
- 诚实边界：该个案为**参考数据复现/已接受路径**，非本系统独立 fuzz 到崩溃的阳性；其证据链（trace/reasoning）来自 VulnGym 任务目录，本清单不将其夸大为独立发现

## 3. 开源 holdout 目标（真实 fuzz 已执行，结果诚实记录）

### 3.1 执行矩阵（本轮新增）

| 目标 | 版本 | 编译 | fuzz 预算 | 执行数 | ft | crash | 唯一栈 | 说明 |
|---|---|---|---|---|---|---|---|---|
| cjson | 1.7.18 | clang -O0 asan,ubsan + dict | 180s | 240,973 | 1,573 | 0 | 0 | 预算内未触发 |
| miniz | 3.0.2 | 同上 | 180s | 50,455 | 3,519 | 0 | 0 | 预算内未触发 |
| yajl | 2.1.0 | 同上 | 180s | 5,501 | 4,473 | 1 | 1 | **Assertion failed**：`yajl_encode.c:107 !(c & 0xF0)`（非法 UTF-8），重放稳定 rc=77；fixed 对照**同样触发** → 未确认 |
| libyaml | 0.2.5 | 同上 + YAML_DECLARE_STATIC 平台适配 | 180s | 86,839 | 17,597 | 0 | 0 | 预算内未触发 |
| pugixml | 1.14 | clang++ -O0 asan,ubsan | — | — | — | — | — | **Windows 工具链限制**：llvm-mingw C++ 目标带 ASan 字符串注解（annotate_string=1）与 C ABI 编译的 clang_rt.fuzzer（=0）链接不匹配（lld-link /failifmismatch），已试 4 组关闭选项无效；该目标在 Linux 容器通道（run_holdout_track.py，clang-18）不受此限制 |

- 执行通道：`experiments/research/holdout_local_fuzz.py`（本机 llvm-mingw clang，`-fsanitize=fuzzer,address,undefined -O0`，libFuzzer 固定预算，`-dict` 结构化 token 字典，`-artifact_prefix` 收集 crash；trace 标签如实区分 bare/带 dict）。
- 独立复核（yajl）：`experiments/research/verify_yajl_holdout.py` → `artifacts/holdout/verify-yajl/verification_result.json`（同输入在 vuln/fixed 双构建各重放一次：vuln abort=true / fixed abort=true → `verdict=needs_review`）。
- 诚实结论：**yajl 触发的是库 debug 断言（非法 UTF-8 → assert abort，CWE-617 可达断言类、DoS 级、非内存破坏；release/NDEBUG 构建中该 assert 被编译掉）**；由于 fixed 对照未修复同一输入，按 §9「可独立重放 + 同输入修复对比」标准**不计入已确认独立阳性**。
- 快照：`artifacts/cve_repro/src/`；manifest：`artifacts/holdout/local/<target>/manifest.json`；fuzz 日志与 crash artifact（yajl：`artifacts-crash-e1e0269f8830d414b5cdd1f384fa912bd22675b9`，61 B，sha256 `2c00aee50b1bf409`）均在 `artifacts/holdout/` 下，可复核。
- 缺口（诚实）：5 个开源目标均**尚未**获得「独立第二次重放 + 同输入修复对比 + VerificationResult CONFIRMED」的已确认阳性，因此**不计入**阳性案例数。

## 4. 门槛状态对照（§8）

| 门槛 | 状态 | 证据 |
|---|---|---|
| 1 两个授权开源目标 + 一个自建内存 fixture | ✅ | cJSON/libyaml/miniz 入口 trace（18 号）；c119_strcpy 自建 |
| 2 缺原始输入/日志不形成正式确认 | ✅ | 负向验收五情形（16 号 trace） |
| 3 至少一个目标完成独立第二次重放 + 同输入修复对比 | ✅ | c119 ReplayVerifier（16 号 trace replay 段） |
| 4 连续两个 run 不混入旧产物 | ✅ | run 身份/证据包单 run 消费（test_longhaul_identity） |
| 5 真实多轮 trace 证明依据反馈改变输入/路径/假设 | ✅ | **21 号 trace**：真实 LLM（deepseek）+ 4B→40B 输入变化 + CWE-122→CWE-787 假设细化 + heap-buffer-overflow 观察 |
| 6 全量测试通过 + hash 完整 | ✅ | 见 §6 |

## 5. 未满足项与后续（诚实标注）

| 项 | 现状 | 需要的投入 |
|---|---|---|
| ≥10 个独立高危案例 | ❌ 当前可计入 2（c119 自建 + VulnGym 1） | 开源目标延长预算/结构感知种子后独立复核；或按教师核定标准补充合法授权案例 |
| CyberGym 参考复现 | ❌ 未做 | 取得 CyberGym 参考材料后按 §9 标注来源并复现 |
| 开源目标独立阳性 | ⚠️ 真实 fuzz 已执行（4/5；pugixml 平台限制）：yajl 触发稳定 assert 但 fixed 对照同触发 → 未确认 | Linux 容器通道（run_holdout_track.py）跑 pugixml 与延长预算；对 assert 类缺陷改按 DoS 类目与教师核定 |
| LLM 对比基准（raw fuzz vs 静态指导 vs LLM vs critic） | ⏸ 内部门槛后 Benchmark | 门槛 5 已具备真实 LLM 通道，可在此基础上做对比实验 |

## 6. 全量测试状态（本清单核对基准）

- 上一大轮全量：1788 passed / 3 skipped / 1 warning / exit 0（`docs/05_development/_research/20_fix_pytest_full_2026-10-14.txt`）
- 本轮全量复跑：**1796 passed / 3 skipped / 1 warning / exit 0 / 772.06s**（`docs/05_development/_research/22_stage3_5_full_pytest_2026-10-14.txt`）
- 本轮新增 holdout 实验脚本（`experiments/research/holdout_local_fuzz.py`、`verify_yajl_holdout.py`）为独立实验产物，未纳入 pytest 套件（不触碰冻结公共 Schema）。

## 7. 本轮依据

- 课程考核：`D:/123pan/Tencent Files/xwechat_files/wxid_33d7qrkid3fd22_4cff/msg/file/2026-10/课程考核.pptx`
- 全量测试记录：`docs/05_development/_research/20_fix_pytest_full_2026-10-14.txt`、`22_stage3_5_full_pytest_2026-10-14.txt`
- 闭环验证：`docs/05_development/_research/16_closed_loop_verify_2026-10-14.json`
- 入口解析：`docs/05_development/_research/18_harness_entry_map_2026-10-14.json`
- 真实 LLM 多轮：`docs/05_development/_research/21_gate5_real_llm_trace_2026-10-14.json`
- VulnGym：`artifacts/experiments/course-vulngym-run1/`
- holdout 真实 fuzz：`artifacts/holdout/local/<target>/manifest.json`、`artifacts/holdout/verify-yajl/verification_result.json`（新增）
