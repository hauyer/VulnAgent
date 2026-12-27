# VulnAgent 案例包：c119_strcpy

- 案例 ID：`c119_strcpy`
- 整理日期：2026-10-14
- 适用文档：《VulnAgent_作业现状与后续改进方向_2026-10-14.md》§9 案例包格式
- 状态：**自建教学 fixture，独立复核 CONFIRMED（Verification 层唯一写入），已计入课程案例**

---

## 1. 来源、版本/commit、源码与 Harness hash

| 项 | 值 |
|---|---|
| 来源 | 自建课程教学案例（`origin=self-authored course case`，meta.json） |
| 版本/commit | 无第三方 CVE；本地工作区 `benchmarks/course_cases/c119_strcpy/` |
| 授权 | `local self-authored teaching target; authorized dynamic analysis; not a third-party CVE` |
| 源码 vuln.c | sha256 `433b8bc773645623`（412 B） |
| 修复版 fix.c | sha256 `804774019e6a3876`（471 B） |
| 触发输入 trigger.bin | sha256 `64059f53b7b27882`（40 B） |
| meta.json | sha256 `fcf6bd0bf02295e9`（408 B） |
| Harness | 目标即 harness：`LLVMFuzzerTestOneInput(const uint8_t*, size_t)`（无 main 库式入口） |

```c
// vuln.c（关键段）：malloc(16) 固定 dst；src 由输入 size 决定；
// 第 12 行 strcpy(dst, src) 无长度上限。
char *dst = (char *)malloc(16);            // line 7
char *src = (char *)malloc(size + 1);      // line 8
memcpy(src, data, size); src[size] = 0;    // lines 10-11
strcpy(dst, src);                          // line 12  <- 危险操作
```

## 2. Agent 运行配置、模型版本/参数、调度 trace

| 项 | 值 |
|---|---|
| 编排 | `ResearchLoop` + `ResearchDriver`（生产路由，非 Mock） |
| T1 推理模型 | deepseek-reasoner 系列（`.env` REASONER_PROVIDER/MODEL），自由文本 notes（max_tokens=8192，system_prompt 强制直接输出正文） |
| T2 结构化模型 | 标准档（temperature=0，`response_format=json_object`，thinking disabled） |
| Critic | T1 短评（advisory，失败记 skipped 不阻塞） |
| 预算 | wallclock 900s / actions 24 / tokens 24000 |
| 调度 trace | `docs/05_development/_research/21_gate5_real_llm_trace_2026-10-14.json`（2 轮，15 条 journal，真实 tokens 21254） |
| 执行 | 沙箱 clang 编译（`compile_libfuzzer_target`，clang 23.1.2，`-fsanitize=fuzzer,address -O0`）+ 单输入运行 |

真实 LLM 多轮 trace 关键记录（21 号）：

| 轮 | 假设（LLM 产出） | 输入 | 观察 | 反思/triage |
|---|---|---|---|---|
| ep1 | CWE-122，source=vuln.c:8，sink=vuln.c:10；反例含 size=16/15/0 | 4 B benign（hash f9b0078b5df596d2） | 无崩溃 | `not_observed → pivot 检查入口/语法/分支谓词，边界条件保持不确定` |
| ep2 | CWE-787，sink=vuln.c:12（strcpy 行），新增 SIZE_MAX 回绕反例 | 40 B trigger（hash 64059f53b7b27882） | **heap-buffer-overflow** | `observed_fault（未确认）→ evidence package` |

依据反馈改变了输入（4 B→40 B）与假设细化（CWE-122 行 10 → CWE-787 行 12 + 边界反例），满足 §8 门槛 5「真实多轮 trace 证明依据反馈改变输入、路径或假设」。

## 3. 假设依据、实际实验计划、输入生成来源

- **假设依据**：程序地图真实符号 + 有限传播事实（assignment_flow：`malloc→dst/src`；call_argument：`size→malloc`、`data→memcpy`；lifecycle_adjacent 12 条；29 条传播事实全部来自 AST call facts，见 `21_...json` program_map 段）。LLM 据此定位 `dst=malloc(16)`（容量 16）与 `src`（长度=size）的关系，判断 strcpy 无界复制在 size≥16 时写越界。
- **实验计划**：对 vuln.c 传不同长度输入并启用 ASan——size=16 应报 `dst` 堆写越界；size=15 应不报（边界）；size=0 应无写越界；fix.c 同输入应 clean。
- **输入生成来源**：ep1 为手工构造短合法输入（4 B，非崩溃），ep2 复用仓库自带 `trigger.bin`（40 B，>16）；均以文件落盘并记录 sha256。

## 4. 原始输入、日志、sanitizer/stack、运行环境

| 产物 | 路径 | hash |
|---|---|---|
| 原始输入 | `artifacts/gate5/inputs/ep1_benign.bin`（4 B） | f9b0078b5df596d2 |
| 原始输入 | `benchmarks/course_cases/c119_strcpy/trigger.bin`（40 B） | 64059f53b7b27882 |
| 证据输入 | `artifacts/closed_loop_verify/work/evidence/input-64059f53b7b27882.bin` | 64059f53b7b27882 |
| 运行日志 | `artifacts/gate5/runs/ep2/run.log` | — |
| 独立重放日志（vuln） | `artifacts/closed_loop_verify/replay/verify-cb4d6c323ec4/vuln/replay.log` | — |
| 独立重放日志（fixed） | `artifacts/closed_loop_verify/replay/verify-cb4d6c323ec4/fixed/replay.log` | — |

- sanitizer 签名：`heap-buffer-overflow`（ASan，写入越界 1 字节范围，clang 23.1.2 / Windows ASan 动态运行库）。
- 运行环境：Windows 11 本地沙箱（SandboxManager，timeout 30s）；`compile_libfuzzer_target` 编译参数 `-fsanitize=fuzzer,address -O0`（-O0 为 Windows ASan 可触发关键，见 replay_verifier.py 常量）。

## 5. 独立重放、修复对比、VerificationResult

来源：`docs/05_development/_research/16_closed_loop_verify_2026-10-14.json` → `cases[positive_fault].independent_verification`（ReplayVerifier，干净目录重建编译 → 同输入第二次执行 → ASan 签名交叉核对 → 修复版同输入对比）。

```json
{
  "status": "confirmed",
  "confidence": 0.9,
  "rationale": "Independent second execution reproduced heap-buffer-overflow "
               "(root cause consistent with CWE-119); fixed build confirmed "
               "on the same input.",
  "replay": {
    "second_execution": true,
    "replayed_crash": true,
    "signature": "heap-buffer-overflow",
    "signature_cwe": "CWE-122",
    "root_cause_matches": true,
    "fixed_compared": true,
    "fix_confirmed": true,
    "fixed_crashed": false,
    "fixed_timed_out": false,
    "vuln_build_hash": "cdbae33ef9d005e9",
    "fixed_build_hash": "7d27504110e82520",
    "replay_output_path": "D:\\...\\artifacts\\closed_loop_verify\\replay\\verify-cb4d6c323ec4\\vuln\\replay.log",
    "notes": ["fixed build completed normally on the same input"]
  },
  "ok": true
}
```

- 候选/证据：`cand-h-c119`，4 类证据（crash_log / fuzz_input / sanitizer_output / tool_result），artifact refs 3 条全部 `stored=true`，`verifier_recheck.ok=true`，`input_integrity_ok=true`。
- 五情形验收 `all_ok=true`：positive_fault / no_observation / environment_failure / target_api_not_called / tampered_evidence。

## 6. CWE、危害、前置条件、严重性依据

| 项 | 值 |
|---|---|
| CWE | CWE-119（限制不当的缓冲区操作）；ASan 签名字段 `signature_cwe=CWE-122`（堆缓冲区越界写，属 CWE-119 家族，`_BUFFER_FAMILY` 交叉核对兼容） |
| 危害 | 堆上越界写：破坏相邻堆元数据/对象，可导致崩溃或内存破坏（课程范围不进行利用） |
| 前置条件 | `size >= 16`；strcpy 读到 src 的 NUL 前全部内容并写入 dst |
| 严重性 | meta.json `severity=critical`（课程自建教学标注，非第三方 CVSS 评分） |
| 修复对比 | fix.c 用 `n = size > 15 ? 15 : size` 的 memcpy + 显式 `dst[n]=0`，同一输入下 clean（fix_confirmed=true） |

## 7. 是否使用参考答案/PoC、自建 fixture、根因重复

| 检查项 | 结论 |
|---|---|
| 使用参考答案 | 否——LLM 假设、传播事实、输入均独立于参考答案生成（fix.c 仅用于修复对比） |
| 使用 PoC | 否——无第三方 PoC；trigger.bin 为仓库自带最小触发输入 |
| 自建 fixture | 是——`origin=self-authored course case`，全程本仓库自建 |
| 根因与其他案例重复 | 否——当前课程案例池中该根因（固定堆缓冲区 + 无界 strcpy）唯一 |

---

## 附：本案例在课程成果中的定位

- 门槛 2（缺原始输入/日志不形成确认）、门槛 3（独立第二次重放 + 同输入修复对比）、门槛 5（真实 LLM 多轮 trace）均由本案例提供运行产物。
- 诚实边界：本案例为**自建教学 fixture**，不是开源 CVE 目标；开源目标（cJSON/miniz/pugixml/yajl/libyaml）已进入入口解析与 holdout 配置（18 号 trace），尚未产出独立确认的阳性案例（见阶段 5 清单）。
