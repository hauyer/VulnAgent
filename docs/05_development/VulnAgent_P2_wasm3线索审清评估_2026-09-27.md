# VulnAgent P2 准备：wasm3 独立输入面线索审清评估

- **日期**：2026-09-27
- **对应路线**：`VulnAgent_课程高分能力提升路线_2026-09-27.md` §0 ③（"先审清 wasm3 线索，再改进可达输入面"）
- **审清对象**：`p1c-wasm3-surface` 候选 `vuln-wasm3-s001`（NULL 解引用崩溃族，5 个输入）
- **状态**：线索已审清（根因路径源码级佐证）；**不宣称新漏洞**（novelty=needs_more_evidence 维持）

---

## 1. 线索现状（既有记录）

| 项 | 内容 | 来源 |
|---|---|---|
| 候选 | `vuln-wasm3-s001`（CWE-476 NULL 解引用，DoS 类） | `artifacts/experiments/p1c-wasm3-surface/candidates.jsonl` |
| 触发输入 | 5 个 272B 损坏导出节模块（`0ebffc33`/`548cb331`/`6d6b415c`/`6d987204`/`aaea26a7`） | manifest + evidence.jsonl |
| 输入面 | 独立 all-export 驱动（枚举全部已定义函数、类型化默认参数）；官方 fib-only 驱动不复现 | manifest.json |
| 复现 | 跨版本：`5848808`（2021 漏洞版）/`8f3986a`（2021 修复版）/`ea6ad90`（2026 HEAD）**均崩溃** → 长期缺陷 | evidence ev-wm3-s001 |
| 验证 | `CONFIRMED` 0.95，但 layers：**observed_fault=true, root_cause_supported=false, security_impact_supported=false** | verification.jsonl |
| 判重 | 无公开 CVE 精确匹配（CVE-2025-15413/15572/6272 为其他根因）→ `needs_more_evidence` | evidence ev-wm3-s002 |
| 披露 | `not_submitted`（未人工复核确认前不进入披露讨论） | manifest.json |

**读法**：该线索是"故障被确认"（可复现崩溃 + 跨版本），**不是**"漏洞被确认"（根因/安全影响两层未支撑）。

## 2. 本次源码级根因验证（新增证据）

针对候选的根因假设（"执行路径解引用 NULL 函数引用"），本次对 `third_party/wasm3/source/`（revision ea6ad90）做了结构体与指令守卫核查：

| 验证项 | 结果 | 位置 |
|---|---|---|
| `M3Function` 结构体布局 | `module`（偏移 0，8B）→ **`M3ImportInfo import`（偏移 8）** | `m3_function.h:150-153` |
| `M3ImportInfo` 布局 | 首字段 `const char* moduleUtf8`（偏移 0） | `wasm3.h:136-139` |
| fault addr 0x8 吻合 | 若 `function` 为 NULL/无效，`function->import` 即偏移 8 访问 → **0xC0000005 faultaddr=0x8 与结构偏移精确一致** | 崩溃日志 + 结构体 |
| `op_Call` 守卫 | **无 NULL 检查**：直接 `immediate(pc_t)` 取目标并 `Call(callPC, ...)` | `m3_exec.h:944-969` |
| `op_CallRef` 守卫（对照） | **有 `if (M3_LIKELY(function))` 守卫**——同族操作守卫不一致 | `m3_exec.h:976-987` |
| 候选 ev3 声称 | "IM3Function.import.moduleUtf8（结构体偏移 8）"与结构体定义**一致** | evidence ev-wm3-s003 |

**审清结论**：候选的根因假设**得到源码级佐证**——NULL/无效函数引用的偏移 8 字段解引用与结构体布局、崩溃地址、`op_Call` 缺失守卫三条独立证据吻合。此结论为**审阅推断**（JIT 编译代码无法符号化，未取得符号化栈帧），不翻转验证层 `root_cause_supported`（维持 false，见 §3）。

## 3. 证据缺口：从"故障确认"到"漏洞候选"还缺什么

| 缺口 | 现状 | 升级条件 |
|---|---|---|
| 符号化根因栈 | JIT 代码 ASan 不插桩，无符号化帧；根因为结构偏移+代码审查推断 | 在 Linux/带符号构建上重放取得可符号化栈，或静态跟踪确认到达 `op_Call` 的具体路径（`m3_parse`→`CompileFunction`→call） |
| 安全影响 | DoS（进程崩溃）；未演示内存破坏 | 无法演示内存破坏则维持 DoS 类影响如实声明；不虚构"可写" |
| 版本范围 | 三版本跨复现（2021 漏洞版/修复版/2026 HEAD） | 已充分；如需可补上游 tag 边界（何时引入） |
| 判重确认 | 无公开 CVE 精确匹配（保守） | 人工复核 `needs_more_evidence` 定性；wasm3 已无维护者，披露决策需人工 |
| 宿主/编译器 | 单宿主（Windows x86_64）+ 单编译器（clang 23.1.2） | Linux 复现确认非平台相关 |

## 4. 处置建议与下一步（供路线 P2 决策）

1. **改进可达输入面**（路线明示的下一步）：当前损坏导出节输入来自 libFuzzer 学习语料重放，**不是盲态自动 fuzz 产出**。可在盲态 fuzz 中加入"导出节/导入解析"结构变异算子，使此类输入可被自动发现，从而把"重放命中"升级为"自动发现命中"（对 ②③ 项均有意义）。
2. **符号化确认**：若环境允许，用带符号构建（非 JIT 模式或 debug 构建）重放 5 输入，尝试取得根因栈 → 支撑 `root_cause_supported` 判定。
3. **Linux 复现**：在 Linux CI/容器复跑 5 输入（当前宿主 Windows 已复现），排除平台相关。
4. **判重与披露**：维持 `not_submitted`；wasm3 上游已无维护者，若后续提升为正式候选，披露决策由人工按 P3 流程执行。

## 5. 诚实边界

- 本次审清**不改变** verification.jsonl（`root_cause_supported=false` 维持）；源码佐证作为审阅性证据记录于本文档，未写入验证层。
- 不宣称"未公开漏洞"或"0-day"：novelty 维持 `needs_more_evidence`。
- 5 个输入为**驱动重放既有语料**产物，非盲态自动生成（§6b 红线已在 p1c 报告声明）。
