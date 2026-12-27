# VulnAgent P2-B：wasm3 独立输入面驱动归因审查（§5.1）

- **日期**：2026-09-28
- **审查对象**：`p1c-wasm3-surface` 的 5 个崩溃输入（`vuln-wasm3-s001`，CVE-2026 家族未知、候选 `CWE-476 NULL 解引用 DoS`）
- **路线依据**：`VulnAgent_课程高分能力提升路线_2026-09-27.md`（2026-09-28 修订版）§5.1——"同一输入若只在自写 driver 触发，先查驱动对 `_start`/导出函数的调用约定、初始化和参数是否合法；驱动自身违反契约不得计作目标漏洞"
- **输出四态**：`valid_but_novelty_unknown`（驱动合法、故障确认、根因有源码级佐证；**不升级**为"疑似未公开"——判重与符号化交叉复现未完成）

---

## 1. 审查结论摘要

| 维度 | 结论 | 证据 |
|---|---|---|
| 驱动归因（§5.1.2） | **驱动合法，非 `driver_artifact`** | `cov_main.c` all 模式：参数按函数签名类型构造（i32/i64=1、f32/f64=1.0）、`argc` 与 `GetFuncTypeNumParams` 严格匹配、跳过 imports/NULL/非数值参数、未编译先 `CompileFunction`、资源限制与官方驱动一致（4 MiB 内存 / 1M 表 / 1000 gas / 256 续体） |
| 故障确认（§5.1.1） | 确认 | 固定输入哈希 + 3 个独立版本（`5848808` / `8f3986a` / `ea6ad90`）重放均崩溃；无 SEH 时进程硬崩溃（exit=-1073741819=0xC0000005） |
| 根因（§5.1.3） | 源码级佐证，缺符号化栈 | `op_Call`（`m3_exec.h:944-969`）无 NULL 函数引用守卫，同族 `op_CallRef`（`m3_exec.h:976-987`）有 `if(function)` 守卫——不一致；`faultaddr=0x8` 与 `M3Function.module`（偏移 0）+ `M3ImportInfo.import`（偏移 8，`m3_function.h:150-153`）布局一致 = NULL 函数对象 + 偏移 8 字段访问 |
| 判重（§5.1.5） | **未完成**（缺系统检索记录） | 之前仅"未见精确匹配的公开 CVE"的粗略判断；需公开 issue/公告/CVE 库系统查证并记录查询范围与时间 |
| 交叉复现（§5.1.3） | **未做**（环境限制） | Windows 宿主；Linux/clang ASan 符号化 Debug 构建不可用——`NULL+0x8` 只是故障地址，不足以推出特定源码行的精确根因 |
| 影响边界 | 部分（DoS） | 损坏模块被 `m3_LoadModule` 接受（"损坏但可加载"），调用 `_start` 时进程崩溃；可控输入=模块字节；未升级为任意代码执行（无证据） |

**最终四态：`valid_but_novelty_unknown`**。升级为"疑似未公开"所需条件（根因精确定位 + 合法输入路径 + 影响边界 + 充分判重）未全部满足；当前只陈述"故障被确认、驱动合法、新颖性未知"。

---

## 2. 驱动归因审查明细（§5.1.2）

### 2.1 驱动与官方入口对照

| 入口 | 行为 | 是否合法调用 |
|---|---|---|
| 官方 CLI（`platforms/app/main.c:128,464-499`） | 默认 `argFunc="_start"`；仅 `LINK_WASI` 下用 `m3_CallArgv(func, 0, NULL)` 调 `_start`；其他函数 `m3_CallArgv(func, argc, argv)` | 合法；但 **WASI 链接构建才支持 `_start`** |
| 官方 fuzz driver（`app_fuzz/fuzzer.c:74-79`） | 只 `m3_FindFunction("fib")` + `m3_CallV(f, 10)` | 合法；**从不调用 `_start`，也不枚举其他导出** |
| 本项目 all-export driver（`app_fuzz/cov_main.c:76-128`） | 枚举 `module->functions`，按签名构造类型匹配的默认参数，编译后 `m3_Call` | **合法**（见 2.2 逐项） |

### 2.2 all 模式调用约定逐项核对

| 检查点 | cov_main.c 实现 | 判定 |
|---|---|---|
| 参数个数 | `argc = GetFuncTypeNumParams(f->funcType)`，`m3_Call(f, argc, argptrs)` | 严格匹配，不瞎传 |
| 参数类型 | 按 `GetFuncTypeParamType` 分派：数值型给 1 / 1.0；非数值参数整体跳过 | 类型匹配（比官方 `repl_call` 的字符串解析更严格） |
| 空/导入函数 | `if (!f \|\| !f->funcType \|\| f->import.moduleUtf8 != NULL) continue` | 跳过 NULL 与导入，不调用无主体函数 |
| 未编译函数 | `if (!f->compiled) { CompileFunction(f); if (cr) continue; }` | 合法初始化后再调用 |
| 越界防护 | `argc > 8` 跳过；资源限制与官方一致 | 有界 |
| 崩溃捕获 | SEH `__try/__except` 记录 code+faultaddr（`wasm3_noseh.exe` 无 SEH 时硬崩溃） | 观测工具，不改调用语义 |

**结论**：驱动没有违反 wasm3 API 契约——它按引擎公开结构（`module->functions`）枚举、按签名合法构造参数、在编译后调用。**崩溃发生在 `m3_Call` 执行引擎代码内部（`op_Call` 对损坏模块的 NULL 函数引用缺守卫），不是驱动传参错误**。因此**排除 `driver_artifact`**。

### 2.3 与官方 CLI 的差异说明

官方 CLI 默认也只调 `_start`（WASI 构建），但它加载的是**合法模块**；本项目驱动在**损坏但被加载器接受的模块**上调用 `_start`。差异在**输入面覆盖**（驱动触达官方 CLI/fib 驱动不触达的模块状态），不是调用约定错误。盲测 runner 的 CLI 输入面（`wasm3_asan.exe <input>` 默认 `--func _start`）同样调用 `_start`——但 P2 探针显示其 1000 次变异全部 `expected_error`（变异产生的损坏大多被解析器拒绝，未形成"损坏但可加载"形态），与 p1c 学习语料重放的输入形态不同。这是"输入面可达性"问题，不是驱动归因问题。

---

## 3. 故障与根因现状（§5.1.1/5.1.3）

- **重放事实**：5 个 272B 输入（`0ebffc33`/`548cb331`/`6d6b415c`/`6d987204`/`aaea26a7`），3 个独立版本均崩溃；`verification.jsonl`：`observed_fault=true`、`root_cause_supported=false`、`security_impact_supported=false`。
- **源码级佐证**（2026-09-27 P2 审清评估已产出）：
  - `m3_exec.h:944-969` `op_Call`：解引用函数指针前**无 NULL 检查**；
  - `m3_exec.h:976-987` `op_CallRef`：有 `if (function) { ... }` 守卫——**同族不一致**；
  - `m3_function.h:150-153`：`M3Function.module`（偏移 0）+ `M3ImportInfo import`（偏移 8）；`wasm3.h:136-139`：`M3ImportInfo` 首字段 `moduleUtf8`；
  - `faultaddr=0x8` = NULL 函数对象 + 偏移 8（`import` 字段）访问——与布局一致。
- **未满足项**：Linux/clang ASan 符号化 Debug 交叉复现（Windows 宿主不可行）；精确根因行（导出节损坏如何使 `functions[idx]` 或调用目标为 NULL）需符号化栈确认。

---

## 4. 判重现状（§5.1.5）

- 已查：`finalize_wasm3_surface.py` 粗略检索未见与本路径（损坏导出节模块 → `_start` NULL 解引用）精确匹配的公开 CVE。
- **未完成**：系统化判重——公开 issue/公告/历史修复（wasm3 仓库 issue、OSS-Fuzz 历史、CVE 库）的检索记录（查询时间、范围、相似栈特征）缺失。**在完成系统判重前，novelty 维持 `unknown`，不宣称新漏洞。**

---

## 5. 处置与后续

1. **当前状态**：`valid_but_novelty_unknown`——驱动合法、故障确认、新颖性未定；**不转入"未公开漏洞"计数**（路线 §5.1 明确）。
2. **升级所需**（任一满足才推进）：
   - Linux/clang ASan 符号化交叉复现 → 根因精确定位 + 影响边界；
   - 系统判重（检索记录 + 相似栈特征比对）→ 排除 known_duplicate；
   - 至少一名非发现者复核（dossier 记录）。
3. **与盲测输入面的关系**：P2 探针（结构变异 vs 字节变异，1000 次/臂均 0 crash）已如实记录——盲测 runner 的 CLI 输入面不自动产生"损坏但可加载"形态；该负结果与本审查一致（输入面可达性差异，非驱动归因问题）。
4. **不做的动作**：不把 `observed_fault=true` 自动等于"新漏洞"；不扩大影响边界为任意代码执行；无真实披露凭据不标"已提交"。

---

## 6. 证据文件索引

- 驱动源码：`third_party/wasm3/platforms/app_fuzz/cov_main.c`（all 模式 76-128）
- 官方 CLI：`third_party/wasm3/platforms/app/main.c:128,464-499`
- 官方 fuzz driver：`third_party/wasm3/platforms/app_fuzz/fuzzer.c:74-79`
- 引擎守卫差异：`third_party/wasm3/source/m3_exec.h:944-969`（op_Call 无守卫）vs `976-987`（op_CallRef 有守卫）
- 结构布局：`third_party/wasm3/source/m3_function.h:150-153`、`third_party/wasm3/source/wasm3.h:136-139`
- 候选档案：`artifacts/experiments/p1c-wasm3-surface/`（manifest/verification.jsonl/evidence.jsonl）
- 输入与跨版本明细：`docs/07_review/p1c_external_exploration.md`
- 前期源码级审清：`docs/05_development/VulnAgent_P2_wasm3线索审清评估_2026-09-27.md`
