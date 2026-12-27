# VulnAgent 真实能力现状评估（2026-11-16）

本文件只记录可回查的运行事实，用于答辩与后续排期；不把计划、目录结构或注册项当作已具备的能力。所有数字均来自本机真实运行产物，路径见文末证据索引。

## 1. 一句话结论

框架的**编排、准入、构建、烟测、证据与报告持久化**已经能独立工作；**发现质量**仍取决于 harness 是否真正把输入送进目标解析入口，而自主链路目前的模板 harness 做不到，模型 harness 也常常很浅。因此“几百万次执行 0 崩溃”不能作为目标健壮的证据：在 libbf 上我们已实测到 **750 万次执行覆盖率完全不动**的 harness。

## 2. 本次新增的已证事实

### 2.1 通用构建门禁修复（已生效）

- 旧行为：`build.sh` 只给 `make` 注入 sanitizer `CFLAGS`，并且要求目标产出 `lib*.a`。libbf 的 Makefile 自己链接可执行文件、且没有静态库目标，因此两处叠加导致 `undefined reference to __asan_*/__ubsan_*/__sanitizer_cov_*` 和 `no lib*.a built`。
- 新行为：构建脚本在找不到 `lib*.a` 时，**按真实构建输出形态**探测：
  1. 收集构建产物里带本模式插桩标记、且不定义 `main` 的 `.o`，现场归档；
  2. 若没有可用对象，则对已准入的库源码按同一组 flags 直接编译归档；
  3. 仍然没有才失败。
- 规则不含目标名分支；`build.sh` 用 `__asan_` 判定，`build_cov.sh` 用 `__llvm_prf` 判定，覆盖构建对 make 目标加 `-B` 强制用覆盖率 flags 重建。
- 单测覆盖两种形态：只产可执行文件的目标、Makefile 自行链接的目标；相关单测 29 passed，contracts+architecture 109 passed。

### 2.2 libbf 复跑结果（构建已通，执行被输入可达性门禁拦下）

运行：`--target third_party/libbf-2020-01-19 --provider deepseek --model deepseek-chat --execute --time-budget 900`

- 构建：`== no static archive; probing actual build outputs ==`，跳过 `bfbench*.o`/`tinypi*.o` 4 个程序入口对象，生成 `liblibbf-2020-01_objects.a`（4,150,584 字节），最终 `BUILD_OK`，fuzz 二进制 3,358,968 字节。**构建门禁已通过。**
- 烟测：`build_valid=true`、`smoke=smoke_ok`、`smoke_exit_code=0`、`smoke_executed_units=2`；64 字节种子下 `INITED cov: 44 ft: 45`。**harness 二进制确实跑起来并读到了输入。**
- 执行门禁：`input_reached_entry=false`、`input_reach_state=undetermined`，任务在 `execution_gate` 以 `dynamic fuzzing blocked` 终止，`termination_reason` 与旧构建失败已不同。这是**门禁按设计拦截**，不是构建回归。
- 原因：模型 harness 自检失败（“no data-passing call to a parse/ingest entry”），降级后的模板 harness 只对零初始化结构体调用 `bf_cmp`/`bf_get_exp_min`，**从不把 `data` 传给 `bf_atof` 等解析入口**。

### 2.3 “0 崩溃”的真伪：libbf 上已证伪为 harness 假象

对上述构建出的 harness 做有界执行（同一二进制，容器内）：

| 种子 | 执行次数 | 用时 | exec/s | 覆盖率 | 崩溃 |
|---|---|---|---|---|---|
| 3 字节 | 8,261,401 | 21 s | 393,400 | cov 2 / ft 2，全程不变 | 0 |
| 64 字节 | 7,498,913 | 21 s | 357,091 | cov 45 / ft 46，从 #33 起不变 | 0 |

结论：这个 harness 的覆盖率只由 `size < 8` 的分支和少量固定调用决定，输入内容不会进入任何解析路径。**在这种 harness 下，执行一亿次也必然是 0 崩溃，且不能说明目标健壮。**

### 2.4 历史 libheif / libxml2 战绩的重新解读

libheif（`artifacts/overnight_fuzz_2026-11-07`，8 worker × 12 chunk）：

- 二进制总插桩计数 74,272；单 worker 首轮 merge `cov` 约 15,421–16,433，第 6 轮约 17,000–17,900，末轮 17,869–18,750。
- w1 轨迹：15,491 →（c6）17,660 → 17,889 → 17,926 → 18,039 → 18,146 → 17,750 → 17,869。第 11 轮的回落是 merge/裁剪选择造成的，不是真实覆盖丢失。
- 语料从 135 个涨到约 1,550 个，没有冻结；但后期每 30 分钟只有约 0.1–0.5% 的边际增益，已进入平台期。
- harness 是 libheif 上游自带的 `fuzzing/file_fuzzer.cc`，调用 `heif_context_read_from_memory_without_copy`，**确实走解析入口**，不存在 libbf 那种空转问题。
- 2,308,620 次执行对 libheif 这种 OSS-Fuzz 常驻目标是很小的量级（OSS-Fuzz 级别是十亿次以上），0 崩溃只能说明“这段时间没撞到”，不能说明“目标无漏洞”。

libxml2（`artifacts/overnight_fuzz2_2026-11-07/REPORT.md`）：

- 1 小时检查点：xml 2912→3513→3672；reader 3109→4118→4257；xinclude 2077→3374→3646；html 2429→2540→2547（1 小时内即平台）。
- harness 同样是上游 oss-fuzz 的 xml/html/reader/xinclude 目标，输入可达。总执行量 3,938,947 次对 libxml2 同样偏小，0 崩溃不是健壮性证明。

判断：历史上“0 崩溃”要分两类——**libheif/libxml2 是真实覆盖增长后平台，结论是“证据不足”**；**libbf 的自主 harness 是输入不达入口，结论是“结果无效”**。两者都不能写成“目标安全”。

## 3. 各环节真实状态

| 环节 | 状态 | 依据 / 限制 |
|---|---|---|
| 目标准入、源码工作区、快照 | 能独立工作 | 本轮 libbf 完整跑通 ingest/preparation |
| ProgramIndex / 调用点索引 | 部分可用 | 本轮 `reachability=unknown`、`taint=path_found`，未证明可稳定给出入口调用链 |
| 模板 harness 生成 | 能生成，但语义不可靠 | libbf 模板不向入口传数据；`generate()` 的模板降级路径不经过 `validate_harness` |
| 模型 harness 生成 + 自检 | 能自检、会降级 | 本轮 deepseek 输出被自检拒绝并降级，行为正确 |
| harness 修复循环 | 能调用，但诊断能力弱 | 历史 3 次修复只改 `fuzzer.c`，没有改 `build.sh`/链接参数；根因由人定位 |
| 构建门禁 | **已能独立工作（本次修复）** | libbf `BUILD_OK`，通用对象/源码归档回退 |
| 烟测 | 能独立工作 | `smoke_ok`，exit 0，执行 2 units |
| 输入可达性门禁 | 能独立工作，且会正确阻断 | 本轮 `input_reach_undetermined` 阻断，避免空转 fuzz 被当成战果 |
| 有界 fuzz / 长跑 / 覆盖率观测 | 能独立工作 | 本次 20 秒 750 万次执行；libheif 6 小时 campaign 有完整 merge 轨迹 |
| 独立验证（replay/fix） | 依赖项目端口与材料 | 无项目级构建/回放端口时只能停在候选；本轮 0 验证 |
| 报告与证据持久化 | 能独立工作 | 报告明确 `failed`、0 候选、终止原因，未美化 |
| Docker/WSL 运行环境 | **需要人工兜底** | 本机数据盘挂载要求提权启动 Docker Desktop；非提权 `wsl --mount --vhd` 稳定 `HCS/E_ACCESSDENIED` |

## 4. 无提示真实目标跑一天，预期产出

按当前状态（不给目标提示、不手工改模板/构建脚本、不预置答案）：

1. **最可能（任意 C/C++ 库）**：完成准入 → 生成 harness → 构建 → 烟测；若 harness 自检/静态可达性不能证明输入到达入口，任务在 `execution_gate` 以明确原因终止。产出是一份带证据的失败报告，**0 候选、0 确认**。这是本轮 libbf 的实际形态。
2. **次可能（有上游 fuzzer 的目标，如 libheif/libxml2 类）**：直接复用上游 harness，进入有界 fuzz；覆盖率早期上升、数小时后平台；若没有现成 replay/fix 材料，验证阶段难以把候选升级为 `CONFIRMED`。一天的典型产出是 **0–少量 crash 候选 + 0 确认**，报告应标注“证据不足”。
3. **较少可能**：目标存在浅层、易触发的缺陷且在种子/字典合适时撞到真实崩溃；此时仍需独立 replay 才能确认。

**不应该期待的产出**：一天内自主挖到并独立确认多个真实漏洞；把 0 崩溃写成目标安全；把 `Task COMPLETED` 写成课程通过。

## 5. 答辩时必须保留的边界

- 本次修复证明的是“构建门禁能适配真实目标形态”，不是“发现能力已达标”。
- libbf 的 750 万次执行 cov 不动，说明自主 harness 仍是最大短板；不能引用其执行量作为工作量证据。
- libheif/libxml2 的覆盖率增长是真实观测，但执行量远小于这些目标的常规 fuzz 规模，0 崩溃只能得出“证据不足”。
- 发现与验证使用不同运行身份；没有 replay/fix 证据时，候选不得写成确认。
- 本机 Docker 需提权启动是本机环境约束，不是系统设计的一部分。

## 6. 下一步优先级（按收益）

1. 修模板 harness 的输入可达性：把 `data` 真正映射到解析入口（至少对 `const char*`/buffer+len 形态），并让模板降级也经过 `validate_harness`，避免生成“结构合法但空转”的 harness。
2. 提高模型 harness 的入口选择质量：优先解析类入口，禁止只调用无输入依赖的比较/构造 API；把自检原因反馈进修复提示词。
3. 把“覆盖率是否移动”纳入 run 级验收：例如 N 次执行后 cov 无变化即标记 `harness_ineffective`，而不是继续烧预算。
4. 为常见目标形态提供上游 fuzzer 探测与复用，减少模型造 harness 的必要性。
5. 补齐项目级 replay/fix 端口，让候选有机会进入独立确认。

## 7. 证据索引

- 构建与烟测证据：`artifacts/research/workspaces/89f9c249916d492e9e00/workspace/build-v0.log`（含 `BUILD_OK`、object archive、`skip program-entry object`）
- 可达性与门禁证据：`artifacts/libbf_fix_2026-11-16/context.json`（`stages.harness_validity`、`stages.execution_gate`）
- 任务结果：`artifacts/libbf_fix_2026-11-16/{verdict.json,report.json,conclusion.md}`
- 有界执行日志：`artifacts/research/workspaces/89f9c249916d492e9e00/workspace/fuzz_probe.log`、`fuzz_probe64.log`
- libheif campaign：`artifacts/overnight_fuzz_2026-11-07/campaign/progress/merge_w1_c*.log`
- libxml2 campaign：`artifacts/overnight_fuzz2_2026-11-07/REPORT.md`
- 构建修复实现：`src/vulnagent/automation/harness_gen.py`（`_fallback_link_sh`）
- 构建修复单测：`tests/unit/test_automation_harness_gen.py`
