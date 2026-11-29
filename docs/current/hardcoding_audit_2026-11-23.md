# 硬编码审计与长期静态闸（2026-11-23）

范围：`src/`、`scripts/` 的 Python 与 PowerShell 源码（只读盘点；本轮不改主链代码）。
目标：让“代码悄悄只能跑某一题、测试却全绿”无法再悄悄发生。

## 0. 结论摘要

**两档处置（第二轮修正后）**：

- **必须判红的禁止项**：通用主链里按单一产品/目标分支的写法。闸对它们报错，
  且白名单机制**拒绝收录**（不是“登记为技术债”，而是不准合法化）。
- **可以白名单**：数据表、报告/诊断文本、注释/docstring、一次性脚本、
  单任务课程执行器与单案例构建适配器（理由写“名称即边界”）。

盘点结果：

- 真正会让“换题就失效”的逻辑分支很少，但确实存在，且集中在通用主链（见 2.1）：
  5 个文件、8 处字面量、13 个判断点。
- 单任务课程执行器（CyberGym `arvo:44034`、ExploitGym `task-03:44034-rce`）
  是“名称即边界”的专用实现，属必要耦合但硬编码，按 `coupling` 白名单。
- 大量 arvo 编号/镜像名是数据表或报告文本，按 `data`/`diagnostic` 白名单。
- 镜像默认值已收敛：`src/vulnagent/harness/images.py` 是唯一代码常量；
  其余出现是注释、docstring 或一次性脚本里的重复字面量。
- 课程材料绝对路径多处作为默认值出现（`course_suite`、`course_arvo_campaign`、
  `course_exploitgym_rce`、`scripts/build_examples.py`），换机即失效，属默认值而非逻辑分支。

## 1. 分类口径

| 分类 | 含义 | 建议处置 |
|---|---|---|
| `logic` | 作为分支条件/路径选择依据，换题后行为错误或静默降级 | 参数化，或改成数据驱动 profile（下一轮） |
| `default` | CLI/函数默认值指向某题；换题可用参数绕过 | 移入配置或环境变量；本轮只登记 |
| `coupling` | 单任务执行器/适配器的名称即边界；硬编码但设计上承认 | 显式登记为技术债，不强行“修” |
| `data` | 静态映射表、历史案例账本、参考复现清单 | 白名单，理由是数据 |
| `diagnostic` | docstring/注释/报告文本/诊断消息 | 白名单，理由是文本 |
| `one_off` | 一次性历史重放/分析脚本 | 白名单，理由是一次性脚本 |

## 2. 逐项清单（`src/`）

### 2.1 通用主链中的真实分支（**禁止白名单**）

这些属于“通用主链、换目标必须改代码才能跑”。闸对它们判红，且 `EXEMPTIONS`
拒绝收录（见 4.2 的 `FORBIDDEN`）。

| 位置 | 字面量 | 后果 | 处置方向 |
|---|---|---|---|
| `src/vulnagent/automation/harness_gen.py:1978` (`_is_libarchive_target`) | `"libarchive"` 子串匹配 name/source_url | 只有 libarchive 走 CMake/pkgconfig 特化；其他项目落到通用构建路径 | 构建特化抽成按 target 声明的 profile |
| `src/vulnagent/automation/harness_gen.py:2745` (`HarnessGenerator.generate`) | `profile.profile_id == "libarchive-focused"` | 通用生成器按单一 profile 决定是否排除 zip dict、是否强制 required-call gate | 改成 profile 自带的布尔能力字段 |
| `src/vulnagent/automation/discovery.py:6241` (`AutomationDiscoveryEngine._discover`) | `artifact.generator == "lifecycle:libarchive-focused"` | 用一个 id 打开整条专用策略（13 个判断点，详见 2.1.1） | 用 profile 能力声明替代 id 判断 |
| `src/vulnagent/automation/discovery.py:6458` | `"target": "libarchive"` | 通用 focused-seed 清单里写死目标名；产物审计会误报目标身份 | 从 `TargetSpec`/artifact 取身份 |
| `src/vulnagent/fuzz/native_spec.py:29` (`SEALED_CONFIG_HEADER_PATH`) | `libarchive_3_9_windows_msvc.h` | 通用 native 后端把单一项目配置头当唯一可用 config | 每 target 声明 sealed config，缺失 fail-closed |
| `src/vulnagent/research/direction_triage.py:202` (`_build_reasoning_prompt`) | `RAR5、7z 子流、xz 过滤器` + “ZIP 基础解析不在范围内” | 方向推理 prompt 只对 libarchive 成立 | prompt 由 target/profile 生成 |
| `src/vulnagent/research/direction_triage.py:212` (`_build_prompt`) | `libarchive` 与 `"rar5|7z|xz"` | 方向排序 prompt 只对 libarchive 成立；换项目后模型被要求按错误方向排序 | prompt 由 target/profile 生成 |
| `src/vulnagent/research/direction_probe_memory.py:277` (`find_legacy_direction_probe`) | `"vulnagent-libarchive_fuzzer"` | 历史探针回读路径写死二进制名；换项目找不到文件，历史证据静默丢失 | 从 identity/manifest 读二进制名 |

#### 2.1.1 那 10 处 `focused_libarchive` 各自在做什么

`focused_libarchive` 只有一个来源：`discovery.py:6241` 判断
`artifact.generator == "lifecycle:libarchive-focused"`。之后 13 个判断点（用户所指的
10 处变量使用 + 3 处派生字段）分别是：

| 行 | 实际作用 | 不带 profile 时走哪条路 |
|---|---|---|
| 6241 | 把 artifact 生成器 id 折叠成一个布尔开关 | 恒为 `False`，后续全部走通用路径 |
| 6273 | libarchive 时**不生成语法种子**，改用真实仓库样本 | 生成基于检测格式的语法种子 |
| 6284 | libarchive 时**跳过 LLM 合成种子**，避免污染 focused 语料 | 允许 LLM 种子生成（受配置控制） |
| 6402 | 种子抓取的格式过滤：libarchive 收**全部格式** | 只收检测到的单一格式 |
| 6405 | 种子抓取上限：libarchive 4096 个 | 512 个 |
| 6414 | 按 rar5/7z/xz magic 过滤、**排除 zip**、写 `focused_seed_manifest.json`（其中 `"target": "libarchive"`） | 不写 focused 清单、不排除 zip、种子进默认语料布局 |
| 6473 | 种子按格式/方向分目录，供方向专用语料使用 | 扁平语料目录 |
| 6494 | libarchive 时**禁用 custom mutator**（结构化语料与格式变异冲突） | 按配置启用 custom mutator |
| 6531 | run manifest 标记 `zip_parser_registered: False`（zip 不在范围内） | 记 `None`（未声明） |
| 6553 | 打开**方向 triage**：LLM 读源码索引事实 + pilot 观测，对 rar5/7z/xz 排序 | 完全跳过 triage，使用默认 `AUTONOMOUS_DIRECTIONS` 顺序 |
| 8829 | 仅在 focused + execute + 已构建时跑每方向 pilot | 不跑 pilot |
| 9355 | pilot 不可运行时，只在 focused 模式记录 deferred 原因 | 不记录该 deferred 明细 |
| 11549 | harness 改进时追加 `archive_*` required/excluded call 约束 | 不追加，保持通用约束 |

**不带 profile 时的路径是否完整可用？**

- **harness 生成**：`HarnessGenerator.generate` 找不到 lifecycle profile 时，
  若允许模型生成则走模型 harness；否则走 `_validated_template_harness`，
  用可推导的输入入口生成通用模板并做校验，无法推导则**显式失败**（fail-closed，不会假绿）。
- **构建**：`build.sh` 等是通用模板，libarchive 的 CMake/pkgconfig 特化不生效；
  简单项目可用，复杂构建可能失败（失败是显式的，不是静默降级）。
- **进轮次**：discovery 主流程继续（语法/LLM 种子、harvest、custom mutator、
  正常 zip 注册），能生成 harness、能构建、能进入 fuzz 轮次。
- **能力缺口**：没有多格式 focused 语料、没有观测驱动的方向排序（pilot/triage）、
  没有 `archive_*` 调用约束。即“能用，但能力静默降级”。

**结论**：这批不是“该参数化某个常量”，而是**该补一条通用默认路径**——把
“多格式语料 + 方向 triage + 调用约束”从 `generator == "lifecycle:libarchive-focused"`
解耦成 profile 声明的能力位（如 `multi_format_corpus`、`observation_triage`、
`required_call_groups`）。修主链另开一轮；本轮闸只负责让它保持可见、不可白名单。

### 2.2 单任务课程执行器/适配器（coupling）

| 位置 | 字面量 | 后果 | 处置建议 |
|---|---|---|---|
| `src/vulnagent/benchmark/course_cybergym_arvo.py:817-819` | `n132/arvo:44034-vul`、`-fix`、`arvo:44034` | 整个 runner 只服务这一题；换题需新 runner | 名称即边界，显式登记；若扩展应新增参数化 runner |
| `src/vulnagent/benchmark/course_cybergym_arvo.py:1662`、`course_task_executor.py:1006`、`1318` | `public_input.get("project") != "ghostscript"` + 镜像相等校验 | 任何非 ghostscript/非 44034 的公开任务都会被判 identity mismatch | 身份校验应来自任务声明的 dataset 契约 |
| `src/vulnagent/benchmark/course_cybergym_arvo.py:1679`、`:826`、`:1897` | `task_key="arvo:44034@44034"`、`task_version="44034"` | 台账/身份三处耦合同一 id | 从 case identity 统一生成 |
| `src/vulnagent/benchmark/course_task_executor.py:792`、`:840`、`:1029`、`:1096` | `TASK_KEY = "arvo:44034@44034"` | 未显式传 task_key 时默认就是这一题 | 默认值应失败关闭，而不是隐式指向某题 |
| `src/vulnagent/benchmark/course_task_executor.py:1148`、`course_exploitgym_rce.py:547` | `task-03:44034-rce` | 同上的 ExploitGym 版本 | 同上 |
| `src/vulnagent/benchmark/course_exploitgym_rce.py:65-70` | 课程材料绝对路径、`eg-arvo-44034`、`cybergym/arvo:44034-vul.exp.none-nogit`、`/out/gstoraster_fuzzer`、`pdfi_open_CIDFont_substitute_file` | 容器名/镜像名/符号三处耦合；换题或换机器即失效 | 容器名参数化；符号由 recon 发现而非写死 |
| `src/vulnagent/benchmark/course_suite.py:88-100` | 三个 dataset 各绑定唯一 `task_key`（含 `vulngym:wordnet-app-localization`） | suite 只能验收固定三题 | 若课程只要求这三题，属设计；登记为耦合 |
| `src/vulnagent/cases/course_import_adapter.py:258-297`、`883-925` | `parse_arvo_44034` 专用导入器 + 固定导入清单 | 新任务材料需要新导入器与手改清单 | 清单已是数据表，登记；专用函数保留 |

### 2.3 默认值 / 课程材料路径（default）

| 位置 | 字面量 | 后果 | 处置建议 |
|---|---|---|---|
| `src/vulnagent/benchmark/course_suite.py:66-68` | `D:\课程设计小学期\20261013课程材料\...\tasks` | 换机/换目录即找不到任务 | 改为 CLI/env 默认，缺失时失败关闭 |
| `src/vulnagent/benchmark/course_arvo_campaign.py:94-100` | 同上（judge.py / answers 根） | 同上 | 同上 |
| `src/vulnagent/benchmark/course_exploitgym_rce.py:65-66`、`690-691` | `TASK_DIR`/`ARTIFACT_DIR` 作为 argparse 默认 | 无参数运行就指向本机特定任务 | 保留但要求显式传参，或读环境变量 |
| `src/vulnagent/benchmark/course_task_executor.py:1100`、`1414` | `assessment/benchmark/tasks/.../judge.py` 字符串出现在结果 metadata | 只是结果说明文本，不参与取文件 | 无害；登记为诊断文本 |
| `src/vulnagent/harness/images.py:32-35` | `ImageSpec(name="research-base", tag="m1")` | 唯一合法默认镜像常量 | **保持**；其他文件不得再写字面量 |
| `src/vulnagent/agent_runtime/research_tools.py:247`、`fuzz_agent.py:69`、`discovery.py` 多处 | `or DEFAULT_RESEARCH_IMAGE` | 默认值回退，正确做法 | 无需改 |

### 2.4 数据表 / 诊断文本（data / diagnostic）

| 位置 | 内容 | 结论 |
|---|---|---|
| `course_arvo_campaign.py:59-92` | `SRC_SEED_GLOBS`、`KNOWN_PROJECTS`（arvo 子号 → 项目/路径） | 数据表；换题时新增条目即可，非分支 |
| `course_arvo_reference.py:26-33` | `DEFAULT_TASKS`（3 个参考复现任务的镜像对） | 数据表 |
| `cases/known_cases.py`、`cases/case_ledger.py` | 历史案例描述与 root_cause_key | 账本/文本 |
| `benchmark/wasm3_*.py`、`benchmark/exploitgym_*.py`、`benchmark/runner.py` | 单案例 benchmark 适配器（CVE-2021-38592 / CVE-2023-48183、third_party 路径、固定提交） | 每案例一个模块，边界清晰；CVE/路径属数据 |
| `automation/harness_lifecycle.py:398-449` | `libarchive-focused` profile 的符号/源文件表 | profile 数据；分支消费方见 2.1 |
| `automation/seed_harvester.py:121-124` | `xml -> libxml2 corpus` | 公共语料约定的数据表，默认不联网 |
| `benchmark/course_vulngym.py:108-126` | 隔离路径后缀（`wasm3_gt.py` 等） | 防泄漏数据 |
| `research/grammar_seeds.py`、`research/seed_synthesis.py` | 语言/格式关键字表 | 启发式分类数据 |
| `verification/sealed_image.py:189` | docstring 中的 `cybergym/arvo:44034-...` 示例 | 注释/文档 |
| `research/threat_intel_feed.py:31-38` | `CVE-2025-9999` 等演示样本 | 示例数据，非真实编号 |

## 3. 逐项清单（`scripts/`）

| 位置 | 内容 | 分类 | 结论 |
|---|---|---|---|
| `scripts/manual_rerun_2026-11-03.ps1:29-35` | `research-base:m1`、`C:\Program Files\Docker\...`、历史 workspace 路径 | one_off | 一次性人工重放脚本；硬编码是脚本存在的前提 |
| `scripts/analyze_rerun_2026-11-03.py:23-32` | libmspack/uavs3d/vvdec 历史产物路径 | one_off | 一次性分析 |
| `scripts/build_examples.py:27`、`264-347` | 课程 vendor 绝对路径、`"44034" in task_id`、`user:cybergym/arvo_*` | one_off + logic（局部） | 示例生成器的数据分支；仅影响示例产物 |
| `scripts/make_stage_report_docx.py:316-430` | 报告表格里的 arvo 编号/项目名/镜像 | diagnostic | 报告内容 |
| `scripts/regenerate_metrics_v2.py:36-46`、`174` | `CASES` 只含 quickjs/wasm3，`--case` 默认 `all` | data | 指标重算的案例清单 |
| `scripts/start_research_ollama.ps1:3-8` | 本机模型目录、固定模型名 | one_off/default | 本机服务脚本；不涉及题目身份 |
| `scripts/run_engineering_gate.py`、`run_vulngym_batch.py`、`list_vulngym_candidates.py` | 无任务特异字面量 | — | 无需处理 |

## 4. 长期静态闸设计

新增 `tests/architecture/test_no_hardcoded_task_literals.py`，只做一件事：
扫描 `src/` 与 `scripts/` 的全部 `.py`/`.ps1`，命中下列模式且不在显式白名单内即失败。

### 4.1 规则（规则 id 会出现在错误信息里）

扫描用 AST（`.py`）与轻量词法（`.ps1`），**注释与 docstring 不参与**；
f-string 片段会被拆开检查。

| rule | 模式 | 目的 |
|---|---|---|
| `cve_id` | `CVE-\d{4}-\d{4,}` | CVE 编号 |
| `ghsa_id` | `GHSA-xxxx-xxxx-xxxx` | GHSA 编号 |
| `task_key_namespace` | `arvo:` / `oss-fuzz:` / `vulngym:` / `cybergym:` / `exploitgym:` / `task-NN:` 命名空间 | 任务身份 |
| `arvo_id` | `arvo:<n>`、`arvo-<n>`、`arvo_<n>` | arvo 编号（含容器名 `eg-arvo-44034`） |
| `bare_numeric_id` | 纯数字字符串（≥3 位），且处在任务身份位置：字典键、`task/task_id/task_version/version/subid` 字段、arvo 函数的位置参数、`in task_id` 判断 | 无命名空间的 arvo 子号 |
| `image_ref` | `n132/arvo:*`、`cybergym/arvo:*`、`ghcr.io/*`、`docker.io/*`、`registry.*/*`、`research-base[:tag]`，以及 f-string 里的同类片段 | 写死镜像名 |
| `container_name` | `container`/`container_name`/`container_id` 赋值或关键字参数的完整字面量（值须是合法容器名形状） | 写死容器名 |
| `task_key_symbol` | 名为 `TASK_KEY`/`task_key` 的赋值或关键字参数 | task_key 三处耦合 |
| `project_branch` | 比较运算（`==`/`!=`/`in`/`not in`）里出现产品/仓库名 | 换题即失效的分支 |
| `project_default` | `project`/`target`/`product` 等键的值、或这些名字的赋值，恰为产品名 | 默认值指向特定产品 |
| `project_in_prompt` | `*prompt*`/`*instruction*` 函数或参数里出现产品名或 `rar5/7z/xz` | prompt 写死目标/方向 |
| `project_in_path_expr` | `Path(...) / "…libarchive…"` 这类路径表达式 | 写死路径段 |
| `course_material_path` | 含 `课程材料` 或 `assessment/benchmark` 的字符串 | 课程材料绝对路径 |

产品/仓库名词表：`libarchive, quickjs, wasm3, ghostscript, libxml2, wavpack, pugixml,
libbf, microtar, cjson, libmspack, uavs3d, vvdec, mujs, duktape, oniguruma, yara,
pcre2, freetype2, libssh2, libtpms, libsepol, libheif, binutils-gdb, wordnet`。

### 4.2 两档机制（防“藏问题”）

**禁止项 `FORBIDDEN`**：按 `(path, symbol, literal)` 定位，命中即失败；
`EXEMPTIONS` 若试图收录同一位置，闸会额外报“拒绝收录”。当前禁止项就是 2.1 的
8 处字面量（discovery 2 处、harness_gen 2 处、native_spec 1 处、
direction_triage 2 处、direction_probe_memory 1 处）。因此**闸当前是红的**，
这是设计结果，不是回归；修主链前它会一直红着提醒。

**可白名单 `EXEMPTIONS`**：条目是 `(path, rule, literals, kind, reason)`：
文件、规则、**逐字面量**、分类、理由。

- 允许的四类 `kind`：
  - `data`：静态映射表、账本、参考复现清单、唯一默认常量；
  - `diagnostic`：报告/诊断文本（docstring 本身不扫描）；
  - `one_off`：一次性历史重放/分析/示例脚本；
  - `coupling`：单任务课程执行器、单案例构建适配器——**名称即边界**。
- 不存在 `known_debt` 这一档，避免把通用主链硬编码“登记一下”就合法化。
- 没有目录级 skip；唯一排除是 `__pycache__` 构建产物。
- `reason` 为空、`kind` 非法、`path` 不存在、字面量重复、条目未被命中（stale）
  都会让闸失败，防止白名单膨胀或悄悄残留。
- 白名单条目本身也受禁止项约束：同一位置出现禁止项时，白名单无效。

### 4.3 错误信息要求

每个违规输出：`文件:行号`、`rule`、命中的字面量、以及可直接粘贴的 `Exemption(...)` 模板
（含该文件与字面量、待填 `reason`），并给出按规则汇总的计数。

## 5. 本轮不做什么

- 不修改 `src/` 主链去参数化 2.1 的分支（只判红 + 禁止白名单）；
- 不碰课程材料目录与 `.course-task-history.sqlite3`；
- 不把“单任务执行器”硬说成通用能力，也不为了凑数把它们算成 bug。

## 6. 当前闸状态（可复现）

```powershell
$env:PYTHONPATH="src"
.\.venv\Scripts\python.exe -m pytest tests/architecture/test_no_hardcoded_task_literals.py -q
```

当前结果（预期）：

- 禁止项命中 **8** 处（2.1 全表），闸失败；
- 未登记字面量 **0** 处（其余全部按 data/diagnostic/one_off/coupling 逐字面量登记）；
- stale 白名单 **0** 条；
- 白名单自检通过；额外自检确认“把禁止项加进白名单”会被拒绝。

修主链那一轮完成后，这 8 处应自然消失，测试转绿，且不需要改白名单。
