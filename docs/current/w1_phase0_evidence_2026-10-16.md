# W1 / 阶段0缺陷修复 开发记录

日期：2026-10-16。分支：feature/0day-harness。
范围：修复阶段0两个缺陷（UBSan 退出码误分类、mujs/oniguruma build gate），并落地 W1「Harness 有效性」门禁。

## 1. 改了什么

### 任务一：UBSan 退出码分类（发现侧与验证侧共用真源）

- `src/vulnagent/verification/crash_signature.py`：新增唯一真源
  - 常量 `SANITIZER_ASAN` / `SANITIZER_UBSAN`；
  - 日志标记 `_ASAN_LOG_MARKERS` / `_UBSAN_LOG_MARKERS`（UBSan 无 `ERROR:` 前缀，靠
    `runtime error:` + `SUMMARY: UndefinedBehaviorSanitizer`）；
  - 纯函数 `detect_sanitizer_fault(text) -> "asan"|"ubsan"|None`；
  - `count_sanitizer_traces(text)`。
- `src/vulnagent/verification/replay_verifier.py`：`_UBSAN_MARKERS` 改为 import
  `_UBSAN_LOG_MARKERS` 的别名，不再第二份正则。
- `src/vulnagent/automation/episode_runner.py`：`parse_round` 的 crashed/traces 判定
  从原 `ERROR:\s*(AddressSanitizer|UndefinedBehaviorSanitizer)` 正则改为调用
  `detect_sanitizer_fault`。纯 UBSan（无 ERROR 前缀、libFuzzer exit 1）现在识别为
  target_crash 并生成崩溃描述；无任何 sanitizer 标记的 exit 1 仍返回 None → 仍是
  ENV_FAILURE（反向防误报保持）。
- 排查 `fuzz/triage.py`、`automation/crash_verify.py`、`verification/crash_signature.py`、
  `benchmark/reproducer.py`、`benchmark/discovery_ports.py`：本就具备 UBSan 识别或为
  Windows benchmark 宽松语义，无需改动。

### 任务二：build gate（mujs / oniguruma；duktape 见限制）

- `src/vulnagent/automation/target_ingest.py`
  - 新增 `_derive_target_name(kind, source, ref)`：github URL 取 repo 名、tarball 去
    版本后缀、directory 取目录名。修掉 mujs 目标名被解析成 "1.3" 的问题（URL
    `.../tree/1.3.7` 的 stem 错误）。
  - 头文件解析正则 `_DECL_RE` 改为线性写法，同时识别 `Type* name(...)`（星号紧贴
    类型，如 oniguruma `OnigRegion* onig_region_new(void);`）与 `Type *name(...)`
    （星号前有空格）。oniguruma 公开 API 采集条目从 232 增至 269。
- `src/vulnagent/automation/harness_gen.py`
  - `PARSER_NAME_HINTS` 增加 JS 引擎 eval/compile 入口族（dostring/ploadstring/
    ploadfile/loadstring/dofile 等）。
  - `generate()` 最前先试生命周期 profile；make 构建分支预置旧时间戳 UnicodeData/
    SpecialCasing 空数据文件（容器 `--network none` 无 curl）、重试 debug/static/lib
    目标、link 加 `-lm`。

### 任务三：W1 Harness 有效性门禁

- 新建 `src/vulnagent/automation/harness_lifecycle.py`
  - 三个 profile：mujs / duktape / oniguruma，官方 init→use→destroy 序列（从 mujs
    main.c、oniguruma sample/simple.c 挖掘）。
  - `match_lifecycle_profile`：要求 project 名匹配 且 required_symbols 全部在 ingest
    entries 中（缺符号安全跳过，不渲染调用未声明符号的 harness）。
  - `mine_lifecycle_evidence` 扫源码树确认 init 调用存在；`build_lifecycle_harness` 渲染 C。
- 新建 `src/vulnagent/automation/harness_validity.py`
  - `static_harness_validity`：NULL handle cast 检测、数据流是否到达公开入口、fuzz
    buffer memcpy 传播。
  - `blocking_harness_diagnostics`：只拦 harness 文件自身的
    incompatible-pointer-types / implicit-function-declaration 等，第三方 warning 不拦。
  - `classify_smoke`：ASan 硬中止 = harness_crash_on_seed；UBSan（halt_on_error=0）
    跑完 = smoke_ok（mujs `jsrun.c:1550 vartab-1` 退化输入 UB 噪声，非 harness 缺陷）；
    空/不可测 = smoke_unknown，永不伪造 ok。
  - `attribute_crash`：harness_invalid / precondition_unknown / target_fault。
- `src/vulnagent/automation/discovery.py`：build 后静态门控 + smoke + record
  harness_validity；crash 循环里 `attribute_crash == harness_invalid` 的 crash 不晋升
  为候选（仍只产 CANDIDATE，确认权在 VerificationAgent）。

## 2. 接入主链的位置（调用者与消费者）

- 生命周期生成：`harness_gen.py:814` `generate()` → `match_lifecycle_profile` →
  `build_lifecycle_harness` → `validate_harness` → HarnessArtifact。消费者是
  `discovery.py:253` `HarnessGenerator(...).generate()`。
- W1 门控：`discovery.py:298`（静态）、`:362`（编译诊断）、`:366`（smoke）、
  `:378` record harness_validity；crash 归责 `:578` `attribute_crash` →
  `:580` harness_invalid 不晋升。
- 崩溃分类真源：`episode_runner.py` parse_round 与 `replay_verifier.py` 共同 import
  `crash_signature.detect_sanitizer_fault`。

## 3. 验证（命令 + 结果）

单元测试（均带独立 `--basetemp`）：

- `tests/unit/test_crash_signature.py`：纯 UBSan exit1→target_crash 且生成描述；
  ASan→crash；无标记 exit1→env_failure；exit0→clean。全过。
- `tests/unit/test_automation_episode_runner.py::test_pure_ubsan_exit1_is_target_crash_not_env_failure`。
- `tests/unit/test_harness_lifecycle.py`（8）、`tests/unit/test_harness_validity.py`（13）。
- `tests/unit/test_automation_target_ingest.py::test_target_name_is_repo_name_not_version_stem`，
  全部 11 项过。
- `tests/contracts` + `tests/architecture`：46 passed。

真实 docker 端到端（研究 CLI，镜像 research-base:m1）：

1. mujs（https://github.com/ccxvii/mujs/tree/1.3.7）
   - 工件：`artifacts/w1_mujs_2026-10-16b/`（run 3aa0bde73b8b46e381fa）
   - lifecycle=completed；round0 executed=483、cov=2681、ft=3820；generator=lifecycle:mujs；
     harness 走 js_newstate→js_dostring→js_freestate 公开生命周期。
2. oniguruma（https://github.com/kkos/oniguruma）
   - 工件：`artifacts/w1_oniguruma_2026-10-16d/`（run bfac844d40114e428399）
   - lifecycle=completed；round0 executed=2258、crashed=False、verdict=clean、crashes=0；
     generator=lifecycle:oniguruma；harness 走 onig_new(...,ONIG_SYNTAX_DEFAULT,...)→
     onig_search→onig_region_free→onig_free。
   - 过程证据：上一版模板误传 syntax=NULL，onig_reg_init 解引用 syntax->options(0xc)
     SEGV，W1 smoke 归责为 harness_invalid 并写入
     `ev-...-harness-rejected-0`，未晋升候选；模板修为 ONIG_SYNTAX_DEFAULT 后干净跑通。

全量 pytest：`python -m pytest -q -p no:cacheprovider --basetemp=<独立目录>`
→ **2326 passed, 3 skipped, 0 failed in 355s**（基线 2277 passed，新增 49 项通过）。

## 4. W1 八项对照

1. 官方生命周期优先：`harness_lifecycle.py` profile，由 `harness_gen.generate()` 首步调用。
2. 完整函数契约：harness 内注释记录原型/合法拒绝语义（onig_new 非法 pattern 合法拒绝）。
3. 编译诊断阻断：`blocking_harness_diagnostics` 只拦 harness 自身 incompatible-pointer-types 等。
4. 四维有效性落 metadata/Evidence：`harness_validity` record（build/preconditions/input/smoke）。
5. smoke 门控：`classify_smoke`，空 harness/种子崩溃判无效。
6. 崩溃归责：`attribute_crash`，harness_invalid 不晋升（oniguruma NULL-syntax 实证）。
7. 生成后机器三检：静态(类型/生命周期/到达入口) + smoke + 崩溃栈归责。
8. 旧记录不删：uavs3d/oniguruma 旧工件保留，新门控只在新 run 记录。

## 5. 剩余限制

- duktape：git 快照仅 src-input/ 拆分源 + duktape.h.in，无预生成 amalgamation，需
  python prep 工具链，风险高；本波只做生命周期 harness 代码与单测覆盖，未做 docker e2e。
- mujs 种子 smoke 触发 target 侧 UBSan（jsrun.c:1550 vartab-1），halt_on_error=0 下
  正常跑完，按 target UB 噪声记录，不阻塞 fuzz。
- 真实 docker 运行较慢，单目标 rounds=2 仅验证通链，不代表覆盖率/发现能力充分。
- oniguruma/mujs 本波 findings=0（短预算、种子样本），门禁本身正确性已由
  NULL-syntax 被拒这一负例验证。
