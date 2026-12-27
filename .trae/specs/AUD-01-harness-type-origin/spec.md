# AUD-01 Harness 类型来源检查（Spec）

## 1. 目标与边界

目标：在 `automation/harness_validity.py` 的静态门禁中新增"类型来源检查"，识别 harness 把 fuzz 字节当作非字节容器对象使用的两类缺陷，并保持三态（确定无效 / 有效 / 未判定）：

1. 显式 cast：`(SomeInternal *)data`、`(Obj *)buf`（buf 来自 `memcpy`/`strncpy`）。
2. 无 cast 直接传递：`dec_parse_cu_header(data)`，而入口形参声明为 `com_core_t *`（真实 uavs3d v6 harness 的形态）。

约束：
- 不改 `verification/` 下的独立复核判定逻辑。
- 不改授权边界、`settings` 默认值、Task 生命周期。
- 不跑全量测试；不做任何 git 写操作；除本 spec/tasks 外不新增其他文档。

## 2. 现状事实（已核对代码）

- `static_harness_validity()` 位于 [harness_validity.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/harness_validity.py#L337-L376)，仅接收 `known_entries`（函数名集合）。
- 入口签名实际存在：[target_ingest.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/target_ingest.py#L108-L126) 的 `EntryFunction.signature` 保存完整声明，但 [discovery.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/discovery.py#L7642-L7649) 与 [discovery.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/discovery.py#L7852-L7859) 只传 `e.name`，因此当前门禁拿不到形参类型。
- 真实 uavs3d v6 harness（`artifacts/e2e_real_uavs3d_2026-10-16_v4/.../workspace/harness/uavs3d_fuzzer.c`）把 `data` 直接传给 `dec_parse_*(com_core_t *)`，无显式 cast；`_input_reaches_known_entry()` 只看参数中是否出现 `data`，因此误判为"输入到达入口"。
- 三态能力已存在：`HARNESS_VALID/INVALID/VALIDITY_UNKNOWN` 与 `normalize_harness_validity()`；[replay_verifier.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/verification/replay_verifier.py#L1361-L1424) 对非 VALID 一律保持 UNCERTAIN，所以"未判定"天然阻断假 CONFIRMED。
- 编译命令在 [harness_gen.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/harness_gen.py#L953-L1013)：`HARNESS_FLAGS` 同时用于 harness 编译与链接；harness TU 编译在 L982。
- `blocking_harness_diagnostics()` 已把 `incompatible-pointer-types` 视为阻塞诊断，但只在日志已出现时生效，未在编译期强制。

## 3. 设计

### 3.1 三态定义

新增常量：

- `TYPE_ORIGIN_CLEAN = "clean"`：未发现 fuzz 字节被当作非字节容器。
- `TYPE_ORIGIN_CONFUSED = "confused"`：可证明类型混淆 → `preconditions_ok=False`，reason `type_confusion:<type>`。
- `TYPE_ORIGIN_UNDETERMINED = "undetermined"`：发现可疑 cast，但来源或被调对象无法解析（构造器/宏/多层指针）→ 保留 `preconditions_ok=True`，但写入显式未判定状态，禁止升级为 VALID。

`HarnessValidity` 新增字段 `type_origin: str = TYPE_ORIGIN_CLEAN`；`harness_invalid` 仍只由 `preconditions_ok`/`input_reached_entry` 决定（"未判定"不硬判无效）。

### 3.2 检测规则

`_type_origin_confusions(text, fuzz_params, derived_buffers, entry_signatures)`：

1. 字节安全类型：`void`、`char`、`uint8_t`、`int8_t`、`unsigned/signed char`，以及名字含 `char`/`byte`/`octet` 的 typedef（如 `xmlChar`、`UChar`、`byte_t`）。
2. 显式 cast：解析 `(TYPE *+) OPERAND`，OPERAND 为 fuzz 参数、`memcpy` 派生缓冲、或一层别名（`p = data`）。目标类型非字节安全 → `confused`。
3. 无 cast 直传：对已知入口的每个实参，若该实参回溯到 fuzz 字节，且对应形参类型（来自 `entry_signatures`）是非字节容器指针 → `confused`。这正是 uavs3d v6 的形态。
4. 无法判定：cast 源是"包含 fuzz 参数的函数调用"（如 `(ctx_t *)load_context(data)`），无法证明对象是字节别名 → `undetermined`。
5. 其余 → `clean`。

### 3.3 消费链

- `static_harness_validity(..., entry_signatures=None)`：把 `confused` 映射为 `preconditions_ok=False` 并追加 `type_confusion:<type>`；`undetermined` 写入 `type_origin` 与 reason。
- `attribute_crash()`：`type_origin == undetermined` 时返回 `precondition_unknown`（不判 `harness_invalid`，也不判 `target_fault`）。
- `normalize_harness_validity()`：读取新键 `type_origin`；`undetermined` → UNKNOWN（`source=static_gate`），`confused` → INVALID。旧 dict 无该键时行为完全不变。
- `discovery.py` 两处 `harness_validity` dict 增加 `"type_origin"`；两处调用传入 `entry_signatures={e.name: e.signature for e in spec.entry_functions}`。

### 3.4 编译诊断

`harness_gen.py` 生成 `build.sh` 时新增：

```sh
HARNESS_COMPILE_FLAGS="$HARNESS_FLAGS -Werror=incompatible-pointer-types"
```

仅用于 harness TU 编译（L982），链接与 custom mutator 编译保持原 flags，避免把链接告警或可选 mutator 变成硬失败。

## 4. 误伤分析（既有通过案例）

| Harness 来源 | 形态 | 新规则结论 |
|---|---|---|
| 模板 `_entry_call` | 字节参数用 `(const void *)data` / `(char *)g_scratch` / `(uint8_t *)data`；结构体参数用零初始化本地对象 | clean |
| `_render_lifecycle_plan_harness` | `static char g_text[]` + `memcpy` + 按生命周期调用 | clean |
| 单测 `VALID_LIFECYCLE_HARNESS` | `char script[]` + `memcpy` + `js_dostring` | clean |
| 单测 `EVAL_HARNESS` | 同上并 NUL 结尾 | clean |
| 单测重命名参数 oniguruma | `onig_search((void *)0, d, d+s, ...)` | cast 为 `void`，clean；NULL 规则仍拦截 |
| 单测 `strncpy` | `char buf[]` | clean |
| 单测 `EMPTY_HARNESS` | 仅 `memcpy` | type clean，但输入未达入口仍 invalid |
| 真实 uavs3d v6 | `data` 直传 `com_core_t *` 形参 | confused（预期拦截） |

`-Werror=incompatible-pointer-types` 误伤面：模板/生命周期 harness 均使用显式兼容 cast 或 `char[]`/`void*`，不触发该诊断；仅"把 `uint8_t*` 隐式传给 `char*` 形参"的模型 harness 会失败，这类本就应显式 cast，并可由既有 LLM 修复路径修正。

## 5. 验收

新增单测（`tests/unit/test_harness_validity.py`，沿用现有风格）：

1. uavs3d 式 `(SomeInternal *)data` → `harness_invalid is True`，reason 含 `type_confusion:`。
2. 含入口签名的 uavs3d v6 形态 `dec_parse_cu_header(data)`（形参 `com_core_t *`）→ invalid。
3. 合法字节读取 harness（`char[]`/`void*`/`uint8_t*`）→ valid。
4. 空 Harness / NULL handle → 仍按既有规则拦截。
5. `(ctx_t *)load_context(data)` → `type_origin == "undetermined"`，`preconditions_ok is True`，`attribute_crash(...) == "precondition_unknown"`，`normalize_harness_validity({...})` 为 UNKNOWN。

回归：现有 `tests/unit/test_harness_validity.py` 全部通过；`tests/unit/test_automation_harness_gen.py` 通过（build.sh 断言）；`tests/contracts`、`tests/architecture` 通过。

## 6. 非目标

- 不新增 CLI/API 字段，不改公共 Pydantic 契约。
- 不改 `verification/` 判定分支；"未判定"阻断确认完全复用既有 Stage-D 门禁。
- 不扩大到 union/宏拼接/多层指针的完整 C 语义分析（列入遗留风险）。
