# AUD-01 Tasks

- [x] T1 `src/vulnagent/automation/harness_validity.py`
  - 新增 `TYPE_ORIGIN_CLEAN/CONFUSED/UNDETERMINED` 与 `__all__` 条目。
  - 新增 `_strip_comments`、类型归一化、cast 解析、别名回溯、`_type_origin_confusions(...)`。
  - `HarnessValidity` 增加 `type_origin` 字段（默认 clean）。
  - `static_harness_validity` 增加可选 `entry_signatures` 并接入三态。
  - `attribute_crash` 对 undetermined 返回 `precondition_unknown`。
  - `normalize_harness_validity` 读取 `type_origin` 键并映射 UNKNOWN/INVALID。

- [x] T2 `src/vulnagent/automation/harness_gen.py`
  - 生成 `HARNESS_COMPILE_FLAGS`（追加 `-Werror=incompatible-pointer-types`）。
  - harness TU 编译行改用新变量；链接与 custom mutator 不变。

- [x] T3 `src/vulnagent/automation/discovery.py`
  - 两处 `static_harness_validity` 调用传入 `entry_signatures`。
  - 两处 `stages["harness_validity"]` dict 增加 `"type_origin"`。

- [x] T4 `tests/unit/test_harness_validity.py`
  - 新增 fixture/测试：cast 混淆（真实 duktape artifact）、签名直传混淆（真实 uavs3d v4 artifact）、合法字节 harness（真实模板 artifact）、空/NULL 回归、未判定三态、extern 声明不误判。
  - 确认既有测试全部通过。

- [x] T5 验证
  - `python -m pytest tests/unit/test_harness_validity.py -q` → 25 passed
  - `python -m pytest tests/unit/test_automation_harness_gen.py -q` → 25 passed
  - `python -m pytest tests/contracts tests/architecture -q` → 55 passed
  - 未跑全量、未做 git 写操作。
