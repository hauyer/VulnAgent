# AUD-13 CasePack 空证据 fail-open Spec

## Why（现状取证，全部为当前工作区事实）

`validate_case_pack_or_raise` 在「integrity 判定为 not ok，但 problems 为空」时不抛异常，空证据包可以通过正式打包门禁。

| 位置 | 代码事实 |
|---|---|
| `src/vulnagent/cases/case_pack.py:143-149` | `IntegrityReport.ok` 要求 `total > 0 and readable == total and hash_matches == total and not problems`。**证据列表为空时 `total=0`，`ok` 为 False，但 `problems` 为空元组**。 |
| `src/vulnagent/cases/case_pack.py:343-344` | `if pack.integrity is not None and not pack.integrity.ok: problems.extend(pack.integrity.problems)` —— 只把 `problems` 拼进列表；`problems` 为空则列表不变。 |
| `src/vulnagent/cases/case_pack.py:381-382` | `if problems: raise CasePackValidationError(problems)` —— 列表为空即静默返回 `None`。 |
| `tests/unit/test_stage_f_report_and_case_pack.py:287-292` | 既有用例 `test_real_profile_still_passes` 用 `IntegrityReport(total=0, readable=0, hash_matches=0, problems=())` 构造包并断言**不抛异常**，即把 fail-open 行为写成了回归基线。 |

探针（当前工作区实跑）：

```text
ok= False problems= () raised= False
```

`verify_evidence_integrity` 在空输入上返回 `total=0/readable=0/hash_matches=0/problems=()`（`case_pack.py:208-278`），因此「没有任何可核验产物」与「所有产物都可读且哈希一致」在 `ok` 上虽不同，在 `problems` 上却完全相同——这正是 fail-open 的入口。

## 目标语义

`pack.integrity` 存在但 `ok is False` 且 `problems` 为空 ⇒ **不可判定即不可信**，必须抛 `CasePackValidationError`，且 reason 含固定标识 `integrity_unverifiable`，便于断言与下游归类。判据（`total/readable/hash_matches`）写进消息，便于人工回查为何不可判定。

不改动其它判定分支（mock profile、required id、role/run identity、G4 独立性门）的既有语义。

## 方案（最小改动）

仅改 `validate_case_pack_or_raise` 中 integrity 分支：

```python
if pack.integrity is not None and not pack.integrity.ok:
    if pack.integrity.problems:
        problems.extend(pack.integrity.problems)
    else:
        problems.append(
            "integrity_unverifiable: ...(total/readable/hash_matches)..."
        )
```

- 有 `problems` 时行为与旧实现一致（消息逐条保留）。
- 无 `problems` 且 `ok=False` 时新增一条固定前缀问题，随后由 L381 统一 raise。
- 不新增返回值分支、不新增异常类型、不改 `IntegrityReport.ok` 定义。

## 同类「空列表即通过」分支（仅列出，本轮不改）

1. `case_pack.py:343` `pack.integrity is not None` —— `integrity=None` 时整段 integrity 校验被跳过，手工构造的 `CasePack` 可无证据通过。
2. `case_pack.py:352` `if ev_list:` —— 证据列表为空时跳过 `verify_evidence_integrity` 复走（本次修复后由 pack.integrity 分支兜住「integrity 存在」的场景，`integrity=None` 仍无兜底）。
3. `case_pack.py:427-430` `if not role_expectations: continue` —— 未绑定角色的证据不做 run identity 校验。
4. `case_pack.py:116` `all(d.status == STATUS_OK for d in self.dimensions)` —— `dimensions` 为空元组时 `all()` 返回 True，空维度包被判 `complete=True`。
5. `case_pack.py:352-357` 中 `rewalked.problems` 去重依赖字符串相等，同义不同措辞的问题可能重复但不影响拒绝（非 fail-open）。

## 影响面（调用方）

唯一生产调用方：`src/vulnagent/report/generator.py:1091`（`_case_pack_block`），已 `try/except CasePackValidationError`，失败落为 `validated=False` + `validation_problems`，不中断报告生成。

影响：无任何可核验产物的 finding，其 `case_pack["validated"]` 由 True 变为 False，`validation_problems` 增加 `integrity_unverifiable`。`case_pack["complete"]` 不受影响（空证据时 `integrity` 维度本就是 incomplete）。

测试调用方：`tests/unit/test_stage_f_report_and_case_pack.py`、`tests/unit/test_project_replay.py:318`。`test_project_replay.py` 用真实产物文件，不受影响；`test_stage_f` 的 `test_real_profile_still_passes` 夹具本身即 fail-open 状态，需把夹具改成 `ok=True` 的合法完整性报告（断言「不抛」保持不变，属夹具收紧而非断言放宽）。

## 测试

| 场景 | 期望 |
|---|---|
| 正向：`ok=True`（total=1/readable=1/hash_matches=1，带真实产物） | 通过 |
| 反向 1：`ok=False` + `problems` 空（total=0） | 抛，消息含 `integrity_unverifiable` |
| 反向 2：`ok=False` + `problems` 非空 | 抛，消息保留原 problem 文本 |
| 反向 3：`ok=True` 但 evidence 复走发现问题 | 仍抛（既有用例复走） |
| 反向 4：`pack.integrity is None` | 本轮保持既有行为（不新增拒绝），用例显式断言「无 integrity 字段不因本条规则拒绝」，避免把未修分支写成已修 |

断言只新增/收紧，不删除、不 skip。

## 边界

- 只改 `src/vulnagent/cases/case_pack.py` 与 `tests/unit/test_stage_f_report_and_case_pack.py`。
- 不碰 `research/`、`sandbox/`、`fuzz/`、`native_parser` 等其它会话在改的文件。
- 不改 `.env`、settings 默认值、授权边界、`verification/` 判定分支；不跑 Docker、不装依赖、不做任何 git 写操作。

## 复核记录（本次，2026-11-05）

- 实现状态：fail-closed 分支已随提交 `d2f67e8` 落地（`case_pack.py:343-358`），本次复核 `case_pack.py` 改动 0 行，不重复修改。
- 探针（同一命令）两次结果：修复前 `ok=False problems=() raised=False`；当前工作区 `raised=True` 且问题含 `integrity_unverifiable`。
- 可疑组合「空 `evidence` + 手工声明 `IntegrityReport(total=1, readable=1, hash_matches=1)`」实测仍通过；生产路径 `build_case_pack` 自行计算 integrity，不会产生该组合。已用 `test_claimed_ok_integrity_with_no_evidence_still_passes` 如实记录，本轮不修。
- 全局调用方检索 `validate_case_pack_or_raise`：生产唯一调用方 `src/vulnagent/report/generator.py:1095` 以 `try/except CasePackValidationError` 读取 `validated/validation_problems`，无任何依赖「空包静默通过」的分支；测试调用方 `tests/unit/test_project_replay.py:318` 使用真实产物证据，语义不变。

