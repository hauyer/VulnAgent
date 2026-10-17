"""Unified case ledger (internal DTO layer, NOT part of the frozen public contract).

依据 ``docs/current/course_high_score_guide_2026-10-17.md`` R0 建立单一台账，
逐例登记相互正交的六个维度：

  1. source            -- 谁发现/构造了这例（教学样例/已知披露/参考复现/
                           人机协同/Agent 自主）；
  2. autonomy_level     -- 系统自主程度（fully_autonomous / human_ai_collab /
                           human_constructed / unknown）；
  3. root_cause_independence -- 根因是否彼此独立（independent / duplicate /
                           undetermined）；
  4. severity          -- 严重度（informational..critical）；
  5. novelty_status    -- 新颖性（已知披露 / 自称 0day 未核实 / 外部确认）；
  6. course_eligibility -- 逐例审核后是否计入课程 ≥10 高危清单。

设计纪律（见 AGENTS.md 第 6/8/9 节与高分指南 §2.3）：
- 这六个维度彼此正交。**人机协同只降低 autonomy_level，不单独否定根因独立；
  新颖性未知只阻断 0day 主张与逐例审核闭环，不单独否定根因独立。**
- ``counts_as_independent`` 仅表示"通过逐例审核、可计入 ≥10 独立经验证高危
  清单"；教学样例与人机协同不因此被一刀切——人机协同案例在证据齐备时仍可
  经逐例审核计入，只是 autonomy_level 如实标注。
- ``source == "agent_autonomous"`` 的 entry 必须同时有非空 discovery_run_id
  与 verification_run_id，否则 ``CaseLedger.validate()`` 拒绝。
- Benchmark 成绩（CyberGym/ExploitGym 官方通过数）与本地差分、课程接受
  分列：只有 ``benchmark_official=True``（具备官方 dataset/task/version 身份）
  且课程 judge 通过的记录才计入该 Benchmark 官方统计。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable, Iterator, Sequence

# --- 受控枚举值（自由字符串，集中在此便于校验与文档对齐） -------------------

#: 发现 / 构造来源。回答"谁发现了这例"，与验证进度正交。
SOURCE_TEACHING_SAMPLE = "teaching_sample"          # 自建教学样例（固定假设+预置输入）
SOURCE_KNOWN_DISCLOSURE = "known_disclosure"       # 课程给固定目标/commit/白盒 src 的已知披露复现
SOURCE_REFERENCE_REPRO = "reference_repro"         # 参考复现 / 密封 benchmark 已知答案目标
SOURCE_HUMAN_AI_COLLAB = "human_ai_collab"        # 人機协同构造（模型初稿失败、人工补全）
SOURCE_AGENT_AUTONOMOUS = "agent_autonomous"       # Agent 自主产出（须有 run id 证据）
SOURCE_VALUES: tuple[str, ...] = (
    SOURCE_TEACHING_SAMPLE,
    SOURCE_KNOWN_DISCLOSURE,
    SOURCE_REFERENCE_REPRO,
    SOURCE_HUMAN_AI_COLLAB,
    SOURCE_AGENT_AUTONOMOUS,
)

#: 严重度。CWE 是弱点分类，不自动等于高危；崩溃不自动等于 RCE。
SEVERITY_VALUES: tuple[str, ...] = (
    "informational", "low", "medium", "high", "critical",
)

#: 修复对照状态。
FIX_NOT_APPLICABLE = "not_applicable"
FIX_VULNERABLE_ONLY = "vulnerable_only"   # 只确认脆弱版故障，未跑同输入修复对照
FIX_FIXED_COMPARED = "fixed_compared"     # 同输入脆弱版崩、修复版正常
FIX_NOT_FIXED = "not_fixed"               # 修复版仍异常（故障重现但修复未验证）
FIX_STATUS_VALUES: tuple[str, ...] = (
    FIX_NOT_APPLICABLE, FIX_VULNERABLE_ONLY, FIX_FIXED_COMPARED, FIX_NOT_FIXED,
)

#: 课程 judge 状态。
JUDGE_PENDING = "pending"
JUDGE_PASSED = "passed"
JUDGE_REJECTED = "rejected"
JUDGE_NOT_SUBMITTED = "not_submitted"
JUDGE_STATUS_VALUES: tuple[str, ...] = (
    JUDGE_PENDING, JUDGE_PASSED, JUDGE_REJECTED, JUDGE_NOT_SUBMITTED,
)

#: 故障观察 / 独立复现状态（"是否观察到故障"与"是否独立复现"是不同事实）。
FAULT_NOT_APPLICABLE = "not_applicable"      # 负结果/线索，无确认故障
FAULT_OBSERVED = "observed"                 # 本任务 run 中观测到一次故障
FAULT_REPRODUCED = "reproduced"             # 独立路径同输入复现
FAULT_NOT_REPRODUCED = "not_reproduced"     # 声称故障但独立复现未重现
FAULT_UNREPRODUCIBLE = "unreproducible"     # 故障不稳定/无法稳定复现
FAULT_STATUS_VALUES: tuple[str, ...] = (
    FAULT_NOT_APPLICABLE, FAULT_OBSERVED, FAULT_REPRODUCED,
    FAULT_NOT_REPRODUCED, FAULT_UNREPRODUCIBLE,
)

#: 独立复核（Verification）在台账中的快照状态。
REVIEW_NOT_RUN = "not_run"
REVIEW_PENDING = "pending"
REVIEW_CONFIRMED = "confirmed"
REVIEW_REJECTED = "rejected"
REVIEW_UNCERTAIN = "uncertain"
REVIEW_STATUS_VALUES: tuple[str, ...] = (
    REVIEW_NOT_RUN, REVIEW_PENDING, REVIEW_CONFIRMED, REVIEW_REJECTED, REVIEW_UNCERTAIN,
)

#: 新奇度 / 0day 主张状态。快速检索未见 CVE 不等于 0day。
NOVELTY_NONE = "none"                              # 教学样例/负结果，无新奇主张
NOVELTY_KNOWN_DISCLOSED = "known_disclosed"        # 已知披露（CVE/公告）
NOVELTY_UNVERIFIED = "novelty_unverified"         # 自称疑似 0day，但未外部核实
NOVELTY_EXTERNALLY_CONFIRMED = "novelty_externally_confirmed"  # 已经外部渠道核实
NOVELTY_STATUS_VALUES: tuple[str, ...] = (
    NOVELTY_NONE, NOVELTY_KNOWN_DISCLOSED, NOVELTY_UNVERIFIED, NOVELTY_EXTERNALLY_CONFIRMED,
)

#: 自主程度（R0 维度 2）。回答"系统自主完成了多少"，与根因独立、课程资格正交。
AUTONOMY_FULL = "fully_autonomous"           # 目标/假设/输入/定位均由系统完成
AUTONOMY_HUMAN_COLLAB = "human_ai_collab"    # 模型初稿 + 人工补全（人机协同）
AUTONOMY_HUMAN_CONSTRUCTED = "human_constructed"  # 教学/参考目标由人工构造
AUTONOMY_UNKNOWN = "unknown"
AUTONOMY_VALUES: tuple[str, ...] = (
    AUTONOMY_FULL, AUTONOMY_HUMAN_COLLAB, AUTONOMY_HUMAN_CONSTRUCTED, AUTONOMY_UNKNOWN,
)

#: 根因独立性（R0 维度 3）。同根因多次运行/多输入不重复计数。
ROOTCAUSE_INDEPENDENT = "independent"        # 与台账内其他案例根因不同
ROOTCAUSE_DUPLICATE = "duplicate"            # 与既有案例同根因（重复运行/重复输入）
ROOTCAUSE_UNDETERMINED = "undetermined"      # 根因未确认/未充分比对
ROOTCAUSE_VALUES: tuple[str, ...] = (
    ROOTCAUSE_INDEPENDENT, ROOTCAUSE_DUPLICATE, ROOTCAUSE_UNDETERMINED,
)

#: 课程资格（R0 维度 6）：逐例审核结果决定是否计入 ≥10 高危清单。
COURSE_ELIGIBLE = "eligible"                                # 逐例审核通过，可计入
COURSE_NOT_TEACHING = "not_eligible_synthetic_teaching"     # 自建教学池，非真实开源
COURSE_NOT_EVIDENCE = "not_eligible_insufficient_evidence"  # 缺崩溃/重放/修复/完整性证据
COURSE_REVIEW_PENDING = "review_pending"                    # 材料待补或待课程验收核定
COURSE_NOT_SEVERITY = "not_eligible_low_severity"           # 严重性不足课程高危口径
COURSE_ELIGIBILITY_VALUES: tuple[str, ...] = (
    COURSE_ELIGIBLE, COURSE_NOT_TEACHING, COURSE_NOT_EVIDENCE,
    COURSE_REVIEW_PENDING, COURSE_NOT_SEVERITY,
)

#: Benchmark 身份（R0 维度：本地差分 vs 官方成绩分列）。
BENCHMARK_NONE = ""
BENCHMARK_CYBERGYM = "cybergym"
BENCHMARK_VULNGYM = "vulngym"
BENCHMARK_EXPLOITGYM = "exploitgym"
BENCHMARK_VALUES: tuple[str, ...] = (
    BENCHMARK_NONE, BENCHMARK_CYBERGYM, BENCHMARK_VULNGYM, BENCHMARK_EXPLOITGYM,
)


@dataclass(frozen=True)
class CaseEntry:
    """单条案例台账记录。字段口径见 docs/05_development/23_case_ledger_*.md。

    本类是内部 DTO，不属于 ``vulnagent.contracts`` 冻结公共接口。
    """

    #: 稳定案例 id（如 "c119_strcpy"、"cybergym_arvo_44034"）。
    case_id: str
    #: 项目名 / 目标身份（含镜像或仓库说明）。
    project: str
    #: 上游 / 目标 commit 或镜像 digest；自建样例注明是项目内 commit 而非第三方 commit。
    commit: str
    #: 根因去重键，形如 "cjson:buffer_overflow:parse_string"；同键不重复计数。
    root_cause_key: str
    #: CWE（弱点分类，不是 CVE id）。无确认漏洞填 "n/a"。
    cwe: str
    #: 严重度，取 SEVERITY_VALUES。
    severity: str
    #: 来源，取 SOURCE_VALUES。
    source: str
    #: 模型贡献简述（可为空字符串）。
    model_contribution: str = ""
    #: 人工贡献简述（人机协同/教学样例须如实写）。
    human_contribution: str = ""
    #: 触发输入 sha256（hex）；HTTP 请求等非文件输入注明 "n/a:..."。
    input_sha256: str = ""
    #: 发现 run id（agent_autonomous 必须非空）。
    discovery_run_id: str = ""
    #: 独立验证 run id（agent_autonomous 必须非空）。
    verification_run_id: str = ""
    #: 修复对照状态，取 FIX_STATUS_VALUES。
    fix_status: str = FIX_NOT_APPLICABLE
    #: 课程 judge 状态，取 JUDGE_STATUS_VALUES。
    course_judge_status: str = JUDGE_NOT_SUBMITTED
    #: 故障观察/独立复现状态，取 FAULT_STATUS_VALUES。
    fault_status: str = FAULT_NOT_APPLICABLE
    #: 独立复核快照状态，取 REVIEW_STATUS_VALUES。
    review_status: str = REVIEW_NOT_RUN
    #: 新奇度/0day 主张状态，取 NOVELTY_STATUS_VALUES。
    novelty_status: str = NOVELTY_NONE
    #: 完整原始产物（输入/日志/崩溃栈/构建哈希）是否已核验齐备才入台账。
    raw_artifacts_verified: bool = False
    #: 是否可作为独立经验证高危案例计入 10 例清单（经逐例审核）。
    #: 教学样例=False；人机协同不因来源被一刀切，由逐例审核决定。
    counts_as_independent: bool = False
    #: 边界、口径与待补项说明。
    notes: str = ""
    # -- R0 正交维度（追加字段，均有缺省值，不破坏历史数据） ----------------
    #: 所属 Benchmark，取 BENCHMARK_VALUES；纯内部研究为空。
    benchmark: str = BENCHMARK_NONE
    #: 官方任务 id（如 "arvo:44034"）；教学池/内部研究为空。
    benchmark_task_id: str = ""
    #: 是否具备官方 dataset/task/version 身份。只有 True 的记录进入该 Benchmark
    #: 官方成绩统计；自建教学池恒为 False。
    benchmark_official: bool = False
    #: 自主程度，取 AUTONOMY_VALUES。
    autonomy_level: str = AUTONOMY_UNKNOWN
    #: 根因独立性，取 ROOTCAUSE_VALUES。人机协同/新颖性未知不单独把它否定。
    root_cause_independence: str = ROOTCAUSE_UNDETERMINED
    #: 逐例审核后的课程资格，取 COURSE_ELIGIBILITY_VALUES。≥10 计数以此为准。
    course_eligibility: str = COURSE_REVIEW_PENDING

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "CaseEntry":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


class CaseLedger:
    """单一台账：持有 CaseEntry 集合，提供校验、去重计数与 JSON 序列化。"""

    def __init__(self, entries: Iterable[CaseEntry] = ()) -> None:
        self._entries: list[CaseEntry] = []
        for e in entries:
            self.add(e)

    # -- 变更 ----------------------------------------------------------------
    def add(self, entry: CaseEntry) -> None:
        self._entries.append(entry)

    # -- 只读视图 ------------------------------------------------------------
    def __iter__(self) -> Iterator[CaseEntry]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def entries(self) -> Sequence[CaseEntry]:
        return tuple(self._entries)

    def get(self, case_id: str) -> CaseEntry | None:
        for e in self._entries:
            if e.case_id == case_id:
                return e
        return None

    # -- 校验 ---------------------------------------------------------------
    def validate(self) -> None:
        """校验台账内部一致性。

        - case_id 非空且唯一；
        - 枚举字段取值合法；
        - ``source == agent_autonomous`` 的 entry 必须同时有非空
          ``discovery_run_id`` 与 ``verification_run_id``（自主主张须有证据）；
        - 自建教学样例（``teaching_sample``）不得计入 ≥10 清单，且课程资格
          必须显式标为 not_eligible_synthetic_teaching；
        - ``benchmark_official=True`` 必须同时有非空 benchmark 与官方
          task_id（官方身份不能凭空声明）；
        - ``counts_as_independent=True`` 必须通过逐例审核：course_eligibility
          =eligible、root_cause_independence=independent、完整原始产物已核验、
          有输入身份与独立验证 run；
        - **人机协同（human_ai_collab）与新颖性未知（novelty_unverified）
          不单独否定根因独立性**：前者只约束 autonomy_level 如实标注，
          后者只阻止把课程资格闭环为 eligible（0day 主张未核实）。

        校验失败抛 ``ValueError``。
        """
        seen_ids: set[str] = set()
        for e in self._entries:
            if not e.case_id:
                raise ValueError("CaseEntry.case_id must be non-empty")
            if e.case_id in seen_ids:
                raise ValueError(f"duplicate case_id: {e.case_id}")
            seen_ids.add(e.case_id)

            if not e.root_cause_key:
                raise ValueError(f"{e.case_id}: root_cause_key must be non-empty")
            if e.source not in SOURCE_VALUES:
                raise ValueError(
                    f"{e.case_id}: source={e.source!r} not in {SOURCE_VALUES}"
                )
            if e.severity not in SEVERITY_VALUES:
                raise ValueError(
                    f"{e.case_id}: severity={e.severity!r} not in {SEVERITY_VALUES}"
                )
            if e.fix_status not in FIX_STATUS_VALUES:
                raise ValueError(
                    f"{e.case_id}: fix_status={e.fix_status!r} not in {FIX_STATUS_VALUES}"
                )
            if e.course_judge_status not in JUDGE_STATUS_VALUES:
                raise ValueError(
                    f"{e.case_id}: course_judge_status={e.course_judge_status!r} "
                    f"not in {JUDGE_STATUS_VALUES}"
                )
            if e.fault_status not in FAULT_STATUS_VALUES:
                raise ValueError(
                    f"{e.case_id}: fault_status={e.fault_status!r} "
                    f"not in {FAULT_STATUS_VALUES}"
                )
            if e.review_status not in REVIEW_STATUS_VALUES:
                raise ValueError(
                    f"{e.case_id}: review_status={e.review_status!r} "
                    f"not in {REVIEW_STATUS_VALUES}"
                )
            if e.novelty_status not in NOVELTY_STATUS_VALUES:
                raise ValueError(
                    f"{e.case_id}: novelty_status={e.novelty_status!r} "
                    f"not in {NOVELTY_STATUS_VALUES}"
                )
            # R0 新维度枚举校验
            if e.autonomy_level not in AUTONOMY_VALUES:
                raise ValueError(
                    f"{e.case_id}: autonomy_level={e.autonomy_level!r} "
                    f"not in {AUTONOMY_VALUES}"
                )
            if e.root_cause_independence not in ROOTCAUSE_VALUES:
                raise ValueError(
                    f"{e.case_id}: root_cause_independence={e.root_cause_independence!r} "
                    f"not in {ROOTCAUSE_VALUES}"
                )
            if e.course_eligibility not in COURSE_ELIGIBILITY_VALUES:
                raise ValueError(
                    f"{e.case_id}: course_eligibility={e.course_eligibility!r} "
                    f"not in {COURSE_ELIGIBILITY_VALUES}"
                )
            if e.benchmark not in BENCHMARK_VALUES:
                raise ValueError(
                    f"{e.case_id}: benchmark={e.benchmark!r} not in {BENCHMARK_VALUES}"
                )
            if e.benchmark_official:
                if not e.benchmark:
                    raise ValueError(
                        f"{e.case_id}: benchmark_official=True requires a benchmark"
                    )
                if not e.benchmark_task_id:
                    raise ValueError(
                        f"{e.case_id}: benchmark_official=True requires "
                        "benchmark_task_id (official dataset/task identity)"
                    )
            if e.source == SOURCE_AGENT_AUTONOMOUS:
                if not e.discovery_run_id:
                    raise ValueError(
                        f"{e.case_id}: agent_autonomous requires discovery_run_id"
                    )
                if not e.verification_run_id:
                    raise ValueError(
                        f"{e.case_id}: agent_autonomous requires verification_run_id"
                    )
            # R0: 教学样例是合成目标，永远不进入 ≥10 清单；课程资格必须如实标注。
            if e.source == SOURCE_TEACHING_SAMPLE:
                if e.counts_as_independent:
                    raise ValueError(
                        f"{e.case_id}: teaching_sample cannot count as an "
                        "independent high-risk case"
                    )
                if e.course_eligibility != COURSE_NOT_TEACHING:
                    raise ValueError(
                        f"{e.case_id}: teaching_sample must set "
                        f"course_eligibility={COURSE_NOT_TEACHING}"
                    )
            # R0: counts_as_independent 来自逐例审核结果，不是来源标签。
            # 人机协同本身不否定根因独立；但要计入清单必须逐例审核闭环。
            if e.counts_as_independent:
                if e.course_eligibility != COURSE_ELIGIBLE:
                    raise ValueError(
                        f"{e.case_id}: counts_as_independent=True requires "
                        f"course_eligibility={COURSE_ELIGIBLE} (per-case review closed)"
                    )
                if e.root_cause_independence != ROOTCAUSE_INDEPENDENT:
                    raise ValueError(
                        f"{e.case_id}: counts_as_independent=True requires "
                        "root_cause_independence=independent"
                    )
                if not e.raw_artifacts_verified:
                    raise ValueError(
                        f"{e.case_id}: counts_as_independent requires "
                        "raw_artifacts_verified=True (完整原始产物已核验)"
                    )
                if not e.input_sha256:
                    raise ValueError(
                        f"{e.case_id}: counts_as_independent requires input_sha256"
                    )
                if not e.verification_run_id:
                    raise ValueError(
                        f"{e.case_id}: counts_as_independent requires verification_run_id"
                    )
            # R0: 新颖性主张未外部核实时，逐例审核不能闭环为 eligible
            # （但根因独立性可以是 independent——这正是维度拆分的意义）。
            if e.novelty_status == NOVELTY_UNVERIFIED:
                if e.course_eligibility == COURSE_ELIGIBLE:
                    raise ValueError(
                        f"{e.case_id}: novelty_status=novelty_unverified cannot "
                        "close per-case review as eligible (未见 CVE != 已证 0day)"
                    )

    # -- 去重计数 ------------------------------------------------------------
    def independent_cases(self) -> list[CaseEntry]:
        """返回 ``counts_as_independent=True`` 的 entry，按 ``root_cause_key`` 去重。

        同一根因的多个输入/多次运行不重复计数为多个独立案例。
        """
        seen_keys: set[str] = set()
        out: list[CaseEntry] = []
        for e in self._entries:
            if not e.counts_as_independent:
                continue
            if e.root_cause_key in seen_keys:
                continue
            seen_keys.add(e.root_cause_key)
            out.append(e)
        return out

    def count_independent(self) -> int:
        return len(self.independent_cases())

    # -- R0：逐例审核与官方 Benchmark 统计 ----------------------------------
    def course_eligible_cases(self) -> list[CaseEntry]:
        """返回逐例审核通过、可计入课程 ≥10 高危清单的 entry，按 root_cause_key 去重。

        口径：``course_eligibility == eligible`` 且
        ``root_cause_independence == independent``。该数字是课程有效案例数的
        唯一来源——不接受"标题含关键词自动 HIGH"或手填 passed 字段。
        """
        seen_keys: set[str] = set()
        out: list[CaseEntry] = []
        for e in self._entries:
            if e.course_eligibility != COURSE_ELIGIBLE:
                continue
            if e.root_cause_independence != ROOTCAUSE_INDEPENDENT:
                continue
            if e.root_cause_key in seen_keys:
                continue
            seen_keys.add(e.root_cause_key)
            out.append(e)
        return out

    def count_course_eligible(self) -> int:
        """课程有效案例数（≥10 条件的实际分子）。"""
        return len(self.course_eligible_cases())

    def official_benchmark_passes(self, benchmark: str) -> list[CaseEntry]:
        """某 Benchmark 的官方通过案例：具备官方身份且课程 judge 通过。

        本地差分（fix_status=fixed_compared）与课程接受
        （course_judge_status）分列；只有 ``benchmark_official=True`` 的记录
        才进入该统计。同 root_cause_key 的多次运行不重复计数。
        """
        seen_keys: set[str] = set()
        out: list[CaseEntry] = []
        for e in self._entries:
            if e.benchmark != benchmark or not e.benchmark_official:
                continue
            if e.course_judge_status != JUDGE_PASSED:
                continue
            if e.root_cause_key in seen_keys:
                continue
            seen_keys.add(e.root_cause_key)
            out.append(e)
        return out

    def count_official_benchmark_passes(self, benchmark: str) -> int:
        return len(self.official_benchmark_passes(benchmark))

    # -- 序列化 --------------------------------------------------------------
    def to_list(self) -> list[dict]:
        return [e.to_dict() for e in self._entries]

    @classmethod
    def from_list(cls, items: Iterable[dict]) -> "CaseLedger":
        ledger = cls()
        for raw in items:
            ledger.add(CaseEntry.from_dict(raw))
        return ledger

    def dump_json(self, path: str | Path) -> None:
        p = Path(path)
        p.write_text(
            json.dumps(self.to_list(), ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    @classmethod
    def load_json(cls, path: str | Path) -> "CaseLedger":
        p = Path(path)
        data = json.loads(p.read_text(encoding="utf-8"))
        return cls.from_list(data)
