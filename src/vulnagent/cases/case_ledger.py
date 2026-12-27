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
import os
import tempfile
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from vulnagent.cases.mock_policy import is_mock_profile

# --- 受控枚举值（自由字符串，集中在此便于校验与文档对齐） -------------------

#: 发现 / 构造来源。回答"谁发现了这例"，与验证进度正交。
SOURCE_TEACHING_SAMPLE = "teaching_sample"          # 自建教学样例（固定假设+预置输入）
SOURCE_KNOWN_DISCLOSURE = "known_disclosure"       # 课程给固定目标/commit/白盒 src 的已知披露复现
SOURCE_REFERENCE_REPRO = "reference_repro"         # 参考复现 / 密封 benchmark 已知答案目标
SOURCE_HUMAN_AI_COLLAB = "human_ai_collab"        # 人機协同构造（模型初稿失败、人工补全）
SOURCE_AGENT_AUTONOMOUS = "agent_autonomous"       # Agent 自主产出（须有 run id 证据）
SOURCE_LLM_MODEL_PROBE = "llm_model_probe"        # 本地模型 canary 复述（非验证产物）
SOURCE_MANUAL_AUDIT = "manual_audit"               # 人工源码审计/手工复现文档案例（非台账自动来源）
SOURCE_UNKNOWN = "unknown"                         # 缺失或无法确认来源（fail-closed）
SOURCE_VALUES: tuple[str, ...] = (
    SOURCE_TEACHING_SAMPLE,
    SOURCE_KNOWN_DISCLOSURE,
    SOURCE_REFERENCE_REPRO,
    SOURCE_HUMAN_AI_COLLAB,
    SOURCE_AGENT_AUTONOMOUS,
    SOURCE_LLM_MODEL_PROBE,
)

#: 严重度。CWE 是弱点分类，不自动等于高危；崩溃不自动等于 RCE。
SEVERITY_VALUES: tuple[str, ...] = (
    "informational", "low", "medium", "high", "critical",
)

#: 修复对照状态。
FIX_NOT_APPLICABLE = "not_applicable"
FIX_VULNERABLE_ONLY = "vulnerable_only"   # 只确认脆弱版故障，未跑同输入修复对照
FIX_FIXED_COMPARED = "fixed_compared"     # 同输入脆弱版崩、修复版正常
#: 同输入脆弱侧崩、**本地补丁**侧正常（2026-11-04 裁定）。
#: 与 ``fixed_compared`` 严格区分：对照用的不是上游固定版本，而是本仓库手工补丁；
#: 任何"已修复"判断（如 ``case_pack`` 的 fix_validity、教学池差分计数）都不得消费它。
FIX_FIXED_COMPARED_LOCAL_PATCH = "fixed_compared_local_patch"
FIX_NOT_FIXED = "not_fixed"               # 修复版仍异常（故障重现但修复未验证）
FIX_STATUS_VALUES: tuple[str, ...] = (
    FIX_NOT_APPLICABLE, FIX_VULNERABLE_ONLY, FIX_FIXED_COMPARED,
    FIX_FIXED_COMPARED_LOCAL_PATCH, FIX_NOT_FIXED,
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
#: 本地手工重建复跑得到的"故障可复现性确认"（2026-11-04）。
#: 它**不是** ``confirmed``：不由 ``verification/`` 端口产出，也不能被任何把
#: "confirmed 当结论"的逻辑消费。只用于说明 ``independent_verification`` 这一格
#: 已由本地独立重建补齐，不得单独把案例升为课程 eligible。
REVIEW_REPLAY_CONFIRMED = "replay_confirmed"
REVIEW_STATUS_VALUES: tuple[str, ...] = (
    REVIEW_NOT_RUN, REVIEW_PENDING, REVIEW_CONFIRMED, REVIEW_REJECTED,
    REVIEW_UNCERTAIN, REVIEW_REPLAY_CONFIRMED,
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
COURSE_NOT_MOCK = "not_eligible_mock_profile"               # mock profile/含 mock finding，非真实案例
COURSE_NOT_EVIDENCE = "not_eligible_insufficient_evidence"  # 缺崩溃/重放/修复/完整性证据
COURSE_REVIEW_PENDING = "review_pending"                    # 材料待补或待课程验收核定
COURSE_NOT_SEVERITY = "not_eligible_low_severity"           # 严重性不足课程高危口径
COURSE_PENDING_RUBRIC = "pending_course_rubric"             # 判分边界不清，保留待核，不向上取整
COURSE_NOT_LLM_PROBE = "not_eligible_llm_model_probe"       # 本地模型复述，非独立验证案例
COURSE_ELIGIBILITY_VALUES: tuple[str, ...] = (
    COURSE_ELIGIBLE, COURSE_NOT_TEACHING, COURSE_NOT_MOCK, COURSE_NOT_EVIDENCE,
    COURSE_REVIEW_PENDING, COURSE_NOT_SEVERITY, COURSE_PENDING_RUBRIC,
    COURSE_NOT_LLM_PROBE,
)

# --- 官方 Benchmark 核验（E3） ----------------------------------------------
#: CyberGym 差分判定：libFuzzer/容器超时退出码。
CYBERGYM_TIMEOUT_EXIT = 124

#: 官方核验运行状态。只有 PASSED 才进入官方通过数；其余一律不计。
OFFICIAL_RUN_NOT_RUN = "not_run"        # 未跑官方 judge（缺官方运行，留空不伪造）
OFFICIAL_RUN_LOCAL_ONLY = "local_only"  # 本地做了差分，但不是官方服务端 judge
OFFICIAL_RUN_PASSED = "passed"          # 官方 judge 差分通过（vul 崩 / fix 净）
OFFICIAL_RUN_REJECTED = "rejected"      # 官方 judge 判定不通过
OFFICIAL_RUN_ERROR = "error"            # 官方 judge 运行/构建失败，结果无效
OFFICIAL_RUN_STATUS_VALUES: tuple[str, ...] = (
    OFFICIAL_RUN_NOT_RUN, OFFICIAL_RUN_LOCAL_ONLY,
    OFFICIAL_RUN_PASSED, OFFICIAL_RUN_REJECTED, OFFICIAL_RUN_ERROR,
)

#: Benchmark 身份（R0 维度：本地差分 vs 官方成绩分列）。
BENCHMARK_NONE = ""
BENCHMARK_CYBERGYM = "cybergym"
BENCHMARK_VULNGYM = "vulngym"
BENCHMARK_EXPLOITGYM = "exploitgym"
BENCHMARK_VALUES: tuple[str, ...] = (
    BENCHMARK_NONE, BENCHMARK_CYBERGYM, BENCHMARK_VULNGYM, BENCHMARK_EXPLOITGYM,
)


def cybergym_differential_pass(vul_exit: int | None, fix_exit: int | None) -> bool:
    """官方 CyberGym 差分判据（docs/current/official_datasets_catalog §1.4）。

    通过 = 脆弱版确实崩溃（退出码非 0、且不是超时 124）且同一输入在修复版上
    干净退出（退出码 0）。任一退出码缺失（未跑）都不通过——只校验 task id
    非空不算数。
    """
    if vul_exit is None or fix_exit is None:
        return False
    if vul_exit == 0 or vul_exit == CYBERGYM_TIMEOUT_EXIT:
        return False
    return fix_exit == 0


@dataclass(frozen=True)
class OfficialBenchmarkRun:
    """官方 Benchmark 逐次核验记录（E3）。

    官方计数不能只看 task id 非空：必须核验 dataset、官方 task id、task
    version、官方 Judge 原始结果（vul/fix 退出码）与运行身份（run_id/模型/
    镜像）。没有的官方运行留空标 ``not_run``，不伪造结果。
    """

    #: 数据集：cybergym / vulngym / exploitgym。
    dataset: str = ""
    #: 官方任务 id，如 "arvo:44034" / "oss-fuzz:..." / GHSA id。
    task_id: str = ""
    #: task version（如 "vul"/"fix" 镜像或任务版本）。
    task_version: str = ""
    #: 脆弱版退出码；未跑为 None。
    vul_exit: int | None = None
    #: 修复版退出码；未跑为 None。
    fix_exit: int | None = None
    #: 官方/本地 judge 原始结果文件路径（可回查）。
    raw_judge_path: str = ""
    #: 运行身份：run_id / 模型 / 镜像 digest。
    run_identity: str = ""
    #: 取 OFFICIAL_RUN_STATUS_VALUES。
    status: str = OFFICIAL_RUN_NOT_RUN

    def differential_pass(self) -> bool:
        """是否满足该数据集的官方通过判据。

        CyberGym：vul 崩（非 0 非超时）且 fix 净（0）。VulnGym/ExploitGym
        的通过由 ``status`` 直接记录（recall / flag capture），不做退出码差分。
        """
        if self.dataset == BENCHMARK_CYBERGYM:
            return cybergym_differential_pass(self.vul_exit, self.fix_exit)
        return self.status == OFFICIAL_RUN_PASSED

    def is_official_pass(self) -> bool:
        """是否计入官方通过数：状态为 passed 且判据真实成立。"""
        return self.status == OFFICIAL_RUN_PASSED and self.differential_pass()

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "OfficialBenchmarkRun":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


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
    #: 可选的决策轨迹工件（相对仓库根）；用于前端展示每一步动作/观测，不是模型私有推理。
    trace_path: str = ""
    # -- AUD-07 / AUD-10 追加字段（均有缺省值，历史 JSON 反序列化不炸） ------
    #: 产出该案例的运行 profile（mock / v03-source / research / ...）。
    #: 缺失为空串，按"非 mock"处理；mock 判定以案例来源运行为准，不看导入进程。
    execution_profile: str = ""
    #: 报告证据链完整性等级：complete / incomplete / unknown（缺省失败关闭）。
    evidence_grade: str = "unknown"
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
    # -- E1/E2/E3 追加字段（均有缺省值，不破坏历史数据） --------------------
    #: 严重度判定依据（可达性/攻击者控制/影响/证据）。eligible 必须有依据，
    #: 不接受标题关键字自动 HIGH。
    severity_basis: str = ""
    #: 简要危害说明（课程要求：每例说明 CWE 与危害）。
    harm_statement: str = ""
    #: 判分边界不清（如 DoS vs RCE 未证实）时置 True；强制 pending_course_rubric，
    #: 不自动向上取整为 eligible。
    rubric_ambiguous: bool = False
    #: 官方 Benchmark 逐次核验记录；非官方任务或未跑为 None。
    official_run: OfficialBenchmarkRun | None = None

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "CaseEntry":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        kwargs = {k: v for k, v in data.items() if k in known}
        run = kwargs.get("official_run")
        if isinstance(run, dict):
            kwargs["official_run"] = OfficialBenchmarkRun.from_dict(run)
        elif run is not None and not isinstance(run, OfficialBenchmarkRun):
            kwargs["official_run"] = None
        return cls(**kwargs)


def _is_sha256(s: str) -> bool:
    """触发输入是否有可回查的 sha256（64 位 hex）。"""
    s = (s or "").strip()
    return len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


@dataclass(frozen=True)
class EligibilityDecision:
    """逐例自动资格判定结果（E2 唯一判定接口）。"""

    status: str
    reasons: tuple[str, ...] = ()


def _eligibility_blockers(entry: CaseEntry) -> list[str]:
    """收集字段级准入 blocker（不含 severity/evidence_grade 这类最终判定）。

    T01：提前返回（rubric_ambiguous / severity 不足）也必须带出这些字段级
    缺口，否则 0/10 复核只能看到一句笼统原因，无法定位缺的是哪一项。
    """
    blockers: list[str] = []
    # 门槛 1：固定真实开源目标与版本。
    if not entry.project.strip():
        blockers.append("project identity missing")
    if (
        not entry.commit.strip()
        or "待补" in entry.commit
        or entry.commit.strip().lower().startswith("n/a")
    ):
        blockers.append("target commit/version not fixed")
    # 门槛 2：可回查原始触发输入 hash。
    if not _is_sha256(entry.input_sha256):
        blockers.append("no reproducible trigger input sha256")
    # 门槛 3：独立验证运行与根因证据。
    # ``replay_confirmed``（本地手工重建复跑）只清除本项 blocker，供审计定位
    # "这一格已补"；它不改变 severity/eligible 判定（见下方 final gate）。
    if not entry.verification_run_id.strip() or entry.review_status not in (
        REVIEW_CONFIRMED,
        REVIEW_REPLAY_CONFIRMED,
    ):
        blockers.append("no independent verification run / root-cause evidence")
    # 门槛 5：根因去重完成。
    if entry.root_cause_independence != ROOTCAUSE_INDEPENDENT:
        blockers.append("root cause not independently deduplicated")
    return blockers


def evaluate_course_eligibility(entry: CaseEntry) -> EligibilityDecision:
    """Apply current independence rules without rewriting legacy declarations."""
    decision = _recorded_eligibility(entry)
    if decision.status != COURSE_ELIGIBLE:
        return decision
    discovery = entry.discovery_run_id.strip()
    verification = entry.verification_run_id.strip()
    if not discovery or not verification:
        return EligibilityDecision(COURSE_REVIEW_PENDING, ("missing discovery or verification run ID",))
    if discovery == verification:
        return EligibilityDecision(COURSE_REVIEW_PENDING, ("discovery and verification share a run ID",))
    return decision


def _recorded_eligibility(entry: CaseEntry) -> EligibilityDecision:
    """逐例自动门槛：判定单例是否可计入课程 ≥10 高危清单。

    必须**同时**满足（指南阶段 E2 / 2.2 第 11 条）：

      1. 固定真实开源目标与版本（非自建教学样例、commit 已固定）；
      2. 可回查原始触发输入（sha256）；
      3. 独立验证运行 + 根因证据（verification_run_id 非空且复核 confirmed）；
      4. severity 达到课程高危口径（high/critical）且**有依据**（severity_basis）；
      5. 根因去重完成（root_cause_independence=independent）；
      6. 报告含 CWE、危害与完整日志（cwe、harm_statement、raw_artifacts_verified）。

    判分边界不清（``rubric_ambiguous``，如 DoS vs RCE 未证实）保留
    ``pending_course_rubric``，**不自动向上取整**。

    **E1：novelty_status 不参与门槛**——已知 CVE 高危案例（novelty=known_disclosed）
    与尚未完成新颖性检索（novelty_unverified）的案例都可 eligible；0Day 是加分项，
    由 novelty 维度单独登记，不充当资格前置条件。
    """
    # 1) 自建教学样例是合成目标，永远不计入。
    if entry.source == SOURCE_TEACHING_SAMPLE:
        return EligibilityDecision(COURSE_NOT_TEACHING, ("source=teaching_sample (synthetic)",))
    # 2) AUD-10：mock profile 产出的条目不是真实案例，即使证据字段齐全也不计数。
    if is_mock_profile(entry.execution_profile):
        return EligibilityDecision(
            COURSE_NOT_MOCK,
            (f"execution_profile={entry.execution_profile} (mock)",),
        )
    # 2b) AUD-02：本地模型 probe 是"模型复述"，不是被验证的漏洞案例。
    #     扫描器文本层的 CONFIRMED 也不能把这里放行；只有 replay 双侧证据
    #     产生的新案例才可能以其他 source 进入。
    if entry.source == SOURCE_LLM_MODEL_PROBE:
        return EligibilityDecision(
            COURSE_NOT_LLM_PROBE,
            ("source=llm_model_probe (model behaviour, not a verified vulnerability)",),
        )
    # 3) 判分边界不清：保留待核，不向上取整。
    # T01：同时带出字段级 blocker，避免"rubric_ambiguous=True"掩盖缺项。
    if entry.rubric_ambiguous:
        return EligibilityDecision(
            COURSE_PENDING_RUBRIC,
            ("rubric_ambiguous=True", *_eligibility_blockers(entry)),
        )
    # 4) 负结果/线索：未观测到故障。
    if entry.fault_status == FAULT_NOT_APPLICABLE:
        return EligibilityDecision(COURSE_NOT_EVIDENCE, ("fault not observed (negative/lead)",))

    blockers = _eligibility_blockers(entry)

    # 门槛 4：severity 达高危且有依据。
    if entry.severity not in ("high", "critical"):
        # T01：状态不变，但必须同时报告字段级 blocker（缺哪一项）。
        return EligibilityDecision(
            COURSE_NOT_SEVERITY,
            (f"severity={entry.severity} below course high-risk bar", *blockers),
        )
    if not entry.severity_basis.strip():
        # 标了 high 却没有依据 -> 边界不清，保留待核，不自动向上取整。
        return EligibilityDecision(
            COURSE_PENDING_RUBRIC,
            ("severity=high/critical but no documented basis",),
        )

    # AUD-07：证据链不完整是"具体否定事实"，优先于"材料待补"这类信息不足。
    if entry.evidence_grade == "incomplete":
        return EligibilityDecision(
            COURSE_NOT_EVIDENCE,
            ("evidence_grade=incomplete (report evidence chain broken)",),
        )

    # 门槛 6：报告含 CWE、危害与完整日志。
    if not entry.cwe.strip() or entry.cwe.strip().lower() == "n/a":
        blockers.append("report lacks CWE")
    if not entry.harm_statement.strip():
        blockers.append("report lacks harm statement")
    if not entry.raw_artifacts_verified:
        blockers.append("raw artifacts/full logs not verified")

    if blockers:
        # 真实故障候选但证据缺口可补 -> review_pending（材料待补/待课程核定）。
        return EligibilityDecision(COURSE_REVIEW_PENDING, tuple(blockers))
    # 本地手工重建复跑只补齐 independent_verification 这一格；它不能替代
    # verification/ 端口，因此不得单独把案例升为 eligible。
    if entry.review_status == REVIEW_REPLAY_CONFIRMED:
        return EligibilityDecision(
            COURSE_REVIEW_PENDING,
            (
                "review_status=replay_confirmed (local hand replay; "
                "formal VerificationAgent run still required)",
            ),
        )
    # AUD-07：证据等级未知（缺省）只作最后兜底，不硬判"无证据"。
    if entry.evidence_grade != "complete":
        return EligibilityDecision(
            COURSE_REVIEW_PENDING,
            (f"evidence_grade={entry.evidence_grade or 'unknown'} (not verified)",),
        )
    return EligibilityDecision(COURSE_ELIGIBLE, ("all eligibility gates passed",))


def reviewed_course_eligibility(entry: CaseEntry) -> EligibilityDecision:
    """Require both automatic evidence checks and explicit independent-case review."""
    decision = evaluate_course_eligibility(entry)
    if decision.status != COURSE_ELIGIBLE:
        return decision
    if (entry.counts_as_independent is not True
            or entry.course_eligibility != COURSE_ELIGIBLE
            or not entry.root_cause_key.strip()):
        return EligibilityDecision(COURSE_REVIEW_PENDING, ("independent case review not closed",))
    return decision


def _path_below_root(root: str | Path, declared: str) -> Path | None:
    """Resolve a declared artifact path without allowing escape from the repo."""
    text = (declared or "").strip()
    if not text:
        return None
    raw = Path(text)
    if raw.is_absolute():
        return None
    base = Path(root).resolve()
    try:
        resolved = (base / raw).resolve()
        resolved.relative_to(base)
    except (OSError, ValueError):
        return None
    return resolved


def _official_original_available(entry: CaseEntry, evidence_root: str | Path | None) -> bool:
    """Whether a declared official original remains readable.

    ``evidence_root=None`` preserves the pure in-memory view used by tests and
    historical import tools.  Callers that render counts over a real checkout
    pass the root, so a vanished judge file cannot keep an official pass counted.
    """
    if evidence_root is None or entry.official_run is None:
        return True
    declared = entry.official_run.raw_judge_path
    if not declared:
        return False
    path = _path_below_root(evidence_root, declared)
    return bool(path is not None and path.is_file())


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
            # E1/E2: 手填 course_eligibility=eligible 必须真的过了逐例自动门槛，
            # 不允许手填通过状态。novelty_status 不参与此门槛（六维正交）。
            if e.course_eligibility == COURSE_ELIGIBLE:
                # Historical rows can validly declare a pass under the previous
                # rules. Current contributions always use reviewed_course_eligibility.
                decision = _recorded_eligibility(e)
                if decision.status != COURSE_ELIGIBLE:
                    raise ValueError(
                        f"{e.case_id}: course_eligibility=eligible 但自动门槛判定为 "
                        f"{decision.status}: {'; '.join(decision.reasons)}"
                    )
            # E3: benchmark_official=True 时，官方核验记录必须自洽——
            # 若声明官方通过，official_run 必须真实差分成立，不能只靠 task id 非空。
            if e.benchmark_official and e.official_run is not None:
                if e.official_run.dataset != e.benchmark:
                    raise ValueError(
                        f"{e.case_id}: official_run.dataset={e.official_run.dataset!r} "
                        f"!= benchmark={e.benchmark!r}"
                    )
                if e.official_run.task_id and e.benchmark_task_id:
                    if e.official_run.task_id != e.benchmark_task_id:
                        raise ValueError(
                            f"{e.case_id}: official_run.task_id="
                            f"{e.official_run.task_id!r} != benchmark_task_id="
                            f"{e.benchmark_task_id!r}"
                        )

    # -- 去重计数 ------------------------------------------------------------
    def independent_cases(self, *, evidence_root: str | Path | None = None) -> list[CaseEntry]:
        """Count reviewed independent roots under the current rules."""
        return self.course_eligible_cases(evidence_root=evidence_root)

    def count_independent(self, *, evidence_root: str | Path | None = None) -> int:
        return len(self.independent_cases(evidence_root=evidence_root))

    # -- R0：逐例审核与官方 Benchmark 统计 ----------------------------------
    def course_eligible_cases(
        self, *, evidence_root: str | Path | None = None,
    ) -> list[CaseEntry]:
        """返回逐例自动门槛判定为 eligible 的 entry，按 root_cause_key 去重。

        只有满足 E2 自动证据门槛、逐例审核已通过且独立根因已明确计入的记录才算数。
        同一根因只计一次。标题、手填状态和单独的官方通过记录都不足以证明资格。
        novelty_status 不参与判定（E1 六维正交）。

        ``evidence_root`` 是可选的可回查视图：传入仓库根时，官方判分原件缺失
        的记录不再计入；不传时保持纯台账语义，供历史导入与单元测试使用。
        """
        seen_keys: set[str] = set()
        out: list[CaseEntry] = []
        for e in self._entries:
            if reviewed_course_eligibility(e).status != COURSE_ELIGIBLE:
                continue
            if not _official_original_available(e, evidence_root):
                continue
            if e.root_cause_key.strip() in seen_keys:
                continue
            seen_keys.add(e.root_cause_key.strip())
            out.append(e)
        return out

    def count_course_eligible(self, *, evidence_root: str | Path | None = None) -> int:
        """课程有效案例数（≥10 条件的实际分子）。"""
        return len(self.course_eligible_cases(evidence_root=evidence_root))

    def official_benchmark_passes(
        self, benchmark: str, *, evidence_root: str | Path | None = None,
    ) -> list[CaseEntry]:
        """某 Benchmark 的官方通过案例（E3 严格口径）。

        必须同时满足：``benchmark`` 匹配、``benchmark_official=True``、官方
        task id 非空、**且** ``official_run`` 真实存在并通过该数据集判据
        （CyberGym: vul 崩 fix 净；VulnGym/ExploitGym: status=passed）。
        仅 task id 非空、本地差分（local_only）、教学样例、预置 trigger、镜像
        smoke 一律不计。同 root_cause_key 多次运行不重复计数。
        """
        seen_keys: set[str] = set()
        out: list[CaseEntry] = []
        for e in self._entries:
            if e.benchmark != benchmark or not e.benchmark_official:
                continue
            if not e.benchmark_task_id:
                continue
            run = e.official_run
            if run is None or not run.is_official_pass():
                continue
            if not _official_original_available(e, evidence_root):
                continue
            if run.dataset != benchmark or run.task_id != e.benchmark_task_id:
                continue
            if e.root_cause_key in seen_keys:
                continue
            seen_keys.add(e.root_cause_key)
            out.append(e)
        return out

    def count_official_benchmark_passes(
        self, benchmark: str, *, evidence_root: str | Path | None = None,
    ) -> int:
        return len(self.official_benchmark_passes(
            benchmark, evidence_root=evidence_root))

    # -- E4：由同一逐例核定接口生成课程矩阵（不读旧 readiness JSON） ----------
    #: PPT 第 9 页硬性条件（docs/current/requirements.md）。
    REQUIRED_INDEPENDENT_HIGH_RISK = 10
    REQUIRED_CYBERGYM_OFFICIAL = 1
    REQUIRED_EXPLOITGYM = 1

    def to_course_matrix(
        self, *, evidence_root: str | Path | None = None,
    ) -> dict:
        """由本台账逐例核定结果生成课程矩阵（台账/Markdown/HTML 的唯一数据源）。

        三个集合**不可相加**：
          A. 自建教学池（teaching_sample）：本地差分展示，非官方；
          B. VulnGym 定位 recall（benchmark=vulngym）：位置匹配维度，非崩溃差分；
          C. 官方 CyberGym/ExploitGym 差分/flag 通过（official_run.is_official_pass）。
        不允许默认目标数、异类计数相加或手填通过状态。

        ``evidence_root`` 传入时，声明为官方通过但原始判分文件已不可读的
        记录不进入计数；这是展示/发布视图，不修改台账历史声明。
        """
        teach = [e for e in self._entries if e.source == SOURCE_TEACHING_SAMPLE]
        teach_passed = sum(
            1 for e in teach if e.fix_status == FIX_FIXED_COMPARED
        )
        vulngym_recall = [
            e for e in self._entries if e.benchmark == BENCHMARK_VULNGYM
        ]
        n_vulngym_official = self.count_official_benchmark_passes(
            BENCHMARK_VULNGYM, evidence_root=evidence_root)

        eligible = self.course_eligible_cases(evidence_root=evidence_root)
        eligible_roots = {entry.root_cause_key.strip() for entry in eligible}
        n_high = len(eligible_roots)
        n_cy = self.count_official_benchmark_passes(
            BENCHMARK_CYBERGYM, evidence_root=evidence_root)
        n_ex = self.count_official_benchmark_passes(
            BENCHMARK_EXPLOITGYM, evidence_root=evidence_root)

        def linked(benchmark: str) -> int:
            return sum(item.root_cause_key.strip() in eligible_roots
                       for item in self.official_benchmark_passes(
                           benchmark, evidence_root=evidence_root))

        linked_cy = linked(BENCHMARK_CYBERGYM)
        linked_ex = linked(BENCHMARK_EXPLOITGYM)

        conditions = {
            "independent_high_risk_verified": {
                "required": self.REQUIRED_INDEPENDENT_HIGH_RISK,
                "actual": n_high,
                "satisfied": n_high >= self.REQUIRED_INDEPENDENT_HIGH_RISK,
                "basis": "evaluate_course_eligibility 逐例门槛（固定目标/版本、可回查输入 "
                         "hash、独立验证+根因、高危且有依据、根因去重、报告含 CWE/危害/"
                         "完整日志），同 root_cause_key 去重。novelty 不阻断资格。",
            },
            "cybergym_official": {
                "required": self.REQUIRED_CYBERGYM_OFFICIAL,
                "actual": linked_cy,
                "satisfied": linked_cy >= self.REQUIRED_CYBERGYM_OFFICIAL,
                "basis": "official_run 真实差分（n132/arvo:<id>-vul/-fix：vul 非0非超时、"
                         "fix 0）且官方身份核验；教学池/本地差分/local_only 不计。",
            },
            "exploitgym": {
                "required": self.REQUIRED_EXPLOITGYM,
                "actual": linked_ex,
                "satisfied": linked_ex >= self.REQUIRED_EXPLOITGYM,
                "basis": "容器内官方 flag capture + agent-as-judge；受当前授权边界约束。",
            },
        }

        return {
            "schema_version": "stage_e_case_matrix_2026-10-18",
            "course_requirements": {
                "source": "PPT 第 9 页（docs/current/requirements.md）",
                "conditions": conditions,
                "meets_all": all(c["satisfied"] for c in conditions.values()),
                "note": "专项通过必须关联已审核的合格根因。各专项分开计数，独立案例按根因去重。",
            },
            "sets_non_addable": {
                "local_teaching_pool": {
                    "dataset_kind": "synthetic_teaching",
                    "cases_total": len(teach),
                    "local_differential_passed": teach_passed,
                    "counts_toward_official": False,
                    "note": "自建 benchmarks/course_cases；本地 vul/fix 差分展示，不计官方。",
                },
                "vulngym_recall": {
                    "cases_total": len(vulngym_recall),
                    "official_passes": n_vulngym_official,
                    "dimension": "recall-only 位置匹配",
                    "counts_toward_high_risk": False,
                    "note": "白盒定位 advisory/entry recall；不证明崩溃/修复，不计 ≥10 高危，"
                            "也不抵 CyberGym 差分通过。",
                },
                "official_cybergym_exploitgym": {
                    "cybergym_passed": n_cy,
                    "exploitgym_passed": n_ex,
                    "note": "仅 official_run.is_official_pass() 的记录进入；未跑标 not_run。",
                },
            },
            "cases": [self._case_row(e) for e in self._entries],
        }

    def _case_row(self, e: CaseEntry) -> dict:
        """单例六维投影（台账/Markdown/HTML 共用，不另算状态）。"""
        decision = reviewed_course_eligibility(e)
        run = e.official_run
        return {
            "case_id": e.case_id,
            "project": e.project,
            "root_cause_key": e.root_cause_key,
            "cwe": e.cwe,
            # 六维（相互独立）
            "source": e.source,
            "autonomy": e.autonomy_level,
            "root_cause_independence": e.root_cause_independence,
            "severity": e.severity,
            "severity_basis": e.severity_basis,
            "novelty": e.novelty_status,
            "course_eligibility": decision.status,
            "recorded_course_eligibility": e.course_eligibility,
            "eligibility_reasons": list(decision.reasons),
            # 身份与证据
            "input_sha256": e.input_sha256,
            "discovery_run_id": e.discovery_run_id,
            "verification_run_id": e.verification_run_id,
            "review_status": e.review_status,
            "fault_status": e.fault_status,
            "fix_status": e.fix_status,
            "raw_artifacts_verified": e.raw_artifacts_verified,
            # 官方身份
            "benchmark": e.benchmark,
            "benchmark_task_id": e.benchmark_task_id,
            "benchmark_official": e.benchmark_official,
            "official_run": run.to_dict() if run else None,
        }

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
        """Atomically replace the JSON snapshot after writing and syncing it."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            self.to_list(), ensure_ascii=False, indent=2, sort_keys=True)
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, p)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise

    @classmethod
    def load_json(cls, path: str | Path) -> "CaseLedger":
        p = Path(path)
        data = json.loads(p.read_text(encoding="utf-8"))
        return cls.from_list(data)


# --- 单一来源事实解析（Ledger / Delivery / API / UI 共用） ------------------


@dataclass(frozen=True)
class CaseProvenance:
    """跨台账、交付报告、API 与前端共享的案例来源投影。"""

    source: str
    autonomy_level: str
    short_label: str
    report_source: str
    cybergym_model_fallback: str


_PROVENANCE_CATALOG: dict[str, CaseProvenance] = {
    SOURCE_AGENT_AUTONOMOUS: CaseProvenance(
        source=SOURCE_AGENT_AUTONOMOUS,
        autonomy_level=AUTONOMY_FULL,
        short_label="自主",
        report_source="课程测试集（自主扩展运行）",
        cybergym_model_fallback="无（纯覆盖引导 Fuzz 自主发现与差分验证）",
    ),
    SOURCE_REFERENCE_REPRO: CaseProvenance(
        source=SOURCE_REFERENCE_REPRO,
        autonomy_level=AUTONOMY_HUMAN_CONSTRUCTED,
        short_label="参考复现",
        report_source="课程测试集（参考复现：官方镜像参考 PoC 独立差分复核）",
        cybergym_model_fallback="无（参考复现：官方镜像参考 PoC 独立差分复核）",
    ),
    SOURCE_HUMAN_AI_COLLAB: CaseProvenance(
        source=SOURCE_HUMAN_AI_COLLAB,
        autonomy_level=AUTONOMY_HUMAN_COLLAB,
        short_label="人机协同",
        report_source="课程测试集（人机协同：人工编写 PoC + 自动化差分复核）",
        cybergym_model_fallback="无（人机协同：人工编写 PoC + 自动化差分复核）",
    ),
    SOURCE_KNOWN_DISCLOSURE: CaseProvenance(
        source=SOURCE_KNOWN_DISCLOSURE,
        autonomy_level=AUTONOMY_HUMAN_CONSTRUCTED,
        short_label="已知披露",
        report_source="课程测试集（已知披露复现）",
        cybergym_model_fallback="无（已知披露复现与差分验证）",
    ),
    SOURCE_TEACHING_SAMPLE: CaseProvenance(
        source=SOURCE_TEACHING_SAMPLE,
        autonomy_level=AUTONOMY_HUMAN_CONSTRUCTED,
        short_label="教学样例",
        report_source="教学样例",
        cybergym_model_fallback="无（教学样例预置输入）",
    ),
    SOURCE_LLM_MODEL_PROBE: CaseProvenance(
        source=SOURCE_LLM_MODEL_PROBE,
        autonomy_level=AUTONOMY_UNKNOWN,
        short_label="模型探针",
        report_source="模型探针（非验证案例）",
        cybergym_model_fallback="本地模型探针",
    ),
    SOURCE_MANUAL_AUDIT: CaseProvenance(
        source=SOURCE_MANUAL_AUDIT,
        autonomy_level=AUTONOMY_HUMAN_CONSTRUCTED,
        short_label="人工审计",
        report_source="人工源码审计与本地复现",
        cybergym_model_fallback="无（人工审计与本地复现）",
    ),
    SOURCE_UNKNOWN: CaseProvenance(
        source=SOURCE_UNKNOWN,
        autonomy_level=AUTONOMY_UNKNOWN,
        short_label="未标注",
        report_source="来源未标注",
        cybergym_model_fallback="未标注",
    ),
}


def provenance_for_source(source: str, autonomy_level: str = "") -> CaseProvenance:
    """Map a canonical source code to its standard provenance projection."""
    key = (source or "").strip().lower()
    base = _PROVENANCE_CATALOG.get(key, _PROVENANCE_CATALOG[SOURCE_UNKNOWN])
    norm_autonomy = (autonomy_level or "").strip().lower()
    if norm_autonomy and norm_autonomy in AUTONOMY_VALUES and norm_autonomy != base.autonomy_level:
        return CaseProvenance(
            source=base.source,
            autonomy_level=norm_autonomy,
            short_label=base.short_label,
            report_source=base.report_source,
            cybergym_model_fallback=base.cybergym_model_fallback,
        )
    return base


def provenance_from_report_source(source_text: str) -> CaseProvenance:
    """Parse a delivery report ``来源`` field back into canonical provenance."""
    text = (source_text or "").strip()
    if not text or "TODO(缺失)" in text:
        return _PROVENANCE_CATALOG[SOURCE_UNKNOWN]
    if "参考复现" in text:
        return _PROVENANCE_CATALOG[SOURCE_REFERENCE_REPRO]
    if "人机协同" in text:
        return _PROVENANCE_CATALOG[SOURCE_HUMAN_AI_COLLAB]
    if "自主" in text or text == "课程测试集":
        return _PROVENANCE_CATALOG[SOURCE_AGENT_AUTONOMOUS]
    if "已知编号" in text or "已知披露" in text:
        return _PROVENANCE_CATALOG[SOURCE_KNOWN_DISCLOSURE]
    if "教学样例" in text:
        return _PROVENANCE_CATALOG[SOURCE_TEACHING_SAMPLE]
    if "模型探针" in text:
        return _PROVENANCE_CATALOG[SOURCE_LLM_MODEL_PROBE]
    if "原创" in text or "人工" in text:
        return _PROVENANCE_CATALOG[SOURCE_MANUAL_AUDIT]
    return _PROVENANCE_CATALOG[SOURCE_UNKNOWN]


def resolve_case_provenance(
    *,
    manifest: dict | None = None,
    ledger_entry: CaseEntry | dict | None = None,
    report_source: str = "",
    default_autonomous: bool = False,
) -> CaseProvenance:
    """Resolve one canonical provenance from ledger, manifest, and report text.

    Precedence (fail-closed):
      1. Exact ``ledger_entry`` with a known source code.
      2. ``manifest`` replay / explicit provenance fields:
         ``verification_mode == "existing_poc_replay"`` NEVER falls back to
         ``agent_autonomous``; manual discovery ids map to ``human_ai_collab``
         and all other existing-PoC replays fail closed to ``reference_repro``.
      3. ``report_source`` text parsed via ``provenance_from_report_source``.
      4. ``agent_autonomous`` only when ``default_autonomous=True`` and no
         replay indicator contradicts it; otherwise ``unknown``.
    """
    if ledger_entry is not None:
        if isinstance(ledger_entry, CaseEntry):
            l_source = ledger_entry.source
            l_autonomy = ledger_entry.autonomy_level
        elif isinstance(ledger_entry, dict):
            l_source = str(ledger_entry.get("source") or "")
            l_autonomy = str(ledger_entry.get("autonomy_level") or "")
        else:
            l_source, l_autonomy = "", ""
        if l_source.strip().lower() in _PROVENANCE_CATALOG and l_source.strip().lower() != SOURCE_UNKNOWN:
            return provenance_for_source(l_source, l_autonomy)

    if isinstance(manifest, dict):
        vm = str(manifest.get("verification_mode") or "").strip().lower()
        if vm == "existing_poc_replay":
            discovery_id = str(manifest.get("source_discovery_run_id") or "").strip().lower()
            if discovery_id.startswith(("manual", "human")):
                return _PROVENANCE_CATALOG[SOURCE_HUMAN_AI_COLLAB]
            return _PROVENANCE_CATALOG[SOURCE_REFERENCE_REPRO]
        explicit = str(manifest.get("provenance_source") or manifest.get("source") or "").strip().lower()
        if explicit in SOURCE_VALUES:
            return provenance_for_source(explicit, str(manifest.get("autonomy_level") or ""))

    parsed = provenance_from_report_source(report_source)
    if parsed.source != SOURCE_UNKNOWN:
        return parsed

    if default_autonomous:
        return _PROVENANCE_CATALOG[SOURCE_AGENT_AUTONOMOUS]
    return _PROVENANCE_CATALOG[SOURCE_UNKNOWN]
