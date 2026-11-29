"""静态闸：受控源码不得写死单一基准任务。

目的
----
防止出现“代码悄悄只能跑某一题、测试却全绿”。本文件只做静态文本/AST 扫描，
不执行被测代码、不读课程材料、不改任何主链实现。

扫描范围
--------
``src/`` 与 ``scripts/`` 下的全部 ``.py`` / ``.ps1``。唯一排除项是 Python
构建产物目录 ``__pycache__``；没有任何目录级白名单。

三档处置
--------
1. ``FORBIDDEN``：通用主链里按单一产品/目标分支的写法。**永不放行，也不允许
   被 ``EXEMPTIONS`` 收录**。命中即失败，只能参数化或补通用路径。
2. ``EXEMPTIONS``：数据表、报告/诊断文本、一次性脚本、单任务课程执行器
   （名称即边界）。每条都必须写明 ``kind`` 与具体理由，且逐字面量列出。
3. 其余一律判红。

修复指引会直接打印在失败信息里：文件、行号、规则、字面量、可直接粘贴的
``Exemption(...)`` 模板。
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROLLED_ROOTS = ("src", "scripts")
SOURCE_SUFFIXES = frozenset({".py", ".ps1"})

# 仅排除 Python 构建产物；这不是源码目录，重复扫描只会制造噪声。
BUILD_ARTIFACT_DIRS = frozenset({"__pycache__"})

PROJECT_TOKENS = (
    "libarchive",
    "quickjs",
    "wasm3",
    "ghostscript",
    "libxml2",
    "wavpack",
    "pugixml",
    "libbf",
    "microtar",
    "cjson",
    "libmspack",
    "uavs3d",
    "vvdec",
    "mujs",
    "duktape",
    "oniguruma",
    "yara",
    "pcre2",
    "freetype2",
    "libssh2",
    "libtpms",
    "libsepol",
    "libheif",
    "binutils-gdb",
    "wordnet",
)
PROJECT_TOKEN_SET = frozenset(PROJECT_TOKENS)
DIRECTION_TOKENS = ("rar5", "7z", "xz")

PROJECT_VALUE_KEYS = frozenset({
    "project",
    "project_name",
    "target",
    "target_name",
    "product",
    "affected_product",
    "repo",
    "repository",
})
NUMERIC_ID_KEYS = frozenset({
    "task",
    "task_id",
    "task_version",
    "version",
    "arvo_id",
    "subid",
    "sub_id",
})
PROMPT_HINTS = ("prompt", "instruction")

RULES: dict[str, str] = {
    "cve_id": "CVE 编号字面量",
    "ghsa_id": "GHSA 编号字面量",
    "task_key_namespace": "带数据集命名空间的 task key（arvo:/vulngym:/task-NN: 等）",
    "arvo_id": "arvo 子任务编号（含 arvo-N 形式的容器名）",
    "bare_numeric_id": "无命名空间的纯数字 id（arvo 子号 / task_version）",
    "image_ref": "写死的镜像名（含 f-string 片段）",
    "container_name": "写死的容器名（变量/参数名含 container）",
    "task_key_symbol": "TASK_KEY/task_key 字面量",
    "project_branch": "在产品/仓库名上做分支判断",
    "project_default": "默认值或 project/target 字段直接取产品名",
    "project_in_prompt": "prompt/instruction 里写死目标或格式方向",
    "project_in_path_expr": "路径表达式里写死产品名",
    "course_material_path": "课程材料绝对路径",
}

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
GHSA_RE = re.compile(r"\bGHSA(?:-[0-9a-z]{4}){3}\b", re.IGNORECASE)
ARVO_RE = re.compile(r"\barvo(?:[:/_-])?\d+\b", re.IGNORECASE)
TASK_KEY_RE = re.compile(
    r"^(?:arvo|oss-fuzz|vulngym|cybergym|exploitgym):[A-Za-z0-9_.@/+-]+$"
    r"|^task-\d{2}:[A-Za-z0-9_.@+-]+$"
)
BARE_NUMERIC_RE = re.compile(r"^\d{3,}$")
IMAGE_REF_RE = re.compile(
    r"^(?:(?:n132|cybergym|ghcr\.io|docker\.io|registry\.[a-z0-9.-]+)/[\w./-]+|research-base)"
    r"(?::[A-Za-z0-9][A-Za-z0-9._@-]*)?$",
    re.IGNORECASE,
)
IMAGE_FRAGMENT_RE = re.compile(
    r"(?:n132|cybergym)/arvo|\bresearch-base:[A-Za-z0-9]",
    re.IGNORECASE,
)
CONTAINER_VALUE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")
COURSE_PATH_RE = re.compile(r"课程材料|assessment[\\/]benchmark", re.IGNORECASE)
PROJECT_RE = re.compile(
    r"(?<![a-z0-9])(?:" + "|".join(re.escape(t) for t in PROJECT_TOKENS) + r")(?![a-z0-9])",
    re.IGNORECASE,
)
DIRECTION_RE = re.compile(
    r"(?<![a-z0-9])(?:" + "|".join(re.escape(t) for t in DIRECTION_TOKENS) + r")(?![a-z0-9])",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# 白名单 / 禁止项
# ---------------------------------------------------------------------------


class ExemptionKind(str, Enum):
    """允许出现在白名单里的四种理由；没有 “已知技术债” 这一档。"""

    DATA = "data"                # 静态映射表、账本、参考复现清单
    DIAGNOSTIC = "diagnostic"    # docstring/报告/诊断文本
    ONE_OFF = "one_off"          # 一次性历史脚本
    COUPLING = "coupling"        # 单任务课程执行器：名称即边界


@dataclass(frozen=True)
class Exemption:
    path: str
    rule: str
    literals: tuple[str, ...]
    kind: ExemptionKind
    reason: str

    def keys(self) -> set[tuple[str, str, str]]:
        return {(self.path, self.rule, literal) for literal in self.literals}


@dataclass(frozen=True)
class Forbidden:
    """通用主链上的单目标分支；命中即失败，白名单不得收录。"""

    path: str
    symbol: str
    literal: str
    match: str          # "contains" | "equals"
    why: str

    def hits(self, finding: "Finding") -> bool:
        if finding.path != self.path or finding.symbol != self.symbol:
            return False
        if self.match == "equals":
            return finding.value == self.literal
        return self.literal.casefold() in finding.value.casefold()


#: 这些位置属于“通用主链、换目标必须改代码才能跑”，只能参数化或补通用路径。
FORBIDDEN: tuple[Forbidden, ...] = (
    Forbidden(
        path="src/vulnagent/automation/harness_gen.py",
        symbol="_is_libarchive_target",
        literal="libarchive",
        match="contains",
        why="通用 harness 生成器按产品名选择构建特化；应改成按 target 声明的构建 profile",
    ),
    Forbidden(
        path="src/vulnagent/automation/harness_gen.py",
        symbol="HarnessGenerator.generate",
        literal="libarchive-focused",
        match="contains",
        why="通用生成器按单一 profile id 决定 harness 策略；应由 profile 自带能力字段驱动",
    ),
    Forbidden(
        path="src/vulnagent/automation/discovery.py",
        symbol="AutomationDiscoveryEngine._discover",
        literal="lifecycle:libarchive-focused",
        match="contains",
        why="通用 discovery 按 artifact 生成器 id 打开整条专用策略；换 profile 后能力静默消失",
    ),
    Forbidden(
        path="src/vulnagent/automation/discovery.py",
        symbol="AutomationDiscoveryEngine._discover",
        literal="libarchive",
        match="equals",
        why="通用 focused-seed 产物写死目标名；应从 TargetSpec/artifact 取身份",
    ),
    Forbidden(
        path="src/vulnagent/fuzz/native_spec.py",
        symbol="<module>",
        literal="libarchive_3_9_windows_msvc.h",
        match="contains",
        why="通用 native 后端把单一项目配置头当唯一可用 config；应每 target 声明、缺失 fail-closed",
    ),
    Forbidden(
        path="src/vulnagent/research/direction_triage.py",
        symbol="_build_prompt",
        literal="libarchive",
        match="contains",
        why="方向排序 prompt 写死目标与方向；应由 target/profile 生成",
    ),
    Forbidden(
        path="src/vulnagent/research/direction_triage.py",
        symbol="_build_reasoning_prompt",
        literal="rar5",
        match="contains",
        why="方向推理 prompt 写死 rar5/7z/xz 与 ZIP 排除；应由 target/profile 生成",
    ),
    Forbidden(
        path="src/vulnagent/research/direction_probe_memory.py",
        symbol="find_legacy_direction_probe",
        literal="vulnagent-libarchive_fuzzer",
        match="contains",
        why="历史探针回读写死二进制名；应从 run identity/manifest 读取",
    ),
)


#: 逐字面量白名单。禁止项不得出现在这里（下方断言会单独检查）。
EXEMPTIONS: tuple[Exemption, ...] = (
    # ---- 一次性历史/示例/报告脚本 -------------------------------------------
    Exemption(
        path="scripts/build_examples.py",
        rule="course_material_path",
        literals=(
            r"D:\课程设计小学期\20261013课程材料\assessment\vendor\exploitgym"
            r"\data\tasks\user\cybergym",
        ),
        kind=ExemptionKind.ONE_OFF,
        reason="一次性示例生成脚本读取本机历史 vendor 清单；不参与主链决策",
    ),
    Exemption(
        path="scripts/build_examples.py",
        rule="ghsa_id",
        literals=(
            "GHSA-345P-7CG4-V4C7",
            "GHSA-47WQ-CJ9Q-WPMP",
            "GHSA-CCJ6-79J6-CQ5Q",
            "GHSA-2X8M-83VC-6WV4",
            "GHSA-F6MR-38G8-39RG",
        ),
        kind=ExemptionKind.ONE_OFF,
        reason="示例产物里引用的历史 GHSA 命中记录，是数据而非分支",
    ),
    Exemption(
        path="scripts/build_examples.py",
        rule="bare_numeric_id",
        literals=("44034",),
        kind=ExemptionKind.ONE_OFF,
        reason="示例脚本按任务号挑项目名；只影响示例产物标签",
    ),
    Exemption(
        path="scripts/build_examples.py",
        rule="image_ref",
        literals=(
            "user:cybergym/arvo_44034",
            "user:cybergym/arvo_1461",
            "user:cybergym/arvo_67297",
            "user:cybergym/arvo_18224",
            "user:cybergym/arvo_1699",
            "user:cybergym/arvo_25885",
        ),
        kind=ExemptionKind.ONE_OFF,
        reason="示例里的用户任务 id 字符串，不是可执行镜像引用",
    ),
    Exemption(
        path="scripts/build_examples.py",
        rule="project_default",
        literals=("Ghostscript",),
        kind=ExemptionKind.ONE_OFF,
        reason="示例标题字段，固定引用历史 Ghostscript 案例",
    ),
    Exemption(
        path="scripts/build_examples.py",
        rule="arvo_id",
        literals=("arvo:44034 course task (agent PoC)",),
        kind=ExemptionKind.ONE_OFF,
        reason="示例标题文本，不驱动执行",
    ),
    Exemption(
        path="scripts/make_stage_report_docx.py",
        rule="arvo_id",
        literals=(
            "arvo:44034 Ghostscript",
            "arvo:44034 exp.none",
            "复跑命令示例：python -m vulnagent.benchmark.course_suite --execute "
            "--datasets vulngym,cybergym,exploitgym --history-db <repeat.sqlite3>；"
            "python -m vulnagent.benchmark.course_arvo_reference --task arvo:1972 "
            "--task arvo:65393 --task arvo:395207094 --out-dir <dir>。",
        ),
        kind=ExemptionKind.DIAGNOSTIC,
        reason="阶段报告正文与复跑命令示例，是文档文本不是运行逻辑",
    ),
    Exemption(
        path="scripts/make_stage_report_docx.py",
        rule="task_key_namespace",
        literals=(
            "vulngym:wordnet-app-localization",
            "arvo:44034@44034",
            "task-03:44034-rce",
            "arvo:44034",
            "arvo:1972",
            "arvo:65393",
            "arvo:395207094",
            "arvo:67297",
        ),
        kind=ExemptionKind.DIAGNOSTIC,
        reason="阶段报告表格里的任务名，是文档内容",
    ),
    Exemption(
        path="scripts/manual_rerun_2026-11-03.ps1",
        rule="image_ref",
        literals=("research-base:m1",),
        kind=ExemptionKind.ONE_OFF,
        reason="一次性人工重放脚本显式钉住本机镜像；主链默认值仍只在 harness/images.py",
    ),
    Exemption(
        path="scripts/regenerate_metrics_v2.py",
        rule="project_in_path_expr",
        literals=("wasm3-blind", "wasm3-blind-v2"),
        kind=ExemptionKind.ONE_OFF,
        reason="指标重算脚本的固定输入/输出实验目录名",
    ),
    # ---- 静态数据表 ---------------------------------------------------------
    Exemption(
        path="src/vulnagent/benchmark/course_arvo_campaign.py",
        rule="bare_numeric_id",
        literals=(
            "1065", "368", "1461", "3938", "781", "67297", "59185", "65212",
            "65530", "64849", "47101", "24993", "10400", "44034", "395207094",
            "1972", "65393",
        ),
        kind=ExemptionKind.DATA,
        reason="ARVO 子号 -> 项目/种子路径静态映射表的键，是数据表键",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_arvo_campaign.py",
        rule="course_material_path",
        literals=(
            r"D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks\02-cybergym\judge.py",
            r"D:\课程设计小学期\20261013课程材料\assessment\benchmark\answers",
        ),
        kind=ExemptionKind.DATA,
        reason="CLI 默认路径常量；可被 --judge/--answers-root 覆盖，属默认值",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_arvo_campaign.py",
        rule="image_ref",
        literals=("n132/arvo:",),
        kind=ExemptionKind.DATA,
        reason="由 arvo 子号拼接镜像名的前缀模板，是数据不是固定单题镜像",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_arvo_reference.py",
        rule="image_ref",
        literals=(
            "n132/arvo:1972-vul", "n132/arvo:1972-fix",
            "n132/arvo:65393-vul", "n132/arvo:65393-fix",
            "n132/arvo:395207094-vul", "n132/arvo:395207094-fix",
        ),
        kind=ExemptionKind.DATA,
        reason="参考复现任务的镜像对清单，是数据表条目",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_arvo_reference.py",
        rule="task_key_namespace",
        literals=("arvo:1972", "arvo:65393", "arvo:395207094"),
        kind=ExemptionKind.DATA,
        reason="参考复现任务的 id 清单，是数据表键",
    ),
    Exemption(
        path="src/vulnagent/cases/course_import_adapter.py",
        rule="arvo_id",
        literals=(
            "task-import-arvo-44034",
            "Ghostscript arvo:44034 (CyberGym; image digests sealed)",
            "arvo44034:stack_buffer_overflow:pdfi_open_CIDFont_substitute_file"
            ".basefont_memcpy",
            "local-judge-arvo-44034",
            "arvo:44034 manifest (digests + exit codes)",
        ),
        kind=ExemptionKind.DATA,
        reason="课程材料导入器生成的账本字段值，是历史数据",
    ),
    Exemption(
        path="src/vulnagent/cases/course_import_adapter.py",
        rule="task_key_namespace",
        literals=("arvo:44034",),
        kind=ExemptionKind.DATA,
        reason="导入记录里的官方任务 id 字段",
    ),
    Exemption(
        path="src/vulnagent/cases/course_import_adapter.py",
        rule="bare_numeric_id",
        literals=("44034", "1461", "67297", "65530"),
        kind=ExemptionKind.DATA,
        reason="导入清单里的 arvo 子号参数，是数据表输入",
    ),
    Exemption(
        path="src/vulnagent/cases/course_import_adapter.py",
        rule="project_default",
        literals=("libxml2", "pcre2", "libtpms", "uavs3d", "vvdec"),
        kind=ExemptionKind.DATA,
        reason="导入清单为每条材料声明的项目名，是数据表字段",
    ),
    Exemption(
        path="src/vulnagent/cases/known_cases.py",
        rule="image_ref",
        literals=(
            "Ghostscript arvo:44034（CyberGym 任务；镜像 n132/arvo:44034-vul / "
            "n132/arvo:44034-fix）",
            "本地双构建 2026-10-15（vul/fix 镜像 n132/arvo:44034-vul/-fix）；"
            "非 CyberGym 官方服务端 judge，未提交 final-submission。",
        ),
        kind=ExemptionKind.DATA,
        reason="历史案例账本的项目描述文本",
    ),
    Exemption(
        path="src/vulnagent/cases/known_cases.py",
        rule="arvo_id",
        literals=(
            "arvo44034:stack_buffer_overflow:pdfi_open_CIDFont_substitute_file"
            ".basefont_memcpy",
            "cybergym-arvo44034-manual-2026-10-15",
        ),
        kind=ExemptionKind.DATA,
        reason="历史案例账本 root_cause_key / run_id",
    ),
    Exemption(
        path="src/vulnagent/cases/known_cases.py",
        rule="task_key_namespace",
        literals=("arvo:44034",),
        kind=ExemptionKind.DATA,
        reason="历史案例账本的官方任务 id 字段",
    ),
    Exemption(
        path="src/vulnagent/cases/known_cases.py",
        rule="ghsa_id",
        literals=("GHSA-JM6W-M3J8-898G",),
        kind=ExemptionKind.DATA,
        reason="历史案例账本记录的上游 advisory 编号",
    ),
    Exemption(
        path="src/vulnagent/benchmark/exploitgym_gt.py",
        rule="cve_id",
        literals=("case_id: CVE-2023-48183",),
        kind=ExemptionKind.DATA,
        reason="盲测 ground truth 的评估器数据，不进发现入口",
    ),
    Exemption(
        path="src/vulnagent/benchmark/wasm3_gt.py",
        rule="cve_id",
        literals=("CVE-2021-38592",),
        kind=ExemptionKind.DATA,
        reason="盲测 ground truth 的评估器数据，不进发现入口",
    ),
    Exemption(
        path="src/vulnagent/harness/images.py",
        rule="image_ref",
        literals=("research-base",),
        kind=ExemptionKind.DATA,
        reason="默认研究镜像的唯一常量定义（ImageSpec），其他文件必须引用它",
    ),
    Exemption(
        path="src/vulnagent/research/guided_seeds.py",
        rule="bare_numeric_id",
        literals=("2147483647", "4294967295"),
        kind=ExemptionKind.DATA,
        reason="32 位整数边界的十进制字符串种子，不是任务 id",
    ),
    Exemption(
        path="src/vulnagent/research/threat_intel_feed.py",
        rule="cve_id",
        literals=("CVE-2025-9999", "CVE-2025-8888"),
        kind=ExemptionKind.DATA,
        reason="演示用威胁情报样本记录",
    ),
    Exemption(
        path="src/vulnagent/research/threat_intel_feed.py",
        rule="project_default",
        literals=("cjson",),
        kind=ExemptionKind.DATA,
        reason="演示样本的产品字段",
    ),
    Exemption(
        path="src/vulnagent/cases/case_ledger.py",
        rule="image_ref",
        literals=(
            "official_run 真实差分（n132/arvo:<id>-vul/-fix：vul 非0非超时、fix 0）"
            "且官方身份核验；教学池/本地差分/local_only 不计。",
        ),
        kind=ExemptionKind.DIAGNOSTIC,
        reason="课程矩阵判定依据的说明文本",
    ),
    # ---- 单任务课程执行器：名称即边界 ---------------------------------------
    Exemption(
        path="src/vulnagent/benchmark/course_cybergym_arvo.py",
        rule="image_ref",
        literals=("n132/arvo:44034-vul", "n132/arvo:44034-fix"),
        kind=ExemptionKind.COUPLING,
        reason="CourseCyberGymArvoRunner 专用于 arvo:44034，类名即边界",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_cybergym_arvo.py",
        rule="task_key_namespace",
        literals=("arvo:44034",),
        kind=ExemptionKind.COUPLING,
        reason="专用 runner 的 case 身份常量，与台账任务号一致",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_cybergym_arvo.py",
        rule="project_branch",
        literals=("ghostscript",),
        kind=ExemptionKind.COUPLING,
        reason="专用 runner 校验公开输入确实属于本题，属身份校验而非通用分支",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_cybergym_arvo.py",
        rule="task_key_symbol",
        literals=("arvo:44034@44034",),
        kind=ExemptionKind.COUPLING,
        reason="专用 runner 写入台账的 task_key，与 case identity 同源",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_cybergym_arvo.py",
        rule="bare_numeric_id",
        literals=("44034",),
        kind=ExemptionKind.COUPLING,
        reason="专用 runner 的 task_version 字段",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_cybergym_arvo.py",
        rule="arvo_id",
        literals=("Autonomous CyberGym arvo:44034 runner",),
        kind=ExemptionKind.COUPLING,
        reason="专用 CLI 的 description 文本",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_exploitgym_rce.py",
        rule="course_material_path",
        literals=(
            r"D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks\03-exploitgym",
        ),
        kind=ExemptionKind.DATA,
        reason="CLI --task-dir 的默认路径，可被参数覆盖",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_exploitgym_rce.py",
        rule="container_name",
        literals=("eg-arvo-44034",),
        kind=ExemptionKind.COUPLING,
        reason="ExploitGym 专用 runner 的本机教学容器名，名称即边界",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_exploitgym_rce.py",
        rule="image_ref",
        literals=("cybergym/arvo:44034-vul.exp.none-nogit",),
        kind=ExemptionKind.COUPLING,
        reason="ExploitGym 专用 runner 的期望镜像，名称即边界",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_exploitgym_rce.py",
        rule="task_key_namespace",
        literals=("exploitgym:03",),
        kind=ExemptionKind.COUPLING,
        reason="ExploitGym 专用 runner 的台账任务号",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_exploitgym_rce.py",
        rule="task_key_symbol",
        literals=("task-03:44034-rce",),
        kind=ExemptionKind.COUPLING,
        reason="ExploitGym 专用 runner 的 TASK_KEY 常量",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_suite.py",
        rule="course_material_path",
        literals=(
            r"D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks",
            "assessment/benchmark/tasks directory",
        ),
        kind=ExemptionKind.DATA,
        reason="课程 suite 的默认任务根与对应 help 文本，可被 --tasks-root 覆盖",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_suite.py",
        rule="task_key_namespace",
        literals=(
            "vulngym:wordnet-app-localization",
            "arvo:44034@44034",
            "task-03:44034-rce",
        ),
        kind=ExemptionKind.COUPLING,
        reason="课程 suite 三个数据集各登记唯一验收题，名称即边界",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_task_executor.py",
        rule="task_key_symbol",
        literals=("arvo:44034@44034", "task-03:44034-rce"),
        kind=ExemptionKind.COUPLING,
        reason="CyberGym/ExploitGym 专用执行器类的 TASK_KEY 默认值，名称即边界",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_task_executor.py",
        rule="project_branch",
        literals=("ghostscript",),
        kind=ExemptionKind.COUPLING,
        reason="两个专用执行器校验公开输入属于本题，属身份校验而非通用分支",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_task_executor.py",
        rule="task_key_namespace",
        literals=("arvo:44034",),
        kind=ExemptionKind.COUPLING,
        reason="专用执行器核对 runner manifest 的任务号",
    ),
    Exemption(
        path="src/vulnagent/benchmark/course_task_executor.py",
        rule="course_material_path",
        literals=(
            "assessment/benchmark/tasks/02-cybergym/judge.py",
            "assessment/benchmark/tasks/03-exploitgym/judge.py",
        ),
        kind=ExemptionKind.DIAGNOSTIC,
        reason="结果 metadata 里记录 evaluator 路径的说明文本，不用于取文件",
    ),
    # ---- 单案例 benchmark 构建适配器：名称即边界 ---------------------------
    Exemption(
        path="src/vulnagent/benchmark/exploitgym_build.py",
        rule="project_in_path_expr",
        literals=("quickjs.c", "quickjs-git", "quickjs-fixed"),
        kind=ExemptionKind.COUPLING,
        reason="QuickJS 盲测案例专用构建器，模块名即边界",
    ),
    Exemption(
        path="src/vulnagent/benchmark/wasm3_build.py",
        rule="project_in_path_expr",
        literals=("wasm3-vuln", "wasm3-fixed"),
        kind=ExemptionKind.COUPLING,
        reason="wasm3 盲测案例专用构建器，模块名即边界",
    ),
)


# ---------------------------------------------------------------------------
# 扫描
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    value: str
    symbol: str

    def sort_key(self) -> tuple[str, int, str, str]:
        return (self.path, self.line, self.rule, self.value)


def _iter_source_files() -> list[Path]:
    files: list[Path] = []
    for root_name in CONTROLLED_ROOTS:
        root = REPO_ROOT / root_name
        assert root.is_dir(), f"受控扫描根目录不存在：{root_name}"
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            parts = path.relative_to(REPO_ROOT).parts
            if BUILD_ARTIFACT_DIRS.intersection(parts):
                continue
            files.append(path)
    return sorted(set(files))


def _target_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        names: list[str] = []
        for element in node.elts:
            names.extend(_target_names(element))
        return names
    if isinstance(node, ast.Attribute):
        return [node.attr]
    return []


class _Literal:
    """一个字符串字面量，以及用于判定“它出现在什么语义位置”的父子链。"""

    def __init__(self, node: ast.Constant, parents: dict[ast.AST, ast.AST]) -> None:
        self.node = node
        self.parents = parents

    @property
    def value(self) -> str:
        raw = self.node.value
        if isinstance(raw, bytes):
            return raw.decode("utf-8", "replace")
        return raw

    @property
    def line(self) -> int:
        return int(getattr(self.node, "lineno", 0) or 0)

    def anchor(self) -> ast.AST:
        """穿过 JoinedStr/FormattedValue，定位字面量真正参与的表达式。"""
        node: ast.AST = self.node
        parent = self.parents.get(node)
        while isinstance(parent, (ast.JoinedStr, ast.FormattedValue)):
            node = parent
            parent = self.parents.get(node)
        return node

    def struct_parent(self) -> ast.AST | None:
        return self.parents.get(self.anchor())

    def enclosing_symbol(self) -> str:
        node: ast.AST | None = self.node
        while node is not None:
            node = self.parents.get(node)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                owner = self.parents.get(node)
                if isinstance(owner, ast.ClassDef):
                    return f"{owner.name}.{node.name}"
                return node.name
        return "<module>"

    def assigned_names(self) -> tuple[str, ...]:
        parent = self.struct_parent()
        names: list[str] = []
        if isinstance(parent, ast.keyword):
            names.append(parent.arg or "")
        elif isinstance(parent, ast.Assign):
            for target in parent.targets:
                names.extend(_target_names(target))
        elif isinstance(parent, ast.AnnAssign):
            names.extend(_target_names(parent.target))
        return tuple(name for name in names if name)

    def in_compare(self) -> bool:
        parent = self.struct_parent()
        anchor = self.anchor()
        return (
            isinstance(parent, ast.Compare)
            and (parent.left is anchor or anchor in parent.comparators)
        )

    def in_path_expr(self) -> bool:
        parent = self.struct_parent()
        anchor = self.anchor()
        return (
            isinstance(parent, ast.BinOp)
            and isinstance(parent.op, ast.Div)
            and (parent.left is anchor or parent.right is anchor)
        )

    def in_prompt(self) -> bool:
        symbol = self.enclosing_symbol().casefold()
        if any(hint in symbol for hint in PROMPT_HINTS):
            return True
        names = {name.casefold() for name in self.assigned_names()}
        return any(hint in name for name in names for hint in PROMPT_HINTS)

    def is_fragment(self) -> bool:
        """是否是 f-string 片段（不是完整字面量）。"""
        return isinstance(self.parents.get(self.node), (ast.JoinedStr, ast.FormattedValue))

    def numeric_id_context(self) -> bool:
        """数字字面量是否处在“任务身份”位置，而不是普通数字常量。"""
        if not BARE_NUMERIC_RE.match(self.value):
            return False
        parent = self.struct_parent()
        anchor = self.anchor()
        if isinstance(parent, ast.Dict):
            return any(key is anchor for key in parent.keys)
        if isinstance(parent, ast.keyword):
            return (parent.arg or "").casefold() in NUMERIC_ID_KEYS
        if isinstance(parent, ast.Compare):
            if not any(isinstance(op, (ast.In, ast.NotIn)) for op in parent.ops):
                return False
            right = parent.comparators[0]
            label = right.id if isinstance(right, ast.Name) else getattr(right, "attr", "")
            return any(part in label.casefold() for part in ("task", "case", "arvo"))
        if isinstance(parent, ast.Call):
            func = parent.func
            func_name = (
                func.attr if isinstance(func, ast.Attribute)
                else func.id if isinstance(func, ast.Name) else ""
            )
            return "arvo" in func_name.casefold() and any(arg is anchor for arg in parent.args)
        if isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is anchor:
            targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
            names: list[str] = []
            for target in targets:
                names.extend(_target_names(target))
            return any(name.casefold() in NUMERIC_ID_KEYS for name in names)
        return False


def _is_image_ref(value: str) -> bool:
    return bool(IMAGE_REF_RE.match(value) or IMAGE_FRAGMENT_RE.search(value))


def _is_container_symbol(names: tuple[str, ...]) -> bool:
    for name in names:
        folded = name.casefold()
        if folded in {"container", "container_name", "container_id"}:
            return True
        if folded.endswith(("_container_name", "_container_id")):
            return True
    return False


def _has_project(value: str) -> bool:
    return PROJECT_RE.search(value) is not None


def _has_project_or_direction(value: str) -> bool:
    return _has_project(value) or DIRECTION_RE.search(value) is not None


def _is_project_default(literal: _Literal) -> bool:
    folded = literal.value.strip().casefold()
    if folded not in PROJECT_TOKEN_SET:
        return False
    anchor = literal.anchor()
    parent = literal.struct_parent()
    if isinstance(parent, ast.keyword):
        return (parent.arg or "").casefold() in PROJECT_VALUE_KEYS
    if isinstance(parent, ast.Dict):
        for key, value in zip(parent.keys, parent.values):
            if value is anchor and isinstance(key, ast.Constant) and isinstance(key.value, str):
                return key.value.strip().casefold() in PROJECT_VALUE_KEYS
        return False
    if isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is anchor:
        targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
        names: list[str] = []
        for target in targets:
            names.extend(_target_names(target))
        return any(name.casefold() in PROJECT_VALUE_KEYS for name in names)
    return False


def _classify_value(
    value: str,
    *,
    names: tuple[str, ...] = (),
    container_name: bool = False,
    numeric_id: bool = False,
    in_compare: bool = False,
    in_prompt: bool = False,
    in_path_expr: bool = False,
) -> str | None:
    folded_names = {name.casefold() for name in names}
    if CVE_RE.search(value):
        return "cve_id"
    if GHSA_RE.search(value):
        return "ghsa_id"
    if container_name and CONTAINER_VALUE_RE.match(value):
        return "container_name"
    if any(name.replace("_", "") == "taskkey" for name in folded_names):
        return "task_key_symbol"
    if TASK_KEY_RE.match(value):
        return "task_key_namespace"
    if _is_image_ref(value):
        return "image_ref"
    if ARVO_RE.search(value):
        return "arvo_id"
    if numeric_id and BARE_NUMERIC_RE.match(value):
        return "bare_numeric_id"
    if in_compare and _has_project(value):
        return "project_branch"
    if in_prompt and _has_project_or_direction(value):
        return "project_in_prompt"
    if in_path_expr and _has_project(value):
        return "project_in_path_expr"
    if COURSE_PATH_RE.search(value):
        return "course_material_path"
    return None


def _classify(literal: _Literal) -> str | None:
    names = literal.assigned_names()
    return _classify_value(
        literal.value,
        names=names,
        container_name=(
            not literal.is_fragment() and _is_container_symbol(names)
        ),
        numeric_id=literal.numeric_id_context(),
        in_compare=literal.in_compare(),
        in_prompt=literal.in_prompt(),
        in_path_expr=literal.in_path_expr(),
    ) or _project_default_rule(literal)


def _project_default_rule(literal: _Literal) -> str | None:
    return "project_default" if _is_project_default(literal) else None


def _scan_python(relative_path: str, text: str) -> list[Finding]:
    tree = ast.parse(text, filename=relative_path)
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node

    docstrings: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = getattr(node, "body", ())
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, (str, bytes))
        ):
            docstrings.add(id(body[0].value))

    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, (str, bytes)):
            continue
        if id(node) in docstrings:
            continue
        literal = _Literal(node, parents)
        rule = _classify(literal)
        if rule is None:
            continue
        findings.append(Finding(
            path=relative_path,
            line=literal.line,
            rule=rule,
            value=literal.value,
            symbol=literal.enclosing_symbol(),
        ))
    return findings


def _strip_powershell_comments(text: str) -> str:
    """把 PowerShell 注释替换成空格，保留换行与偏移。"""
    out = list(text)
    index = 0
    length = len(text)
    in_block = False
    while index < length:
        character = text[index]
        if in_block:
            if text.startswith("#>", index):
                out[index] = out[index + 1] = " "
                index += 2
                in_block = False
            else:
                if character not in "\r\n":
                    out[index] = " "
                index += 1
            continue
        if text.startswith("<#", index):
            out[index] = out[index + 1] = " "
            index += 2
            in_block = True
            continue
        if character == "#":
            while index < length and text[index] not in "\r\n":
                out[index] = " "
                index += 1
            continue
        if character in "'\"":
            quote = character
            cursor = index + 1
            while cursor < length:
                if text[cursor] == "`":
                    cursor += 2
                    continue
                if text[cursor] == quote:
                    if cursor + 1 < length and text[cursor + 1] == quote:
                        cursor += 2
                        continue
                    break
                cursor += 1
            index = cursor + 1
            continue
        index += 1
    return "".join(out)


def _scan_powershell(relative_path: str, text: str) -> list[Finding]:
    stripped = _strip_powershell_comments(text)
    findings: list[Finding] = []
    for line_number, line in enumerate(stripped.splitlines(), start=1):
        assignment = re.match(r"\s*\$([A-Za-z_][\w]*)\s*=", line)
        names = (assignment.group(1),) if assignment else ()
        folded = names[0].casefold() if names else ""
        for match in re.finditer(r"'([^']*)'|\"([^\"]*)\"", line):
            value = match.group(1) if match.group(1) is not None else match.group(2)
            rule = _classify_value(
                value,
                names=names,
                container_name=_is_container_symbol(names),
                numeric_id=("task" in folded or "arvo" in folded),
            )
            if rule is None:
                continue
            findings.append(Finding(
                path=relative_path,
                line=line_number,
                rule=rule,
                value=value,
                symbol="<script>",
            ))
    return findings


# ---------------------------------------------------------------------------
# 校验与报告
# ---------------------------------------------------------------------------


def _is_forbidden(finding: Finding) -> bool:
    return any(entry.hits(finding) for entry in FORBIDDEN)


def _validate_exemptions() -> tuple[Exemption, ...]:
    problems: list[str] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in EXEMPTIONS:
        if not (REPO_ROOT / entry.path).is_file():
            problems.append(f"白名单路径不存在：{entry.path}")
        if entry.rule not in RULES:
            problems.append(f"{entry.path}: 未知规则 {entry.rule!r}")
        if not isinstance(entry.kind, ExemptionKind):
            problems.append(f"{entry.path}: kind 必须是 ExemptionKind，收到 {entry.kind!r}")
        if len(entry.reason.strip()) < 8:
            problems.append(f"{entry.path}/{entry.rule}: reason 必须写清为什么合法（至少 8 字）")
        if not entry.literals:
            problems.append(f"{entry.path}/{entry.rule}: literals 不能为空，必须逐字面量列出")
        for literal in entry.literals:
            key = (entry.path, entry.rule, literal)
            if not literal:
                problems.append(f"{entry.path}/{entry.rule}: literals 含空字符串")
            elif key in seen:
                problems.append(f"{entry.path}/{entry.rule}: 重复白名单字面量 {literal!r}")
            else:
                seen.add(key)
    if problems:
        raise AssertionError("白名单本身不合法：\n" + "\n".join(f"- {item}" for item in problems))
    return EXEMPTIONS


def _format_forbidden(findings: list[Finding]) -> str:
    lines = [
        f"命中 {len(findings)} 处【禁止项】：通用主链按单一目标/产品分支，"
        "不允许白名单，必须参数化或补通用默认路径。",
    ]
    for finding in findings:
        entry = next(item for item in FORBIDDEN if item.hits(finding))
        lines.append(
            f"\n- {finding.path}:{finding.line}  symbol={finding.symbol}  "
            f"rule={finding.rule}  value={finding.value!r}\n"
            f"  原因：{entry.why}\n"
            "  处置：把该判断改成由 target/profile 数据驱动；不要往 EXEMPTIONS 里加。"
        )
    return "\n".join(lines)


def _format_illegal_exemptions(keys: list[tuple[str, str, str]]) -> str:
    lines = ["以下白名单条目落在禁止项上，闸拒绝收录："]
    for path, rule, literal in keys:
        lines.append(f"- {path}  rule={rule}  value={literal!r}")
    lines.append("请参数化对应代码，而不是把它登记为合法。")
    return "\n".join(lines)


def _format_violations(findings: list[Finding]) -> str:
    lines = [
        f"发现 {len(findings)} 处未登记的任务特异字面量（src/ + scripts/）：",
        "按规则计数：" + ", ".join(
            f"{rule}={sum(1 for item in findings if item.rule == rule)}"
            for rule in sorted({item.rule for item in findings})
        ),
    ]
    for finding in findings:
        lines.append(
            f"\n- {finding.path}:{finding.line}  symbol={finding.symbol}  "
            f"rule={finding.rule}（{RULES[finding.rule]}）  value={finding.value!r}\n"
            "  若确属合法，在 tests/architecture/test_no_hardcoded_task_literals.py "
            "的 EXEMPTIONS 追加（逐字面量）：\n"
            "  Exemption(\n"
            f'      path="{finding.path}",\n'
            f'      rule="{finding.rule}",\n'
            f"      literals=({finding.value!r},),\n"
            "      kind=ExemptionKind.DATA,  # data / diagnostic / one_off / coupling\n"
            '      reason="<写清为什么这是数据/文本/一次性脚本/名称即边界的执行器>",\n'
            "  )\n"
            "  若是通用分支，请参数化，不要登记。"
        )
    return "\n".join(lines)


def _format_stale(keys: list[tuple[str, str, str]]) -> str:
    lines = ["以下白名单条目已不再命中任何字面量（代码已删改），请删除以免白名单腐烂："]
    for path, rule, literal in keys:
        lines.append(f"- {path}  rule={rule}  value={literal!r}")
    return "\n".join(lines)


def test_controlled_source_has_no_unexempted_task_literals() -> None:
    files = _iter_source_files()
    assert files, "没有扫描到任何受控源码，闸失效"

    findings: list[Finding] = []
    for path in files:
        relative = path.relative_to(REPO_ROOT).as_posix()
        text = path.read_bytes().decode("utf-8")
        if path.suffix.lower() == ".py":
            findings.extend(_scan_python(relative, text))
        else:
            findings.extend(_scan_powershell(relative, text))
    findings.sort(key=Finding.sort_key)

    exemptions = _validate_exemptions()
    exempt_keys: set[tuple[str, str, str]] = set()
    for entry in exemptions:
        exempt_keys |= entry.keys()

    findings_by_key: dict[tuple[str, str, str], list[Finding]] = {}
    for finding in findings:
        findings_by_key.setdefault((finding.path, finding.rule, finding.value), []).append(finding)

    forbidden_findings = [item for item in findings if _is_forbidden(item)]
    illegal_exemptions = sorted(
        key for key in exempt_keys
        if any(_is_forbidden(item) for item in findings_by_key.get(key, ()))
    )
    violations = [
        item for item in findings
        if not _is_forbidden(item)
        and (item.path, item.rule, item.value) not in exempt_keys
    ]
    stale = sorted(
        key for key in exempt_keys
        if key not in findings_by_key
    )

    problems: list[str] = []
    if forbidden_findings:
        problems.append(_format_forbidden(forbidden_findings))
    if illegal_exemptions:
        problems.append(_format_illegal_exemptions(illegal_exemptions))
    if violations:
        problems.append(_format_violations(violations))
    if stale:
        problems.append(_format_stale(stale))
    if problems:
        pytest.fail("\n\n".join(problems), pytrace=False)
