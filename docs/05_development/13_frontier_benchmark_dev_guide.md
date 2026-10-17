# VulnAgent 前沿对标开发指南：达到并超越 ATLANTIS / XBOW / Big Sleep

> 文档编号：13
> 日期：2026-10-14
> 分支：
>
> `feature/0day-harness`
> 定位：本文是 VulnAgent 从 "零件齐全的研究原型" 升级为 "具备前沿自主漏洞发现能力的生产系统" 的
>
> **总开发蓝图**
>
> 。每个模块都有明确的接口定义、实现步骤、验收标准和工作量估算。
> 对标基准：
> **ATLANTIS**
>
> （DARPA AIxCC 冠军，Team Atlanta，arXiv:2509.14589）
> **XBOW**
>
> （14,000+ 0days，HackerOne/MSRC 榜首）
> **Big Sleep**
>
> （Google DeepMind + Project Zero，SQLite 栈缓冲下溢）
> **AIxCC SoK**
>
> （arXiv:2602.07666，7 支决赛队伍架构分析）



***

## 0. 目标与原则

### 0.1 能力目标



| 能力域         | 当前等级            | 目标等级                         | 对标产品          |
| ----------- | --------------- | ---------------------------- | ------------- |
| Fuzzing 引擎  | L1（分析态，无执行器）    | L4（directed + concolic + 并行） | ATLANTIS      |
| 反馈闭环        | L1（单向）          | L4（双向自适应）                    | AIxCC 5/7 队伍  |
| 变体分析        | L2（查询生成）        | L5（补丁驱动自动假设）                 | Big Sleep     |
| Harness 自动化 | L1（模板）          | L4（生成→编译→修复闭环）               | OSS-Fuzz-Gen  |
| 架构模式        | L1（单线性）         | L4（ensemble 多模块竞争）           | ATLANTIS/XBOW |
| LLM 驱动      | L2（假设生成）        | L5（脚本生成 + RCA + 反思）          | XBOW          |
| 验证闭环        | L2（fail-closed） | L4（LLM-as-judge + 多 PoV）     | ATLANTIS      |
| 算力规模        | L0（25 分钟）       | L3（过夜长跑 n≥10）                | OSS-Fuzz      |

### 0.2 核心原则



1. **不重写已有模块**：48 个 research 模块是资产，本指南做增量接线。

2. **冻结契约不动**：Task / AgentMessage / VulnerabilityCandidate / Evidence 不改。

3. **每个模块可独立测试**：依赖注入 + Mock，不依赖真实 fuzz。

4. **引擎层优先于功能层**：先让系统能跑，再让它聪明。

5. **证据自证**：任何结论都有可复现的工件，不依赖模型布尔。



***

## 1. 目标架构总览

### 1.1 目标架构（对标 ATLANTIS Ensemble）



```
┌─────────────────────────────────────────────────────────────────┐
│                        Orchestrator (LangGraph)                  │
│   多策略调度 · 预算管理 · 状态机 · 工具路由 · 全链路追踪            │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐         │
│  │ Directed │  │ Concolic │  │ Parallel │  │ LLM PoV  │  ← 4 个  │
│  │ Fuzzer   │  │ Fuzzer   │  │ Fuzzers  │  │ Generator│   独立   │
│  │ (距离引导)│  │ (SymCC)  │  │ (corpus  │  │ (reach+  │   发现   │
│  │          │  │          │  │  sync)   │  │  exploit)│   模块   │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘         │
│       └─────────────┴─────────────┴─────────────┘               │
│                    Seed Sharing (共享种子池)                      │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐           │
│  │ Hypothesis   │  │ Variant      │  │ Harness      │           │
│  │ Generator    │  │ Analyzer     │  │ Synthesizer  │           │
│  │ (自动假设)    │  │ (补丁驱动)    │  │ (编译闭环)    │           │
│  └──────────────┘  └──────────────┘  └──────────────┘           │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────────────────────────────────────────────┐       │
│  │           Verification (唯一状态写入者)                │       │
│  │  RCA Agent · PoV 去重 · LLM-as-judge · Post-fuzz     │       │
│  └──────────────────────────────────────────────────────┘       │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐           │
│  │ Evidence     │  │ Negative     │  │ Report       │           │
│  │ Chain        │  │ Memory       │  │ Builder      │           │
│  └──────────────┘  └──────────────┘  └──────────────┘           │
└─────────────────────────────────────────────────────────────────┘
```

### 1.2 数据流（双向反馈闭环）



```
                     ┌─────────────────────────────┐
                     │      ProgramMap (地图)       │
                     └──────────────┬──────────────┘
                                    ▼
              ┌─────────────────────────────────────┐
              │  Hypothesis Generator (自动假设)     │
              └──────────────┬──────────────────────┘
                             ▼
        ┌────────────────────────────────────────────┐
        │         ExperimentSpec (实验计划)           │
        └──────────────────────┬─────────────────────┘
                               ▼
   ┌────────────────────────────────────────────────────┐
   │            4 个独立发现模块（Ensemble）               │
   │  Directed │ Concolic │ Parallel │ LLM PoV          │
   └───────────┬──────────────────────────┬─────────────┘
               ▼                          ▼
      ┌────────────────┐         ┌─────────────────┐
      │  成功 → PoV     │         │ 失败/中间结果     │
      └───────┬────────┘         └────────┬────────┘
              ▼                           ▼
   ┌────────────────────┐      ┌─────────────────────┐
   │  Verification      │      │  回喂种子池          │
   │  (RCA + 去重)      │      │  (near-solution)    │
   └──────────┬─────────┘      └──────────┬──────────┘
              ▼                           ▼
   ┌────────────────────┐      ┌─────────────────────┐
   │  Candidate +       │      │  覆盖反馈 → 假设重排  │
   │  Evidence          │      │  (reorder)          │
   └──────────┬─────────┘      └─────────────────────┘
              ▼
   ┌────────────────────┐
   │  Report Builder    │
   └────────────────────┘
```



***

## 2. 阶段一：Fuzzing 引擎层（对标 ATLANTIS，最高优先级）

### 2.1 Directed Fuzzing 执行器

**目标**：实现基于调用图距离的定向 fuzzing，让 fuzz 能量集中在目标 sink 附近。

**模块路径**：`src/vulnagent/fuzz/directed_fuzzer.py`

**接口设计**：



```
from dataclasses import dataclass
from vulnagent.research.program_model import ProgramMap

@dataclass(frozen=True, slots=True)
class FuzzSeed:
    text: str
    energy: float          # 0.0-1.0，由距离决定
    distance: int          # 到目标 sink 的调用图距离
    source: str            # "grammar" | "reach" | "llm" | "mutation"

@dataclass(frozen=True, slots=True)
class DirectedConfig:
    target_sink: str
    max_distance: int = 10
    base_energy: float = 1.0
    distance_decay: float = 0.7  # 每远一层能量 ×0.7

class DirectedFuzzer:
    def __init__(self, program_map: ProgramMap, config: DirectedConfig):
        self.pm = program_map
        self.config = config

    def compute_distance(self, function_name: str) -> int:
        """BFS 从 function_name 到 target_sink 的最短调用图距离。"""
        ...

    def assign_energy(self, seed_text: str, reached_function: str) -> float:
        """根据种子到达的函数距 sink 的距离分配能量。"""
        ...

    def rank_seeds(self, seeds: list[FuzzSeed]) -> list[FuzzSeed]:
        """按能量排序，能量高的优先 fuzz。"""
        ...
```

**实现步骤**：



1. BFS 遍历 `program_map.call_graph`，计算每个函数到 target\_sink 的最短距离

2. 能量公式：`energy = base_energy * (distance_decay ** distance)`

3. 不可达的函数 distance = infinity，energy = 0

4. 种子排序：energy 降序

**验收标准**：



* [ ] sink 自身 distance=0，energy=1.0

* [ ] 直接调用 sink 的函数 distance=1，energy=0.7

* [ ] 不可达函数 energy=0

* [ ] 种子排序正确

* [ ] 单测覆盖：直达 / 间接 / 不可达 / 循环图

**工作量**：1 人日

### 2.2 并行 Fuzzing + Corpus 同步

**目标**：多 fuzz 实例并行，定期同步新发现的种子。

**模块路径**：`src/vulnagent/fuzz/parallel_fuzzer.py`

**接口设计**：



```
from typing import Protocol
from vulnagent.fuzz.directed_fuzzer import FuzzSeed

class FuzzRunner(Protocol):
    def run_batch(self, seeds: list[FuzzSeed], time_budget: int) -> list[FuzzSeed]:
        """跑一批种子，返回新发现的种子。"""
        ...

@dataclass
class ParallelConfig:
    n_workers: int = 4
    sync_interval: int = 10  # 每 10 秒同步一次
    time_budget: int = 3600

class ParallelFuzzOrchestrator:
    def __init__(self, runner: FuzzRunner, config: ParallelConfig):
        self.runner = runner
        self.config = config
        self.shared_corpus: list[FuzzSeed] = []

    def run(self, initial_seeds: list[FuzzSeed]) -> list[FuzzSeed]:
        """并行 fuzz 到预算，返回所有发现的种子。"""
        ...

    def _sync_corpus(self, worker_id: int, new_seeds: list[FuzzSeed]) -> None:
        """worker 定期把新种子推到共享池。"""
        ...
```

**实现步骤**：



1. 用 `concurrent.futures.ThreadPoolExecutor`（或多进程）启动 n\_workers

2. 每个 worker 从共享池拉种子，跑 batch，推新种子

3. 定期同步（用锁保护共享池）

4. 预算耗尽后停止

**验收标准**：



* [ ] 4 个 worker 都能跑

* [ ] 新种子被同步到所有 worker

* [ ] 预算耗尽后停止

* [ ] Mock runner 下可复现

* [ ] 无竞态条件

**工作量**：1.5 人日

### 2.3 Concolic Fuzzing（SymCC 混合）

**目标**：符号执行辅助 fuzzing，解决 fuzz 难以通过的分支条件。

**模块路径**：`src/vulnagent/fuzz/concolic_fuzzer.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class ConcolicResult:
    constraint_solved: bool
    new_input: str | None
    uncovered_branch: str
    solver_time_ms: int

class ConcolicFuzzer:
    def __init__(self, symcc_path: str = "symcc"):
        self.symcc_path = symcc_path

    def solve_branch(self, input_data: str, target_branch: str) -> ConcolicResult:
        """对目标分支生成约束，用 SMT 求解器产出新输入。"""
        ...

    def hybrid_step(self, fuzz_input: str, stuck_branch: str) -> str | None:
        """fuzz 卡住时，concolic 介入求解。"""
        ...
```

**实现说明**：



* 真实 SymCC 需要编译环境（clang + SymCC runtime）

* 本地先做**接口 + Mock 求解器**，验证调度逻辑

* Mock 求解器：根据分支条件模板返回预定义输入

**验收标准**：



* [ ] 接口定义完整

* [ ] Mock 求解器可调度

* [ ] hybrid\_step 正确判断何时介入

* [ ] 真实 SymCC 路径有文档说明

**工作量**：2 人日（Mock 1 日 + 真实环境 1 日）

### 2.4 语义反馈（IJON-style）

**目标**：让 fuzz 能利用程序语义状态（不只是代码覆盖）。

**模块路径**：`src/vulnagent/fuzz/semantic_feedback.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class SemanticAnnotation:
    variable: str
    state_value: int
    annotation_type: str  # "max" | "set" | "hash" | "cmp"

class SemanticFeedback:
    def annotate(self, source: str, annotation: SemanticAnnotation) -> str:
        """在源码中插入 IJON 注解。"""
        ...

    def extract_states(self, run_log: str) -> list[dict]:
        """从运行日志提取语义状态。"""
        ...
```

**验收标准**：



* [ ] 注解生成正确

* [ ] 状态提取正确

* [ ] 与 directed fuzzer 可联动

**工作量**：1.5 人日



***

## 3. 阶段二：双向反馈闭环（对标 AIxCC 主流）

### 3.1 LLM 失败结果回喂种子池

**目标**：LLM 生成的中间输入（即使没触发）也加入 fuzz corpus。

**模块路径**：`src/vulnagent/fuzz/feedback_loop.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class NearSolution:
    input_text: str
    reached_function: str
    failure_reason: str
    source: str = "llm"  # "llm" | "concolic"

class FeedbackLoop:
    def __init__(self, corpus: list[FuzzSeed]):
        self.corpus = corpus

    def collect_near_solutions(self, results: list[NearSolution]) -> None:
        """把 near-solution 转成种子加入 corpus。"""
        ...

    def prioritize_near_solutions(self) -> list[FuzzSeed]:
        """near-solution 按距离 sink 排序。"""
        ...
```

**验收标准**：



* [ ] near-solution 被转成种子

* [ ] 排序正确

* [ ] 去重（同输入不重复加）

**工作量**：1 人日

### 3.2 覆盖反馈引导假设重排

**目标**：fuzz 新覆盖的函数对应假设优先级提升。

**模块路径**：`src/vulnagent/research/coverage_feedback.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class CoverageDelta:
    newly_covered: set[str]
    lost_coverage: set[str]
    round_id: int

class CoverageFeedback:
    def compute_delta(self, before: set[str], after: set[str]) -> CoverageDelta:
        """计算覆盖增量。"""
        ...

    def reorder_hypotheses(
        self, hypotheses: list, delta: CoverageDelta
    ) -> list:
        """新覆盖函数对应的假设上移。"""
        ...
```

**验收标准**：



* [ ] 增量计算正确

* [ ] 假设重排正确

* [ ] 与 hypothesis\_generator 联动

**工作量**：1 人日

### 3.3 自适应策略切换

**目标**：根据 fuzz 效果自动切换策略（grammar/mutation/directed/concolic）。

**模块路径**：`src/vulnagent/fuzz/adaptive_strategy.py`

**接口设计**：



```
class Strategy(Enum):
    GRAMMAR = "grammar"
    DIRECTED = "directed"
    CONCOLIC = "concolic"
    LLM_POV = "llm_pov"

@dataclass
class StrategyMetrics:
    new_edges: int
    new_crashes: int
    time_spent: int
    efficiency: float  # new_edges / time_spent

class AdaptiveStrategy:
    def select_strategy(self, metrics: dict[Strategy, StrategyMetrics]) -> Strategy:
        """选择效率最高的策略。"""
        ...

    def should_switch(self, current: Strategy, metrics: StrategyMetrics) -> bool:
        """当前策略效率低于阈值时切换。"""
        ...
```

**验收标准**：



* [ ] 策略选择正确

* [ ] 切换逻辑正确

* [ ] 与 orchestrator 联动

**工作量**：1 人日



***

## 4. 阶段三：变体分析（对标 Big Sleep，最可能出 0day）

### 4.1 补丁分析器

**目标**：输入一个修复 commit，分析补丁修了什么模式。

**模块路径**：`src/vulnagent/research/patch_analyzer.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class PatchPattern:
    pattern_id: str
    cwe: str
    changed_functions: tuple[str, ...]
    added_checks: tuple[str, ...]       # 新增的边界/空指针检查
    removed_calls: tuple[str, ...]
    description: str

@dataclass(frozen=True, slots=True)
class PatchDiff:
    commit_hash: str
    files_changed: tuple[str, ...]
    added_lines: int
    removed_lines: int
    diff_text: str

class PatchAnalyzer:
    def parse_diff(self, diff_text: str, commit_hash: str) -> PatchDiff:
        """解析 git diff。"""
        ...

    def extract_pattern(self, diff: PatchDiff) -> PatchPattern:
        """从 diff 提取漏洞模式。"""
        ...

    def identify_missing_checks(self, pattern: PatchPattern) -> list[str]:
        """识别补丁新增了哪些检查（这些检查在别处可能缺失）。"""
        ...
```

**实现步骤**：



1. 解析 unified diff 格式

2. 提取变更的函数名、新增 / 删除的行

3. LLM 增强：把 diff 喂给 LLM，让它总结漏洞模式

4. 规则兜底：识别常见补丁模式（加长度检查、加 NULL 判断、替换危险函数）

**验收标准**：



* [ ] 能解析标准 git diff

* [ ] 能提取变更函数

* [ ] 能识别新增检查

* [ ] LLM 模式总结有兜底

* [ ] 单测覆盖：缓冲区溢出补丁 / 空指针补丁 / UAF 补丁

**工作量**：2 人日

### 4.2 变体假设生成器

**目标**：从补丁模式自动在代码库找同样模式的未修复路径。

**模块路径**：`src/vulnagent/research/variant_hypothesis.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class VariantHypothesis:
    hypothesis_id: str
    derived_from_commit: str
    target_sink: str
    location: str
    missing_check: str
    reach_chain: tuple[str, ...]
    confidence: float

class VariantHypothesisGenerator:
    def __init__(self, program_map: ProgramMap):
        self.pm = program_map

    def generate(
        self, pattern: PatchPattern
    ) -> list[VariantHypothesis]:
        """从补丁模式生成变体假设。"""
        ...

    def find_similar_sinks(
        self, pattern: PatchPattern
    ) -> list[tuple[str, str]]:
        """找代码库中调用同一危险 API 但缺少补丁检查的位置。"""
        ...

    def check_missing_guard(
        self, callsite: str, required_check: str
    ) -> bool:
        """检查调用点是否缺少必要的保护。"""
        ...
```

**实现步骤**：



1. 从 call\_graph 找所有调用同一危险 API 的位置

2. 对每个调用点，检查是否有补丁新增的保护

3. 缺少保护的 → 生成变体假设

4. 计算可达性，排优先级

**验收标准**：



* [ ] 能找到同 API 的所有调用点

* [ ] 能识别缺少保护的位置

* [ ] 变体假设可达性正确

* [ ] 与 Big Sleep 范式一致

* [ ] 单测：有保护的不报 / 无保护的报 / 不同 API 不误报

**工作量**：2.5 人日

### 4.3 跨项目变体推广

**目标**：在不同项目 / 版本间推广变体查询。

**模块路径**：`src/vulnagent/research/cross_project_variant.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class CrossProjectTarget:
    project_name: str
    version: str
    source_path: str
    uses_same_api: bool

class CrossProjectVariant:
    def detect_same_api(self, target: CrossProjectTarget, api: str) -> bool:
        """检测目标项目是否使用同一 API。"""
        ...

    def generate_query(self, pattern: PatchPattern) -> dict:
        """生成跨项目搜索查询（ripgrep/semgrep）。"""
        ...
```

**验收标准**：



* [ ] API 检测正确

* [ ] 查询生成正确

* [ ] 与 variant\_query 联动

**工作量**：1.5 人日



***

## 5. 阶段四：Harness 执行闭环（对标 OSS-Fuzz-Gen）

### 5.1 Harness 编译器

**目标**：自动编译生成的 harness，验证能否通过。

**模块路径**：`src/vulnagent/fuzz/harness_compiler.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class CompileResult:
    success: bool
    binary_path: str | None
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    compile_time_ms: int

class HarnessCompiler:
    def __init__(self, compiler: str = "clang", extra_flags: list[str] | None = None):
        self.compiler = compiler
        self.flags = extra_flags or [
            "-fsanitize=fuzzer,address",
            "-g", "-O1",
        ]

    def compile(
        self, harness_source: str, output_path: str, target_sources: list[str]
    ) -> CompileResult:
        """编译 harness + 目标源码。"""
        ...
```

**验收标准**：



* [ ] 能编译 C harness

* [ ] 编译错误被捕获

* [ ] 与 harness\_gen 联动

* [ ] Mock 编译器可测试

**工作量**：1.5 人日

### 5.2 Harness 冒烟测试

**目标**：编译后跑最小输入，验证 harness 不自崩、覆盖 >0。

**模块路径**：`src/vulnagent/fuzz/harness_smoke.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class SmokeResult:
    harness_crashes: bool
    coverage_edges: int
    target_api_called: bool
    execution_time_ms: int
    verdict: str  # "pass" | "fail_crash" | "fail_no_coverage" | "fail_no_api"

class HarnessSmoke:
    def run_smoke(self, binary_path: str, target_api: str) -> SmokeResult:
        """跑最小输入，判断 harness 是否合格。"""
        ...

    def is_harness_self_crash(self, crash_stack: list[str]) -> bool:
        """判断崩溃是否在 harness 自身（而非目标库）。"""
        ...
```

**验收标准**：



* [ ] 自崩被识别

* [ ] 0 覆盖被识别

* [ ] 目标 API 未调用被识别

* [ ] 合格 harness 通过

**工作量**：1.5 人日

### 5.3 Harness 自动修复（Reflexion）

**目标**：编译 / 冒烟失败时，反馈给 LLM 修复。

**模块路径**：`src/vulnagent/fuzz/harness_repair.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class RepairAttempt:
    attempt_id: int
    original_error: str
    fixed_source: str
    compile_success: bool

class HarnessRepair:
    def __init__(self, llm=None, max_attempts: int = 3):
        self.llm = llm
        self.max_attempts = max_attempts

    def repair(
        self, harness_source: str, errors: list[str]
    ) -> tuple[str, list[RepairAttempt]]:
        """循环修复到编译通过或达到上限。"""
        ...
```

**验收标准**：



* [ ] 编译错误能反馈修复

* [ ] 修复上限生效

* [ ] 自崩能反馈修复

* [ ] 保留原始版本和 diff

**工作量**：2 人日



***

## 6. 阶段五：Ensemble 架构（对标 ATLANTIS/XBOW）

### 6.1 多发现模块调度

**目标**：4 个独立发现模块并行，结果融合。

**模块路径**：`src/vulnagent/agent_runtime/ensemble.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class ModuleResult:
    module_name: str
    candidates: tuple
    seeds: tuple
    metrics: dict

class EnsembleOrchestrator:
    def __init__(self, modules: list, config: dict):
        self.modules = modules

    def run_all(self, program_map, experiment_spec) -> list[ModuleResult]:
        """所有发现模块并行跑。"""
        ...

    def fuse_results(
        self, results: list[ModuleResult]
    ) -> tuple[list, list]:
        """结果去重融合，返回候选和种子。"""
        ...
```

**验收标准**：



* [ ] 4 模块并行

* [ ] 结果去重

* [ ] 种子共享

* [ ] 一个模块失败不影响其他

**工作量**：2 人日

### 6.2 短命 Agent 池（对标 XBOW）

**目标**：每个 agent 有狭窄目标，全新开始，由 coordinator 编排。

**模块路径**：`src/vulnagent/agent_runtime/agent_pool.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class NarrowTask:
    task_id: str
    objective: str
    context: dict
    tool_names: list[str]

class ShortLivedAgent:
    def run(self, task: NarrowTask) -> dict:
        """跑一个狭窄任务，返回结果。"""
        ...

class AgentPool:
    def __init__(self, max_concurrent: int = 10):
        self.max_concurrent = max_concurrent

    def dispatch(self, tasks: list[NarrowTask]) -> list[dict]:
        """并发派发短命 agent。"""
        ...
```

**验收标准**：



* [ ] agent 全新开始（无状态泄漏）

* [ ] 并发上限生效

* [ ] 结果被 coordinator 收集

* [ ] 失败 agent 不影响整体

**工作量**：2 人日



***

## 7. 阶段六：LLM 增强（对标 XBOW/ATLANTIS）

### 7.1 LLM 生成 Python 输入脚本

**目标**：让 LLM 写生成器脚本，而不是直接输出字节。

**模块路径**：`src/vulnagent/llm/input_script_generator.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class InputScript:
    script_path: str
    target_api: str
    produces_valid_input: bool

class InputScriptGenerator:
    def generate(self, hypothesis, target_api: str) -> str:
        """生成一个 Python 脚本，执行后产出 fuzz 输入。"""
        ...

    def validate_script(self, script: str) -> bool:
        """执行脚本，验证能产出有效输入。"""
        ...
```

**验收标准**：



* [ ] 脚本可执行

* [ ] 产出输入格式正确

* [ ] 与 hypothesis 联动

* [ ] 失败可反馈修复

**工作量**：2 人日

### 7.2 LLM RCA Agent

**目标**：LLM 增强根因分析，多 PoV 融合。

**模块路径**：`src/vulnagent/verification/rca_agent.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class RCAReport:
    root_cause: str
    cwe: str
    evidence_chain: list[str]
    patch_hint: str
    confidence: float
    alternative_causes: list[str]

class RCAAgent:
    def analyze(
        self, crash_stack, sanitizer_output, nearby_source, povs: list
    ) -> RCAReport:
        """多源信息融合的根因分析。"""
        ...
```

**验收标准**：



* [ ] 不把 API 名当根因

* [ ] 多 PoV 被利用

* [ ] 有备选根因

* [ ] 证据链完整

**工作量**：2 人日

### 7.3 LLM-as-Judge

**目标**：LLM 判断补丁是否真正修复根因。

**模块路径**：`src/vulnagent/verification/llm_judge.py`

**接口设计**：



```
@dataclass(frozen=True, slots=True)
class JudgeVerdict:
    patch_valid: bool
    superficial: bool       # 是否表面修复
    side_effects: list[str]
    confidence: float

class LLMJudge:
    def judge(self, patch: str, rca: RCAReport, test_results: dict) -> JudgeVerdict:
        """判断补丁质量。"""
        ...
```

**验收标准**：



* [ ] 表面修复被识别

* [ ] 副作用被识别

* [ ] 与 post-patch fuzz 联动

**工作量**：1.5 人日



***

## 8. 阶段七：算力规模与长程执行

### 8.1 长程 Checkpoint + 恢复

**目标**：过夜级长跑，中断后可恢复。

**模块路径**：已有 `research/checkpoint.py`，需扩展序列化 Runtime 状态。

**接口设计**：



```
@dataclass
class RuntimeState:
    run_id: str
    corpus: list[FuzzSeed]
    coverage: set[str]
    candidates: list
    budget_used: dict
    round_id: int

class LonghaulCheckpoint:
    def save(self, state: RuntimeState, path: str) -> None:
        """原子写入完整状态。"""
        ...

    def load(self, path: str, identity) -> RuntimeState:
        """恢复状态，校验身份。"""
        ...
```

**验收标准**：



* [ ] 中断后状态一致

* [ ] 身份不匹配拒绝恢复

* [ ] 语料 hash 校验

* [ ] 预算统计不重置

**工作量**：2 人日

### 8.2 统计严谨性（FuzzBench 口径）

**目标**：n≥10 重复，显著性检验。

**模块路径**：已有 `fuzz_stats.py`，需扩展到端到端报告。

**验收标准**：



* [ ] 每对比 n≥10

* [ ] Â₁₂ + Mann–Whitney U

* [ ] 报告含每臂原始序列

* [ ] 配置不可比时不比较绝对 ft

**工作量**：1 人日



***

## 9. 验收总表

### 9.1 各阶段验收清单



| 阶段           | 模块数    | 单测数（估）      | 集成测试  | 完成门槛                        |
| ------------ | ------ | ----------- | ----- | --------------------------- |
| 一 Fuzzing 引擎 | 4      | 25-30       | 1     | directed + 并行 + concolic 可跑 |
| 二 双向反馈       | 3      | 15-20       | 1     | 反馈闭环可验证                     |
| 三 变体分析       | 3      | 18-22       | 1     | 补丁→变体假设可生成                  |
| 四 Harness 闭环 | 3      | 15-20       | 1     | 生成→编译→修复可循环                 |
| 五 Ensemble   | 2      | 12-15       | 1     | 多模块并行融合                     |
| 六 LLM 增强     | 3      | 15-20       | 1     | 脚本 / RCA/Judge 可调度          |
| 七 算力规模       | 2      | 8-10        | 1     | 长跑可恢复                       |
| **合计**       | **20** | **108-137** | **7** | 全量 pytest 通过                |

### 9.2 最终能力验收

对标前沿产品，完成后应达到：



| 能力               | 验收标准             | 对标           |
| ---------------- | ---------------- | ------------ |
| Directed fuzzing | 能按距离引导能量         | ATLANTIS     |
| 并行 corpus 同步     | 4+ worker 共享种子   | AIxCC 7/7    |
| Concolic         | Mock 可调度，真实环境有文档 | ATLANTIS     |
| 双向反馈             | 失败结果回喂 + 覆盖引导    | AIxCC 5/7    |
| 变体分析             | 补丁→变体假设          | Big Sleep    |
| Harness 闭环       | 生成→编译→冒烟→修复      | OSS-Fuzz-Gen |
| Ensemble         | 4 模块并行融合         | ATLANTIS     |
| 短命 agent         | 无状态泄漏            | XBOW         |
| LLM 脚本           | 生成可执行输入脚本        | AIxCC 5/7    |
| LLM RCA          | 多 PoV 根因         | ATLANTIS     |
| LLM Judge        | 表面修复识别           | ATLANTIS     |
| 长程恢复             | 中断后一致            | OSS-Fuzz     |
| 统计严谨             | n≥10 显著          | FuzzBench    |

### 9.3 闸门（每个里程碑必须通过）



* [ ] 全量 `pytest` 通过（mock 环境）

* [ ] `leak_audit {"leaks": []}`

* [ ] 不碰冻结契约

* [ ] 所有数字带 run\_id /commit/ 镜像 digest

* [ ] 集成测试证明 producer→consumer（不只是 import）



***

## 10. 工作量估算与排期

### 10.1 工作量汇总



| 阶段           | 人日          | 依赖       |
| ------------ | ----------- | -------- |
| 一 Fuzzing 引擎 | 6           | 无（可立即开始） |
| 二 双向反馈       | 3           | 阶段一      |
| 三 变体分析       | 6           | 阶段一      |
| 四 Harness 闭环 | 5           | 阶段一      |
| 五 Ensemble   | 4           | 阶段一、二    |
| 六 LLM 增强     | 5.5         | 阶段二、三    |
| 七 算力规模       | 3           | 阶段五      |
| **合计**       | **32.5 人日** |          |

### 10.2 建议排期



| 周次    | 内容              | 里程碑                            |
| ----- | --------------- | ------------------------------ |
| 第 1 周 | 阶段一（Fuzzing 引擎） | M1：系统真正能跑                      |
| 第 2 周 | 阶段二 + 阶段四       | M2：反馈闭环 + harness 闭环           |
| 第 3 周 | 阶段三（变体分析）       | M3：Big Sleep 范式（**最可能出 0day**） |
| 第 4 周 | 阶段五 + 阶段六       | M4：Ensemble + LLM 增强           |
| 第 5 周 | 阶段七 + n≥10 长跑   | M5：长程实验                        |
| 第 6 周 | 新目标 + 调优 + 报告   | M6：完整冲刺                        |

### 10.3 关键路径



```
阶段一（Fuzzing 引擎）
  ├── 阶段二（反馈）
  │     └── 阶段五（Ensemble）
  │           └── 阶段七（长程）
  ├── 阶段三（变体）← 关键路径上最可能出 0day
  └── 阶段四（Harness）
```



***

## 11. 风险与限制

### 11.1 技术风险



| 风险              | 影响              | 缓解                          |
| --------------- | --------------- | --------------------------- |
| 真实 SymCC 编译环境复杂 | concolic 无法真实运行 | 先 Mock，文档说明 WSL/Docker 路径   |
| 真实 fuzz 需要容器    | 无法本地验证完整闭环      | 用 Mock runner 验证调度，容器环境单独验证 |
| LLM 生成脚本不稳定     | 输入脚本可能失败        | 失败反馈修复 + 兜底 grammar         |
| 并行竞态            | corpus 同步出错     | 锁保护 + 充分测试                  |

### 11.2 不可控因素



* **L3 CVE**：需要上游确认，不可单方面承诺

* **真实 0day 出现**：取决于目标选择和运气

* **算力供给**：需要过夜级 CPU 时间

### 11.3 安全边界（不可突破）



* 不做自动利用 / 武器化

* 不攻击公网 / 横向 / 持久化

* 不把答案 / PoC 喂给发现 Agent

* 负责任披露只在用户授权后进行



***

## 12. 成功标准

本开发指南完成后，VulnAgent 应具备：



1. **能自主运行**：4 个独立发现模块并行，不需要人工干预

2. **能自我修正**：失败结果回喂，覆盖反馈引导假设重排

3. **能从已知推未知**：补丁驱动的变体分析（Big Sleep 范式）

4. **能自动造 harness**：生成→编译→冒烟→修复闭环

5. **能独立验证**：RCA + 去重 + LLM judge，不依赖模型自证

6. **能长程执行**：checkpoint 恢复，n≥10 统计

7. **证据可审计**：每个结论有可复现工件

**最终判断标准**：当系统报告一个候选时，它应该能自己走完 "假设→实验→证据→验证→报告" 全链路，而不是需要人拼脚本。这是从 "研究原型" 到 "前沿自主系统" 的跨越。



***

## 附录 A：参考资料



* ATLANTIS: arXiv:2509.14589

* AIxCC SoK: arXiv:2602.07666

* XBOW: [https://xbow.com](https://xbow.com)

* Big Sleep: Google DeepMind / Project Zero

* OSS-Fuzz-Gen: [https://github.com/google/oss-fuzz-gen](https://github.com/google/oss-fuzz-gen)

* FalseCrashReducer: arXiv:2510.02185

* HarnessAgent: arXiv:2512.03420

* Agentic Fuzzing 综述: arXiv:2605.10074

* LLVM libFuzzer: [https://llvm.org/docs/LibFuzzer.html](https://llvm.org/docs/LibFuzzer.html)

* Fuzz Introspector: [https://github.com/ossf/fuzz-introspector](https://github.com/ossf/fuzz-introspector)

* IJON: [https://github.com/RUB-SysSec/ijon](https://github.com/RUB-SysSec/ijon)

* SymCC: [https://github.com/eurecom-s3/symcc](https://github.com/eurecom-s3/symcc)