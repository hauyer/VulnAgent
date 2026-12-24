"""VulnAgent application composition root.

All concrete implementations are assembled here.

Business modules must depend on public Contracts/Protocols and must not
construct concrete analyzers, fuzzers, verifiers, report generators,
external tools, or model providers by themselves.

The composition root is intentionally explicit.  VulnAgent does not use
a reflection-heavy dependency injection framework because explicit
construction is easier to test, review and reproduce.
"""

from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, cast

from vulnagent.agent_runtime import (
    AgentRoute,
    AgentRuntime,
    CapabilityName,
    EvidenceGapPlanner,
    ObservationLoopPlanner,
    RuntimePolicy,
    Supervisor,
    ToolRegistry,
    ToolSpec,
)
from vulnagent.agent_runtime.errors import (
    ToolRegistrationError,
)
from vulnagent.adapters.bandit.adapter import BanditAdapter
from vulnagent.adapters.semgrep.adapter import SemgrepAdapter
from vulnagent.agents import (
    BinaryAnalysisAgent,
    CodeAuditAgent,
    CodeDeobfuscationAgent,
    CourseTaskAgent,
    FuzzAgent,
    LLMVulnerabilityAgent,
    PlannerAgent,
    ProgramRestorationAgent,
    ReportAgent,
    ReviewerAgent,
    SourceAuditAgent,
    VerificationAgent,
)
from vulnagent.agents.registry import AgentRegistry
from vulnagent.analyzers.binary.reverse import (
    BinaryReverseWorkflow,
    MockBinaryReverseAnalyzer,
    Radare2Adapter,
    StaticBinaryReverseAnalyzer,
    UpxAdapter,
)
from vulnagent.analyzers.binary.deobfuscation import (
    SemanticRecoveryEnhancer,
    StaticDeobfuscationEngine,
)
from vulnagent.analyzers.binary.restoration import ProgramRestorationEngine
from vulnagent.analyzers.binary.logic import LogicAnalyzer, MockLogicAnalyzer
from vulnagent.analyzers.binary.obfuscation import (
    MockObfuscationAnalyzer,
    ObfuscationAnalyzer,
)
from vulnagent.analyzers.source.audit import (
    MockSourceAuditor,
    MultiLanguageSourceAuditor,
)
from vulnagent.analyzers.source.audit.context_slice import ContextSliceProvider
from vulnagent.analyzers.source.parser import (
    MockSourceParser,
    SourceProjectParser,
)
from vulnagent.contracts import (
    ANALYSIS_MODE_COURSE_TASK,
    ANALYSIS_MODE_KEY,
    ANALYSIS_MODE_LLM_VULNERABILITY,
    CourseTaskExecutionPort,
    EvidenceRepository,
    TaskRepository,
    TaskStatus,
)
from vulnagent.core.dependencies import CapabilityBundle
from vulnagent.core.context_store import ContextRepository, InMemoryContextStore
from vulnagent.core.event_bus import EventBus
from vulnagent.core.orchestrator import Orchestrator
from vulnagent.core.pipeline import Pipeline, PipelineStage
from vulnagent.core.task_manager import (
    InMemoryTaskManager,
)
from vulnagent.evidence.store import (
    InMemoryEvidenceStore,
)
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.fuzz.engine import ControlledFuzzEngine
from vulnagent.fuzz.engines import NativeCampaignEngine
from vulnagent.sandbox.native_toolchain import (
    NativeToolchainUnavailable,
    probe_native_toolchain,
)
from vulnagent.llm.base import BaseLLM
from vulnagent.llm.agent_observability import AgentModelCallObserver
from vulnagent.llm.observability import ModelCallRecorder
from vulnagent.llm.policy import ModelPolicy
from vulnagent.llm.router import LLMRouter
from vulnagent.report.generator import (
    StructuredReportGenerator,
    finalize_reports_for_terminal,
)
from vulnagent.settings import (
    Settings,
    get_settings,
)
from vulnagent.storage.sqlite import SQLiteRepository
from vulnagent.verification.verifier import (
    MockVerifier,
)
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.replay_verifier import ReplayVerifier
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier
from vulnagent.verification.patch_port import (
    ContainerPatchVerificationAdapter,
    SimulatedPatchVerification,
)
from vulnagent.verification.behavior_receipts import ReadOnlyBehaviorReceipts


MOCK_PROFILE = "mock"
V03_SOURCE_PROFILE = "v03-source"
RESEARCH_PROFILE = "research"
NATIVE_PROFILE = "native"
SUPPORTED_PROFILES = frozenset(
    {MOCK_PROFILE, V03_SOURCE_PROFILE, RESEARCH_PROFILE, NATIVE_PROFILE}
)
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


@dataclass(
    frozen=True,
    slots=True,
)
class ApplicationServices:
    """Fully composed process-local VulnAgent service graph."""

    settings: Settings

    task_manager: TaskRepository
    evidence_store: EvidenceRepository
    context_repository: ContextRepository
    event_bus: EventBus

    capabilities: CapabilityBundle

    agent_registry: AgentRegistry
    tool_registry: ToolRegistry

    llm: BaseLLM

    runtime_policy: RuntimePolicy
    runtime: AgentRuntime

    orchestrator: Orchestrator

    # G5: course import service wired to the same repositories.
    course_import_service: Any = None
    course_task_executor: CourseTaskExecutionPort | None = None
    model_policy: ModelPolicy | None = None
    #: Profile this graph was actually assembled with (``mock`` / ``v03-source``
    #: / ``research`` / ``native``).  Routes use it to decide whether a task
    #: must carry an explicit admission marker.
    execution_profile: str = ""


def build_mock_capabilities() -> CapabilityBundle:
    """Build the default safe and non-destructive V0.2 capabilities."""

    return CapabilityBundle(
        source_parser=MockSourceParser(),
        source_auditor=MockSourceAuditor(),
        binary_analyzer=MockBinaryReverseAnalyzer(),
        binary_logic_analyzer=MockLogicAnalyzer(),
        binary_obfuscation_analyzer=MockObfuscationAnalyzer(),
        fuzz_engine=MockFuzzEngine(),
        verifier=MockVerifier(),
        report_generator=StructuredReportGenerator(),
        patch_verification=SimulatedPatchVerification(reason="mock_profile"),
    )


def build_v03_source_capabilities(settings: Settings | None = None) -> CapabilityBundle:
    """Build real Source/Verification/Report capabilities for V0.3.

    Binary inspection is bounded and non-executing. Fuzzing uses the existing
    authorization-gated local controlled executor and remains opt-in.
    """

    resolved_settings = settings if settings is not None else get_settings()

    def resolve(value: str) -> Path:
        candidate = Path(value)
        return candidate if candidate.is_absolute() else REPOSITORY_ROOT / candidate

    return CapabilityBundle(
        source_parser=SourceProjectParser(),
        source_auditor=MultiLanguageSourceAuditor(),
        binary_analyzer=StaticBinaryReverseAnalyzer(),
        binary_logic_analyzer=LogicAnalyzer(),
        binary_obfuscation_analyzer=ObfuscationAnalyzer(),
        fuzz_engine=ControlledFuzzEngine(),
        verifier=ReplayBackedVerifier(
            base=EvidenceVerifier(
                artifact_root=str(REPOSITORY_ROOT / "artifacts"),
                enforce_artifact_identity=True,
            ),
            replay=ReplayVerifier(
                work_root=REPOSITORY_ROOT / "artifacts" / "independent_verify",
            ),
            require_execution_certificate=True,
        ),
        report_generator=StructuredReportGenerator(),
        program_restorer=ProgramRestorationEngine(
            REPOSITORY_ROOT / "artifacts" / "restoration",
            static_unpacker=UpxAdapter(
                executable=str(resolve(resolved_settings.binary_upx_path)),
                timeout_seconds=resolved_settings.binary_reverse_timeout_seconds,
            ),
            timeout_seconds=resolved_settings.binary_reverse_timeout_seconds,
        ),
        code_deobfuscator=StaticDeobfuscationEngine(),
        code_audit_enabled=True,
        # Real container patch loop, reachable from the production graph and
        # still opt-in per Task (``metadata["enable_patch_verification"]``).
        # Functional regression is only credited from read-only, producer-written
        # receipts under ``behavior_receipts_root``; a missing receipt degrades to
        # ``unavailable`` and can never be promoted to a pass.
        patch_verification=ContainerPatchVerificationAdapter(
            behavior_reader=ReadOnlyBehaviorReceipts(
                resolve(resolved_settings.behavior_receipts_root),
                policy_producer_ids=tuple(
                    item.strip()
                    for item in resolved_settings.behavior_trusted_producers.split(",")
                    if item.strip()
                ),
            ),
            require_observation_bundle=bool(
                resolved_settings.behavior_require_observation_bundle),
            beam_width=2,
        ),
    )


def build_tool_registry(
    capabilities: CapabilityBundle,
    *,
    experimental_tools: bool = True,
    research_tools: bool = False,
) -> ToolRegistry:
    """Build the single provider-neutral logical capability registry."""

    registry = ToolRegistry()

    registry.register_many(
        [
            ToolSpec(
                name=CapabilityName.SOURCE_PARSE.value,
                description="Parse source project structure",
                adapter=capabilities.source_parser.analyze,
                owner="P2",
                capability_type="source",
            ),
            ToolSpec(
                name=CapabilityName.SOURCE_AUDIT.value,
                description="Audit parsed source structure",
                adapter=capabilities.source_auditor.audit,
                owner="P3",
                capability_type="source",
            ),
            ToolSpec(
                name=CapabilityName.SOURCE_SCAN_SEMGREP.value,
                description=(
                    "Run the Semgrep external engine on a source target; "
                    "a missing engine is reported as unavailable, never as "
                    "zero findings"
                ),
                adapter=(capabilities.semgrep_adapter or SemgrepAdapter()).execute,
                owner="P3",
                capability_type="source",
            ),
            ToolSpec(
                name=CapabilityName.SOURCE_SCAN_BANDIT.value,
                description=(
                    "Run the Bandit external engine on a Python source target; "
                    "a missing engine is reported as unavailable, never as "
                    "zero findings"
                ),
                adapter=(capabilities.bandit_adapter or BanditAdapter()).execute,
                owner="P3",
                capability_type="source",
            ),
            ToolSpec(
                name=CapabilityName.BINARY_INSPECT.value,
                description="Inspect a binary statically",
                adapter=capabilities.binary_analyzer.analyze,
                owner="P4",
                capability_type="binary",
            ),
            ToolSpec(
                name=CapabilityName.BINARY_LOGIC.value,
                description="Locate high-value logic from extracted binary facts",
                adapter=capabilities.binary_logic_analyzer.inspect,
                owner="P5",
                capability_type="binary_semantics",
            ),
            ToolSpec(
                name=CapabilityName.BINARY_OBFUSCATION.value,
                description="Score packing and obfuscation signals from binary facts",
                adapter=capabilities.binary_obfuscation_analyzer.inspect,
                owner="P5",
                capability_type="binary_semantics",
            ),
            ToolSpec(
                name=CapabilityName.FUZZ_EXECUTE.value,
                description=(
                    "Run an authorization-gated fuzz capability; a real "
                    "libFuzzer/ASan engine replaces the controlled engine "
                    "when injected"
                ),
                adapter=(capabilities.libfuzzer_engine or capabilities.fuzz_engine).run,
                owner="P6",
                capability_type="dynamic",
            ),
            ToolSpec(
                name=CapabilityName.VERIFICATION_VERIFY.value,
                description=(
                    "Independently verify one vulnerability candidate"
                ),
                adapter=capabilities.verifier.verify,
                owner="P7",
                capability_type="verification",
            ),
            ToolSpec(
                name=CapabilityName.REPORT_GENERATE.value,
                description="Generate a structured VulnAgent report",
                adapter=capabilities.report_generator.generate,
                owner="P9",
                capability_type="report",
            ),
        ]
    )

    if capabilities.program_restorer is not None:
        registry.register(
            ToolSpec(
                name="binary.restore",
                description="Classify and restore an authorized protected program",
                adapter=capabilities.program_restorer.restore,
                owner="P4",
                capability_type="binary_restoration",
            )
        )
    if capabilities.code_deobfuscator is not None:
        registry.register(
            ToolSpec(
                name="binary.deobfuscate",
                description="Recover OLLVM-style control flow, instructions and strings",
                adapter=capabilities.code_deobfuscator.restore,
                owner="P5",
                capability_type="binary_semantics",
            )
        )

    # Legacy profiles retain their experimental registry for compatibility.
    # The research service only exposes capabilities it actually composes.
    if experimental_tools:
        from .agent_runtime.transcendence_tools import register_transcendence_tools
        register_transcendence_tools(registry)

    # Research logical tools are independent from the experimental bundle: the
    # research profile exposes reachability tools without opening transcendence.
    if research_tools or experimental_tools:
        from .agent_runtime.research_tools import register_research_tools
        register_research_tools(registry)

    return registry
def validate_tool_registry(
    registry: ToolRegistry,
) -> None:
    """Ensure all mandatory VulnAgent capabilities are registered.

    ``ToolRegistry`` may be supplied externally through dependency
    injection.  A custom registry must therefore satisfy the same
    minimum logical capability contract as the default registry.

    Validation happens during application composition so missing tools
    cannot survive until runtime execution.
    """

    missing = [
        capability.value
        for capability in CapabilityName
        if not registry.contains(
            capability.value
        )
    ]

    if missing:
        raise ToolRegistrationError(
            "Missing required application tools: "
            + ", ".join(missing)
        )

def _micro_poc_code_browser(source_root: str | Path):
    """Production code browser factory with the real micro-PoC sandbox.

    Kept as a module-level function with no closure so that the checkpoint
    identity of ``CodeAuditAgent.code_browser_factory`` stays complete and
    longhaul recovery is not refused.
    """
    from vulnagent.research.code_browser import WorkspaceCodeBrowser
    from vulnagent.research.micro_sandbox_runtime import MicroSandboxRuntime

    browser = WorkspaceCodeBrowser(source_root)
    browser.micro_poc_runtime = MicroSandboxRuntime()
    return browser


def _default_code_browser_factory():
    return _micro_poc_code_browser


def build_agent_registry(
    capabilities: CapabilityBundle,
    llm: BaseLLM | None = None,
    binary_reverse_workflow: BinaryReverseWorkflow | None = None,
    settings: Settings | None = None,
    course_task_executor: CourseTaskExecutionPort | None = None,
    model_observer: AgentModelCallObserver | None = None,
    escalation_llm: BaseLLM | None = None,
) -> AgentRegistry:
    """Build runtime agents from injected capability Protocols.

    Registry keys deliberately use AgentRoute values rather than
    BaseAgent.name.
    """

    reasoning_effort = (
        settings.llm_reasoning_effort if settings is not None else None
    )
    registry = AgentRegistry()

    registry.register_many(
        {
            AgentRoute.PLANNER.value:
                PlannerAgent(
                    llm,
                    code_audit_enabled=capabilities.code_audit_enabled,
                    reasoning_effort=reasoning_effort,
                    model_observer=model_observer,
                ),

            AgentRoute.SOURCE_ANALYSIS.value:
                SourceAuditAgent(
                    capabilities.source_parser,
                    capabilities.source_auditor,
                ),

            AgentRoute.BINARY_ANALYSIS.value:
                BinaryAnalysisAgent(
                    capabilities.binary_analyzer,
                    capabilities.binary_logic_analyzer,
                    capabilities.binary_obfuscation_analyzer,
                    binary_reverse_workflow,
                ),

            AgentRoute.FUZZ.value:
                FuzzAgent(
                    capabilities.fuzz_engine,
                ),

            AgentRoute.LLM_VULNERABILITY.value:
                LLMVulnerabilityAgent(),

            AgentRoute.VERIFICATION.value:
                VerificationAgent(
                    capabilities.verifier,
                    patch_verification=capabilities.patch_verification,
                    patch_llm=(
                        llm
                        if settings is not None
                        and settings.vulnagent_profile.strip().casefold() != MOCK_PROFILE
                        else None
                    ),
                ),

            AgentRoute.REVIEWER.value:
                ReviewerAgent(),

            AgentRoute.REPORT.value:
                ReportAgent(
                    capabilities.report_generator,
                ),
        }
    )

    if capabilities.program_restorer is not None:
        registry.register(
            ProgramRestorationAgent(capabilities.program_restorer),
            key=AgentRoute.PROGRAM_RESTORATION.value,
        )
    if capabilities.code_audit_enabled:
        registry.register(
            CodeAuditAgent(
                llm,
                context_slice_provider=ContextSliceProvider(),
                code_browser_factory=_default_code_browser_factory(),
                reasoning_effort=reasoning_effort,
                model_observer=model_observer,
                escalation_llm=escalation_llm,
            ),
            key=AgentRoute.CODE_AUDIT.value,
        )
    if capabilities.code_deobfuscator is not None:
        registry.register(
            CodeDeobfuscationAgent(
                capabilities.code_deobfuscator,
                SemanticRecoveryEnhancer(
                    llm,
                    model_observer=model_observer,
                ),
            ),
            key=AgentRoute.CODE_DEOBFUSCATION.value,
        )

    if course_task_executor is not None:
        registry.register(
            CourseTaskAgent(course_task_executor),
            key=AgentRoute.COURSE_TASK.value,
        )

    return registry


def build_runtime_policy(
    settings: Settings,
) -> RuntimePolicy:
    """Build bounded runtime policy from application settings."""

    return RuntimePolicy(
        max_agent_steps=settings.max_agent_steps,
        max_route_repeats=settings.max_route_repeats,
        max_analysis_retries=settings.max_analysis_retries,
        max_visible_text_chars=settings.output_text_limit_chars,
        context_compaction_threshold=settings.context_compaction_threshold,
        context_keep_recent_messages=settings.context_keep_recent_messages,
        max_fanout_concurrency=settings.max_fanout_concurrency,
        max_fanout_depth=settings.max_fanout_depth,
    )


def read_profile_routes(task: Any) -> set[str] | None:
    """Read the admitted-target profile hint from task metadata (L3).

    The digest is written by the intake profiler at admission time; ``None``
    means no profile hint, so the fixed route order is unchanged.  This is a
    hint only — the Supervisor and Router remain the judges.
    """
    from vulnagent.agent_runtime.router import AgentRoute

    digest = (task.target.metadata or {}).get("profile")
    if not isinstance(digest, dict) or digest.get("profile_version") != "1":
        return None
    routes = {
        AgentRoute.PLANNER.value,
        AgentRoute.SOURCE_ANALYSIS.value,
        AgentRoute.BINARY_ANALYSIS.value,
        AgentRoute.VERIFICATION.value,
        AgentRoute.REVIEWER.value,
        AgentRoute.REPORT.value,
    }
    if task.target.metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_COURSE_TASK:
        routes.add(AgentRoute.COURSE_TASK.value)
    if task.target.metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_LLM_VULNERABILITY:
        routes.add(AgentRoute.LLM_VULNERABILITY.value)
    if digest.get("target_kind") == "binary":
        routes.add(AgentRoute.PROGRAM_RESTORATION.value)
    if digest.get("dynamic_run"):
        routes.add(AgentRoute.FUZZ.value)
    if digest.get("track") == "guided_variant_search":
        routes.add(AgentRoute.CODE_AUDIT.value)
    return routes


def build_application(
    capabilities: CapabilityBundle,
    *,
    settings: Settings | None = None,
    task_manager: TaskRepository | None = None,
    evidence_store: EvidenceRepository | None = None,
    event_bus: EventBus | None = None,
    llm: BaseLLM | None = None,
    agent_registry: AgentRegistry | None = None,
    tool_registry: ToolRegistry | None = None,
    runtime_policy: RuntimePolicy | None = None,
    context_repository: ContextRepository | None = None,
    binary_reverse_workflow: BinaryReverseWorkflow | None = None,
    gap_planner: EvidenceGapPlanner | None = None,
    observation_planner: ObservationLoopPlanner | None = None,
    model_policy: ModelPolicy | None = None,
    model_call_recorder: ModelCallRecorder | None = None,
    model_observer: AgentModelCallObserver | None = None,
    course_task_executor: CourseTaskExecutionPort | None = None,
    escalation_llm: BaseLLM | None = None,
    execution_profile: str = "",
) -> ApplicationServices:
    """Compose a complete VulnAgent application dependency graph.

    This is the primary dependency-injection boundary.

    Real implementations should be supplied here as public
    Protocol-compatible dependencies instead of being imported by
    AgentRuntime, Orchestrator or individual Agents.
    """

    resolved_settings = (
        settings
        if settings is not None
        else get_settings()
    )

    storage_backend = resolved_settings.storage_backend.strip().casefold()
    if storage_backend not in {"memory", "sqlite"}:
        raise ValueError(
            f"Unsupported STORAGE_BACKEND {storage_backend!r}; "
            "expected 'memory' or 'sqlite'"
        )
    shared_sqlite = (
        SQLiteRepository(resolved_settings.sqlite_path)
        if storage_backend == "sqlite"
        and task_manager is None
        and evidence_store is None
        and context_repository is None
        else None
    )

    resolved_task_manager = task_manager or shared_sqlite or InMemoryTaskManager()

    resolved_evidence_store = (
        evidence_store or shared_sqlite or InMemoryEvidenceStore()
    )

    resolved_context_repository = (
        context_repository or shared_sqlite or InMemoryContextStore()
    )

    # Research memory is a narrow adapter over the same Task/Evidence stores.
    # It does not introduce another database or lifecycle and is only injected
    # into engines that explicitly expose the research-memory port.
    if resolved_settings.vulnagent_profile.strip().casefold() == RESEARCH_PROFILE:
        bind_research_memory = getattr(
            capabilities.fuzz_engine, "bind_research_memory", None
        )
        if callable(bind_research_memory):
            from vulnagent.research.research_memory import ResearchMemoryRepository

            configured_workspace = getattr(
                capabilities.fuzz_engine, "workspace_root", None,
            ) or resolved_settings.research_workspace_root
            bind_research_memory(ResearchMemoryRepository(
                resolved_task_manager,
                resolved_evidence_store,
                artifact_roots=(Path(configured_workspace),),
            ))

    resolved_event_bus = (
        event_bus
        if event_bus is not None
        else EventBus()
    )

    if llm is not None:
        resolved_llm = llm
    else:
        router = LLMRouter.from_settings(resolved_settings)
        resolved_llm = router.get(resolved_settings.llm_provider)
        if escalation_llm is None:
            try:
                escalation_llm = router.get("escalation")
            except (KeyError, ValueError):
                escalation_llm = None
    resolved_model_policy = model_policy or ModelPolicy(resolved_settings)
    resolved_model_observer = model_observer
    profile = resolved_settings.vulnagent_profile.strip().casefold()
    if (
        resolved_model_observer is None
        and profile in {V03_SOURCE_PROFILE, RESEARCH_PROFILE}
        and resolved_llm is not None
    ):
        resolved_model_observer = AgentModelCallObserver(
            policy=resolved_model_policy,
            recorder=model_call_recorder or ModelCallRecorder(),
            artifact_root=REPOSITORY_ROOT / "artifacts" / "agent_model_calls",
        )

    resolved_tool_registry = (
        tool_registry
        if tool_registry is not None
        else build_tool_registry(
            capabilities
        )
    )

    validate_tool_registry(
        resolved_tool_registry
    )

    resolved_agent_registry = (
        agent_registry
        if agent_registry is not None
        else build_agent_registry(
            capabilities,
            resolved_llm,
            binary_reverse_workflow,
            settings=resolved_settings,
            course_task_executor=course_task_executor,
            model_observer=resolved_model_observer,
            escalation_llm=escalation_llm,
        )
    )

    resolved_runtime_policy = (
        runtime_policy
        if runtime_policy is not None
        else build_runtime_policy(
            resolved_settings
        )
    )

    runtime = AgentRuntime(
        resolved_agent_registry.as_mapping(),
        policy=resolved_runtime_policy,
        publish_event=resolved_event_bus.publish,
        tool_registry=resolved_tool_registry,
        llm=resolved_llm,
        supervisor=Supervisor(
            resolved_runtime_policy.max_analysis_retries,
            available_routes=set(resolved_agent_registry.list_agents()),
            gap_planner=gap_planner,
            profile_hint_reader=read_profile_routes,
            # AUD-16 stays opt-in: an application built without an explicit
            # planner keeps the single-round Supervisor (zero coupling).
            observation_planner=observation_planner,
        ),
    )

    recovery_report_agent = resolved_agent_registry.get(AgentRoute.REPORT.value)

    async def _report_refused_recovery(context):
        """Use the formal ReportAgent/Pipeline on the last durable context."""
        pipeline = Pipeline()
        result = await pipeline.execute_stage(
            PipelineStage(status=TaskStatus.REPORTING, agent=recovery_report_agent),
            context,
        )
        if not result.success or result.agent_name != recovery_report_agent.name:
            raise ValueError("Invalid recovery report result")
        AgentRuntime._validate_finding_authority(AgentRoute.REPORT, result, context)
        Pipeline.merge(context, result)

    orchestrator = Orchestrator(
        resolved_task_manager,
        resolved_evidence_store,
        runtime,
        resolved_event_bus,
        resolved_context_repository,
        # Stage-D: re-render embedded reports against the terminal context so
        # task/termination/risk_summary/conclusion share one fact source.
        report_finalizer=finalize_reports_for_terminal,
        recovery_reporter=_report_refused_recovery,
        # AUD-10: persist the composition-root profile on every Task so the
        # report/case-pack/ledger chain judges mock output by SOURCE RUN.
        execution_profile=execution_profile,
    )

    # G5: wire the CourseImportService to the SAME repositories so the formal
    # import path writes into the shared Task/Evidence/Context stores, not a
    # standalone script DB.  The canonical ledger lives under the artifacts
    # directory so process restart reuses the same ledger.
    course_import_service = None
    try:
        from vulnagent.cases.course_import_service import CourseImportService
        course_import_service = CourseImportService(
            task_store=resolved_task_manager,
            evidence_store=resolved_evidence_store,
            context_store=resolved_context_repository,
            ledger_path=REPOSITORY_ROOT / "artifacts" / "course_cases_ledger.json",
        )
    except Exception:  # pragma: no cover - service is optional
        course_import_service = None

    return ApplicationServices(
        settings=resolved_settings,
        task_manager=resolved_task_manager,
        evidence_store=resolved_evidence_store,
        context_repository=resolved_context_repository,
        event_bus=resolved_event_bus,
        capabilities=capabilities,
        agent_registry=resolved_agent_registry,
        tool_registry=resolved_tool_registry,
        llm=resolved_llm,
        runtime_policy=resolved_runtime_policy,
        runtime=runtime,
        orchestrator=orchestrator,
        course_import_service=course_import_service,
        course_task_executor=course_task_executor,
        model_policy=model_policy,
        execution_profile=execution_profile,
    )


def build_mock_application(
    *,
    settings: Settings | None = None,
) -> ApplicationServices:
    """Build the default safe V0.2 mock application."""

    resolved = settings if settings is not None else Settings()
    return build_application(
        build_mock_capabilities(),
        settings=settings,
        execution_profile=MOCK_PROFILE,
        # The mock profile is the deterministic architecture/contract harness,
        # so the bounded observation loop stays explicitly enabled here.  The
        # step cap comes from Settings, not from the module default, so a
        # runtime policy change cannot silently disagree with the planner.
        observation_planner=ObservationLoopPlanner(
            max_agent_steps=resolved.max_agent_steps),
    )


def build_v03_source_application(
    *,
    settings: Settings | None = None,
    gap_planner: EvidenceGapPlanner | None = None,
) -> ApplicationServices:
    """Build the canonical V0.3 source-analysis application.

    Evidence-gap planning (WP3) is enabled by default for this profile; pass
    ``gap_planner=None`` explicitly to keep the fixed V0.2 order.
    """

    resolved_settings = settings if settings is not None else get_settings()
    reverse_workflow = (
        build_binary_reverse_workflow(resolved_settings)
        if resolved_settings.binary_reverse_enabled
        else None
    )
    return build_application(
        build_v03_source_capabilities(resolved_settings),
        settings=resolved_settings,
        binary_reverse_workflow=reverse_workflow,
        # Real targets fail closed: an absent admission marker blocks the task
        # instead of being read as "admitted".
        gap_planner=gap_planner or EvidenceGapPlanner(require_admission=True),
        execution_profile=V03_SOURCE_PROFILE,
    )


def build_native_application(
    *,
    settings: Settings | None = None,
) -> ApplicationServices:
    """Build the explicit native (host) libFuzzer backend application.

    Startup is fail-closed: the pinned toolchain must pass its REAL
    ASan/libFuzzer probe before any Task is admitted. There is deliberately no
    fallback to the Docker/container backend -- an unavailable native backend
    refuses to start instead of silently changing the evidence trust root.
    """

    resolved_settings = settings if settings is not None else get_settings()
    # Probe now, before the Runtime exists. A missing clang, a non-msvc target,
    # a missing SDK/ASan DLL, or an ASan that silently does not fire all raise
    # NativeToolchainUnavailable from here.
    probe_native_toolchain(resolved_settings)
    capabilities = replace(
        build_v03_source_capabilities(resolved_settings),
        fuzz_engine=NativeCampaignEngine(resolved_settings),
    )
    return build_application(
        capabilities,
        settings=resolved_settings,
        execution_profile=NATIVE_PROFILE,
    )


def build_binary_reverse_workflow(settings: Settings) -> BinaryReverseWorkflow:
    """Compose the offline reverse tools from repository-relative settings."""

    def resolve(value: str) -> Path:
        candidate = Path(value)
        return candidate if candidate.is_absolute() else REPOSITORY_ROOT / candidate

    timeout = settings.binary_reverse_timeout_seconds
    return BinaryReverseWorkflow(
        resolve(settings.binary_reverse_output_dir),
        inspector=Radare2Adapter(
            executable=str(resolve(settings.binary_radare2_path)),
            timeout_seconds=timeout,
            max_functions=settings.binary_reverse_max_functions,
            max_pseudocode_chars=settings.binary_reverse_max_pseudocode_chars,
        ),
        unpacker=UpxAdapter(
            executable=str(resolve(settings.binary_upx_path)),
            timeout_seconds=timeout,
        ),
    )


def build_profile_application(
    settings: Settings | None = None,
) -> ApplicationServices:
    """Build an application from the explicitly configured profile."""

    resolved_settings = settings if settings is not None else get_settings()
    profile = resolved_settings.vulnagent_profile.strip().casefold()
    if profile == MOCK_PROFILE:
        return build_mock_application(settings=resolved_settings)
    if profile == V03_SOURCE_PROFILE:
        return build_v03_source_application(settings=resolved_settings)
    if profile == RESEARCH_PROFILE:
        return build_research_application(settings=resolved_settings)
    if profile == NATIVE_PROFILE:
        return build_native_application(settings=resolved_settings)
    raise ValueError(
        f"Unsupported VULNAGENT_PROFILE {profile!r}; "
        f"expected one of {sorted(SUPPORTED_PROFILES)}"
    )


def build_research_application(*, settings: Settings | None = None,
                               llm: BaseLLM | None = None,
                               discovery_engine: Any | None = None,
                               verifier: Any | None = None,
                               course_task_executor: CourseTaskExecutionPort | None = None,
                               observation_planner: ObservationLoopPlanner | None = None,
                               escalation_llm: BaseLLM | None = None) -> ApplicationServices:
    """Use the existing Task/Runtime/Verification/Report graph for research.

    Adapter injection permits full connectivity tests without executing any
    target. Experimental registry entries are deliberately not advertised as
    runnable production tools by this profile.
    """
    from vulnagent.automation.discovery import AutomationDiscoveryEngine
    from vulnagent.verification.project_replay import ProjectReplayVerifier
    from vulnagent.verification.sealed_image import SealedImageVerifier

    resolved = (settings if settings is not None else get_settings()).model_copy(
        update={"vulnagent_profile": RESEARCH_PROFILE}
    )
    router = LLMRouter.from_settings(resolved)
    if escalation_llm is None and resolved.escalation_api_key:
        try:
            escalation_llm = router.get("escalation")
        except (KeyError, ValueError):
            escalation_llm = None
    configured_reasoner = resolved.reasoner_provider.strip().casefold()
    provider_name = (
        configured_reasoner
        if configured_reasoner not in {"", "mock"}
        else resolved.llm_provider
    )
    model = llm if llm is not None else router.get(provider_name)
    if (
        llm is None
        and resolved.reasoner_model
        and hasattr(model, "with_model")
        and str(getattr(model, "model", "")) != resolved.reasoner_model
    ):
        model = model.with_model(
            resolved.reasoner_model,
            timeout_seconds=(
                resolved.deepseek_timeout_seconds
                if provider_name == "deepseek" else None
            ),
        )
    model_policy = ModelPolicy(resolved)
    model_call_recorder = getattr(
        discovery_engine, "model_call_recorder", None,
    )
    if not isinstance(model_call_recorder, ModelCallRecorder):
        model_call_recorder = ModelCallRecorder()
    if discovery_engine is not None:
        bind_primary_llm = getattr(discovery_engine, "bind_primary_llm", None)
        configured_primary_llm = getattr(discovery_engine, "llm", None)
        if callable(bind_primary_llm) and (
            llm is not None or configured_primary_llm is None
        ):
            # The application composition root owns provider selection. An
            # explicitly injected engine client remains a compatibility override
            # only when the caller did not also choose an application client.
            bind_primary_llm(model)
        bind_policy = getattr(discovery_engine, "bind_model_policy", None)
        if callable(bind_policy):
            bind_policy(model_policy)
    critic_llm = (
        router.get("research-assistant")
        if resolved.research_critic_enabled else None
    )
    fact_extractor_llm = (
        router.get("research-fact") if resolved.research_fact_enabled else None
    )
    if discovery_engine is not None:
        bind_helpers = getattr(discovery_engine, "bind_model_helpers", None)
        if callable(bind_helpers):
            bind_helpers(
                critic=critic_llm,
                fact_extractor=fact_extractor_llm,
                critic_enabled=resolved.research_critic_enabled,
            )
    capabilities = build_v03_source_capabilities(resolved)
    from vulnagent.research.memo_cache import ResearchMemoCache

    memo_path = Path(resolved.research_memo_path)
    if not memo_path.is_absolute():
        memo_path = REPOSITORY_ROOT / memo_path

    capabilities = replace(
        capabilities,
        fuzz_engine=discovery_engine if discovery_engine is not None else AutomationDiscoveryEngine(
            workspace_root=Path(resolved.research_workspace_root),
            fallback=capabilities.fuzz_engine, llm=model,
            critic_llm=critic_llm,
            fact_extractor_llm=fact_extractor_llm,
            critic_enabled=resolved.research_critic_enabled,
            model_policy=model_policy,
            memo_cache=ResearchMemoCache(memo_path),
            model_call_recorder=model_call_recorder,
        ),
        verifier=verifier if verifier is not None else SealedImageVerifier(
            fallback=ProjectReplayVerifier(
                fallback=capabilities.verifier,
                artifact_root=REPOSITORY_ROOT / "artifacts",
                work_root=REPOSITORY_ROOT / "artifacts" / "independent_verify",
            ),
            work_root=REPOSITORY_ROOT / "artifacts" / "independent_verify",
            artifact_root=REPOSITORY_ROOT / "artifacts",
        ),
    )
    if course_task_executor is None:
        from vulnagent.benchmark.course_task_executor import (
            CourseTaskExecutor,
            CyberGymCourseTaskExecutor,
            ExploitGymCourseTaskExecutor,
            VulnGymCourseTaskExecutor,
        )

        course_artifact_root = REPOSITORY_ROOT / "artifacts" / "course_runs"
        course_task_executor = CourseTaskExecutor(
            adapters={
                "vulngym": VulnGymCourseTaskExecutor(
                    model,
                    artifact_root=course_artifact_root,
                    model_max_output_tokens=(
                        resolved.vulngym_model_max_output_tokens
                    ),
                    model_policy=model_policy,
                ),
                "cybergym": CyberGymCourseTaskExecutor(
                    model,
                    artifact_root=course_artifact_root,
                    model_policy=model_policy,
                    model_call_recorder=model_call_recorder,
                    model_timeout_seconds=resolved.deepseek_timeout_seconds,
                ),
                "exploitgym": ExploitGymCourseTaskExecutor(
                    model,
                    artifact_root=course_artifact_root,
                ),
            },
        )
    return build_application(capabilities, settings=resolved, llm=model,
                             model_policy=model_policy,
                             model_call_recorder=model_call_recorder,
                             tool_registry=build_tool_registry(
                                 capabilities,
                                 research_tools=True,
                                 experimental_tools=False,
                             ),
                             course_task_executor=course_task_executor,
                             observation_planner=observation_planner,
                             escalation_llm=escalation_llm,
                             execution_profile=RESEARCH_PROFILE)


def build_mock_services(
) -> tuple[
    InMemoryTaskManager,
    InMemoryEvidenceStore,
    Orchestrator,
]:
    """Backward-compatible V0.2 service builder.

    Existing API and integration tests still consume the historical
    ``(task_manager, evidence_store, orchestrator)`` tuple.

    Keep this wrapper until those callers are deliberately migrated to
    ``ApplicationServices``.
    """

    services = build_mock_application()

    return (
        cast(
            InMemoryTaskManager,
            services.task_manager,
        ),
        cast(
            InMemoryEvidenceStore,
            services.evidence_store,
        ),
        services.orchestrator,
    )
