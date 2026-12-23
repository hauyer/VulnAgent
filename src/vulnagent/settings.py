"""Environment-backed application settings."""

from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import (
    BaseSettings,
    SettingsConfigDict,
)


class Settings(BaseSettings):
    """Runtime configuration for VulnAgent."""

    app_name: str = "VulnAgent"
    app_env: str = "development"
    log_level: str = "INFO"

    vulnagent_profile: str = "v03-source"

    llm_provider: str = "mock"

    deepseek_api_key: str | None = None
    glm_api_key: str | None = None
    kimi_api_key: str | None = None
    deepseek_base_url: str = "https://api.deepseek.com"
    deepseek_model: str = "deepseek-chat"
    glm_base_url: str = "https://open.bigmodel.cn/api/paas/v4"
    glm_model: str = "glm-5.2"
    kimi_base_url: str = "https://api.moonshot.cn/v1"
    kimi_model: str = "kimi-k3"
    # Optional strong-reasoning arbitration model. It is a separate provider
    # identity and spend scope, so enabling escalation never silently reuses the
    # ordinary chat budget or provider.
    escalation_api_key: str | None = None
    escalation_base_url: str = ""
    escalation_model: str = ""
    escalation_timeout_seconds: float = 300.0
    # Strong-reasoning models (e.g. deepseek-v4.1-flash) can spend >8k tokens on
    # reasoning_content before emitting content; 1536 truncated every call.
    escalation_max_output_tokens: int = 12288
    escalation_token_budget: int = 50_000
    escalation_request_budget: int = 30
    deepseek_input_cost_per_million: float | None = None
    deepseek_cached_input_cost_per_million: float | None = None
    deepseek_output_cost_per_million: float | None = None
    deepseek_cost_currency: str = "USD"
    glm_input_cost_per_million: float | None = 8.0
    glm_cached_input_cost_per_million: float | None = 2.0
    glm_output_cost_per_million: float | None = 28.0
    glm_cost_currency: str = "CNY"
    kimi_input_cost_per_million: float | None = 6.5
    kimi_cached_input_cost_per_million: float | None = 1.1
    kimi_output_cost_per_million: float | None = 27.0
    kimi_cost_currency: str = "CNY"
    llm_timeout_seconds: float = 30.0
    # Long max-effort research calls may produce tens of thousands of
    # reasoning tokens. Keep their timeout independent of ordinary providers.
    deepseek_timeout_seconds: float = 300.0
    # VulnGym localization uses high-effort reasoning before a small JSON
    # answer; keep enough bounded output for both reasoning and final content.
    vulngym_model_max_output_tokens: int = 8_192
    llm_max_concurrency: int = 4
    llm_circuit_failure_threshold: int = 5
    llm_circuit_cooldown_seconds: float = 30.0

    # P0-1: provider-neutral reasoning budget.  "off" keeps the legacy
    # whole-switch behavior; route-level defaults come from
    # ``vulnagent.llm.effort.default_effort_for_route``.
    llm_reasoning_effort: str = "off"

    # Explicit local audit of actual model inputs/outputs for unattended
    # acceptance runs.  Kept separate from the metadata-only ModelCallRecorder
    # and strictly opt-in so raw prompts/responses never leak by default;
    # set MODEL_IO_AUDIT_ENABLED=true to enable prompt/response persistence.
    model_io_audit_enabled: bool = False

    # P0-2: visible-text budget for structured agent output (chars).
    # Analysis belongs to internal reasoning, not to visible messages.
    output_text_limit_chars: int = 4000

    # P1-1: context compaction thresholds (messages kept in the graph trace).
    context_compaction_threshold: int = 24
    context_keep_recent_messages: int = 8

    # P1-3: bounded fan-out for long-running parallel sub-tasks.
    max_fanout_concurrency: int = 4
    max_fanout_depth: int = 3

    # The course LLM vulnerability laboratory is deliberately isolated from
    # the cloud-provider router above.  It only accepts an HTTP loopback URL
    # and never sends an API key.
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_deepseek_model: str = "deepseek-r1:1.5b"
    ollama_qwen_model: str = "qwen2.5:1.5b-instruct-q4_K_M"
    ollama_scan_timeout_seconds: float = 90.0
    ollama_scan_max_tokens: int = 192
    # The scan-workbench path remains CPU-only unless configured otherwise.
    ollama_scan_num_gpu: int = 0
    ollama_scan_response_limit: int = 6000
    ollama_scan_log_excerpt: int = 280

    # Offline, authorization-gated binary reverse workbench. Relative paths
    # are resolved from the repository root by the composition layer.
    binary_reverse_enabled: bool = True
    binary_reverse_output_dir: str = "artifacts/reverse"
    binary_radare2_path: str = "tools/radare2/radare2-6.2.2-w64/bin/radare2.exe"
    binary_upx_path: str = "tools/upx/upx-5.2.1-win64/upx.exe"
    binary_reverse_timeout_seconds: float = 30.0
    binary_reverse_max_functions: int = 24
    binary_reverse_max_pseudocode_chars: int = 12000

    # Native host fuzz backend (profile ``native``). The clang path is pinned
    # explicitly because the PATH ``clang`` is LLVM-MinGW (windows-gnu) on the
    # supported host; an empty value selects the MSVC-target whitelist only.
    native_clang_path: str = Field(
        default="",
        validation_alias=AliasChoices("VULNAGENT_NATIVE_CLANG", "NATIVE_CLANG_PATH"),
    )
    native_sdk_root: str = Field(
        default="",
        validation_alias=AliasChoices(
            "VULNAGENT_NATIVE_SDK_ROOT", "NATIVE_SDK_ROOT"
        ),
    )
    native_run_root: str = Field(
        default="artifacts/native_fuzz",
        validation_alias=AliasChoices(
            "VULNAGENT_NATIVE_RUN_ROOT", "NATIVE_RUN_ROOT"
        ),
    )
    native_max_seconds: int = Field(
        default=600,
        validation_alias=AliasChoices("NATIVE_MAX_SECONDS",),
    )
    native_max_execs: int = Field(
        default=0,
        validation_alias=AliasChoices("NATIVE_MAX_EXECS",),
    )
    #: 0 = watchdog off (argv unchanged). Positive value enables the external
    #: progress-stall watchdog and passes ``-timeout=0`` to libFuzzer, because
    #: its wall-clock timer is what a WSL2 clock jump killed on 2026-11-04.
    native_watchdog_stall_seconds: int = Field(
        default=0,
        validation_alias=AliasChoices("NATIVE_WATCHDOG_STALL_SECONDS",),
    )

    max_agent_steps: int = 15
    max_route_repeats: int = 2
    max_analysis_retries: int = 1

    storage_backend: str = "memory"
    sqlite_path: str = "artifacts/vulnagent.db"
    #: Read-only tree of producer-written behavioral-regression receipts
    #: (``<root>/<candidate_id>.json`` + ``<root>/expectations/<candidate_id>.json``).
    #: The fix gate reads it and never writes it; a missing receipt is
    #: ``unavailable``, never a pass.
    behavior_receipts_root: str = "artifacts/behavior_receipts"
    #: Opt-in T0-T4 gate. When true, a receipt is accepted only if the frozen
    #: commitment, build binding and byte-pinned observation manifest also exist
    #: and agree. Default false keeps historical receipt-only trees readable.
    behavior_require_observation_bundle: bool = False
    #: Comma-separated producer ids trusted for strict acceptance. Empty means
    #: the strict path rejects every producer instead of treating empty as "all".
    behavior_trusted_producers: str = ""

    # V0.7 research track (0day-capability harness). Default OFF so the
    # course track is byte-for-byte unaffected; enabling it mounts the
    # research kernel and tool inventory only for research-profile tasks.
    research_track_enabled: bool = False
    research_workspace_root: str = "artifacts/research/workspaces"
    research_snapshots_root: str = "artifacts/research/snapshots"
    # Small SQLite TTL cache for exact-identity probe/results. It is a derived
    # performance memo, not Task/Evidence storage or vulnerability evidence.
    research_memo_path: str = "artifacts/research/research_memo.sqlite3"

    # V0.7 model tiers (section 6.6). T1 = reasoner (hypothesis/Critic/
    # Triage), T2 = standard (Toolsmith/report), T3 = local (offline bulk).
    reasoner_provider: str = "mock"          # provider name in LLMRouter
    reasoner_model: str = ""                 # overrides provider default model
    local_model_provider: str = ""           # e.g. "ollama" (empty = disabled)
    # Legacy environment key retained for old .env files. No active Discovery
    # consumer uses a generic assistant role; enable research_critic_enabled for
    # the bounded 7B critique role.
    research_assistant_enabled: bool = False
    research_assistant_model: str = "qwen2.5:7b-instruct-q4_K_M"
    research_assistant_base_url: str = ""
    research_assistant_timeout_seconds: float = 45.0
    research_critic_enabled: bool = False
    research_fact_enabled: bool = False
    research_fact_model: str = "qwen2.5:3b-instruct-q4_K_M"
    research_fact_base_url: str = ""
    research_fact_timeout_seconds: float = 60.0
    # Ollama helper calls are serialized per loopback endpoint. -1 lets Ollama
    # choose available GPU layers; 0 remains an explicit CPU-only override.
    research_helper_cpu_threads: int = 4
    research_helper_num_gpu: int = -1
    # Purpose-specific profiles for formal research ModelPolicy. Stable
    # defaults use bounded effort and output caps; `max` requires paired eval.
    research_hypothesis_effort: str = "high"
    research_hypothesis_max_tokens: int = 4_096
    research_action_effort: str = "high"
    research_action_max_tokens: int = 2_048
    research_root_cause_effort: str = "off"
    research_root_cause_max_tokens: int = 512
    research_critic_effort: str = "low"
    research_critic_max_tokens: int = 384
    research_fact_effort: str = "off"
    research_fact_max_tokens: int = 256
    research_budget_wallclock_hours: float = 4.0
    research_budget_cpu_minutes: int = 120
    research_budget_tokens: int = 400_000
    research_budget_kernel_actions: int = 200

    # ---- Remote model governance (COST-01/02, 2026-12-12 audit) ----
    # A feature switch says "this stage wants retrieval"; it never authorizes a
    # paid third-party call. These flags are the authorization layer, and they
    # default closed: no embedding, rerank, chat export or source upload happens
    # unless the operator opts in per operation.
    remote_model_calls_enabled: bool = False
    remote_embedding_enabled: bool = False
    remote_rerank_enabled: bool = False
    remote_code_upload_enabled: bool = False
    # Strict budget semantics: a missing/unusable ledger blocks the call instead
    # of degrading to "unmetered". A provider response without usage is still
    # recorded as unknown (never zero) and pauses further strict-budget calls.
    model_budget_enforced: bool = True
    model_require_usage_reporting: bool = True
    # Conservative opt-in for rerankers whose gateway response legitimately
    # omits ``usage``.  Only when true is an HTTP-200 rerank without usage
    # recorded as ``settled_unmetered`` (reported_tokens stays null, never 0)
    # without blocking later /rerank attempts in its isolated task scope.
    rerank_allow_unmetered_usage: bool = False
    # Deterministic request/byte ceilings are reserved *before* sending. Token
    # budgets have no trustworthy pre-send upper bound: they are charged from the
    # provider-reported total and block the next paid request once negative.
    model_daily_request_budget: int = 1_500
    model_daily_upload_bytes: int = 64_000_000
    model_daily_token_budget: int = 1_000_000
    # Cumulative caps for this machine. ``None`` keeps the historical behaviour
    # of reusing the daily numbers; set them when the lifetime cap must differ
    # (a cumulative budget is usually much larger than one day's).
    model_account_request_budget: int | None = None
    model_account_upload_bytes: int | None = None
    model_account_token_budget: int | None = None
    model_task_request_budget: int = 30
    model_task_token_budget: int = 50_000
    # Embedding/rerank calls charge a separate ``task:<scope>:embed`` quota so
    # a semantic index build cannot exhaust the chat task budget. 150k tokens
    # covers a BM25-prefiltered 250-chunk build on a large repository.
    model_task_embed_token_budget: int = 150_000
    # Interactive localization isolates exploration (``task:<scope>:explore``)
    # and independent Skeptic review (``task:<scope>:skeptic``) chat quotas.
    model_task_explore_request_budget: int = 20
    model_task_explore_token_budget: int = 45_000
    model_task_skeptic_request_budget: int = 25
    model_task_skeptic_token_budget: int = 20_000
    model_batch_request_budget: int = 150
    # No trusted pre-send token upper bound exists, so N concurrent attempts can
    # each pass the same balance check. This caps how many are in flight per
    # scope at once (0 = unlimited). Set ``model_require_token_upper_bound`` to
    # refuse unbounded calls outright instead of merely bounding the overshoot.
    model_max_inflight_attempts_per_scope: int = 2
    # A reserved attempt older than this cannot still be in flight (the process
    # that owned it is gone); it stops counting against the concurrency cap but
    # keeps its reservation. 0 disables the age check.
    model_inflight_ttl_seconds: int = 900
    model_require_token_upper_bound: bool = False
    model_spend_ledger_path: str = "_external/model_spend.sqlite3"
    # One logical call may retry, but never more than this many HTTP attempts
    # (429 waits included) before the call is abandoned.
    embedding_max_total_http_attempts: int = 2

    # Neural code retrieval (dense recall + cross-encoder rerank). Disabled by
    # default: the historical offline test suite must never reach the gateway
    # implicitly, and CLIs opt in with ``--semantic-search`` / ``--neural-rerank``.
    semantic_retrieval_enabled: bool = False
    embedding_model: str = "bge-m3"
    # Deployment identity (image digest / revision) when the gateway exposes
    # one. Empty means "unknown": caches then only match other unknown builds.
    embedding_model_deployment: str = ""
    rerank_model: str = "bge-reranker-v2-m3"
    embedding_timeout_seconds: float = 60.0
    semantic_index_max_chunks: int = 4_000
    semantic_index_recall_k: int = 80
    #: BM25 prefilter over the chunk corpus before paid embeddings. 250 keeps
    #: lexical recall high while avoiding a full 4k-chunk embedding build on
    #: large repositories; ``0`` restores the historical unfiltered path.
    semantic_bm25_prefilter_top_k: int = 250
    semantic_prebrief_top_k: int = 10
    semantic_cache_dir: str = "_external/semantic_cache"
    #: Model-facing observation diet. These are *view* switches only: raw tool
    #: outputs and evidence bytes are never modified. Zero-growth early stop is
    #: an explicit opt-in (default 0 = off): a 2-turn cutoff halved 15/20
    #: entries before they could reach a sink or route. When enabled, the gate
    #: enforces a floor of 5 turns and requires at least one sink/route reached.
    enable_observation_compaction: bool = True
    early_stop_zero_growth_turns: int = 0
    # The gateway meters *requests* (~30/min) and hard-caps 32 inputs per
    # embedding call, so the client paces itself just under the request budget.
    embedding_batch_size: int = 32
    embedding_requests_per_window: int = 24

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
        populate_by_name=True,
    )

    @field_validator(
        "deepseek_input_cost_per_million",
        "deepseek_cached_input_cost_per_million",
        "deepseek_output_cost_per_million",
        "glm_input_cost_per_million",
        "glm_cached_input_cost_per_million",
        "glm_output_cost_per_million",
        "kimi_input_cost_per_million",
        "kimi_cached_input_cost_per_million",
        "kimi_output_cost_per_million",
        mode="before",
    )
    @classmethod
    def _empty_cost_string_to_none(cls, value: object) -> object:
        """Treat blank ``.env`` cost overrides as unset, matching the docs."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("llm_timeout_seconds", "deepseek_timeout_seconds",
                     "escalation_timeout_seconds")
    @classmethod
    def _require_positive_llm_timeout(cls, value: float) -> float:
        """Reject timeouts that could disable provider calls or budget bounds."""
        if value <= 0:
            raise ValueError("LLM timeout must be positive")
        return value

    @field_validator("llm_max_concurrency")
    @classmethod
    def _require_positive_llm_concurrency(cls, value: int) -> int:
        if isinstance(value, bool) or value < 1:
            raise ValueError("LLM max concurrency must be a positive integer")
        return value

    @field_validator("vulngym_model_max_output_tokens")
    @classmethod
    def _require_bounded_vulngym_output_limit(cls, value: int) -> int:
        if isinstance(value, bool) or not 256 <= value <= 32_768:
            raise ValueError(
                "vulngym_model_max_output_tokens must be in 256..32768"
            )
        return value

    @field_validator("llm_circuit_failure_threshold")
    @classmethod
    def _validate_llm_circuit_threshold(cls, value: int) -> int:
        if isinstance(value, bool) or value < 0:
            raise ValueError("LLM circuit threshold must be non-negative")
        return value

    @field_validator("llm_circuit_cooldown_seconds")
    @classmethod
    def _require_positive_llm_circuit_cooldown(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("LLM circuit cooldown must be positive")
        return value

    @field_validator(
        "research_hypothesis_effort", "research_action_effort",
        "research_critic_effort", "research_fact_effort",
    )
    @classmethod
    def _validate_research_reasoning_profiles(cls, value: str) -> str:
        normalized = value.strip().casefold()
        if normalized not in {"off", "low", "medium", "high"}:
            raise ValueError(
                "research reasoning effort must be off, low, medium, or high; "
                "max requires paired evaluation evidence"
            )
        return normalized

    @field_validator(
        "research_hypothesis_max_tokens", "research_action_max_tokens",
        "research_critic_max_tokens", "research_fact_max_tokens",
    )
    @classmethod
    def _require_positive_research_output_limits(cls, value: int) -> int:
        if isinstance(value, bool) or value < 1:
            raise ValueError("research model output limits must be positive")
        return value

    @field_validator(
        "semantic_index_max_chunks",
        "semantic_index_recall_k",
        "semantic_prebrief_top_k",
        "embedding_batch_size",
        "embedding_requests_per_window",
    )
    @classmethod
    def _require_positive_semantic_bounds(cls, value: int) -> int:
        if isinstance(value, bool) or value < 1:
            raise ValueError("semantic retrieval bounds must be positive integers")
        return value

    @field_validator("embedding_timeout_seconds")
    @classmethod
    def _require_positive_embedding_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("embedding timeout must be positive")
        return value

    @field_validator("early_stop_zero_growth_turns")
    @classmethod
    def _require_non_negative_zero_growth(cls, value: int) -> int:
        if isinstance(value, bool) or value < 0:
            raise ValueError("early_stop_zero_growth_turns must be >= 0")
        return value

    @field_validator(
        "model_daily_request_budget",
        "model_daily_upload_bytes",
        "model_daily_token_budget",
        "model_task_request_budget",
        "model_task_token_budget",
        "model_task_embed_token_budget",
        "model_batch_request_budget",
        "embedding_max_total_http_attempts",
        "escalation_max_output_tokens",
        "escalation_token_budget",
        "escalation_request_budget",
    )
    @classmethod
    def _require_positive_model_budget(cls, value: int) -> int:
        if isinstance(value, bool) or value < 1:
            raise ValueError("model budget limits must be positive integers")
        return value

    @field_validator("embedding_model", "rerank_model")
    @classmethod
    def _require_retrieval_model_name(cls, value: str) -> str:
        if not str(value or "").strip():
            raise ValueError("retrieval model names must not be blank")
        return value.strip()

    @field_validator("ollama_base_url")
    @classmethod
    def _require_loopback_ollama(cls, value: str) -> str:
        """Reject cloud or LAN destinations for the local-only lab."""

        normalized = value.strip().rstrip("/")
        parsed = urlsplit(normalized)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "ollama_base_url must be a credential-free HTTP loopback URL"
            )
        return normalized

    @field_validator("research_assistant_base_url")
    @classmethod
    def _require_loopback_research_assistant(cls, value: str) -> str:
        """Validate the optional assistant endpoint without coupling it to the lab endpoint."""
        normalized = value.strip().rstrip("/")
        if not normalized:
            return ""
        parsed = urlsplit(normalized)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "research_assistant_base_url must be a credential-free HTTP loopback URL"
            )
        return normalized

    @field_validator("research_fact_base_url")
    @classmethod
    def _require_loopback_research_fact(cls, value: str) -> str:
        """Keep the 3B fact extractor on the local Ollama runtime."""
        normalized = value.strip().rstrip("/")
        if not normalized:
            return ""
        parsed = urlsplit(normalized)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "research_fact_base_url must be a credential-free HTTP loopback URL"
            )
        return normalized

    @field_validator("research_assistant_timeout_seconds", "research_fact_timeout_seconds")
    @classmethod
    def _require_positive_helper_timeout(cls, value: float) -> float:
        """Bound each optional helper request to a positive wall-clock deadline."""
        if value <= 0 or value > 300:
            raise ValueError("research helper timeout must be in (0, 300] seconds")
        return value

    @field_validator("research_helper_cpu_threads")
    @classmethod
    def _require_bounded_helper_cpu_threads(cls, value: int) -> int:
        """Reject unbounded/invalid helper CPU thread requests."""
        if value < 1 or value > 128:
            raise ValueError("research_helper_cpu_threads must be in 1..128")
        return value

    @field_validator("research_helper_num_gpu")
    @classmethod
    def _require_bounded_helper_gpu_layers(cls, value: int) -> int:
        """Allow Ollama auto placement, bounded layer counts, or CPU-only."""
        if value < -1 or value > 256:
            raise ValueError("research_helper_num_gpu must be -1..256")
        return value

    @field_validator(
        "native_max_seconds", "native_max_execs", "native_watchdog_stall_seconds"
    )
    @classmethod
    def _require_non_negative_native_budget(cls, value: int) -> int:
        if isinstance(value, bool) or value < 0:
            raise ValueError("native fuzz budgets must be non-negative")
        return value


@lru_cache
def get_settings() -> Settings:
    """Return the cached process-wide settings instance."""

    return Settings()
