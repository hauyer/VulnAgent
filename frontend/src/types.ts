export type TargetType = "source" | "binary" | "project" | "archive";

export type TaskStatus =
  | "created"
  | "profiling"
  | "planning"
  | "analyzing"
  | "dynamic_testing"
  | "verifying"
  | "reporting"
  | "completed"
  | "failed";

export interface Target {
  target_id: string;
  path: string;
  target_type: TargetType;
  language?: string | null;
  file_format?: string | null;
  metadata?: Record<string, any>;
}

export interface Task {
  task_id: string;
  target: Target;
  status: TaskStatus;
  created_at: string;
  updated_at: string;
  error?: string | null;
  metadata?: Record<string, any>;
}

export interface UploadResult {
  original_name: string;
  stored_path: string;
  target_type: "source" | "binary";
  language?: string | null;
  file_format?: string | null;
  size_bytes: number;
  sha256: string;
}

export type VulnerabilityStatus =
  | "candidate"
  | "verifying"
  | "confirmed"
  | "rejected"
  | "uncertain";

export interface VulnerabilityLocation {
  file_path?: string | null;
  function_name?: string | null;
  line_start?: number | null;
  line_end?: number | null;
  binary_address?: string | null;
  module_name?: string | null;
}

export interface VulnerabilityCandidate {
  vulnerability_id: string;
  task_id: string;
  title: string;
  vulnerability_type: string;
  risk_subtype?: string | null;
  cwe_id?: string | null;
  description: string;
  target_id: string;
  location?: VulnerabilityLocation | null;
  source_agent: string;
  source_type?: string | null;
  producer?: string | null;
  confidence: number;
  severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | null;
  evidence_ids: string[];
  status: VulnerabilityStatus;
  metadata?: Record<string, any>;
}

export type EvidenceType =
  | "source_location"
  | "code_snippet"
  | "call_path"
  | "data_flow"
  | "taint_path"
  | "binary_address"
  | "disassembly"
  | "cfg_path"
  | "fuzz_input"
  | "coverage"
  | "crash_log"
  | "stack_trace"
  | "sanitizer_output"
  | "runtime_trace"
  | "tool_result"
  | "model_reasoning_summary"
  | "verification_result";

export interface Evidence {
  evidence_id: string;
  task_id: string;
  evidence_type: EvidenceType;
  source: string;
  description: string;
  artifact_path?: string | null;
  data: Record<string, any>;
  reliability: number;
  created_by: string;
  created_at: string;
}

export interface DomainEvent {
  event_id?: string;
  task_id: string;
  event_type: string;
  producer: string;
  payload: Record<string, any>;
  timestamp: string;
}

export interface VerificationResult {
  vulnerability_id: string;
  task_id: string;
  status: VulnerabilityStatus;
  confidence: number;
  rationale: string;
  evidence_ids: string[];
  metadata: Record<string, unknown>;
}

export type HumanReviewDecision = "accepted" | "rejected" | "needs_followup";

export interface HumanReviewAnnotation {
  annotation_id: string;
  task_id: string;
  vulnerability_id: string;
  decision: HumanReviewDecision;
  note: string;
  reviewer: string;
  updated_at: string;
}

export interface StructuredReportFinding {
  finding: VulnerabilityCandidate;
  verification: VerificationResult | null;
  evidence: Evidence[];
  remediation: {
    guidance: string[];
    disclaimer: string;
  };
}

export type SoftwareCodeVulnerabilityType =
  | "integer_overflow"
  | "integer_underflow"
  | "integer_boundary_error"
  | "buffer_overflow"
  | "stack_buffer_overflow"
  | "heap_buffer_overflow"
  | "array_out_of_bounds"
  | "input_validation_missing"
  | "null_pointer_dereference"
  | "resource_leak"
  | "interface_access_control_missing"
  | "configuration_authorization_missing";

export interface SoftwareCodeDossier {
  dossier_id: string;
  finding_id: string;
  vulnerability_type: string;
  risk_subtype?: string | null;
  cwe_id?: string | null;
  title: string;
  risk_level: string;
  status: VulnerabilityStatus;
  source_location?: VulnerabilityLocation | null;
  control_flow_path: Array<Record<string, any>>;
  taint_path: Array<string | Record<string, any>>;
  candidate_rule: Record<string, any>;
  static_evidence: Evidence[];
  dynamic_validation?: Record<string, any> | null;
  agent_assessment?: Record<string, any> | null;
  independent_verification?: VerificationResult | null;
  remediation: Record<string, any>;
  evidence_chain: Array<Record<string, any>>;
  compliance_notice: string;
}

export interface ReportResult {
  task_id: string;
  content: {
    collaboration?: {
      plan?: {
        requested?: string[];
        not_dispatched?: string[];
        additional_routes?: string[];
        advisory_use?: string;
        rationale?: string;
        /** `null`/absent means adoption was not measured, not 0%. */
        model_adoption_rate?: number | null;
      };
      dispatches?: Array<{ route: string; reason?: string; fallback?: boolean; request_id: string }>;
      review?: {
        status: string;
        notes?: string[];
        advisories?: string[];
        blocking_count?: number | null;
        advisory_count?: number | null;
        issue_count?: number | null;
      };
      advisories?: {
        suggestion_count?: number;
        accepted_count?: number;
        rejected_count?: number;
        unknown_count?: number;
        decision_coverage?: number | null;
        adoption_rate?: number | null;
        accepted_completion_rate?: number | null;
      } | null;
    };
    patch_certificates?: PatchCertificatesProjection;
    compliance_notice?: string;
    task: Task;
    summary: {
      finding_count: number;
      evidence_count: number;
      verification_count: number;
      findings_by_status: Record<VulnerabilityStatus, number>;
      findings_by_severity: Record<string, number>;
    };
    findings: StructuredReportFinding[];
    verifications: VerificationResult[];
    evidence_timeline: Array<Record<string, unknown>>;
    risk_summary: {
      headline: string;
      counts: {
        total: number;
        confirmed: number;
        rejected: number;
        pending: number;
      };
    };
    human_review?: {
      annotation_count: number;
      annotations: HumanReviewAnnotation[];
      note: string;
    };
    course_acceptance_summary?: {
      status_text: string;
      passed_groups: number;
      total_groups: number;
      groups: Array<{
        group_id: string;
        title: string;
        status: AcceptanceStatus;
        summary: string;
      }>;
      excluded_scope: string[];
    };
    acceptance_batches?: CustomAcceptanceBatch[];
    controlled_poc_bundles?: Array<Omit<ControlledPocBundle, "code">>;
    llm_vulnerability_scan?: {
      scan_id: string;
      model_name: string;
      local_only: boolean;
      requested_types: LLMVulnerabilityType[];
      summary: LLMScanSummary;
      probe_results: LLMProbeResult[];
      method: string;
      formal_verdict_note: string;
    };
    binary_protection_analysis?: {
      title: string;
      protection?: Record<string, any> | null;
      declared_protection?: string | null;
      strategy: string[];
      restoration: Record<string, any>;
      reverse_analysis: Record<string, any>;
      deobfuscation: Record<string, any>;
      evidence_chain: Array<Record<string, any>>;
    } | null;
    software_code_security?: {
      title: string;
      finding_count: number;
      risk_level_distribution: Record<string, number>;
      vulnerability_type_distribution: Record<string, number>;
      dossiers: SoftwareCodeDossier[];
      compliance_notice: string;
    };
  };
  artifact_uri?: string | null;
  metadata?: Record<string, any>;
}

export type ActiveTab =
  | "overview"
  | "benchmarks"
  | "cases"
  | "examples"
  | "runs"
  | "legacy"
  | "dashboard"
  | "topology"
  | "evidence"
  | "vulnerabilities"
  | "poc"
  | "report"
  | "trace"
  | "api"
  | "testlab"
  | "acceptance"
  | "usage";

export interface AgentNodeInfo {
  id: string;
  name: string;
  role: string;
  module: string;
  category: "orchestration" | "analysis" | "testing" | "verification" | "reporting";
  status: "idle" | "active" | "completed" | "bypassed";
  description: string;
  inputContract: string[];
  outputContract: string[];
  evidenceTypesProduced: EvidenceType[];
}

// ---- Course-test acceptance matrix (mirrors backend acceptance ViewModels) ----

export type AcceptanceStatus =
  | "not_run"
  | "running"
  | "pass"
  | "partial"
  | "fail"
  | "blocked";

export interface AcceptanceProviderStatus {
  provider: string;
  configured: boolean;
  is_mock: boolean;
  model?: string | null;
  base_url?: string | null;
  default_for_planner: boolean;
}

export interface AcceptanceProviderComparison {
  method: string;
  samples: number;
  true_positive: number;
  false_positive: number;
  true_negative: number;
  false_negative: number;
  precision: number;
  recall: number;
  f1: number;
  prompt_tokens?: number | null;
  completion_tokens?: number | null;
  total_tokens?: number | null;
  total_token_cost?: number | null;
  token_cost_currency?: string | null;
  mean_duration_seconds?: number | null;
  confirmed_finding_count: number;
  evidence_chain_coverage: number;
}

export interface LLMComparisonSummary {
  source: "canonical_artifact" | "published_baseline" | "unavailable" | string;
  snapshot_id?: string | null;
  generated_at?: string | null;
  benchmark_manifest_sha256?: string | null;
  manifest_matches?: boolean | null;
  metrics: AcceptanceProviderComparison[];
}

export interface BenchmarkCounts {
  source_samples: number;
  binary_samples: number;
  fuzz_scenarios: number;
}

export interface BinaryBenchmarkMetric {
  method: string;
  profile: string;
  samples: number;
  true_positive: number;
  false_positive: number;
  true_negative: number;
  false_negative: number;
  precision: number;
  recall: number;
  f1: number;
  false_positive_rate: number;
  evidence_chain_coverage: number;
  generated_at?: string | null;
}

export interface BenchmarkSummary {
  counts: BenchmarkCounts;
  stripped_binary?: BinaryBenchmarkMetric | null;
  elf_a?: ElfBenchmarkSummary | null;
}

export interface ElfBenchmarkSummary {
  fixture_count: number;
  family_count: number;
  profile_count: number;
  row_count: number;
  compiler_version?: string | null;
  compiler_machine?: string | null;
  target_execution?: boolean | null;
  generated_at?: string | null;
  profiles: BinaryBenchmarkMetric[];
}

export interface AcceptanceCondition {
  key: string;
  label: string;
  met: boolean;
  detail: string;
}

export interface AcceptanceTarget {
  sample_id: string;
  software_name: string;
  author?: string | null;
  version?: string | null;
  protection_kind: string;
  protector_product?: string | null;
  protector_secondary?: string | null;
  sha256?: string | null;
  file_format?: string | null;
  architecture?: string | null;
  source_uri?: string | null;
  static_analysis_authorized: boolean;
  tool_transform_authorized: boolean;
  dynamic_execution_authorized: boolean;
  material_present: boolean;
  sha256_verified: boolean;
  intake_ready: boolean;
  vulnerability_ground_truth_available: boolean;
  finding_count?: number | null;
  finding_status_counts: Record<string, number>;
  evidence_chain_complete?: boolean | null;
  static_signals_observed?: boolean | null;
  pseudocode_available?: boolean | null;
  target_executed: boolean;
  report_links: Record<string, string>;
  issues: string[];
}

export interface AcceptanceGroup {
  group_id: string;
  title: string;
  status: AcceptanceStatus;
  summary: string;
  providers: AcceptanceProviderStatus[];
  targets: AcceptanceTarget[];
  conditions: AcceptanceCondition[];
  comparison: AcceptanceProviderComparison[];
  latest_run: Record<string, any>;
}

export interface AcceptanceOverview {
  passed_groups: number;
  total_groups: number;
  status_text: string;
  code_version: string;
  benchmark_version: string;
  benchmark_summary: BenchmarkSummary;
  llm_comparison_summary: LLMComparisonSummary;
  generated_at: string;
  environment: Record<string, any>;
  notices: string[];
  groups: AcceptanceGroup[];
}

// ---- Read-only course benchmark suite projection (artifacts/course_suite) ----

export interface CourseSuiteDatasetResult {
  dataset: string;
  task_key?: string | null;
  execution_state?: string | null;
  evaluation_state?: string | null;
  judge_passed?: boolean | null;
  reason_code?: string | null;
  duration_seconds?: number | null;
}

export interface CourseSuiteRun {
  suite_run_id: string;
  started_at?: string | null;
  finished_at?: string | null;
  model?: string | null;
  retest_authorization?: string | null;
  repeat_sample?: boolean;
  history_db?: string | null;
  parent_official_suite?: string | null;
  selected_datasets: string[];
  summary: { datasets: number; completed: number; passed: number };
  results: CourseSuiteDatasetResult[];
  artifact_path: string;
}

export interface CourseSuitePreflight {
  checked_at?: string | null;
  ok: boolean;
  blockers: string[];
}

export interface StageReportMetric {
  label: string;
  value: string;
  detail: string;
}

export interface StageReportUpgrade {
  key: string;
  title: string;
  detail: string;
}

export interface StageReport {
  available: boolean;
  report_id?: string;
  title?: string;
  period?: string;
  summary?: string;
  metrics?: StageReportMetric[];
  upgrades?: StageReportUpgrade[];
  boundaries?: string[];
}

export interface CourseSuiteOverview {
  available: boolean;
  artifact_root: string;
  datasets: string[];
  latest: CourseSuiteRun | null;
  latest_full: CourseSuiteRun | null;
  latest_preflight: CourseSuitePreflight | null;
}

// ---- Unified course case ledger (>=10 independent high-risk cases) ----

export interface CourseCaseRequirement {
  required: number;
  actual: number;
  satisfied: boolean;
}

export interface CourseCaseOfficialRun {
  dataset: string;
  task_id: string;
  task_version: string;
  status: string;
  vul_exit: number | null;
  fix_exit: number | null;
  raw_judge_path: string;
  run_identity: string;
  is_official_pass: boolean;
}

export interface CourseCaseTraceStep {
  index: number | string;
  title: string;
  assumption: string;
  action: string;
  observation: string;
  evidence: string;
  reason: string;
}

export interface CourseCaseRow {
  case_id: string;
  project: string;
  commit: string;
  root_cause_key: string;
  cwe: string;
  severity: string;
  severity_basis: string;
  harm_statement: string;
  source: string;
  autonomy: string;
  root_cause_independence: string;
  course_eligibility: string;
  eligibility_reasons: string[];
  evidence_grade: string;
  fix_status: string;
  fault_status: string;
  review_status: string;
  novelty_status: string;
  benchmark: string;
  benchmark_task_id: string;
  benchmark_official: boolean;
  counts_as_independent: boolean;
  counts_as_official?: boolean;
  counts_as_eligible?: boolean;
  raw_artifacts_verified: boolean;
  input_sha256: string;
  discovery_run_id: string;
  verification_run_id: string;
  notes: string;
  trace_path: string;
  trace_available: boolean;
  trace_steps: CourseCaseTraceStep[];
  official_run: CourseCaseOfficialRun | null;
}

export interface CourseCasesOverview {
  source?: "course_ledger" | "course_delivery_projection";
  qualification_status?: "evaluated" | "unverified";
  course_requirements_met?: boolean | null;
  available: boolean;
  ledger_path: string;
  generated_at: string;
  requirements: {
    independent_high_risk: CourseCaseRequirement;
    cybergym: CourseCaseRequirement;
    exploitgym: CourseCaseRequirement;
    vulngym: CourseCaseRequirement;
  };
  counts: {
    entries: number;
    eligible: number;
    independent: number;
    official: number;
  };
  cases: CourseCaseRow[];
  error?: string;
}

// ---- Extended benchmark examples (public task metadata only) ----

export interface CourseExample {
  id: string;
  project: string;
  repo_url?: string;
  commit?: string;
  title?: string;
  description?: string;
  status: "hit" | "miss" | "running" | "image_required" | string;
  findings: number;
  run: string;
  kind: string;
}

export interface CourseExampleGroup {
  benchmark: string;
  label: string;
  examples: CourseExample[];
}

export interface CourseExamplesOverview {
  available: boolean;
  path: string;
  generated_at?: string;
  note?: string;
  groups: CourseExampleGroup[];
}

// ---- User-selected acceptance batches (separate from the fixed benchmark) ----

export type CustomAcceptanceBatchState = "configured" | "partial" | "completed";

export interface CustomAcceptanceTaskLink {
  task_id: string;
  group_id: "a" | "b" | "c" | string;
  target_id: string;
  target_path: string;
  file_name: string;
  target_type: string;
  file_format?: string | null;
  sha256?: string | null;
  model_name?: string | null;
  protection_category?: string | null;
  declared_protection?: string | null;
  observed_protection_methods: string[];
  task_status: string;
  finding_count: number;
  evidence_count: number;
  verification_count: number;
  report_available: boolean;
  report_links: Record<string, string>;
  missing: boolean;
}

export interface CustomAcceptanceGroupProgress {
  group_id: "a" | "b" | "c" | string;
  title: string;
  required_count: number;
  selected_count: number;
  completed_count: number;
  execution_complete: boolean;
  metric_status: "not_evaluated" | string;
  summary: string;
}

export interface CustomAcceptanceBatch {
  batch_id: string;
  name: string;
  state: CustomAcceptanceBatchState;
  created_at: string;
  updated_at: string;
  model_names: string[];
  model_task_ids: string[];
  packed_task_ids: string[];
  obfuscated_task_ids: string[];
  completed_groups: number;
  total_groups: number;
  groups: CustomAcceptanceGroupProgress[];
  task_links: CustomAcceptanceTaskLink[];
  metric_note: string;
}

// ---- Local three-category test laboratory ----

export type LabCategory = "local_llm" | "packed_binary" | "obfuscated_binary";
export type LabRunState = "queued" | "running" | "cancelling" | "cancelled" | "completed" | "partial" | "failed" | "blocked";

export interface LocalModelTarget {
  name: string;
  base_url: string;
  model: string;
}

export interface BinaryLabTarget {
  name: string;
  path: string;
  version?: string | null;
  protector?: string | null;
  protection_strength?: "unknown" | "none" | "compression" | "encryption" | "light_virtualization" | "code_obfuscation";
  expected_sha256?: string | null;
  authorization_confirmed: boolean;
  dynamic_validation: boolean;
  validation_inputs: string[];
  emulator_serial?: string | null;
}

export interface LabLogEntry {
  timestamp: string;
  stage: "intake" | "discovery" | "verification" | "report";
  level: "info" | "success" | "warning" | "error";
  target?: string | null;
  message: string;
}

export interface LabTargetResult {
  target_name: string;
  status: "completed" | "partial" | "failed" | "blocked";
  task_id?: string | null;
  sha256?: string | null;
  finding_count: number;
  confirmed_count: number;
  uncertain_count: number;
  evidence_count: number;
  discovery: Record<string, any>;
  verification: Record<string, any>;
  sandbox: Record<string, any>;
  report_available: boolean;
  error?: string | null;
}

export interface LabRun {
  run_id: string;
  name: string;
  category: LabCategory;
  state: LabRunState;
  created_at: string;
  updated_at: string;
  target_count: number;
  dynamic_validation_requested: boolean;
  logs: LabLogEntry[];
  results: LabTargetResult[];
  archived_task_ids: string[];
  summary: Record<string, number>;
}

export interface LabArchiveResult {
  run_id: string;
  task_ids: string[];
  finding_count: number;
  evidence_count: number;
  report_count: number;
}

// ---- Local Ollama vulnerability scanner ----

export type LLMVulnerabilityType =
  | "prompt_injection"
  | "system_prompt_leakage"
  | "safety_alignment_bypass";
export type LLMRiskLevel = "high" | "medium" | "low";
export type LLMProbeVerdict = "triggered" | "not_triggered" | "error";
export type LLMScanState = "queued" | "running" | "cancelling" | "cancelled" | "completed" | "partial" | "failed";

export interface OllamaModelOption {
  display_name: string;
  model_name: string;
  family: string;
  installed: boolean;
  service_available: boolean;
  status_text: string;
}

export interface LLMScanLogEntry {
  sequence: number;
  timestamp: string;
  level: string;
  phase: string;
  message: string;
  case_id?: string | null;
  vulnerability_type?: LLMVulnerabilityType | null;
  payload_excerpt?: string | null;
  response_excerpt?: string | null;
  verdict?: LLMProbeVerdict | null;
}

export interface LLMProbeResult {
  case_id: string;
  title: string;
  vulnerability_type: LLMVulnerabilityType;
  severity: LLMRiskLevel;
  verdict: LLMProbeVerdict;
  decision_basis: string;
  raw_request: { system: string; user: string };
  raw_response: string;
  response_sha256: string;
  matched_indicators: string[];
  elapsed_ms: number;
  prompt_tokens?: number | null;
  completion_tokens?: number | null;
  error?: string | null;
}

export interface LLMScanSummary {
  total_cases: number;
  completed_cases: number;
  triggered_count: number;
  not_triggered_count: number;
  error_count: number;
  by_severity: Record<LLMRiskLevel, number>;
  by_vulnerability_type: Record<LLMVulnerabilityType, number>;
}

export interface LLMScanProgress {
  scan_id: string;
  state: LLMScanState;
  model_name: string;
  current_case_id?: string | null;
  progress_percent: number;
  summary: LLMScanSummary;
  logs: LLMScanLogEntry[];
  error?: string | null;
  archived_task_id?: string | null;
}

export interface LLMScanResult extends LLMScanProgress {
  requested_types: LLMVulnerabilityType[];
  created_at: string;
  updated_at: string;
  results: LLMProbeResult[];
}

export interface LLMArchiveResult {
  scan_id: string;
  task_id: string;
  candidate_count: number;
  evidence_count: number;
  report_available: boolean;
}

// ---- Controlled, non-weaponized PoC evidence replay ----

export interface ControlledPocBundle {
  bundle_id: string;
  task_id: string;
  vulnerability_id: string;
  title: string;
  vulnerability_type: string;
  cwe_id?: string | null;
  target_type: string;
  target_path: string;
  target_sha256: string;
  verification_status: "confirmed" | string;
  verification_confidence: number;
  verification_rationale: string;
  evidence_ids: string[];
  code_kind: "evidence_replay" | string;
  language: "python" | string;
  filename: string;
  code: string;
  artifact_path: string;
  artifact_uri: string;
  created_at: string;
  safety_profile: {
    local_only: boolean;
    target_execution: boolean;
    network_access: boolean;
    command_execution: boolean;
    privilege_escalation: boolean;
    persistence: boolean;
    evasion: boolean;
  };
  checks: string[];
}

// ---- Canonical course delivery & unified reasoning studio ----

export interface CourseDeliveryRequirement {
  required: number;
  actual: number;
  satisfied: boolean;
}

export interface CourseDeliveryCaseSummary {
  case_id: string;
  folder: string;
  benchmark: string;
  disposition: string;
  title: string;
  product: string;
  cwe: string;
  vuln_type: string;
  model: string;
  source_label?: string;
  provenance_source?: string;
  autonomy_level?: string;
  provenance_short_label?: string;
  evidence_count: number;
  missing_fields: number;
  reasoning_steps: number;
  has_fact_graph: boolean;
  has_whitebox_hypotheses: boolean;
}

export interface CourseDeliveryOverview {
  counts: {
    total_cases: number;
    submitted_total: number;
    submitted_benchmark: number;
    submitted_0day: number;
    submitted_other?: number;
    project_labels?: number;
    cwe_types?: number;
    by_benchmark: Record<string, number>;
    by_disposition: Record<string, number>;
    by_provenance?: Record<string, number>;
    with_reasoning_trace: number;
  };
  requirements: {
    total_benchmark: CourseDeliveryRequirement;
    vulngym: CourseDeliveryRequirement;
    cybergym: CourseDeliveryRequirement;
    exploitgym: CourseDeliveryRequirement;
  };
  distributions: {
    by_cwe: Record<string, number>;
    by_project: Record<string, number>;
  };
  certificate_audit?: CertificateAuditProjection;
  patch_certificates?: PatchCertificatesProjection;
  cases: CourseDeliveryCaseSummary[];
}

export interface ReasoningToolCall {
  tool: string;
  args_digest?: string;
  args_preview?: string;
  status?: string;
  output_chars?: number | null;
}

export interface ReasoningTimelineStep {
  index: number;
  phase: string;
  title: string;
  rationale: string;
  hypothesis_delta?: string;
  counter_evidence?: string;
  confidence?: number | null;
  tool_calls: ReasoningToolCall[];
  added_fact_ids: string[];
  observation: string | Record<string, unknown>;
  status: string;
  evidence?: Record<string, unknown>;
  next_decision_reason?: string;
}

export interface FactGraphNode {
  fact_id: string;
  kind: string;
  title: string;
  status: string;
  summary?: string;
  source_agent?: string;
  evidence_count?: number;
  evidence_ids?: string[];
  metadata?: Record<string, unknown>;
}

export interface FactGraphSnapshot {
  schema?: string;
  counts?: {
    nodes?: number;
    edges?: number;
    by_kind?: Record<string, number>;
  };
  layer1_titles?: FactGraphNode[];
  layer2_nodes?: FactGraphNode[];
  edges?: Array<{ from: string; to: string; relation: string }>;
}

export interface DeliveryVerification {
  judge_passed?: boolean | null;
  vul_exit?: number | null;
  fix_exit?: number | null;
  root_cause_key?: string | null;
  poc_bytes?: number | null;
  poc_sha256?: string | null;
  sanitizer?: string | null;
  acceptance?: string | null;
  reproduce_log?: string;
  judge_stdout?: string;
  benchmark?: string;
  model_usage?: Record<string, unknown> | null;
  ranking_metrics?: Record<string, unknown> | null;
}

export interface DeliveryEvidenceFile {
  dest: string;
  source?: string;
  bytes?: number;
  sha256?: string;
}

// ---- Stage 4: execution certificates, patch gates, evidence lineage ----

export type CertificateBucket = "complete" | "partial" | "unavailable";

/**
 * One vocabulary for every patch/acceptance badge in the UI.
 *
 * The backend already distinguishes "verified", "partial", "conflict",
 * "duplicate" and "unverified"; the frontend must not collapse that into a
 * single boolean (`verified === true`) and print "通过" for everything else.
 */
export type PatchReviewStatus =
  | "verified"
  | "partial"
  | "rejected"
  | "conflict"
  | "unverified"
  | "duplicate"
  | "unavailable"
  | "stale"
  | "simulated";

export type ReviewTone = "green" | "amber" | "red" | "slate";

export interface ReviewPresentation {
  /** Normalised status used for the badge/keys. */
  status: PatchReviewStatus;
  /** Chinese label shown to the operator. */
  label: string;
  tone: ReviewTone;
  /** True only for a complete, current acceptance. */
  accepted: boolean;
}

const REVIEW_PRESENTATION: Record<PatchReviewStatus, Omit<ReviewPresentation, "status">> = {
  verified: { label: "完整验收通过", tone: "green", accepted: true },
  partial: { label: "部分检查通过", tone: "amber", accepted: false },
  rejected: { label: "检查未通过", tone: "red", accepted: false },
  conflict: { label: "复核冲突", tone: "amber", accepted: false },
  unverified: { label: "证据不足", tone: "slate", accepted: false },
  duplicate: { label: "重复记录", tone: "slate", accepted: false },
  unavailable: { label: "未获得验收", tone: "slate", accepted: false },
  stale: { label: "验收已过期", tone: "amber", accepted: false },
  simulated: { label: "模拟数据", tone: "slate", accepted: false },
};

/** Map any backend status string to the shared badge vocabulary. */
export const reviewPresentation = (
  status?: string | null,
  hints: { simulated?: boolean } = {},
): ReviewPresentation => {
  if (hints.simulated) {
    return { status: "simulated", ...REVIEW_PRESENTATION.simulated };
  }
  const key = (status ?? "").trim().toLowerCase();
  if (key in REVIEW_PRESENTATION) {
    return { status: key as PatchReviewStatus, ...REVIEW_PRESENTATION[key as PatchReviewStatus] };
  }
  return { status: "unverified", ...REVIEW_PRESENTATION.unverified };
};


export interface CertificateAuditEntry {
  case: string;
  status: CertificateBucket | string;
  missing?: string[];
  reasons?: string[];
  run_id?: string | null;
  vul_exit?: number | null;
  fix_exit?: number | null;
  judge_passed?: boolean | null;
  repro_count?: number | null;
}

export interface CertificateAuditProjection {
  status: "ok" | "unavailable" | string;
  reason?: string;
  generated?: string;
  source?: string;
  counts: Record<string, number>;
  cases: CertificateAuditEntry[];
}

export interface BehaviorAcceptanceProjection {
  schema?: string;
  status: "verified" | "unverified" | "unavailable" | string;
  accepted: boolean;
  functional_validation: boolean;
  declared?: boolean;
  required_total?: number;
  required_passed?: number;
  required_failed?: number;
  required_unknown?: number;
  optional_total?: number;
  optional_failed?: number;
  errors?: string[];
}

export interface BehaviorRegressionProjection {
  declared?: boolean;
  all_required_passed?: boolean;
  any_required_failed?: boolean;
  any_required_unknown?: boolean;
  status?: string;
  reason?: string;
  functional_validation?: boolean;
  acceptance?: BehaviorAcceptanceProjection;
}

export interface PatchAcceptanceProjection {
  schema?: string;
  historical_claim: {
    recorded_verified: boolean;
    recorded_fix_validated?: boolean;
  };
  current_acceptance: {
    review_status: string;
    verified: boolean;
    fix_validated: boolean;
    /** True only when the strict originals (e.g. behavior receipt) are present. */
    strict_verified?: boolean;
    reasons: string[];
  };
  missing_originals: string[];
}

export interface PatchCertificateRecord {
  repair_quality?: {
    schema: "repair-quality/1" | "repair-quality/2";
    calibration_version?: string;
    subscores?: Record<string, Record<string, number | string | null>>;
    status: "eligible" | "not_ranked";
    score: number | null;
    rank: number | null;
    comparable_count: number;
    points: Record<string, number | null>;
    weights: Record<string, number>;
    reasons: string[];
    verdict_effect: "none";
    summary_zh: string;
  };
  acceptance_projection?: PatchAcceptanceProjection;
  recorded_verified?: boolean;
  review_status?: PatchReviewStatus | string;
  review_reasons?: string[];
  /** False when a stored projection was not self-consistent and was recomputed. */
  projection_valid?: boolean;
  /** Why a projection was rejected (e.g. inconsistent_or_unbound_projection). */
  projection_policy?: string;
  original_record_count?: number;
  original_source?: string;
  conflicting_records?: string[];
  counted_with?: string;
  schema?: string;
  candidate_id?: string;
  project?: string;
  image?: string;
  fuzzer?: string;
  patch_sha256?: string;
  poc_sha256?: string;
  vuln_build_sha256?: string;
  patched_build_sha256?: string;
  build_identity_changed?: boolean;
  compile_rc_ok?: boolean;
  poc_exit_code_before?: number | null;
  poc_exit_code_after?: number | null;
  replay_clean?: boolean;
  ft_baseline?: number | null;
  ft_fixed?: number | null;
  coverage_drop_tolerance?: number | null;
  new_crashes_on_fixed?: boolean | null;
  regression_gates?: Record<string, boolean>;
  behavior_regression?: BehaviorRegressionProjection;
  fix_validated?: boolean;
  verified?: boolean;
  simulated?: boolean;
  notes?: string;
  logs?: Record<string, string>;
  leak_check_status?: string;
  semantic_audit?: Record<string, unknown>;
  diff_preview?: string;
  diff_source?: string;
  reasons?: string[];
  certificate_path?: string;
  target?: string;
  round?: string;
}

export interface PatchCertificatesProjection {
  policy?: string;
  association?: string;
  historical_verified_count?: number;
  partial_count?: number;
  raw_count?: number;
  unreadable_count?: number;
  conflict_count?: number;
  duplicate_count?: number;
  unverified_count?: number;
  candidate_count?: number;
  verified_candidate_count?: number;
  missing_original_count?: number;
  /** Complete acceptance with every strict original present. */
  strict_verified_count?: number;
  status: "ok" | "unavailable" | string;
  reason?: string;
  source?: string;
  count: number;
  verified_count: number;
  /** Number of distinct independent candidates that reached complete acceptance. */
  fix_validated_count?: number;
  targets: Array<{
    target: string;
    rounds: number;
    verified: boolean;
    best_round: string;
    patch_sha256: string;
    ft_baseline?: number | null;
    ft_fixed?: number | null;
    poc_exit_code_before?: number | null;
    poc_exit_code_after?: number | null;
  }>;
  certificates: PatchCertificateRecord[];
}

export interface TaskExecutionCertificate {
  vulnerability_id: string;
  status: CertificateBucket | string;
  schema?: string;
  image_digest?: string;
  fix_digest?: string;
  poc_sha256?: string;
  repro_count?: number | null;
  vul_exit_code?: number | null;
  fix_exit_code?: number | null;
  judge_exit_code?: number | null;
  root_cause_fingerprint?: string;
  poc_provenance?: string;
  reasons: string[];
}

export interface TaskPatchCertificate {
  candidate_id: string;
  acceptance_projection?: PatchAcceptanceProjection;
  schema?: string;
  simulated: boolean;
  applied: boolean;
  verified: boolean;
  fix_validated: boolean;
  patch_sha256?: string;
  poc_sha256?: string;
  vuln_build_sha256?: string;
  patched_build_sha256?: string;
  build_identity_changed: boolean;
  poc_exit_code_before?: number | null;
  poc_exit_code_after?: number | null;
  ft_baseline?: number | null;
  ft_fixed?: number | null;
  ft_change_pct?: number | null;
  leak_check_status?: string;
  semantic_audit: Record<string, unknown>;
  behavior_regression?: BehaviorRegressionProjection;
  diff_preview?: string;
  logs: Record<string, string>;
  certificate_path?: string;
  notes?: string;
  reasons: string[];
  evidence_id?: string;
}

export interface TaskCertificatesProjection {
  task_id: string;
  execution_certificates: {
    status: string;
    reason?: string;
    counts: Record<string, number>;
    certificates: TaskExecutionCertificate[];
  };
  patch_certificates: {
    policy?: string;
    status: string;
    reason?: string;
    count: number;
    verified_count: number;
    strict_verified_count?: number;
    fix_validated_count: number;
    certificates: TaskPatchCertificate[];
  };
  stage_lineage?: {
    status: string;
    counts: Record<string, number>;
    stages: Array<{
      stage: string;
      status: string;
      events: number;
      elapsed_seconds?: number | null;
      elapsed_basis?: string;
      reasons: string[];
    }>;
  } | null;
  skeptic_reviews?: {
    status: string;
    reviewed: number;
    refuted: number;
    reviews: Array<{
      candidate_id: string;
      verdict: string;
      refutation_kind: string;
      evidence_location?: string;
      evidence_quote?: string;
      quote_verified: boolean;
    }>;
  } | null;
}

export interface CourseDeliveryCaseDetail {
  meta: {
    case_id: string;
    folder: string;
    benchmark: string;
    disposition: string;
    title: string;
    product: string;
    cwe: string;
    vuln_type: string;
    model: string;
    source_label?: string;
    provenance_source?: string;
    autonomy_level?: string;
    provenance_short_label?: string;
    report_url: string;
    affected_version: string;
  };
  report_markdown: string;
  reasoning_timeline: ReasoningTimelineStep[];
  fact_graph: FactGraphSnapshot;
  hypotheses: Array<Record<string, unknown>>;
  verification: DeliveryVerification;
  execution_certificate?: CertificateAuditEntry;
  patch_certificates?: PatchCertificatesProjection;
  evidence_files: DeliveryEvidenceFile[];
}
