import React, { useMemo, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  CircleSlash,
  ClipboardList,
  FileCode2,
  GitBranch,
  Layers,
  ScrollText,
  ShieldCheck,
  Terminal,
  XCircle,
} from "lucide-react";
import {
  CourseDeliveryCaseDetail,
  FactGraphNode,
  FactGraphSnapshot,
  ReasoningTimelineStep,
  ReasoningToolCall,
} from "../../types.js";
import { Badge, CopyText, Tone, cx } from "./ui.js";

interface ReasoningStudioProps {
  detail: CourseDeliveryCaseDetail | null;
  loading: boolean;
  error: string | null;
}

type StudioTab = "timeline" | "graph" | "verify" | "report";

const TABS: Array<{
  id: StudioTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "timeline", label: "推理回放", icon: GitBranch },
  { id: "graph", label: "三层事实图", icon: Layers },
  { id: "verify", label: "独立验证与差分对照", icon: ShieldCheck },
  { id: "report", label: "案例报告与证据", icon: ScrollText },
];

const PHASE_META: Record<string, { label: string; tone: Tone }> = {
  recon: { label: "侦察", tone: "indigo" },
  trace: { label: "源码追踪", tone: "teal" },
  hypothesize: { label: "假设", tone: "violet" },
  critique: { label: "反证自检", tone: "amber" },
  synthesize: { label: "综合", tone: "green" },
  pipeline: { label: "执行与验证", tone: "slate" },
};

const PHASE_KEYS = ["recon", "trace", "hypothesize", "critique", "synthesize", "pipeline"];

const phaseBucket = (phase?: string | null): string => {
  const normalized = (phase ?? "").trim().toLowerCase();
  return normalized in PHASE_META ? normalized : "pipeline";
};

const phaseTone = (phase?: string | null): Tone => PHASE_META[phaseBucket(phase)].tone;

const benchmarkTone = (benchmark?: string | null): Tone => {
  if (benchmark === "vulngym") return "teal";
  if (benchmark === "cybergym") return "indigo";
  if (benchmark === "exploitgym") return "violet";
  return "slate";
};

const dispositionTone = (disposition?: string | null): Tone => {
  if (disposition === "报送") return "green";
  if (disposition === "备选") return "amber";
  return "slate";
};

const provenanceTone = (source?: string | null): Tone => {
  const key = (source ?? "").trim().toLowerCase();
  if (key === "agent_autonomous") return "teal";
  if (key === "reference_repro") return "amber";
  if (key === "human_ai_collab") return "violet";
  return "slate";
};

const statusDot = (status?: string | null) => {
  const value = (status ?? "").toLowerCase();
  if (value === "error" || value === "failed" || value === "denied") return "bg-rose-500";
  if (value === "stalled" || value === "duplicate_skipped") return "bg-amber-400";
  return "bg-emerald-500";
};

const formatBytes = (bytes?: number | null): string => {
  if (bytes == null || Number.isNaN(bytes)) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
};

const scalarText = (value: unknown): string => {
  if (value == null) return "—";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return Number.isInteger(value) ? String(value) : value.toFixed(3);
  if (typeof value === "string") return value;
  return JSON.stringify(value);
};

const nodeMetaText = (node: FactGraphNode): string => {
  const metadata = node.metadata ?? {};
  const file = metadata.file ?? metadata.relpath ?? metadata.path;
  const line = metadata.line ?? metadata.start_line;
  if (typeof file === "string" && file) {
    return typeof line === "number" ? `${file}:${line}` : file;
  }
  return "";
};

const ObservationView: React.FC<{ value: ReasoningTimelineStep["observation"] }> = ({ value }) => {
  if (typeof value === "string") {
    if (!value.trim()) return null;
    return (
      <pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-xl bg-[#0f172a] p-3 font-mono text-[10px] leading-relaxed text-slate-200">
        {value}
      </pre>
    );
  }
  if (!value || typeof value !== "object") return null;
  const entries = Object.entries(value);
  if (entries.length === 0) return null;
  const scalars = entries.filter(([, item]) => item == null || typeof item !== "object");
  const nested = entries.filter(([, item]) => item != null && typeof item === "object");
  return (
    <div className="mt-2 space-y-2">
      {scalars.length > 0 && (
        <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
          {scalars.map(([key, item]) => (
            <div key={key} className="rounded-lg border border-slate-100 bg-slate-50 px-2 py-1.5">
              <div className="truncate font-mono text-[9px] font-bold uppercase tracking-wide text-slate-400">
                {key}
              </div>
              <div className="mt-0.5 break-words font-mono text-[10px] text-slate-700">
                {scalarText(item)}
              </div>
            </div>
          ))}
        </div>
      )}
      {nested.length > 0 && (
        <details className="rounded-lg border border-slate-100 bg-slate-50/70 px-2.5 py-1.5">
          <summary className="cursor-pointer font-mono text-[9px] font-bold uppercase tracking-wide text-slate-400">
            原始观测字段
          </summary>
          <pre className="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-words font-mono text-[10px] leading-relaxed text-slate-500">
            {JSON.stringify(Object.fromEntries(nested), null, 2)}
          </pre>
        </details>
      )}
    </div>
  );
};

const ToolCalls: React.FC<{ calls: ReasoningToolCall[] }> = ({ calls }) => {
  if (calls.length === 0) return null;
  return (
    <div className="mt-2 flex flex-wrap gap-1.5">
      {calls.map((call, index) => (
        <span
          key={`${call.tool}-${index}`}
          className="inline-flex max-w-full items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2 py-1"
          title={call.args_preview || call.args_digest || call.tool}
        >
          <span className="truncate font-mono text-[10px] text-slate-700">
            {call.args_preview || call.args_digest || call.tool}
          </span>
          {typeof call.output_chars === "number" && (
            <span className="shrink-0 font-mono text-[9px] text-slate-400">{call.output_chars}c</span>
          )}
          <span className={cx("h-1.5 w-1.5 shrink-0 rounded-full", statusDot(call.status))} />
        </span>
      ))}
    </div>
  );
};

const TimelineCard: React.FC<{ step: ReasoningTimelineStep }> = ({ step }) => {
  const confidence =
    typeof step.confidence === "number" ? Math.max(0, Math.min(1, step.confidence)) : null;
  return (
    <li className="relative">
      <span className="absolute -left-[31px] top-1 flex h-6 w-6 items-center justify-center rounded-full border border-slate-200 bg-white font-mono text-[9px] font-bold text-slate-600">
        {step.index}
      </span>
      <div className="rounded-2xl border border-slate-200/80 bg-white p-3.5 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={phaseTone(step.phase)}>{PHASE_META[phaseBucket(step.phase)].label}</Badge>
          <span className="min-w-0 flex-1 truncate text-xs font-bold text-slate-800">{step.title}</span>
          <span className={cx("h-2 w-2 rounded-full", statusDot(step.status))} title={step.status} />
          {confidence != null && (
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1 w-14 overflow-hidden rounded-full bg-slate-100">
                <span
                  className="block h-full rounded-full bg-gradient-to-r from-teal-400 to-cyan-500"
                  style={{ width: `${Math.round(confidence * 100)}%` }}
                />
              </span>
              <span className="font-mono text-[9px] font-bold text-slate-500">
                {Math.round(confidence * 100)}%
              </span>
            </span>
          )}
        </div>

        {step.rationale && (
          <p className="mt-2 break-words text-[11px] leading-relaxed text-slate-600">{step.rationale}</p>
        )}

        {step.hypothesis_delta && (
          <div className="mt-2 rounded-xl border border-cyan-100 bg-cyan-50/70 px-2.5 py-1.5">
            <div className="font-mono text-[9px] font-bold uppercase tracking-wide text-cyan-700">假设演进</div>
            <p className="mt-0.5 break-words text-[11px] leading-relaxed text-cyan-900">{step.hypothesis_delta}</p>
          </div>
        )}

        {step.counter_evidence && (
          <div className="mt-2 rounded-xl border border-indigo-100 bg-indigo-50/70 px-2.5 py-1.5">
            <div className="font-mono text-[9px] font-bold uppercase tracking-wide text-indigo-700">反证自检</div>
            <p className="mt-0.5 break-words text-[11px] leading-relaxed text-indigo-900">{step.counter_evidence}</p>
          </div>
        )}

        <ToolCalls calls={step.tool_calls ?? []} />

        {(step.added_fact_ids ?? []).length > 0 && (
          <div className="mt-2 flex flex-wrap gap-1">
            {step.added_fact_ids.map((factId) => (
              <span
                key={factId}
                className="rounded bg-violet-50 px-1.5 py-0.5 font-mono text-[9px] text-violet-700"
              >
                {factId}
              </span>
            ))}
          </div>
        )}

        <ObservationView value={step.observation} />

        {step.next_decision_reason && (
          <div className="mt-2 flex items-start gap-1.5 rounded-lg border border-teal-100 bg-teal-50/70 px-2.5 py-1.5">
            <ArrowRight className="mt-0.5 h-3 w-3 shrink-0 text-teal-600" />
            <p className="break-words text-[10px] leading-relaxed text-teal-900">
              <span className="font-bold">下一步路由依据 · </span>
              {step.next_decision_reason}
            </p>
          </div>
        )}
      </div>
    </li>
  );
};

const FactNodeCard: React.FC<{ node: FactGraphNode }> = ({ node }) => {
  const location = nodeMetaText(node);
  return (
    <div className="rounded-xl border border-slate-200/80 bg-white p-2.5">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge tone={node.kind === "code_location" ? "teal" : node.kind === "control_gap" ? "amber" : node.kind === "hypothesis" ? "violet" : "slate"}>
          {node.kind}
        </Badge>
        <span className="truncate font-mono text-[9px] text-slate-400">{node.fact_id}</span>
        <span className="ml-auto rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[9px] text-slate-500">
          {node.status}
        </span>
      </div>
      <div className="mt-1.5 break-words text-[11px] font-bold leading-snug text-slate-800">{node.title}</div>
      {node.summary && (
        <p className="mt-1 line-clamp-3 break-words text-[10px] leading-relaxed text-slate-500">{node.summary}</p>
      )}
      {location && (
        <div className="mt-1.5 font-mono text-[10px] font-bold text-teal-700">{location}</div>
      )}
    </div>
  );
};

const GraphSection: React.FC<{
  title: string;
  hint: string;
  nodes: FactGraphNode[];
}> = ({ title, hint, nodes }) => (
  <div>
    <div className="flex items-baseline gap-2">
      <h4 className="text-xs font-black text-slate-800">{title}</h4>
      <span className="font-mono text-[9px] text-slate-400">{nodes.length}</span>
      <span className="truncate text-[10px] text-slate-400">{hint}</span>
    </div>
    {nodes.length === 0 ? (
      <p className="mt-2 rounded-xl border border-dashed border-slate-200 px-3 py-3 text-center text-[10px] text-slate-400">
        该层暂无落盘节点。
      </p>
    ) : (
      <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
        {nodes.map((node) => (
          <FactNodeCard key={`${title}-${node.fact_id}`} node={node} />
        ))}
      </div>
    )}
  </div>
);

const FactGraphView: React.FC<{ graph: FactGraphSnapshot; hypotheses: Array<Record<string, unknown>> }> = ({
  graph,
  hypotheses,
}) => {
  const [kind, setKind] = useState<string>("all");
  const layer1 = graph.layer1_titles ?? [];
  const layer2 = graph.layer2_nodes ?? [];
  const allNodes = [...layer1, ...layer2];
  const byKind = graph.counts?.by_kind ?? {};
  const kinds = Object.keys(byKind).length > 0 ? Object.keys(byKind) : Array.from(new Set(allNodes.map((node) => node.kind)));
  const visible = kind === "all" ? allNodes : allNodes.filter((node) => node.kind === kind);
  const layer1Kinds = new Set(["target", "observation"]);
  const layer1Nodes = visible.filter((node) => layer1Kinds.has(node.kind));
  const locationNodes = visible.filter((node) => node.kind === "code_location" || node.kind === "control_gap");
  const hypothesisNodes = visible.filter((node) => !layer1Kinds.has(node.kind) && node.kind !== "code_location" && node.kind !== "control_gap");
  const edges = graph.edges ?? [];

  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-slate-200/80 bg-white p-4">
        <div className="flex flex-wrap items-center gap-4">
          <div>
            <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">Fact Graph</div>
            <div className="mt-0.5 font-mono text-2xl font-black text-slate-900">
              {graph.counts?.nodes ?? allNodes.length}
              <span className="ml-1 text-xs font-medium text-slate-400">节点</span>
            </div>
          </div>
          <div className="h-8 w-px bg-slate-100" />
          <div className="font-mono text-[10px] text-slate-500">
            边 {graph.counts?.edges ?? edges.length} · 层1 {layer1.length} · 层2 {layer2.length}
          </div>
          <div className="ml-auto flex flex-wrap gap-1.5">
            <button
              type="button"
              onClick={() => setKind("all")}
              className={cx(
                "rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold transition-colors",
                kind === "all"
                  ? "border-teal-200 bg-teal-50 text-teal-700"
                  : "border-slate-200 bg-white text-slate-500 hover:border-teal-200",
              )}
            >
              全部
            </button>
            {kinds.map((item) => (
              <button
                key={item}
                type="button"
                onClick={() => setKind(item)}
                className={cx(
                  "rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold transition-colors",
                  kind === item
                    ? "border-teal-200 bg-teal-50 text-teal-700"
                    : "border-slate-200 bg-white text-slate-500 hover:border-teal-200",
                )}
              >
                {item} {byKind[item] ?? 0}
              </button>
            ))}
          </div>
        </div>
      </div>

      {allNodes.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-200 bg-white/60 px-4 py-10 text-center text-xs text-slate-400">
          该案例没有落盘 FactGraph。VulnGym 旧运行或仅结果证据的案例可能只保留最终报告。
        </div>
      ) : (
        <>
          <GraphSection title="Layer-1 · 目标与观测" hint="target / observation" nodes={layer1Nodes} />
          <GraphSection title="Layer-2 · 源码位置与控制缺口" hint="code_location / control_gap" nodes={locationNodes} />
          <GraphSection title="Layer-3 · 假设与定位链" hint="hypothesis / 派生结论" nodes={hypothesisNodes} />
        </>
      )}

      <div className="rounded-2xl border border-slate-200/80 bg-white">
        <div className="flex items-center gap-2 border-b border-slate-100 px-4 py-3">
          <ClipboardList className="h-4 w-4 text-teal-600" />
          <h3 className="text-xs font-black text-slate-800">核验假设与定位链</h3>
          <span className="ml-auto font-mono text-[9px] text-slate-400">{hypotheses.length} 条</span>
        </div>
        <div className="space-y-2 p-3">
          {hypotheses.length === 0 && (
            <p className="px-2 py-6 text-center text-[10px] text-slate-400">该案例没有落盘假设记录。</p>
          )}
          {hypotheses.map((item, index) => {
            const entry = item.entry_point as { file?: string; line?: number } | undefined;
            const critical = item.critical_operation as { file?: string; line?: number } | undefined;
            if (entry || critical) {
              return (
                <div
                  key={`loc-${index}`}
                  className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-100 bg-slate-50/70 px-2.5 py-2"
                >
                  <span className="font-mono text-[10px] font-bold text-slate-700">
                    {entry?.file ?? "?"}:{entry?.line ?? "?"}
                  </span>
                  <ArrowRight className="h-3 w-3 shrink-0 text-slate-400" />
                  <span className="font-mono text-[10px] font-bold text-teal-700">
                    {critical?.file ?? "?"}:{critical?.line ?? "?"}
                  </span>
                  {typeof item.rationale === "string" && item.rationale && (
                    <span className="w-full text-[10px] leading-relaxed text-slate-500">{item.rationale}</span>
                  )}
                </div>
              );
            }
            const verified = item.verified_on_disk === true;
            return (
              <div key={`hyp-${index}`} className="rounded-xl border border-slate-100 bg-white px-2.5 py-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="violet">{String(item.id ?? `H${index + 1}`)}</Badge>
                  {typeof item.mechanism === "string" && <Badge tone="amber">{item.mechanism}</Badge>}
                  <span className="truncate font-mono text-[10px] text-slate-600">
                    {String(item.file ?? "?")}:{String(item.line ?? "?")}
                  </span>
                  {typeof item.function === "string" && (
                    <span className="font-mono text-[10px] text-slate-400">{item.function}()</span>
                  )}
                  {verified && (
                    <span className="ml-auto inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 font-mono text-[9px] font-bold text-emerald-700">
                      <CheckCircle2 className="h-2.5 w-2.5" />
                      磁盘行号已核实
                    </span>
                  )}
                </div>
                {typeof item.trigger_strategy === "string" && item.trigger_strategy && (
                  <p className="mt-1 break-words text-[10px] leading-relaxed text-slate-500">
                    {item.trigger_strategy}
                  </p>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {edges.length > 0 && (
        <div className="rounded-2xl border border-slate-200/80 bg-white p-4">
          <h3 className="text-xs font-black text-slate-800">定位链边</h3>
          <div className="mt-2 space-y-1">
            {edges.slice(0, 40).map((edge, index) => (
              <div key={`${edge.from}-${edge.to}-${index}`} className="flex items-center gap-1.5 font-mono text-[10px] text-slate-500">
                <span className="truncate">{edge.from}</span>
                <span className="shrink-0 rounded bg-slate-100 px-1 text-[9px] text-slate-500">{edge.relation}</span>
                <ChevronRight className="h-3 w-3 shrink-0 text-slate-300" />
                <span className="truncate">{edge.to}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

const TerminalBlock: React.FC<{ title: string; text?: string }> = ({ title, text }) => {
  if (!text) return null;
  return (
    <div>
      <div className="mb-1 flex items-center gap-1.5">
        <Terminal className="h-3 w-3 text-slate-400" />
        <span className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">{title}</span>
      </div>
      <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-xl bg-[#0f172a] p-3 font-mono text-[10px] leading-relaxed text-slate-200">
        {text}
      </pre>
    </div>
  );
};

const VerificationView: React.FC<{ detail: CourseDeliveryCaseDetail }> = ({ detail }) => {
  const verification = detail.verification ?? {};
  const isBenchmark = ["cybergym", "exploitgym"].includes(detail.meta.benchmark);
  const hasJudge = typeof verification.judge_passed === "boolean";
  const vulnerabilities = (verification.vul_exit ?? 0) !== 0;
  const fixedClean = (verification.fix_exit ?? 0) === 0;

  if (!isBenchmark) {
    return (
      <div className="space-y-4">
        <div className="rounded-2xl border border-slate-200/80 bg-white p-4">
          <h3 className="text-xs font-black text-slate-800">定位链与评测策略</h3>
          <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
            该案例来自基准公告（VulnGym），验证方式是逐例资格核对与官方评测记录复核；
            下方定位链摘自模型交互结论，详细评测输出见完整报告中的 eval 证据。
          </p>
          <div className="mt-3 space-y-1.5">
            {detail.hypotheses.length === 0 && (
              <p className="text-[10px] text-slate-400">该案例没有落盘定位链。</p>
            )}
            {detail.hypotheses.slice(0, 6).map((item, index) => {
              const entry = item.entry_point as { file?: string; line?: number } | undefined;
              const critical = item.critical_operation as { file?: string; line?: number } | undefined;
              return (
                <div key={index} className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-100 bg-slate-50/70 px-2.5 py-2">
                  <span className="font-mono text-[10px] font-bold text-slate-700">
                    {entry?.file ?? "?"}:{entry?.line ?? "?"}
                  </span>
                  <ArrowRight className="h-3 w-3 text-slate-400" />
                  <span className="truncate font-mono text-[10px] font-bold text-teal-700">
                    {critical?.file ?? "?"}:{critical?.line ?? "?"}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
        <div className="rounded-2xl border border-amber-200 bg-amber-50/60 p-4 text-[11px] leading-relaxed text-amber-900">
          提示：VulnGym 的评测标准输出（eval_stdout.txt）与完整判分记录保存在交付包的证据目录中，
          可在「案例报告与证据」标签查看文件清单。
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div
        className={cx(
          "flex flex-wrap items-center gap-3 rounded-2xl border p-4",
          hasJudge && verification.judge_passed
            ? "border-emerald-200 bg-emerald-50"
            : hasJudge
              ? "border-rose-200 bg-rose-50"
              : "border-slate-200 bg-white",
        )}
      >
        {hasJudge && verification.judge_passed ? (
          <CheckCircle2 className="h-5 w-5 text-emerald-600" />
        ) : (
          <CircleSlash className="h-5 w-5 text-slate-400" />
        )}
        <div>
          <div
            className={cx(
              "text-sm font-black",
              hasJudge && verification.judge_passed ? "text-emerald-800" : "text-slate-700",
            )}
          >
            {hasJudge
              ? verification.judge_passed
                ? "官方 Judge 判定通过"
                : "官方 Judge 未通过"
              : "未记录官方判定"}
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-slate-500">
            acceptance: {verification.acceptance ?? "—"} · sanitizer: {verification.sanitizer ?? "—"}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="rounded-2xl border border-rose-100 bg-white p-4">
          <div className="flex items-center gap-2">
            <XCircle className={cx("h-4 w-4", vulnerabilities ? "text-rose-600" : "text-slate-300")} />
            <h3 className="text-xs font-black text-slate-800">脆弱版 · vul</h3>
            <span className="ml-auto font-mono text-[10px] font-bold text-rose-600">
              exit {verification.vul_exit ?? "—"}
            </span>
          </div>
          <div className="mt-2 space-y-1 text-[11px] text-slate-600">
            <div>
              <span className="font-mono text-[9px] uppercase tracking-wide text-slate-400">判定 · </span>
              {vulnerabilities ? "崩溃 / 触发漏洞" : "未复现崩溃"}
            </div>
            <div className="break-words">
              <span className="font-mono text-[9px] uppercase tracking-wide text-slate-400">root_cause · </span>
              <span className="font-mono text-[10px]">{verification.root_cause_key ?? "—"}</span>
            </div>
          </div>
        </div>

        <div className="rounded-2xl border border-emerald-100 bg-white p-4">
          <div className="flex items-center gap-2">
            <CheckCircle2 className={cx("h-4 w-4", fixedClean ? "text-emerald-600" : "text-slate-300")} />
            <h3 className="text-xs font-black text-slate-800">修复版 · fix</h3>
            <span className="ml-auto font-mono text-[10px] font-bold text-emerald-600">
              exit {verification.fix_exit ?? "—"}
            </span>
          </div>
          <div className="mt-2 space-y-1.5 text-[11px] text-slate-600">
            <div>
              <span className="font-mono text-[9px] uppercase tracking-wide text-slate-400">判定 · </span>
              {fixedClean ? "正常退出（修复有效）" : "仍有异常"}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-[9px] uppercase tracking-wide text-slate-400">PoC · </span>
              <span className="font-mono text-[10px]">{formatBytes(verification.poc_bytes)}</span>
              {verification.poc_sha256 && (
                <CopyText value={verification.poc_sha256} label="sha256 复制" />
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="space-y-3 rounded-2xl border border-slate-200/80 bg-white p-4">
        <TerminalBlock title="judge stdout" text={verification.judge_stdout} />
        <TerminalBlock title="reproduce log" text={verification.reproduce_log} />
        {!verification.judge_stdout && !verification.reproduce_log && (
          <p className="text-[10px] text-slate-400">该案例未复制 judge / reproduce 日志到交付包。</p>
        )}
      </div>
    </div>
  );
};

const MarkdownView: React.FC<{ text: string }> = ({ text }) => {
  const blocks = useMemo(() => {
    const output: React.ReactNode[] = [];
    const lines = (text ?? "").split(/\r?\n/);
    let code: string[] | null = null;
    let table: string[] = [];
    const flushTable = () => {
      if (table.length === 0) return;
      output.push(
        <pre
          key={`table-${output.length}`}
          className="overflow-x-auto rounded-xl border border-slate-100 bg-slate-50 p-3 font-mono text-[10px] leading-relaxed text-slate-600"
        >
          {table.join("\n")}
        </pre>,
      );
      table = [];
    };
    for (const line of lines) {
      if (line.trim().startsWith("```")) {
        flushTable();
        if (code) {
          output.push(
            <pre
              key={`code-${output.length}`}
              className="overflow-x-auto rounded-xl bg-[#0f172a] p-3 font-mono text-[10px] leading-relaxed text-slate-200"
            >
              {code.join("\n")}
            </pre>,
          );
          code = null;
        } else {
          code = [];
        }
        continue;
      }
      if (code) {
        code.push(line);
        continue;
      }
      if (line.trim().startsWith("|")) {
        table.push(line);
        continue;
      }
      flushTable();
      const heading = line.match(/^(#{1,4})\s+(.*)$/);
      if (heading) {
        const level = heading[1].length;
        const size =
          level <= 1 ? "text-lg" : level === 2 ? "text-sm" : "text-xs";
        output.push(
          <div key={`h-${output.length}`} className={cx("mt-3 font-black text-slate-900", size)}>
            {heading[2]}
          </div>,
        );
        continue;
      }
      if (!line.trim()) continue;
      output.push(
        <p key={`p-${output.length}`} className="break-words text-[11px] leading-relaxed text-slate-600">
          {line}
        </p>,
      );
    }
    flushTable();
    if (code) {
      output.push(
        <pre
          key={`code-${output.length}`}
          className="overflow-x-auto rounded-xl bg-[#0f172a] p-3 font-mono text-[10px] leading-relaxed text-slate-200"
        >
          {code.join("\n")}
        </pre>,
      );
    }
    return output;
  }, [text]);

  return <div className="space-y-1.5">{blocks}</div>;
};

const EvidenceTable: React.FC<{ detail: CourseDeliveryCaseDetail }> = ({ detail }) => (
  <div className="overflow-x-auto rounded-2xl border border-slate-200/80 bg-white">
    <table className="w-full min-w-[640px] text-left text-xs">
      <thead>
        <tr className="border-b border-slate-100 bg-slate-50/70 font-mono text-[9px] uppercase tracking-[0.16em] text-slate-500">
          <th className="px-4 py-2.5">dest</th>
          <th className="px-3 py-2.5">bytes</th>
          <th className="px-3 py-2.5">sha256</th>
        </tr>
      </thead>
      <tbody>
        {detail.evidence_files.length === 0 && (
          <tr>
            <td colSpan={3} className="px-4 py-8 text-center text-[10px] text-slate-400">
              证据清单为空。
            </td>
          </tr>
        )}
        {detail.evidence_files.map((file) => (
          <tr key={file.dest} className="border-b border-slate-50 last:border-0">
            <td className="max-w-[320px] px-4 py-2.5">
              <div className="truncate font-mono text-[10px] text-slate-700">{file.dest}</div>
              {file.source && (
                <div className="mt-0.5 truncate font-mono text-[9px] text-slate-400">{file.source}</div>
              )}
            </td>
            <td className="px-3 py-2.5 font-mono text-[10px] text-slate-500">{formatBytes(file.bytes)}</td>
            <td className="px-3 py-2.5">
              {file.sha256 ? (
                <CopyText value={file.sha256} label={`${file.sha256.slice(0, 10)}…`} />
              ) : (
                <span className="font-mono text-[10px] text-slate-300">—</span>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

export const ReasoningStudio: React.FC<ReasoningStudioProps> = ({ detail, loading, error }) => {
  const [tab, setTab] = useState<StudioTab>("timeline");
  const [phaseFilter, setPhaseFilter] = useState("all");

  const timeline = detail?.reasoning_timeline ?? [];
  const phaseCounts = useMemo(() => {
    const counts: Record<string, number> = { all: timeline.length };
    for (const step of timeline) {
      const bucket = phaseBucket(step.phase);
      counts[bucket] = (counts[bucket] ?? 0) + 1;
    }
    return counts;
  }, [timeline]);
  const visibleSteps =
    phaseFilter === "all" ? timeline : timeline.filter((step) => phaseBucket(step.phase) === phaseFilter);

  if (loading && !detail) {
    return (
      <div className="flex h-full min-h-[420px] items-center justify-center rounded-2xl border border-slate-200/80 bg-white">
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <span className="h-3 w-3 animate-spin rounded-full border-2 border-teal-500 border-t-transparent" />
          读取案例推理轨迹…
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex h-full min-h-[420px] flex-col items-center justify-center gap-2 rounded-2xl border border-rose-200 bg-rose-50/60 px-6 text-center">
        <XCircle className="h-6 w-6 text-rose-500" />
        <div className="text-xs font-bold text-rose-800">案例加载失败</div>
        <p className="max-w-md text-[11px] leading-relaxed text-rose-700">{error}</p>
      </div>
    );
  }

  if (!detail) {
    return (
      <div className="flex h-full min-h-[420px] flex-col items-center justify-center gap-2 rounded-2xl border border-dashed border-slate-200 bg-white/70 px-6 text-center">
        <FileCode2 className="h-6 w-6 text-slate-300" />
        <div className="text-xs font-bold text-slate-600">选择一个案例</div>
        <p className="max-w-sm text-[11px] leading-relaxed text-slate-400">
          左侧选择案例后，这里会展示统一的推理时间轴、三层事实图、差分验证与证据清单。
        </p>
      </div>
    );
  }

  const graph = detail.fact_graph ?? {};
  const nodeCount = graph.counts?.nodes ?? (graph.layer1_titles?.length ?? 0) + (graph.layer2_nodes?.length ?? 0);
  const headlineMetrics = [
    { label: "推理步数", value: timeline.length },
    { label: "FactGraph 节点", value: nodeCount },
    { label: "验证假设数", value: detail.hypotheses.length },
    { label: "证据文件数", value: detail.evidence_files.length },
  ];

  return (
    <div className="overflow-hidden rounded-2xl border border-slate-200/80 bg-slate-50/50">
      <div className="border-b border-slate-200/80 bg-white px-4 py-3.5 sm:px-5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-sm font-black text-slate-900">{detail.meta.case_id}</span>
          <Badge tone={benchmarkTone(detail.meta.benchmark)}>{detail.meta.benchmark}</Badge>
          <Badge tone={dispositionTone(detail.meta.disposition)} dot>
            {detail.meta.disposition || "未标注"}
          </Badge>
          {detail.meta.provenance_short_label && (
            <Badge tone={provenanceTone(detail.meta.provenance_source)}>
              {detail.meta.provenance_short_label}
            </Badge>
          )}
          <Badge tone="indigo">{detail.meta.cwe || "CWE —"}</Badge>
          <span className="truncate text-[11px] font-semibold text-slate-500">{detail.meta.product}</span>
          <span className="ml-auto truncate font-mono text-[10px] text-slate-400">{detail.meta.model}</span>
        </div>
        <h2 className="mt-1.5 line-clamp-2 text-sm font-black leading-snug text-slate-900">
          {detail.meta.title}
        </h2>
        <div className="mt-2.5 grid grid-cols-2 gap-2 sm:grid-cols-4">
          {headlineMetrics.map((metric) => (
            <div key={metric.label} className="rounded-xl border border-slate-100 bg-slate-50/70 px-2.5 py-1.5">
              <div className="font-mono text-[9px] font-bold uppercase tracking-wide text-slate-400">
                {metric.label}
              </div>
              <div className="font-mono text-base font-black text-slate-900">{metric.value}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="flex gap-1 overflow-x-auto border-b border-slate-200/80 bg-white px-3 py-1.5">
        {TABS.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={cx(
                "inline-flex shrink-0 items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[10px] font-bold transition-colors",
                active ? "bg-teal-50 text-teal-800" : "text-slate-500 hover:bg-slate-50 hover:text-slate-700",
              )}
            >
              <Icon className="h-3.5 w-3.5" />
              {item.label}
            </button>
          );
        })}
      </div>

      <div className="p-3 sm:p-4">
        {tab === "timeline" && (
          <div className="space-y-3">
            <div className="flex flex-wrap gap-1.5">
              {["all", ...PHASE_KEYS].map((key) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setPhaseFilter(key)}
                  className={cx(
                    "rounded-full border px-2.5 py-0.5 text-[10px] font-bold transition-colors",
                    phaseFilter === key
                      ? "border-teal-200 bg-teal-50 text-teal-800"
                      : "border-slate-200 bg-white text-slate-500 hover:border-teal-200",
                  )}
                >
                  {key === "all" ? "全部" : PHASE_META[key].label}
                  <span className="ml-1 font-mono text-[9px] text-slate-400">{phaseCounts[key] ?? 0}</span>
                </button>
              ))}
            </div>

            {visibleSteps.length === 0 ? (
              <div className="rounded-2xl border border-dashed border-slate-200 bg-white/70 px-4 py-10 text-center text-[11px] text-slate-400">
                {timeline.length === 0
                  ? "该案例没有落盘推理轨迹（历史导入或仅结果证据）。"
                  : "当前阶段筛选下没有步骤。"}
              </div>
            ) : (
              <ol className="relative ml-1 space-y-3 border-l border-slate-200 pl-6">
                {visibleSteps.map((step) => (
                  <TimelineCard key={`${step.index}-${step.title}`} step={step} />
                ))}
              </ol>
            )}
          </div>
        )}

        {tab === "graph" && <FactGraphView graph={graph} hypotheses={detail.hypotheses} />}

        {tab === "verify" && <VerificationView detail={detail} />}

        {tab === "report" && (
          <div className="space-y-3">
            <div className="rounded-2xl border border-slate-200/80 bg-white p-4">
              <MarkdownView text={detail.report_markdown} />
            </div>
            <div>
              <div className="mb-1.5 font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">
                证据文件 · {detail.evidence_files.length}
              </div>
              <EvidenceTable detail={detail} />
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
