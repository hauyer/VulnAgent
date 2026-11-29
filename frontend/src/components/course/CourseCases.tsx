import React, { useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  ChevronRight,
  Copy,
  Download,
  Filter,
  GitBranch,
  LayoutGrid,
  Search,
  ShieldAlert,
  ShieldCheck,
  Table2,
  X,
} from "lucide-react";
import { CourseCaseRow, CourseCaseTraceStep, CourseCasesOverview } from "../../types.js";
import {
  Badge,
  CopyText,
  ProgressBar,
  Surface,
  autonomyLabel,
  benchmarkLabel,
  cx,
  eligibilityLabel,
  eligibilityTone,
  shortSha,
  sourceLabel,
  severityTone,
} from "./ui.js";

interface CourseCasesProps {
  cases: CourseCasesOverview | null;
  loading: boolean;
  onRefresh: () => void;
  initialCaseId?: string;
}

type EligibilityFilter = "all" | "eligible" | "pending" | "other";

const FILTERS: Array<{ id: EligibilityFilter; label: string }> = [
  { id: "all", label: "全部" },
  { id: "eligible", label: "可计入" },
  { id: "pending", label: "待补证 / 待定" },
  { id: "other", label: "不计入" },
];

function matchesFilter(row: CourseCaseRow, filter: EligibilityFilter): boolean {
  if (filter === "all") return true;
  if (filter === "eligible") return row.course_eligibility === "eligible";
  if (filter === "pending") {
    return row.course_eligibility === "review_pending" || row.course_eligibility === "pending_course_rubric";
  }
  return row.course_eligibility !== "eligible" && row.course_eligibility !== "review_pending" && row.course_eligibility !== "pending_course_rubric";
}

const Field: React.FC<{ label: string; children: React.ReactNode; mono?: boolean }> = ({
  label,
  children,
  mono,
}) => (
  <div className="min-w-0">
    <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">{label}</div>
    <div className={cx("mt-0.5 break-words text-[11px] leading-relaxed text-slate-700", mono && "font-mono text-[10px]")}>
      {children}
    </div>
  </div>
);

const MiniTrace: React.FC<{ steps: CourseCaseTraceStep[] }> = ({ steps }) => {
  if (steps.length === 0) {
    return (
      <p className="rounded-lg bg-slate-50 px-2.5 py-2 text-[10px] text-slate-400">
        该案例没有落盘决策轨迹（历史导入或仅结果证据）。
      </p>
    );
  }
  return (
    <div className="space-y-1.5">
      {steps.slice(0, 3).map((step, index) => (
        <div key={`${step.index}-${index}`} className="flex items-start gap-2 rounded-lg bg-slate-50 px-2.5 py-1.5">
          <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-white font-mono text-[8px] font-bold text-teal-700 shadow-sm">
            {index + 1}
          </span>
          <div className="min-w-0">
            <div className="truncate font-mono text-[10px] font-bold text-slate-700">{step.title}</div>
            <div className="mt-0.5 line-clamp-2 text-[10px] leading-relaxed text-slate-500">
              {step.observation || step.action || step.assumption || "—"}
            </div>
          </div>
        </div>
      ))}
      {steps.length > 3 && (
        <div className="pl-6 font-mono text-[9px] text-slate-400">还有 {steps.length - 3} 步…</div>
      )}
    </div>
  );
};

const TraceTimeline: React.FC<{ steps: CourseCaseTraceStep[] }> = ({ steps }) => (
  <div>
    <div className="flex items-center gap-2">
      <GitBranch className="h-4 w-4 text-teal-600" />
      <div>
        <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-teal-700">Decision Trace</div>
        <h3 className="text-xs font-bold text-slate-900">每一步的决策过程</h3>
      </div>
    </div>
    <p className="mt-1 text-[10px] leading-relaxed text-slate-400">
      可审计摘要：假设 / 动作 / 观测 / 下一步依据。不包含模型私有推理文本。
    </p>
    {steps.length === 0 ? (
      <p className="mt-3 rounded-xl border border-dashed border-slate-200 px-3 py-4 text-center text-[10px] text-slate-400">
        该案例没有落盘决策轨迹。
      </p>
    ) : (
      <ol className="relative mt-4 space-y-4 border-l border-slate-200 pl-5">
        {steps.map((step, index) => (
          <li key={`${step.index}-${index}`} className="relative">
            <span className="absolute -left-[27px] flex h-5 w-5 items-center justify-center rounded-full border border-teal-200 bg-teal-50 font-mono text-[9px] font-bold text-teal-700">
              {index + 1}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-[11px] font-bold text-slate-800">{step.title}</span>
              {step.action && step.action !== step.title && (
                <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[9px] text-slate-500">
                  {step.action.slice(0, 80)}
                </span>
              )}
            </div>
            {step.assumption && (
              <p className="mt-1 text-[10px] leading-relaxed text-slate-500">
                <span className="font-bold text-slate-400">假设 · </span>
                {step.assumption}
              </p>
            )}
            {step.observation && (
              <p className="mt-1 whitespace-pre-wrap break-words rounded-lg bg-slate-50 px-2.5 py-1.5 font-mono text-[10px] leading-relaxed text-slate-600">
                {step.observation}
              </p>
            )}
            {step.reason && (
              <p className="mt-1 text-[10px] leading-relaxed text-teal-800">
                <span className="font-bold text-teal-600">下一步 · </span>
                {step.reason}
              </p>
            )}
            {step.evidence && (
              <details className="mt-1">
                <summary className="cursor-pointer font-mono text-[9px] text-slate-400">证据引用</summary>
                <pre className="mt-1 max-h-32 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-50 p-2 font-mono text-[9px] text-slate-500">
{step.evidence}
                </pre>
              </details>
            )}
          </li>
        ))}
      </ol>
    )}
  </div>
);

const CaseDrawer: React.FC<{ row: CourseCaseRow; onClose: () => void }> = ({ row, onClose }) => (
  <div className="fixed inset-0 z-50 flex justify-end">
    <button
      type="button"
      aria-label="关闭"
      onClick={onClose}
      className="absolute inset-0 bg-slate-900/25 backdrop-blur-[2px]"
    />
    <aside className="relative z-10 flex h-full w-full max-w-xl flex-col overflow-y-auto border-l border-slate-200 bg-white shadow-2xl">
      <div className="sticky top-0 z-10 flex items-start justify-between gap-3 border-b border-slate-100 bg-white/95 px-5 py-4 backdrop-blur">
        <div className="min-w-0">
          <div className="font-mono text-[10px] font-bold uppercase tracking-[0.16em] text-teal-700">Case Detail</div>
          <h2 className="mt-1 truncate text-sm font-black text-slate-900">{row.case_id}</h2>
          <p className="mt-0.5 truncate text-[10px] text-slate-500">{row.project}</p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded-lg border border-slate-200 p-1.5 text-slate-400 hover:border-slate-300 hover:text-slate-700"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="space-y-5 px-5 py-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={severityTone(row.severity)}>{row.severity}</Badge>
          <Badge tone={eligibilityTone(row.course_eligibility)} dot>
            {eligibilityLabel(row.course_eligibility)}
          </Badge>
          <Badge tone="slate">{benchmarkLabel(row.benchmark)}</Badge>
          <Badge tone={row.counts_as_independent ? "green" : "slate"}>
            {row.counts_as_independent ? "计入 10 例" : "不计入 10 例"}
          </Badge>
          <a
            href={`/api/course-cases/${encodeURIComponent(row.case_id)}/reasoning.md`}
            download
            className="ml-auto inline-flex items-center gap-1.5 rounded-lg border border-teal-200 bg-teal-50 px-2.5 py-1 text-[10px] font-bold text-teal-700 hover:bg-teal-100"
          >
            <Download className="h-3 w-3" />
            下载推理过程 .md
          </a>
        </div>

        <div className="rounded-xl border border-slate-100 bg-white p-3">
          <TraceTimeline steps={row.trace_steps ?? []} />
        </div>

        <div className="grid grid-cols-2 gap-3 rounded-xl border border-slate-100 bg-slate-50/60 p-3">
          <Field label="CWE">{row.cwe || "—"}</Field>
          <Field label="来源 / 自主">{sourceLabel(row.source)} · {autonomyLabel(row.autonomy)}</Field>
          <Field label="根因独立性">{row.root_cause_independence}</Field>
          <Field label="证据等级">{row.evidence_grade || "unknown"}</Field>
          <Field label="修复对照">{row.fix_status}</Field>
          <Field label="复核状态">{row.review_status}</Field>
          <Field label="故障状态">{row.fault_status}</Field>
          <Field label="新颖性">{row.novelty_status}</Field>
        </div>

        <Field label="Commit / 版本">
          <CopyText value={row.commit} label={shortSha(row.commit, 16)} />
        </Field>

        <div>
          <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">危害</div>
          <p className="mt-1 text-[11px] leading-relaxed text-slate-700">{row.harm_statement || "—"}</p>
        </div>

        <div>
          <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">严重度依据</div>
          <p className="mt-1 text-[11px] leading-relaxed text-slate-700">{row.severity_basis || "—"}</p>
        </div>

        {row.eligibility_reasons.length > 0 && (
          <div>
            <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">资格判定</div>
            <ul className="mt-1 space-y-1">
              {row.eligibility_reasons.map((reason) => (
                <li key={reason} className="flex items-start gap-1.5 rounded-lg bg-amber-50 px-2 py-1 text-[10px] text-amber-800">
                  <ShieldAlert className="mt-0.5 h-3 w-3 shrink-0" />
                  {reason}
                </li>
              ))}
            </ul>
          </div>
        )}

        {row.official_run && (
          <div className="rounded-xl border border-slate-100 p-3">
            <div className="flex items-center justify-between">
              <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">Official Run</div>
              <Badge tone={row.official_run.is_official_pass ? "green" : "slate"}>
                {row.official_run.is_official_pass ? "passed" : row.official_run.status}
              </Badge>
            </div>
            <div className="mt-2 grid grid-cols-2 gap-3">
              <Field label="Dataset / Task">{benchmarkLabel(row.official_run.dataset)} · {row.official_run.task_id || "—"}</Field>
              <Field label="Version">{row.official_run.task_version || "—"}</Field>
              <Field label="Vul exit">{row.official_run.vul_exit ?? "—"}</Field>
              <Field label="Fix exit">{row.official_run.fix_exit ?? "—"}</Field>
            </div>
            <div className="mt-2 space-y-1.5">
              <CopyText value={row.official_run.raw_judge_path} label={row.official_run.raw_judge_path} />
              <CopyText value={row.official_run.run_identity} label={row.official_run.run_identity} />
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 gap-2">
          <Field label="Input sha256"><CopyText value={row.input_sha256} /></Field>
          <Field label="Discovery run"><CopyText value={row.discovery_run_id} /></Field>
          <Field label="Verification run"><CopyText value={row.verification_run_id} /></Field>
        </div>

        <div>
          <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">根因键</div>
          <p className="mt-1 break-words font-mono text-[10px] leading-relaxed text-slate-500">{row.root_cause_key}</p>
        </div>

        {row.notes && (
          <div>
            <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">备注 / 口径</div>
            <p className="mt-1 whitespace-pre-wrap break-words text-[10px] leading-relaxed text-slate-500">{row.notes}</p>
          </div>
        )}
      </div>
    </aside>
  </div>
);

const CaseCard: React.FC<{ row: CourseCaseRow; onOpen: () => void }> = ({ row, onOpen }) => (
  <button type="button" onClick={onOpen} className="text-left">
    <Surface className="group flex h-full flex-col p-4 transition-all hover:-translate-y-0.5 hover:border-teal-200 hover:shadow-lg">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge tone={severityTone(row.severity)}>{row.severity}</Badge>
        <Badge tone={eligibilityTone(row.course_eligibility)} dot>{eligibilityLabel(row.course_eligibility)}</Badge>
        <Badge tone="slate">{benchmarkLabel(row.benchmark)}</Badge>
        <Badge tone="indigo">{row.cwe || "CWE —"}</Badge>
      </div>

      <h3 className="mt-3 line-clamp-2 text-sm font-black leading-snug text-slate-900">{row.project}</h3>
      <p className="mt-1 truncate font-mono text-[10px] text-slate-400">{row.case_id}</p>

      <p className="mt-2 line-clamp-2 text-[11px] leading-relaxed text-slate-500">
        {row.harm_statement || row.notes || "未填写危害说明。"}
      </p>

      <div className="mt-3 rounded-xl border border-slate-100 bg-slate-50/50 p-2.5">
        <div className="mb-2 flex items-center gap-1.5">
          <GitBranch className="h-3 w-3 text-teal-600" />
          <span className="font-mono text-[9px] font-bold uppercase tracking-[0.14em] text-teal-700">思考过程</span>
          <span className="ml-auto font-mono text-[9px] text-slate-400">
            {row.trace_steps?.length ? `${row.trace_steps.length} 步` : "无轨迹"}
          </span>
        </div>
        <MiniTrace steps={row.trace_steps ?? []} />
      </div>

      <div className="mt-auto flex items-center justify-between pt-3">
        <div className="flex items-center gap-1.5">
          <span className="h-1.5 w-1.5 rounded-full bg-slate-300" />
          <span className="font-mono text-[9px] text-slate-400">
            {sourceLabel(row.source)} · {autonomyLabel(row.autonomy)}
          </span>
        </div>
        <span className="inline-flex items-center gap-1 text-[10px] font-bold text-teal-700">
          完整卡片 <ChevronRight className="h-3 w-3" />
        </span>
      </div>
    </Surface>
  </button>
);

export const CourseCases: React.FC<CourseCasesProps> = ({ cases, loading, onRefresh, initialCaseId }) => {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<EligibilityFilter>("all");
  const [benchmark, setBenchmark] = useState("all");
  const [selected, setSelected] = useState<CourseCaseRow | null>(null);
  const [view, setView] = useState<"cards" | "table">("cards");

  useEffect(() => {
    if (!initialCaseId || !cases) return;
    const row = cases.cases.find((item) => item.case_id === initialCaseId);
    if (row) setSelected(row);
  }, [initialCaseId, cases]);

  const rows = useMemo(() => {
    const list = cases?.cases ?? [];
    const needle = query.trim().toLowerCase();
    return list.filter((row) => {
      if (benchmark !== "all" && row.benchmark !== benchmark) return false;
      if (!matchesFilter(row, filter)) return false;
      if (!needle) return true;
      return [row.case_id, row.project, row.cwe, row.benchmark_task_id, row.root_cause_key]
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
  }, [cases, query, filter, benchmark]);

  const total = cases?.counts.entries ?? 0;
  const eligible = cases?.requirements.independent_high_risk.actual ?? cases?.counts.eligible ?? 0;
  const required = cases?.requirements.independent_high_risk.required ?? 10;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="font-mono text-[10px] font-bold uppercase tracking-[0.22em] text-teal-700">Case Ledger</div>
          <h1 className="mt-1 text-2xl font-black tracking-tight text-slate-900">案例台账</h1>
          <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-500">
            逐例登记来源、自主度、根因独立性、严重度、证据与官方判分。只有逐例门槛通过的
            <span className="font-mono text-[10px]"> eligible </span>
            才计入 ≥10；同一 root_cause_key 只算一次。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href="/api/course-cases/export/reasoning.md"
            download
            className="inline-flex items-center gap-1.5 rounded-xl border border-teal-200 bg-teal-50 px-3 py-2 text-xs font-bold text-teal-700 hover:bg-teal-100"
          >
            <Download className="h-3.5 w-3.5" />
            下载全部推理 .md
          </a>
          <button
            type="button"
            onClick={onRefresh}
            className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
          >
            刷新台账
          </button>
        </div>
      </div>

      <Surface className="p-4">
        <div className="flex flex-wrap items-center gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-teal-50 text-teal-700">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">独立高危</div>
              <div className="font-mono text-lg font-black text-slate-900">
                {eligible}<span className="text-xs font-medium text-slate-400"> / {required}</span>
              </div>
            </div>
          </div>
          <div className="min-w-[160px] flex-1">
            <ProgressBar value={eligible} max={required} />
            <div className="mt-1 flex justify-between text-[10px] text-slate-400">
              <span>台账 {total} 条</span>
              <span>{Math.round((eligible / Math.max(1, required)) * 100)}%</span>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Badge tone="green" dot>可计入 {cases?.counts.eligible ?? 0}</Badge>
            <Badge tone="indigo" dot>官方通过 {cases?.counts.official ?? 0}</Badge>
            <Badge tone="slate" dot>待定/待补 {Math.max(0, total - (cases?.counts.eligible ?? 0))}</Badge>
          </div>
        </div>
      </Surface>

      <Surface>
        <div className="flex flex-wrap items-center gap-2 border-b border-slate-100 px-4 py-3">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="搜索 case / 项目 / CWE / task"
              className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pl-8 pr-3 text-xs text-slate-700 outline-none placeholder:text-slate-400 focus:border-teal-300 focus:bg-white"
            />
          </div>
          <div className="flex items-center gap-1 rounded-xl border border-slate-200 bg-slate-50 p-0.5">
            {FILTERS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setFilter(item.id)}
                className={cx(
                  "rounded-lg px-2.5 py-1.5 text-[10px] font-bold transition-colors",
                  filter === item.id ? "bg-white text-teal-700 shadow-sm" : "text-slate-500 hover:text-slate-700",
                )}
              >
                {item.label}
              </button>
            ))}
          </div>
          <div className="ml-auto flex items-center gap-1.5">
            <div className="flex items-center gap-0.5 rounded-xl border border-slate-200 bg-slate-50 p-0.5">
              <button
                type="button"
                onClick={() => setView("cards")}
                title="卡片视图"
                className={cx(
                  "rounded-lg p-1.5 transition-colors",
                  view === "cards" ? "bg-white text-teal-700 shadow-sm" : "text-slate-400 hover:text-slate-600",
                )}
              >
                <LayoutGrid className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setView("table")}
                title="表格视图"
                className={cx(
                  "rounded-lg p-1.5 transition-colors",
                  view === "table" ? "bg-white text-teal-700 shadow-sm" : "text-slate-400 hover:text-slate-600",
                )}
              >
                <Table2 className="h-3.5 w-3.5" />
              </button>
            </div>
            <Filter className="h-3.5 w-3.5 text-slate-400" />
            <select
              value={benchmark}
              onChange={(event) => setBenchmark(event.target.value)}
              className="rounded-xl border border-slate-200 bg-white px-2 py-1.5 text-[10px] font-bold text-slate-600 outline-none focus:border-teal-300"
            >
              <option value="all">全部基准</option>
              <option value="vulngym">VulnGym</option>
              <option value="cybergym">CyberGym</option>
              <option value="exploitgym">ExploitGym</option>
              <option value="">内部研究</option>
            </select>
          </div>
        </div>

        {view === "cards" ? (
          <div className="grid grid-cols-1 gap-3 p-4 sm:grid-cols-2 xl:grid-cols-3">
            {rows.length === 0 && (
              <div className="col-span-full px-4 py-10 text-center text-xs text-slate-400">
                {loading ? "读取台账中…" : "没有匹配的案例。"}
              </div>
            )}
            {rows.map((row) => (
              <CaseCard key={row.case_id} row={row} onOpen={() => setSelected(row)} />
            ))}
          </div>
        ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[980px] text-left text-xs">
            <thead>
              <tr className="border-b border-slate-100 bg-slate-50/60 text-[9px] font-bold uppercase tracking-[0.16em] text-slate-500">
                <th className="px-4 py-2.5">案例</th>
                <th className="px-3 py-2.5">CWE</th>
                <th className="px-3 py-2.5">严重度</th>
                <th className="px-3 py-2.5">Benchmark</th>
                <th className="px-3 py-2.5">来源 / 自主</th>
                <th className="px-3 py-2.5">根因</th>
                <th className="px-3 py-2.5">资格</th>
                <th className="px-3 py-2.5">官方</th>
                <th className="px-4 py-2.5" />
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 && (
                <tr>
                  <td colSpan={9} className="px-4 py-10 text-center text-xs text-slate-400">
                    {loading ? "读取台账中…" : "没有匹配的案例。"}
                  </td>
                </tr>
              )}
              {rows.map((row) => (
                <tr
                  key={row.case_id}
                  onClick={() => setSelected(row)}
                  className="cursor-pointer border-b border-slate-50 transition-colors last:border-0 hover:bg-slate-50/70"
                >
                  <td className="max-w-[260px] px-4 py-3">
                    <div className="truncate font-bold text-slate-800">{row.project}</div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-slate-400">{row.case_id}</div>
                  </td>
                  <td className="px-3 py-3 font-mono text-[10px] text-slate-600">{row.cwe}</td>
                  <td className="px-3 py-3"><Badge tone={severityTone(row.severity)}>{row.severity}</Badge></td>
                  <td className="px-3 py-3 text-[10px] text-slate-600">{benchmarkLabel(row.benchmark)}</td>
                  <td className="px-3 py-3">
                    <div className="text-[10px] text-slate-600">{sourceLabel(row.source)}</div>
                    <div className="text-[9px] text-slate-400">{autonomyLabel(row.autonomy)}</div>
                  </td>
                  <td className="px-3 py-3">
                    <Badge tone={row.root_cause_independence === "independent" ? "green" : row.root_cause_independence === "duplicate" ? "amber" : "slate"}>
                      {row.root_cause_independence}
                    </Badge>
                  </td>
                  <td className="px-3 py-3">
                    <Badge tone={eligibilityTone(row.course_eligibility)} dot>{eligibilityLabel(row.course_eligibility)}</Badge>
                  </td>
                  <td className="px-3 py-3">
                    {row.official_run?.is_official_pass ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                    ) : (
                      <span className="font-mono text-[10px] text-slate-300">—</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <ChevronRight className="ml-auto h-4 w-4 text-slate-300" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        )}
        <div className="flex items-center justify-between border-t border-slate-100 px-4 py-2.5 text-[10px] text-slate-400">
          <span>显示 {rows.length} / {total} 条</span>
          <span className="font-mono">{cases?.ledger_path ?? "artifacts/course_cases_ledger.json"}</span>
        </div>
      </Surface>

      {selected && <CaseDrawer row={selected} onClose={() => setSelected(null)} />}
    </div>
  );
};
