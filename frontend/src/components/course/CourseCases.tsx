import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BrainCircuit, Layers, RefreshCw, Search, Sparkles } from "lucide-react";
import {
  CourseDeliveryCaseDetail,
  CourseDeliveryCaseSummary,
  CourseDeliveryOverview,
} from "../../types.js";
import { Badge, Tone, cx } from "./ui.js";
import { ReasoningStudio } from "./ReasoningStudio.js";
import { CaseEvidencePanel, CertificateBadge } from "./EvidenceCertificates.js";

interface CourseCasesProps {
  delivery: CourseDeliveryOverview | null;
  loading: boolean;
  onRefresh: () => void;
  initialCaseId?: string;
}

type DispositionFilter = "报送" | "all" | "备选" | "归档";

const DISPOSITIONS: Array<{ id: DispositionFilter; label: string }> = [
  { id: "报送", label: "仅看报送" },
  { id: "all", label: "全部" },
  { id: "备选", label: "备选" },
  { id: "归档", label: "归档" },
];

const BENCHMARK_FILTERS: Array<{ id: string; label: string }> = [
  { id: "all", label: "全部" },
  { id: "vulngym", label: "VulnGym" },
  { id: "cybergym", label: "CyberGym" },
  { id: "exploitgym", label: "ExploitGym" },
  { id: "other", label: "其他案例" },
];

const benchmarkTone = (benchmark?: string | null): Tone => {
  if (benchmark === "vulngym") return "teal";
  if (benchmark === "cybergym") return "indigo";
  if (benchmark === "exploitgym") return "violet";
  return "slate";
};

const benchmarkDot = (benchmark?: string | null): string => {
  if (benchmark === "vulngym") return "bg-teal-500";
  if (benchmark === "cybergym") return "bg-indigo-500";
  if (benchmark === "exploitgym") return "bg-violet-500";
  return "bg-slate-400";
};

const dispositionTone = (disposition?: string | null): Tone => {
  if (disposition === "报送") return "green";
  if (disposition === "备选") return "amber";
  return "slate";
};

const provenanceBadgeMeta = (
  source?: string | null,
  shortLabel?: string | null,
): { label: string; tone: Tone } | null => {
  const key = (source ?? "").trim().toLowerCase();
  if (key === "agent_autonomous") return { label: shortLabel || "自主", tone: "teal" };
  if (key === "reference_repro") return { label: shortLabel || "参考复现", tone: "amber" };
  if (key === "human_ai_collab") return { label: shortLabel || "人机协同", tone: "violet" };
  if (key === "known_disclosure") return { label: shortLabel || "已知披露", tone: "slate" };
  if (key === "teaching_sample") return { label: shortLabel || "教学样例", tone: "slate" };
  if (key === "manual_audit") return { label: shortLabel || "人工审计", tone: "slate" };
  if (shortLabel) return { label: shortLabel, tone: "slate" };
  return null;
};

const isOther = (benchmark: string): boolean =>
  benchmark !== "vulngym" && benchmark !== "cybergym" && benchmark !== "exploitgym";

const CaseListItem: React.FC<{
  item: CourseDeliveryCaseSummary;
  active: boolean;
  onSelect: () => void;
  certificateStatus?: string | null;
}> = ({ item, active, onSelect, certificateStatus }) => {
  const provenance = provenanceBadgeMeta(item.provenance_source, item.provenance_short_label);
  return (
  <button
    type="button"
    onClick={onSelect}
    className={cx(
      "w-full rounded-2xl border p-3 text-left transition-colors",
      active
        ? "border-teal-300 bg-teal-50/70 ring-1 ring-teal-200"
        : "border-slate-200/80 bg-white hover:border-teal-200 hover:bg-white",
    )}
  >
    <div className="flex items-center gap-1.5">
      <span className={cx("h-2 w-2 shrink-0 rounded-full", benchmarkDot(item.benchmark))} />
      <span className="font-mono text-[10px] font-bold text-slate-700">{item.case_id}</span>
      {provenance && (
        <Badge tone={provenance.tone} className="px-1.5 py-0 text-[9px]">
          {provenance.label}
        </Badge>
      )}
      <Badge tone={dispositionTone(item.disposition)} className="ml-auto px-1.5 py-0 text-[9px]">
        {item.disposition || "—"}
      </Badge>
    </div>
    {certificateStatus && (
      <div className="mt-1 flex items-center gap-1">
        <CertificateBadge status={certificateStatus} className="px-1.5 py-0 text-[8px]" />
        <span className="font-mono text-[8px] uppercase tracking-[0.12em] text-slate-400">证书</span>
      </div>
    )}
    <div className="mt-1.5 line-clamp-2 text-[11px] font-bold leading-snug text-slate-900">{item.title}</div>
    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-slate-500">
      <span className="truncate">{item.product || "—"}</span>
      <span className="font-mono text-[9px] text-slate-400">{item.cwe || "CWE —"}</span>
    </div>
    <div className="mt-2 flex flex-wrap items-center gap-2.5 border-t border-slate-100 pt-1.5 text-[9px] text-slate-400">
      <span className="inline-flex items-center gap-1">
        <BrainCircuit className="h-2.5 w-2.5" />
        推理 {item.reasoning_steps} 步
      </span>
      {item.has_fact_graph && (
        <span className="inline-flex items-center gap-1 text-teal-700">
          <Layers className="h-2.5 w-2.5" />
          FactGraph
        </span>
      )}
      {item.has_whitebox_hypotheses && (
        <span className="inline-flex items-center gap-1 text-violet-700">
          <Sparkles className="h-2.5 w-2.5" />
          白盒假设
        </span>
      )}
    </div>
  </button>
  );
};

export const CourseCases: React.FC<CourseCasesProps> = ({
  delivery,
  loading,
  onRefresh,
  initialCaseId,
}) => {
  const [query, setQuery] = useState("");
  const [benchmark, setBenchmark] = useState("all");
  const [disposition, setDisposition] = useState<DispositionFilter>("报送");
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [detail, setDetail] = useState<CourseDeliveryCaseDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const cacheRef = useRef<Map<string, CourseDeliveryCaseDetail>>(new Map());

  const cases = delivery?.cases ?? [];

  const certificateByFolder = useMemo(() => {
    const map: Record<string, string> = {};
    for (const item of delivery?.certificate_audit?.cases ?? []) {
      if (item?.case) map[item.case] = item.status;
    }
    return map;
  }, [delivery?.certificate_audit]);

  const benchmarkCounts = useMemo(() => {
    const counts: Record<string, number> = { all: cases.length };
    for (const item of cases) {
      const key = isOther(item.benchmark) ? "other" : item.benchmark;
      counts[key] = (counts[key] ?? 0) + 1;
    }
    return counts;
  }, [cases]);

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return cases.filter((item) => {
      const key = isOther(item.benchmark) ? "other" : item.benchmark;
      if (benchmark !== "all" && key !== benchmark) return false;
      if (disposition !== "all" && item.disposition !== disposition) return false;
      if (!needle) return true;
      return [item.case_id, item.title, item.product, item.cwe, item.vuln_type]
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
  }, [cases, benchmark, disposition, query]);

  const initialSelection = useMemo(() => {
    if (cases.length === 0) return null;
    if (initialCaseId) {
      const direct = cases.find((item) => item.case_id === initialCaseId);
      if (direct) return direct.case_id;
    }
    const submitted = cases.filter((item) => item.disposition === "报送");
    const preferred =
      submitted.find((item) => item.has_whitebox_hypotheses) ??
      submitted.find((item) => item.has_fact_graph) ??
      submitted.find((item) => item.reasoning_steps > 0) ??
      submitted[0] ??
      cases[0];
    return preferred.case_id;
  }, [cases, initialCaseId]);

  useEffect(() => {
    if (selectedCaseId && cases.some((item) => item.case_id === selectedCaseId)) return;
    if (initialSelection) setSelectedCaseId(initialSelection);
  }, [cases, initialSelection, selectedCaseId]);

  const loadDetail = useCallback(async (caseId: string) => {
    const cached = cacheRef.current.get(caseId);
    if (cached) {
      setDetail(cached);
      setDetailError(null);
      setDetailLoading(false);
      return;
    }
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    try {
      const response = await fetch(`/api/course-delivery/cases/${encodeURIComponent(caseId)}`);
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} · 读取案例 ${caseId} 失败`);
      }
      const payload: CourseDeliveryCaseDetail = await response.json();
      cacheRef.current.set(caseId, payload);
      setDetail(payload);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : String(err));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!selectedCaseId) return;
    void loadDetail(selectedCaseId);
  }, [selectedCaseId, loadDetail]);

  const submittedBenchmark = delivery?.counts.submitted_benchmark ?? 0;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="font-mono text-[10px] font-bold uppercase tracking-[0.22em] text-teal-700">
            Case & Reasoning Studio
          </div>
          <h1 className="mt-1 text-2xl font-black tracking-tight text-slate-900">案例与推理剧场</h1>
          <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-500">
            按交付包浏览现有步骤、事实图与证据清单。报送状态与台账资格分开展示。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge tone="green" dot>{submittedBenchmark} 例报送 Benchmark</Badge>
          {delivery?.certificate_audit?.status === "ok" && (
            <Badge tone="indigo">
              证书 c{delivery.certificate_audit.counts.complete ?? 0} / p
              {delivery.certificate_audit.counts.partial ?? 0} / u
              {delivery.certificate_audit.counts.unavailable ?? 0}
            </Badge>
          )}
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            刷新交付包
          </button>
        </div>
      </div>

      <div className="rounded-2xl border border-slate-200/80 bg-white p-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="搜索 case_id / 标题 / 产品 / CWE"
              className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pl-8 pr-3 text-xs text-slate-700 outline-none placeholder:text-slate-400 focus:border-teal-300 focus:bg-white"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1 rounded-xl border border-slate-200 bg-slate-50 p-0.5">
            {BENCHMARK_FILTERS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setBenchmark(item.id)}
                className={cx(
                  "rounded-lg px-2 py-1.5 text-[10px] font-bold transition-colors",
                  benchmark === item.id
                    ? "bg-white text-teal-700 shadow-sm"
                    : "text-slate-500 hover:text-slate-700",
                )}
              >
                {item.label}
                <span className="ml-1 font-mono text-[9px] text-slate-400">
                  {benchmarkCounts[item.id] ?? 0}
                </span>
              </button>
            ))}
          </div>
          <div className="flex items-center gap-1 rounded-xl border border-slate-200 bg-slate-50 p-0.5">
            {DISPOSITIONS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setDisposition(item.id)}
                className={cx(
                  "rounded-lg px-2 py-1.5 text-[10px] font-bold transition-colors",
                  disposition === item.id
                    ? "bg-white text-teal-700 shadow-sm"
                    : "text-slate-500 hover:text-slate-700",
                )}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[360px_1fr]">
        <div className="rounded-2xl border border-slate-200/80 bg-slate-50/60 p-2">
          <div className="flex items-center justify-between px-1.5 py-1">
            <span className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">
              案例列表
            </span>
            <span className="font-mono text-[9px] text-slate-400">
              {rows.length} / {cases.length}
            </span>
          </div>
          <div className="max-h-[calc(100vh-300px)] space-y-2 overflow-y-auto pr-1">
            {rows.length === 0 && (
              <div className="rounded-xl border border-dashed border-slate-200 bg-white/70 px-3 py-10 text-center text-[10px] text-slate-400">
                {loading ? "读取交付包中…" : "没有匹配的案例。"}
              </div>
            )}
            {rows.map((item) => (
              <CaseListItem
                key={item.case_id}
                item={item}
                active={item.case_id === selectedCaseId}
                onSelect={() => setSelectedCaseId(item.case_id)}
                certificateStatus={certificateByFolder[item.folder]}
              />
            ))}
          </div>
        </div>

        <div className="min-w-0 space-y-4">
          <ReasoningStudio detail={detail} loading={detailLoading} error={detailError} />
          {detail && <CaseEvidencePanel detail={detail} />}
        </div>
      </div>
    </div>
  );
};
