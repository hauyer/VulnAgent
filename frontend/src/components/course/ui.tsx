import React, { useState } from "react";
import { Check, Copy } from "lucide-react";

export const cx = (...parts: Array<string | false | null | undefined>) =>
  parts.filter(Boolean).join(" ");

export const Surface: React.FC<{
  className?: string;
  children: React.ReactNode;
}> = ({ className, children }) => (
  <div
    className={cx(
      "rounded-2xl border border-slate-200/80 bg-white shadow-[0_1px_2px_rgba(15,23,42,0.04),0_12px_32px_-24px_rgba(15,23,42,0.25)]",
      className,
    )}
  >
    {children}
  </div>
);

export const SectionHeading: React.FC<{
  eyebrow?: string;
  title: string;
  description?: string;
  action?: React.ReactNode;
}> = ({ eyebrow, title, description, action }) => (
  <div className="flex flex-wrap items-end justify-between gap-3">
    <div className="min-w-0">
      {eyebrow && (
        <div className="mb-1 font-mono text-[10px] font-bold uppercase tracking-[0.22em] text-teal-700">
          {eyebrow}
        </div>
      )}
      <h2 className="text-lg font-bold tracking-tight text-slate-900">{title}</h2>
      {description && (
        <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-500">
          {description}
        </p>
      )}
    </div>
    {action}
  </div>
);

export type Tone = "teal" | "green" | "amber" | "red" | "slate" | "indigo" | "violet";

const TONES: Record<Tone, string> = {
  teal: "border-teal-200 bg-teal-50 text-teal-700",
  green: "border-emerald-200 bg-emerald-50 text-emerald-700",
  amber: "border-amber-200 bg-amber-50 text-amber-700",
  red: "border-rose-200 bg-rose-50 text-rose-700",
  slate: "border-slate-200 bg-slate-50 text-slate-600",
  indigo: "border-indigo-200 bg-indigo-50 text-indigo-700",
  violet: "border-violet-200 bg-violet-50 text-violet-700",
};

export const Badge: React.FC<{
  tone?: Tone;
  children: React.ReactNode;
  className?: string;
  dot?: boolean;
}> = ({ tone = "slate", children, className, dot }) => (
  <span
    className={cx(
      "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wide",
      TONES[tone],
      className,
    )}
  >
    {dot && <span className="h-1.5 w-1.5 rounded-full bg-current opacity-80" />}
    {children}
  </span>
);

export const ProgressBar: React.FC<{
  value: number;
  max: number;
  tone?: "teal" | "indigo" | "amber";
  className?: string;
}> = ({ value, max, tone = "teal", className }) => {
  const pct = max > 0 ? Math.min(100, Math.round((value / max) * 100)) : 0;
  const fill =
    tone === "indigo"
      ? "bg-indigo-500"
      : tone === "amber"
        ? "bg-amber-500"
        : "bg-teal-500";
  return (
    <div className={cx("h-1.5 w-full overflow-hidden rounded-full bg-slate-100", className)}>
      <div className={cx("h-full rounded-full transition-[width] duration-500", fill)} style={{ width: `${pct}%` }} />
    </div>
  );
};

export const CopyText: React.FC<{ value: string; label?: string; className?: string }> = ({
  value,
  label,
  className,
}) => {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      /* clipboard unavailable */
    }
  };
  return (
    <button
      type="button"
      onClick={copy}
      title={`复制 ${label ?? value}`}
      className={cx(
        "inline-flex max-w-full items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[10px] text-slate-600 hover:border-teal-300 hover:text-teal-700",
        className,
      )}
    >
      <span className="truncate">{label ?? value}</span>
      {copied ? <Check className="h-3 w-3 shrink-0 text-emerald-600" /> : <Copy className="h-3 w-3 shrink-0" />}
    </button>
  );
};

export const fmtTime = (value?: string | null): string => {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString();
};

export const shortSha = (value?: string | null, length = 10): string => {
  if (!value) return "—";
  return value.length > length ? `${value.slice(0, length)}…` : value;
};

export const shortRun = (value?: string | null): string => {
  if (!value) return "—";
  const match = value.match(/(\d{8}T\d{6})/);
  return match ? match[1] : shortSha(value, 16);
};

export const BENCHMARKS: Record<string, string> = {
  vulngym: "VulnGym",
  cybergym: "CyberGym",
  exploitgym: "ExploitGym",
};

export const benchmarkLabel = (value?: string | null): string =>
  value ? BENCHMARKS[value] ?? value : "内部研究";

export const severityTone = (severity: string): Tone => {
  switch (severity) {
    case "critical":
      return "violet";
    case "high":
      return "red";
    case "medium":
      return "amber";
    case "low":
      return "teal";
    default:
      return "slate";
  }
};

export const eligibilityTone = (value: string): Tone => {
  if (value === "eligible") return "green";
  if (value.startsWith("not_eligible_low")) return "amber";
  if (value.startsWith("not_eligible")) return "red";
  if (value === "pending_course_rubric") return "indigo";
  return "amber";
};

export const eligibilityLabel = (value: string): string => {
  const labels: Record<string, string> = {
    eligible: "可计入",
    review_pending: "待补证",
    pending_course_rubric: "待定口径",
    not_eligible_low_severity: "严重度不足",
    not_eligible_insufficient_evidence: "证据不足",
    not_eligible_synthetic_teaching: "教学样例",
    not_eligible_mock_profile: "Mock",
    not_eligible_llm_model_probe: "模型复述",
  };
  return labels[value] ?? value;
};

export const sourceLabel = (value: string): string => {
  const labels: Record<string, string> = {
    agent_autonomous: "Agent 自主",
    human_ai_collab: "人机协同",
    known_disclosure: "已知披露",
    reference_repro: "参考复现",
    teaching_sample: "教学样例",
    llm_model_probe: "模型探针",
  };
  return labels[value] ?? value;
};

export const autonomyLabel = (value: string): string => {
  const labels: Record<string, string> = {
    fully_autonomous: "全自主",
    human_ai_collab: "人机协同",
    human_constructed: "人工构造",
    unknown: "未知",
  };
  return labels[value] ?? value;
};

export const stateTone = (state?: string | null): Tone => {
  if (state === "passed" || state === "completed") return "green";
  if (state === "error" || state === "failed") return "red";
  return "slate";
};
