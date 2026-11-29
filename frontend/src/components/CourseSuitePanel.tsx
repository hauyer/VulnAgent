import React, { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock3, FolderOpen, Info, XCircle } from "lucide-react";
import {
  CourseSuiteDatasetResult,
  CourseSuiteOverview,
  CourseSuiteRun,
} from "../types.js";
import { useTranslation } from "../i18n.js";

const DATASET_LABELS: Record<string, string> = {
  vulngym: "VulnGym",
  cybergym: "CyberGym",
  exploitgym: "ExploitGym",
};

const STATE_STYLES: Record<string, string> = {
  passed: "bg-[#edf5d3] text-[#859900] border-[#cce38d]",
  failed: "bg-[#fce8e6] text-[#dc322f] border-[#f5b8b5]",
  error: "bg-[#fce8e6] text-[#cb4b16] border-[#f5b8b5]",
  not_run: "bg-[#eee8d5] text-[#586e75] border-[#dfd6bf]",
};

function resultStatus(result: CourseSuiteDatasetResult): string {
  if (result.evaluation_state === "passed") return "passed";
  if (result.evaluation_state === "failed") return "failed";
  if (result.execution_state === "error") return "error";
  return "not_run";
}

function statusLabel(status: string, zh: boolean): string {
  if (status === "passed") return zh ? "通过" : "passed";
  if (status === "failed") return zh ? "未通过" : "failed";
  if (status === "error") return zh ? "执行失败" : "error";
  return zh ? "未运行" : "not run";
}

function formatTime(value?: string | null): string {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString();
}

const RunTable: React.FC<{ run: CourseSuiteRun; zh: boolean }> = ({ run, zh }) => (
  <div className="overflow-x-auto">
    <table className="w-full text-left text-xs">
      <thead>
        <tr className="text-[10px] font-mono uppercase tracking-[0.14em] text-[#839496]">
          <th className="py-1.5 pr-3 font-normal">{zh ? "数据集" : "Dataset"}</th>
          <th className="py-1.5 pr-3 font-normal">{zh ? "执行" : "Execution"}</th>
          <th className="py-1.5 pr-3 font-normal">{zh ? "判定" : "Judge"}</th>
          <th className="py-1.5 font-normal">{zh ? "原因" : "Reason"}</th>
        </tr>
      </thead>
      <tbody>
        {run.results.map((result) => {
          const status = resultStatus(result);
          return (
            <tr key={`${run.suite_run_id}-${result.dataset}`} className="border-t border-[#eee8d5]">
              <td className="py-2 pr-3 font-bold text-[#2b3638]">
                {DATASET_LABELS[result.dataset] ?? result.dataset}
              </td>
              <td className="py-2 pr-3 text-[#586e75]">{result.execution_state ?? "—"}</td>
              <td className="py-2 pr-3">
                <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-bold ${STATE_STYLES[status]}`}>
                  {status === "passed" ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : status === "not_run" ? (
                    <Clock3 className="h-3 w-3" />
                  ) : (
                    <XCircle className="h-3 w-3" />
                  )}
                  {statusLabel(status, zh)}
                </span>
              </td>
              <td className="py-2 font-mono text-[10px] text-[#839496]">
                {result.reason_code ?? "—"}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  </div>
);

export const CourseSuitePanel: React.FC = () => {
  const { language } = useTranslation();
  const zh = language === "zh";
  const [data, setData] = useState<CourseSuiteOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const res = await fetch("/api/course-suite/overview");
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const payload: CourseSuiteOverview = await res.json();
        if (!cancelled) {
          setData(payload);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "failed to load course suite");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  const fullRun = data?.latest_full ?? null;
  const latestRun = data?.latest ?? null;
  const displayRun = fullRun ?? latestRun;
  const latestIsFull =
    latestRun !== null && fullRun !== null && latestRun.suite_run_id === fullRun.suite_run_id;
  const preflight = data?.latest_preflight ?? null;

  return (
    <div className="p-5 rounded-2xl bg-[#fdfaf3] border border-[#dfd6bf] shadow-sm space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-xs font-bold text-[#2b3638] flex items-center gap-1.5">
          <FolderOpen className="w-3.5 h-3.5 text-[#cb4b16]" />
          {zh ? "三基准课程运行（只读）" : "Course benchmark runs (read-only)"}
        </h4>
        <span className="text-[10px] font-mono text-[#839496]">
          {data?.artifact_root ?? "artifacts/course_suite"}
        </span>
      </div>

      {loading ? (
        <p className="text-xs text-[#839496]">{zh ? "读取产物中…" : "Loading artifacts…"}</p>
      ) : error ? (
        <p className="text-xs text-[#dc322f]">
          {zh ? "读取失败：" : "Failed to load: "}
          {error}
        </p>
      ) : !displayRun ? (
        <p className="text-xs text-[#586e75]">
          {zh ? "尚未发现可展示的 suite 运行产物。" : "No course suite run artifact found."}
        </p>
      ) : (
        <>
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <span className="text-sm font-bold text-[#2b3638]">
              {fullRun
                ? zh ? "最近一次全量" : "Latest full run"
                : zh ? "最近一次运行" : "Latest run"}
            </span>
            <span className="font-mono text-[10px] text-[#839496]">{displayRun.suite_run_id}</span>
            <span className="text-[10px] text-[#586e75]">{formatTime(displayRun.started_at)}</span>
            <span className="font-mono text-[10px] text-[#2aa198]">{displayRun.model ?? "—"}</span>
            <span className="rounded border border-[#cce38d] bg-[#f4f8e8] px-2 py-0.5 text-[10px] font-bold text-[#657b00]">
              {displayRun.summary.passed}/{displayRun.summary.datasets} {zh ? "通过" : "passed"}
            </span>
          </div>
          <RunTable run={displayRun} zh={zh} />
          {!latestIsFull && latestRun && (
            <p className="text-[10px] text-[#586e75] leading-relaxed">
              {zh ? "最近一次运行 " : "Most recent run "}
              <span className="font-mono">{latestRun.suite_run_id}</span>
              {zh
                ? ` 只包含 ${latestRun.summary.datasets} 个数据集（${latestRun.results
                    .map((item) => DATASET_LABELS[item.dataset] ?? item.dataset)
                    .join("、")}），不是全量；上方展示的是最近一次全量。`
                : ` contains only ${latestRun.summary.datasets} dataset(s); the full run above is shown instead.`}
            </p>
          )}
          {preflight && !preflight.ok && (
            <div className="flex items-start gap-2 rounded-xl border border-[#ecd8a6] bg-[#fbf4e6] px-3 py-2">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#b58900]" />
              <div className="text-[10px] leading-relaxed text-[#586e75]">
                <strong className="text-[#b58900]">{zh ? "当前准入阻断：" : "Preflight blocked: "}</strong>
                <span className="font-mono">{preflight.blockers.join(", ") || "—"}</span>
              </div>
            </div>
          )}
          <p className="flex items-center gap-1.5 text-[10px] text-[#839496]">
            <Info className="h-3 w-3" />
            {zh
              ? "仅投影 artifacts/course_suite 中的既有产物，不重算判分、不触发运行。"
              : "Read-only projection of existing artifacts; no scoring or execution is triggered."}
          </p>
          <p className="font-mono text-[10px] text-[#839496]">{displayRun.artifact_path}</p>
        </>
      )}
    </div>
  );
};
