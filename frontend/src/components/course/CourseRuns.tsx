import React, { useState } from "react";
import {
  Activity,
  ArrowUpRight,
  CheckCircle2,
  ChevronRight,
  Clock3,
  Database,
  FileText,
  GitBranch,
  Play,
  RefreshCw,
  Shield,
  Square,
  Terminal,
  XCircle,
} from "lucide-react";
import { ActiveTab, DomainEvent, Task } from "../../types.js";
import { Badge, Surface, cx, fmtTime, shortSha, shortRun } from "./ui.js";

interface CourseRunsProps {
  tasks: Task[];
  activeTask: Task | null;
  events: DomainEvent[];
  findingsCount: number;
  evidenceCount: number;
  loading: boolean;
  isRunning: boolean;
  runningTaskId: string | null;
  canCancel: boolean;
  onSelectTask: (taskId: string) => void;
  onOpenTab: (tab: ActiveTab) => void;
  onRun: () => void;
  onCancel: () => void;
  onRefresh: () => void;
}

const RUNNING_STATES = new Set([
  "profiling",
  "planning",
  "analyzing",
  "dynamic_testing",
  "verifying",
  "reporting",
]);

const STAGES: Array<{ id: string; label: string; hint: string }> = [
  { id: "profiling", label: "画像", hint: "profiling" },
  { id: "planning", label: "规划", hint: "planning" },
  { id: "analyzing", label: "分析", hint: "analyzing" },
  { id: "dynamic_testing", label: "动态测试", hint: "dynamic_testing" },
  { id: "verifying", label: "独立验证", hint: "verifying" },
  { id: "reporting", label: "报告", hint: "reporting" },
];

function producerTone(producer: string): "teal" | "indigo" | "violet" | "green" | "amber" | "slate" {
  const value = (producer ?? "").toLowerCase();
  if (value.includes("supervisor")) return "violet";
  if (value.includes("planner")) return "indigo";
  if (value.includes("fuzz")) return "teal";
  if (value.includes("verification") || value.includes("verifier")) return "green";
  if (value.includes("report")) return "amber";
  return "slate";
}

function statusTone(status: string): "green" | "teal" | "red" | "slate" {
  if (status === "completed") return "green";
  if (status === "failed") return "red";
  if (RUNNING_STATES.has(status)) return "teal";
  return "slate";
}

function statusLabel(status: string): string {
  const labels: Record<string, string> = {
    created: "待执行",
    completed: "已完成",
    failed: "失败",
    profiling: "画像",
    planning: "规划",
    analyzing: "分析",
    dynamic_testing: "动态测试",
    verifying: "验证",
    reporting: "报告",
  };
  return labels[status] ?? status;
}

function eventSummary(event: DomainEvent): string {
  const payload = event.payload ?? {};
  for (const key of ["summary", "message", "status", "stage", "route", "reason"]) {
    const value = payload[key];
    if (typeof value === "string" && value.trim()) return value;
  }
  const keys = Object.keys(payload);
  return keys.length > 0 ? keys.slice(0, 3).join(", ") : "—";
}

export const CourseRuns: React.FC<CourseRunsProps> = ({
  tasks,
  activeTask,
  events,
  findingsCount,
  evidenceCount,
  loading,
  isRunning,
  runningTaskId,
  canCancel,
  onSelectTask,
  onOpenTab,
  onRun,
  onCancel,
  onRefresh,
}) => {
  const [producerFilter, setProducerFilter] = useState<string>("all");
  const producers = Array.from(new Set(events.map((event) => event.producer).filter(Boolean)));
  const recentEvents = events
    .filter((event) => producerFilter === "all" || event.producer === producerFilter)
    .slice(-24)
    .reverse();
  const canRun = activeTask?.status === "created";

  const taskStatus = activeTask?.status ?? "";
  const currentStage = STAGES.findIndex((stage) => stage.id === taskStatus);
  const stageState = (index: number): "done" | "running" | "failed" | "pending" => {
    if (!activeTask) return "pending";
    if (taskStatus === "completed") return "done";
    if (taskStatus === "failed") return "failed";
    if (currentStage < 0) return "pending";
    if (index < currentStage) return "done";
    if (index === currentStage) return "running";
    return "pending";
  };

  const metadata = activeTask?.metadata ?? {};
  const factGraphCounts =
    metadata.fact_graph && typeof metadata.fact_graph === "object"
      ? (metadata.fact_graph as Record<string, unknown>).counts
      : null;
  const factGraphNodes =
    factGraphCounts && typeof factGraphCounts === "object"
      ? (factGraphCounts as Record<string, unknown>).nodes
      : null;
  const budget = metadata.budget ?? metadata.budget_seconds ?? metadata.max_seconds;
  const elapsed = metadata.duration_seconds ?? metadata.elapsed_seconds;
  const budgetText =
    [budget != null ? `预算 ${String(budget)}s` : "", elapsed != null ? `耗时 ${String(elapsed)}s` : ""]
      .filter(Boolean)
      .join(" · ") || "—";
  const metaRows = [
    { label: "analysis_mode", value: metadata.analysis_mode ?? "—" },
    { label: "termination_reason", value: metadata.termination_reason ?? activeTask?.error ?? "—" },
    { label: "profile", value: metadata.profile ?? "—" },
    { label: "FactGraph 节点", value: factGraphNodes ?? "—" },
    { label: "预算 / 耗时", value: budgetText },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="font-mono text-[10px] font-bold uppercase tracking-[0.22em] text-teal-700">Agent Runtime</div>
          <h1 className="mt-1 text-2xl font-black tracking-tight text-slate-900">Agent 运行</h1>
          <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-500">
            任务、事件、证据与报告都挂在同一个 Task 上；这里展示运行身份与最近事件，
            旧版页面仍可打开完整的证据链与报告。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => onOpenTab("topology")}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
          >
            <GitBranch className="h-3.5 w-3.5" />
            查看编排拓扑
          </button>
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
          >
            <RefreshCw className={cx("h-3.5 w-3.5", loading && "animate-spin")} />
            刷新
          </button>
          {activeTask && (
            <>
              <button
                type="button"
                onClick={onRun}
                disabled={isRunning || !canRun}
                title={!canRun ? "只有 CREATED 状态的任务可以启动" : undefined}
                className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 px-3 py-2 text-xs font-bold text-white hover:bg-teal-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Play className="h-3.5 w-3.5" />
                {isRunning ? (runningTaskId === activeTask.task_id ? "执行中" : "其他任务执行中") : "启动任务"}
              </button>
              {isRunning && canCancel && runningTaskId === activeTask.task_id && (
                <button
                  type="button"
                  onClick={onCancel}
                  title={`停止任务 ${activeTask.task_id}`}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs font-bold text-rose-700 hover:bg-rose-100"
                >
                  <Square className="h-3.5 w-3.5" />
                  停止
                </button>
              )}
            </>
          )}
        </div>
      </div>

      <Surface className="p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <GitBranch className="h-4 w-4 text-teal-600" />
            <h2 className="text-xs font-bold text-slate-900">Supervisor 六阶段编排</h2>
            {activeTask && (
              <Badge tone={statusTone(activeTask.status)} dot>{statusLabel(activeTask.status)}</Badge>
            )}
          </div>
          <span className="font-mono text-[9px] text-slate-400">
            {activeTask ? `Stage ${Math.max(1, currentStage + 1)} / ${STAGES.length}` : "等待任务"}
          </span>
        </div>
        <div className="mt-4 flex items-start">
          {STAGES.map((stage, index) => {
            const state = stageState(index);
            return (
              <React.Fragment key={stage.id}>
                <div className="flex min-w-0 flex-1 flex-col items-center gap-1.5">
                  <span
                    className={cx(
                      "flex h-8 w-8 shrink-0 items-center justify-center rounded-full border font-mono text-[10px] font-bold",
                      state === "done"
                        ? "border-emerald-200 bg-emerald-50 text-emerald-600"
                        : state === "running"
                          ? "border-teal-300 bg-teal-50 text-teal-700 ring-4 ring-teal-100"
                          : state === "failed"
                            ? "border-rose-200 bg-rose-50 text-rose-600"
                            : "border-slate-200 bg-slate-50 text-slate-400",
                    )}
                  >
                    {state === "done" ? (
                      <CheckCircle2 className="h-4 w-4" />
                    ) : state === "failed" ? (
                      <XCircle className="h-4 w-4" />
                    ) : state === "running" ? (
                      <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-teal-500" />
                    ) : (
                      index + 1
                    )}
                  </span>
                  <span
                    className={cx(
                      "truncate text-[10px] font-bold",
                      state === "done"
                        ? "text-emerald-700"
                        : state === "running"
                          ? "text-teal-700"
                          : state === "failed"
                            ? "text-rose-600"
                            : "text-slate-400",
                    )}
                  >
                    {stage.label}
                  </span>
                  <span className="hidden font-mono text-[8px] text-slate-300 sm:block">{stage.hint}</span>
                </div>
                {index < STAGES.length - 1 && (
                  <span
                    className={cx(
                      "mt-4 h-0.5 min-w-[8px] flex-1 rounded",
                      stageState(index) === "done" ? "bg-emerald-300" : "bg-slate-100",
                    )}
                  />
                )}
              </React.Fragment>
            );
          })}
        </div>
      </Surface>

      {tasks.length === 0 ? (
        <Surface className="p-12 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-slate-100 text-slate-400">
            <Activity className="h-6 w-6" />
          </div>
          <h2 className="mt-3 text-sm font-bold text-slate-900">
            {loading ? "正在读取任务…" : "还没有 Agent 任务"}
          </h2>
          <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-slate-500">
            任务由正式 Task 链创建；课程三基准运行记录在“三基准”页，案例在“案例台账”。
          </p>
        </Surface>
      ) : (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-[360px_1fr]">
          <Surface className="overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-100 px-4 py-3">
              <h2 className="text-xs font-bold text-slate-900">任务列表</h2>
              <Badge tone="slate">{tasks.length}</Badge>
            </div>
            <div className="max-h-[620px] overflow-y-auto">
              {tasks.map((task) => {
                const active = activeTask?.task_id === task.task_id;
                return (
                  <button
                    key={task.task_id}
                    type="button"
                    onClick={() => onSelectTask(task.task_id)}
                    className={cx(
                      "flex w-full items-start gap-3 border-b border-slate-50 px-4 py-3 text-left transition-colors last:border-0",
                      active ? "bg-teal-50/60" : "hover:bg-slate-50",
                    )}
                  >
                    <span
                      className={cx(
                        "mt-1.5 h-2 w-2 shrink-0 rounded-full",
                        task.status === "completed"
                          ? "bg-emerald-500"
                          : task.status === "failed"
                            ? "bg-rose-500"
                            : RUNNING_STATES.has(task.status)
                              ? "animate-pulse bg-teal-500"
                              : "bg-slate-300",
                      )}
                    />
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-bold text-slate-800">{task.target.path}</span>
                        <Badge tone={statusTone(task.status)}>{statusLabel(task.status)}</Badge>
                      </span>
                      <span className="mt-1 flex items-center gap-2 font-mono text-[9px] text-slate-400">
                        <span>{task.target.target_type}</span>
                        <span>·</span>
                        <span>{shortSha(task.task_id, 12)}</span>
                        <span>·</span>
                        <span>{fmtTime(task.updated_at)}</span>
                      </span>
                    </span>
                    <ChevronRight className={cx("mt-1 h-3.5 w-3.5 shrink-0", active ? "text-teal-600" : "text-slate-300")} />
                  </button>
                );
              })}
            </div>
          </Surface>

          <div className="space-y-5">
            {activeTask && (
              <>
                <Surface className="p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">Active task</div>
                      <h2 className="mt-1 truncate text-lg font-black text-slate-900">{activeTask.target.path}</h2>
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                        <Badge tone={statusTone(activeTask.status)} dot>{statusLabel(activeTask.status)}</Badge>
                        <span className="font-mono">{activeTask.task_id}</span>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => onOpenTab("vulnerabilities")}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-[10px] font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
                      >
                        <Shield className="h-3 w-3" /> 漏洞候选
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenTab("evidence")}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-[10px] font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
                      >
                        <Database className="h-3 w-3" /> 证据链
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenTab("report")}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-[10px] font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
                      >
                        <FileText className="h-3 w-3" /> 报告
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenTab("trace")}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-[10px] font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
                      >
                        <Terminal className="h-3 w-3" /> 原始 trace
                      </button>
                    </div>
                  </div>

                  <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {[
                      { label: "候选", value: findingsCount, icon: Shield },
                      { label: "证据", value: evidenceCount, icon: Database },
                      { label: "事件", value: events.length, icon: Activity },
                      { label: "运行", value: shortRun(activeTask.task_id), icon: Clock3 },
                    ].map((item) => {
                      const Icon = item.icon;
                      return (
                        <div key={item.label} className="rounded-xl border border-slate-100 bg-slate-50/60 p-3">
                          <div className="flex items-center gap-1.5 text-[9px] font-bold uppercase tracking-[0.14em] text-slate-400">
                            <Icon className="h-3 w-3" />
                            {item.label}
                          </div>
                          <div className="mt-1 truncate font-mono text-lg font-black text-slate-900">{item.value}</div>
                        </div>
                      );
                    })}
                  </div>

                  <div className="mt-4 grid grid-cols-1 gap-3 text-[10px] text-slate-500 sm:grid-cols-2">
                    <div className="flex gap-2">
                      <span className="w-20 shrink-0 text-slate-400">目标类型</span>
                      <span className="font-mono">{activeTask.target.target_type}</span>
                    </div>
                    <div className="flex gap-2">
                      <span className="w-20 shrink-0 text-slate-400">创建</span>
                      <span>{fmtTime(activeTask.created_at)}</span>
                    </div>
                    <div className="flex gap-2">
                      <span className="w-20 shrink-0 text-slate-400">更新</span>
                      <span>{fmtTime(activeTask.updated_at)}</span>
                    </div>
                    <div className="flex min-w-0 gap-2 sm:col-span-2">
                      <span className="w-20 shrink-0 text-slate-400">错误</span>
                      <span className={cx("min-w-0 flex-1 break-words", activeTask.error ? "text-rose-600" : "text-slate-400")}>
                        {activeTask.error ?? "—"}
                      </span>
                    </div>
                  </div>
                </Surface>

                <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                  <Surface>
                    <div className="flex items-center justify-between border-b border-slate-100 px-4 py-3">
                      <h3 className="text-xs font-bold text-slate-900">事件时间轴</h3>
                      <div className="flex items-center gap-2">
                        <Badge tone="slate">{recentEvents.length}</Badge>
                        <button
                          type="button"
                          onClick={() => onOpenTab("trace")}
                          className="inline-flex items-center gap-1 text-[10px] font-bold text-teal-700 hover:text-teal-600"
                        >
                          全部 <ArrowUpRight className="h-3 w-3" />
                        </button>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-1 border-b border-slate-50 px-3 py-2">
                      <button
                        type="button"
                        onClick={() => setProducerFilter("all")}
                        className={cx(
                          "rounded-full border px-2 py-0.5 font-mono text-[9px] font-bold transition-colors",
                          producerFilter === "all"
                            ? "border-teal-200 bg-teal-50 text-teal-700"
                            : "border-slate-200 bg-white text-slate-500 hover:border-teal-200",
                        )}
                      >
                        全部 [{events.length}]
                      </button>
                      {producers.map((producer) => (
                        <button
                          key={producer}
                          type="button"
                          onClick={() => setProducerFilter(producer)}
                          className={cx(
                            "rounded-full border px-2 py-0.5 font-mono text-[9px] font-bold transition-colors",
                            producerFilter === producer
                              ? "border-teal-200 bg-teal-50 text-teal-700"
                              : "border-slate-200 bg-white text-slate-500 hover:border-teal-200",
                          )}
                        >
                          {producer}
                        </button>
                      ))}
                    </div>
                    <div className="max-h-[520px] divide-y divide-slate-50 overflow-y-auto">
                      {recentEvents.length === 0 && (
                        <div className="px-4 py-8 text-center text-[10px] text-slate-400">暂无事件。</div>
                      )}
                      {recentEvents.map((event) => (
                        <div key={event.event_id ?? `${event.event_type}-${event.timestamp}`} className="px-4 py-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge tone={producerTone(event.producer)} className="px-1.5 py-0 text-[9px]">
                              {event.producer || "unknown"}
                            </Badge>
                            <span className="truncate font-mono text-[10px] font-bold text-slate-700">
                              {event.event_type}
                            </span>
                            <span className="ml-auto shrink-0 font-mono text-[9px] text-slate-400">
                              {fmtTime(event.timestamp)}
                            </span>
                          </div>
                          <div className="mt-1 break-words text-[10px] leading-relaxed text-slate-500">
                            {eventSummary(event)}
                          </div>
                          <details className="mt-1 rounded-lg border border-slate-100 bg-slate-50/60 px-2 py-1">
                            <summary className="cursor-pointer font-mono text-[9px] font-bold uppercase tracking-wide text-slate-400">
                              payload
                            </summary>
                            <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-[9px] leading-relaxed text-slate-500">
{JSON.stringify(event.payload ?? {}, null, 2)}
                            </pre>
                          </details>
                        </div>
                      ))}
                    </div>
                  </Surface>

                  <Surface>
                    <div className="border-b border-slate-100 px-4 py-3">
                      <h3 className="text-xs font-bold text-slate-900">运行元数据</h3>
                    </div>
                    <div className="space-y-2 p-3">
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        {metaRows.map((row) => (
                          <div key={row.label} className="rounded-xl border border-slate-100 bg-slate-50/60 px-2.5 py-1.5">
                            <div className="font-mono text-[8px] font-bold uppercase tracking-wide text-slate-400">
                              {row.label}
                            </div>
                            <div
                              className="mt-0.5 truncate font-mono text-[10px] font-bold text-slate-700"
                              title={String(row.value)}
                            >
                              {String(row.value)}
                            </div>
                          </div>
                        ))}
                      </div>
                      <details className="rounded-xl border border-slate-100 bg-slate-50/60 px-2.5 py-1.5">
                        <summary className="cursor-pointer font-mono text-[9px] font-bold uppercase tracking-wide text-slate-400">
                          展开原始 metadata JSON
                        </summary>
                        <pre className="mt-1 max-h-[280px] overflow-auto whitespace-pre-wrap break-words font-mono text-[9px] leading-relaxed text-slate-500">
{JSON.stringify(metadata, null, 2)}
                        </pre>
                      </details>
                    </div>
                  </Surface>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
