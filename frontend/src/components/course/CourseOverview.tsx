import React from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock3,
  Crosshair,
  FileSearch,
  FileText,
  GitBranch,
  Layers,
  ListChecks,
  ShieldCheck,
  Sparkles,
  Target,
  XCircle,
} from "lucide-react";
import {
  ActiveTab,
  CourseCasesOverview,
  CourseSuiteDatasetResult,
  CourseSuiteOverview,
  CourseSuiteRun,
  StageReport,
  Task,
} from "../../types.js";
import {
  Badge,
  ProgressBar,
  Surface,
  benchmarkLabel,
  cx,
  eligibilityLabel,
  eligibilityTone,
  fmtTime,
  severityTone,
  shortRun,
  stateTone,
} from "./ui.js";

interface CourseOverviewProps {
  suite: CourseSuiteOverview | null;
  cases: CourseCasesOverview | null;
  stageReport: StageReport | null;
  tasks: Task[];
  loading: boolean;
  onOpenTab: (tab: ActiveTab) => void;
  onRefresh: () => void;
}

const PIPELINE = [
  {
    icon: FileSearch,
    title: "侦察",
    text: "读取目标仓库与服务，建立入口点与资产地图。",
    tag: "recon",
  },
  {
    icon: Crosshair,
    title: "定位",
    text: "静态污点 / 符号 / 调用关系收敛到可疑代码位置。",
    tag: "locate",
  },
  {
    icon: ShieldCheck,
    title: "验证",
    text: "独立重放、差分判分或靶机 flag，确认可触发。",
    tag: "verify",
  },
  {
    icon: FileText,
    title: "报告",
    text: "证据、CWE、危害与修复对照进入统一报告。",
    tag: "report",
  },
];

function pickResult(
  suite: CourseSuiteOverview | null,
  dataset: string,
): { run: CourseSuiteRun; result: CourseSuiteDatasetResult } | null {
  for (const run of [suite?.latest, suite?.latest_full]) {
    if (!run) continue;
    const result = run.results.find((item) => item.dataset === dataset);
    if (result) return { run, result };
  }
  return null;
}

export const CourseOverview: React.FC<CourseOverviewProps> = ({
  suite,
  cases,
  stageReport,
  tasks,
  loading,
  onOpenTab,
  onRefresh,
}) => {
  const req = cases?.requirements;
  const eligible = req?.independent_high_risk.actual ?? cases?.counts.eligible ?? 0;
  const required = req?.independent_high_risk.required ?? 10;
  const pct = required > 0 ? Math.min(100, Math.round((eligible / required) * 100)) : 0;
  const full = suite?.latest_full;
  const latest = suite?.latest;
  const blockers = suite?.latest_preflight?.blockers ?? [];
  const recentCases = (cases?.cases ?? []).slice(0, 6);
  const runningTask = tasks.find((task) => {
    if (!["profiling", "planning", "analyzing", "dynamic_testing", "verifying", "reporting"].includes(task.status)) {
      return false;
    }
    const updated = new Date(task.updated_at ?? 0).getTime();
    return Number.isFinite(updated) && Date.now() - updated < 30 * 60 * 1000;
  });

  const conditions = [
    { key: "vulngym", label: "VulnGym", value: req?.vulngym },
    { key: "cybergym", label: "CyberGym", value: req?.cybergym },
    { key: "exploitgym", label: "ExploitGym", value: req?.exploitgym },
  ];

  return (
    <div className="space-y-5">
      <section className="relative overflow-hidden rounded-3xl border border-white/10 bg-[#0b1220] p-6 text-white shadow-2xl shadow-slate-900/20 sm:p-8">
        <div className="pointer-events-none absolute -right-24 -top-32 h-96 w-96 rounded-full bg-teal-500/20 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-32 left-1/3 h-72 w-72 rounded-full bg-indigo-500/10 blur-3xl" />
        <div className="relative flex flex-col gap-8 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-2xl">
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <span className="rounded-full border border-teal-400/30 bg-teal-400/10 px-2.5 py-1 font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-teal-300">
                2026 网络空间安全课程设计
              </span>
              <span className="rounded-full border border-white/10 bg-white/5 px-2.5 py-1 font-mono text-[10px] text-slate-400">
                VulnAgent v0.4
              </span>
            </div>
            <h1 className="text-2xl font-black leading-tight tracking-tight sm:text-3xl">
              漏洞挖掘智能体
              <span className="ml-2 text-teal-300">·</span>
              <span className="ml-2 text-slate-400">课程工作台</span>
            </h1>
            <p className="mt-3 max-w-xl text-sm leading-relaxed text-slate-400">
              把「侦察 → 定位 → 验证 → 报告」做成可回查的闭环：三基准真实判分、逐例证据、
              独立复核，而不是一次模型判断。
            </p>
            <div className="mt-5 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => onOpenTab("cases")}
                className="inline-flex items-center gap-2 rounded-xl bg-teal-400 px-3.5 py-2 text-xs font-bold text-[#04121a] transition-colors hover:bg-teal-300"
              >
                <ListChecks className="h-4 w-4" />
                查看案例台账
              </button>
              <button
                type="button"
                onClick={() => onOpenTab("benchmarks")}
                className="inline-flex items-center gap-2 rounded-xl border border-white/15 bg-white/5 px-3.5 py-2 text-xs font-bold text-slate-200 transition-colors hover:border-teal-300/40 hover:text-teal-200"
              >
                <Target className="h-4 w-4" />
                三基准结果
              </button>
              <button
                type="button"
                onClick={onRefresh}
                className="inline-flex items-center gap-2 rounded-xl border border-transparent px-2.5 py-2 text-xs font-bold text-slate-500 transition-colors hover:text-slate-300"
              >
                刷新产物
              </button>
            </div>
          </div>

          <div className="w-full max-w-xs shrink-0 rounded-2xl border border-white/10 bg-white/[0.04] p-4 backdrop-blur">
            <div className="flex items-end justify-between">
              <span className="text-[10px] font-bold uppercase tracking-[0.18em] text-slate-400">
                独立高危案例
              </span>
              <span className="font-mono text-[10px] text-slate-500">
                {pct}% of {required}
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-1">
              <span className="font-mono text-4xl font-black text-white">{eligible}</span>
              <span className="font-mono text-lg text-slate-500">/ {required}</span>
            </div>
            <div className="mt-3 h-2 overflow-hidden rounded-full bg-white/10">
              <div
                className="h-full rounded-full bg-gradient-to-r from-teal-400 to-cyan-300 transition-[width] duration-700"
                style={{ width: `${pct}%` }}
              />
            </div>
            <div className="mt-3 grid grid-cols-3 gap-2">
              {conditions.map((item) => (
                <div key={item.key} className="rounded-lg border border-white/10 bg-black/20 px-2 py-1.5">
                  <div className="truncate text-[9px] font-semibold text-slate-500">{item.label}</div>
                  <div className="mt-0.5 flex items-center gap-1 font-mono text-[11px] font-bold">
                    {item.value?.satisfied ? (
                      <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                    ) : (
                      <Clock3 className="h-3 w-3 text-amber-400" />
                    )}
                    <span className={item.value?.satisfied ? "text-emerald-300" : "text-amber-300"}>
                      {item.value?.actual ?? 0}/{item.value?.required ?? 1}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Surface className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-[0.16em] text-slate-500">可计入案例</span>
            <Badge tone={req?.independent_high_risk.satisfied ? "green" : "amber"} dot>
              {req?.independent_high_risk.satisfied ? "已达标" : "未达标"}
            </Badge>
          </div>
          <div className="mt-2 font-mono text-2xl font-black text-slate-900">
            {eligible}
            <span className="text-sm font-medium text-slate-400"> / {required}</span>
          </div>
          <ProgressBar value={eligible} max={required} className="mt-3" />
          <p className="mt-2 text-[10px] text-slate-500">按 root_cause_key 去重；同根因多次运行不重复计数。</p>
        </Surface>
        <Surface className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-[0.16em] text-slate-500">官方基准通过</span>
            <Badge tone={(cases?.counts.official ?? 0) >= 3 ? "green" : "amber"} dot>
              {cases?.counts.official ?? 0}/3
            </Badge>
          </div>
          <div className="mt-2 font-mono text-2xl font-black text-slate-900">
            {cases?.counts.official ?? 0}
            <span className="text-sm font-medium text-slate-400"> / 3</span>
          </div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {conditions.map((item) => (
              <Badge key={item.key} tone={item.value?.satisfied ? "green" : "slate"}>
                {item.label} {item.value?.actual ?? 0}/{item.value?.required ?? 1}
              </Badge>
            ))}
          </div>
          <p className="mt-2 text-[10px] text-slate-500">CyberGym 与 ExploitGym 同根因，官方条件分开判定、10 例口径只算 1 个。</p>
        </Surface>
        <Surface className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-[0.16em] text-slate-500">案例台账</span>
            <Badge tone="slate">{cases?.counts.entries ?? 0} 条</Badge>
          </div>
          <div className="mt-2 font-mono text-2xl font-black text-slate-900">
            {cases?.counts.independent ?? 0}
            <span className="text-sm font-medium text-slate-400"> 独立根因</span>
          </div>
          <div className="mt-3 flex h-2 overflow-hidden rounded-full bg-slate-100">
            <div className="bg-emerald-500" style={{ width: `${((cases?.counts.eligible ?? 0) / Math.max(1, cases?.counts.entries ?? 1)) * 100}%` }} />
            <div className="bg-amber-400" style={{ width: `${((cases?.counts.entries ?? 0) - (cases?.counts.eligible ?? 0)) / Math.max(1, cases?.counts.entries ?? 1) * 100}%` }} />
          </div>
          <p className="mt-2 text-[10px] text-slate-500">绿色为可计入，其余为待补证 / 低危 / 教学样例等。</p>
        </Surface>
        <Surface className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-[0.16em] text-slate-500">最近任务</span>
            <Badge tone={runningTask ? "teal" : "slate"} dot>
              {runningTask ? "运行中" : "空闲"}
            </Badge>
          </div>
          <div className="mt-2 font-mono text-2xl font-black text-slate-900">
            {tasks.length}
            <span className="text-sm font-medium text-slate-400"> 个</span>
          </div>
          <p className="mt-3 truncate font-mono text-[10px] text-slate-500">
            {runningTask ? runningTask.target.path : tasks[0]?.target.path ?? "暂无任务"}
          </p>
          <p className="mt-1 text-[10px] text-slate-400">最近 20 条（已排除 pytest 临时任务）</p>
          <button
            type="button"
            onClick={() => onOpenTab("runs")}
            className="mt-2 inline-flex items-center gap-1 text-[10px] font-bold text-teal-700 hover:text-teal-600"
          >
            打开运行列表 <ArrowUpRight className="h-3 w-3" />
          </button>
        </Surface>
      </div>

      {stageReport?.available && (
        <Surface className="overflow-hidden">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 bg-gradient-to-r from-teal-50/80 via-white to-indigo-50/60 px-5 py-4">
            <div>
              <div className="flex items-center gap-2 font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-teal-700">
                <Sparkles className="h-3.5 w-3.5" />
                2026-11-30 Stage Report
              </div>
              <h2 className="mt-1 text-sm font-bold text-slate-900">
                {stageReport.summary ?? "阶段升级摘要"}
              </h2>
              <p className="mt-1 text-[10px] text-slate-500">{stageReport.period} · {stageReport.title}</p>
            </div>
            <Badge tone="teal">五大框架升级</Badge>
          </div>
          <div className="grid grid-cols-1 gap-px bg-slate-100 sm:grid-cols-2 xl:grid-cols-5">
            {(stageReport.upgrades ?? []).map((item) => (
              <div key={item.key} className="bg-white p-4">
                <div className="font-mono text-[10px] font-bold text-teal-700">{item.title}</div>
                <p className="mt-2 text-[11px] leading-relaxed text-slate-600">{item.detail}</p>
              </div>
            ))}
          </div>
          <div className="grid grid-cols-2 gap-2 border-t border-slate-100 px-5 py-3 sm:grid-cols-5">
            {(stageReport.metrics ?? []).map((item) => (
              <div key={item.label} className="rounded-xl border border-slate-100 bg-slate-50/70 px-3 py-2">
                <div className="truncate text-[9px] font-bold uppercase tracking-wide text-slate-500">{item.label}</div>
                <div className="mt-0.5 font-mono text-lg font-black text-slate-900">{item.value}</div>
                <div className="mt-0.5 text-[9px] leading-snug text-slate-500">{item.detail}</div>
              </div>
            ))}
          </div>
          {(stageReport.boundaries ?? []).length > 0 && (
            <div className="border-t border-amber-100 bg-amber-50/50 px-5 py-3">
              {(stageReport.boundaries ?? []).map((line) => (
                <p key={line} className="text-[10px] leading-relaxed text-amber-800">· {line}</p>
              ))}
            </div>
          )}
        </Surface>
      )}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <Surface className="xl:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 px-5 py-4">
            <div>
              <div className="font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-teal-700">Benchmark Runs</div>
              <h2 className="mt-0.5 text-sm font-bold text-slate-900">三基准最近运行</h2>
            </div>
            <div className="flex items-center gap-2">
              {full && <Badge tone="slate">full {shortRun(full.suite_run_id)}</Badge>}
              {full?.repeat_sample && <Badge tone="amber">repeat</Badge>}
              {latest && latest.suite_run_id !== full?.suite_run_id && (
                <Badge tone="teal">latest {shortRun(latest.suite_run_id)}</Badge>
              )}
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-100 bg-slate-50/60 text-[9px] font-bold uppercase tracking-[0.16em] text-slate-500">
                  <th className="px-5 py-2.5">数据集</th>
                  <th className="px-3 py-2.5">Task</th>
                  <th className="px-3 py-2.5">执行</th>
                  <th className="px-3 py-2.5">判定</th>
                  <th className="px-3 py-2.5">耗时</th>
                  <th className="px-5 py-2.5">Run</th>
                </tr>
              </thead>
              <tbody>
                {["vulngym", "cybergym", "exploitgym"].map((dataset) => {
                  const picked = pickResult(suite, dataset);
                  const result = picked?.result;
                  const state = result?.evaluation_state === "passed" ? "passed" : result?.execution_state ?? "not_run";
                  return (
                    <tr key={dataset} className="border-b border-slate-50 last:border-0">
                      <td className="px-5 py-3 font-bold text-slate-800">{benchmarkLabel(dataset)}</td>
                      <td className="px-3 py-3 font-mono text-[10px] text-slate-500">{result?.task_key ?? "—"}</td>
                      <td className="px-3 py-3 text-slate-600">{result?.execution_state ?? "—"}</td>
                      <td className="px-3 py-3">
                        <Badge tone={stateTone(state)} dot>
                          {state === "passed" ? "通过" : state === "error" ? "执行失败" : state === "not_run" ? "未运行" : state}
                        </Badge>
                      </td>
                      <td className="px-3 py-3 font-mono text-[10px] text-slate-500">
                        {result?.duration_seconds != null ? `${result.duration_seconds.toFixed(1)}s` : "—"}
                      </td>
                      <td className="px-5 py-3 font-mono text-[10px] text-slate-400">
                        {picked ? shortRun(picked.run.suite_run_id) : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-slate-100 px-5 py-3 text-[10px] text-slate-500">
            <span className="inline-flex items-center gap-1">
              <Activity className="h-3 w-3 text-teal-600" />
              最近全量 {fmtTime(full?.started_at)}
            </span>
            <span className="inline-flex items-center gap-1">
              <Clock3 className="h-3 w-3 text-slate-400" />
              模型 {full?.model ?? latest?.model ?? "—"}
            </span>
            <button
              type="button"
              onClick={() => onOpenTab("benchmarks")}
              className="ml-auto inline-flex items-center gap-1 font-bold text-teal-700 hover:text-teal-600"
            >
              查看详情 <ArrowUpRight className="h-3 w-3" />
            </button>
          </div>
        </Surface>

        <Surface className="p-5">
          <div className="flex items-center justify-between">
            <div>
              <div className="font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-teal-700">Agent Loop</div>
              <h2 className="mt-0.5 text-sm font-bold text-slate-900">闭环能力</h2>
            </div>
            <Layers className="h-4 w-4 text-slate-300" />
          </div>
          <div className="mt-4 space-y-3">
            {PIPELINE.map((step, index) => {
              const Icon = step.icon;
              return (
                <div key={step.tag} className="relative flex gap-3">
                  {index < PIPELINE.length - 1 && (
                    <span className="absolute left-[15px] top-8 h-[calc(100%-8px)] w-px bg-slate-200" />
                  )}
                  <span className="relative z-10 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-slate-200 bg-slate-50 text-teal-700">
                    <Icon className="h-4 w-4" />
                  </span>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-bold text-slate-800">{step.title}</span>
                      <span className="font-mono text-[9px] uppercase tracking-wide text-slate-400">{step.tag}</span>
                    </div>
                    <p className="mt-0.5 text-[10px] leading-relaxed text-slate-500">{step.text}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </Surface>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <Surface className="xl:col-span-2">
          <div className="flex items-center justify-between border-b border-slate-100 px-5 py-4">
            <div>
              <div className="font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-teal-700">Case Ledger</div>
              <h2 className="mt-0.5 text-sm font-bold text-slate-900">最近案例</h2>
            </div>
            <button
              type="button"
              onClick={() => onOpenTab("cases")}
              className="inline-flex items-center gap-1 text-[10px] font-bold text-teal-700 hover:text-teal-600"
            >
              全部 {cases?.counts.entries ?? 0} 条 <ArrowUpRight className="h-3 w-3" />
            </button>
          </div>
          <div className="divide-y divide-slate-50">
            {recentCases.length === 0 && (
              <div className="px-5 py-8 text-center text-xs text-slate-400">
                {loading ? "读取台账中…" : "台账为空或尚未生成。"}
              </div>
            )}
            {recentCases.map((row) => (
              <button
                key={row.case_id}
                type="button"
                onClick={() => onOpenTab("cases")}
                className="flex w-full items-center gap-3 px-5 py-3 text-left transition-colors hover:bg-slate-50/80"
              >
                <span className={cx("h-2 w-2 shrink-0 rounded-full", row.course_eligibility === "eligible" ? "bg-emerald-500" : "bg-amber-400")} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-xs font-bold text-slate-800">{row.project}</span>
                  <span className="mt-0.5 block truncate font-mono text-[10px] text-slate-400">{row.case_id}</span>
                </span>
                <Badge tone={severityTone(row.severity)}>{row.severity}</Badge>
                <span className="hidden w-20 shrink-0 text-right font-mono text-[10px] text-slate-500 sm:block">{row.cwe}</span>
                <Badge tone={eligibilityTone(row.course_eligibility)}>{eligibilityLabel(row.course_eligibility)}</Badge>
              </button>
            ))}
          </div>
        </Surface>

        <Surface className="p-5">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-amber-500" />
            <h2 className="text-sm font-bold text-slate-900">当前阻断与口径</h2>
          </div>
          <div className="mt-3 space-y-3 text-[11px] leading-relaxed text-slate-600">
            <div>
              <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">Preflight</div>
              {blockers.length > 0 ? (
                <ul className="mt-1 space-y-1">
                  {blockers.map((blocker) => (
                    <li key={blocker} className="flex items-start gap-1.5 rounded-lg bg-amber-50 px-2 py-1 font-mono text-[10px] text-amber-800">
                      <XCircle className="mt-0.5 h-3 w-3 shrink-0" />
                      {blocker}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-slate-500">没有记录的 blocker；是否可跑以最新 preflight 为准。</p>
              )}
            </div>
            <div>
              <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">运行前</div>
              <p className="mt-1">
                Docker daemon、VulnGym 的 <span className="font-mono">127.0.0.1:8000</span> 需人工启动；
                三个一次性复测槽已写，不能靠换输出目录绕过。
              </p>
            </div>
            <div>
              <div className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-slate-400">表述</div>
              <p className="mt-1">
                官方 11-08 是「08:35 全量 2/3 + 09:12 CyberGym 单独复测」；2026-11-14 复跑为
                3/3（repeat，独立账本），两者不能混写。
              </p>
            </div>
            <div className="flex items-center gap-2 rounded-xl border border-slate-100 bg-slate-50 px-3 py-2">
              <GitBranch className="h-3.5 w-3.5 text-slate-400" />
              <span className="font-mono text-[10px] text-slate-500">{cases?.ledger_path ?? "artifacts/course_cases_ledger.json"}</span>
            </div>
          </div>
        </Surface>
      </div>
    </div>
  );
};
