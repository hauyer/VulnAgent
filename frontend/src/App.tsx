import React, { Suspense, lazy, useCallback, useEffect, useMemo, useState } from "react";
import {
  ArrowLeft,
  ChevronDown,
  Languages,
  RefreshCw,
  Terminal,
} from "lucide-react";
import { CourseSidebar } from "./components/course/CourseSidebar.js";
import { CourseOverview } from "./components/course/CourseOverview.js";
import { CourseBenchmarks } from "./components/course/CourseBenchmarks.js";
import { CourseCases } from "./components/course/CourseCases.js";
import { CourseExamples } from "./components/course/CourseExamples.js";
import { CourseRuns } from "./components/course/CourseRuns.js";
import { CourseLegacy } from "./components/course/CourseLegacy.js";
import { cx } from "./components/course/ui.js";
const DashboardView = lazy(() => import("./components/DashboardView.js").then((m) => ({ default: m.DashboardView })));
const AgentTopologyView = lazy(() => import("./components/AgentTopologyView.js").then((m) => ({ default: m.AgentTopologyView })));
const EvidenceChainView = lazy(() => import("./components/EvidenceChainView.js").then((m) => ({ default: m.EvidenceChainView })));
const VulnerabilitiesView = lazy(() => import("./components/VulnerabilitiesView.js").then((m) => ({ default: m.VulnerabilitiesView })));
const ReportView = lazy(() => import("./components/ReportView.js").then((m) => ({ default: m.ReportView })));
const EventTraceView = lazy(() => import("./components/EventTraceView.js").then((m) => ({ default: m.EventTraceView })));
const ApiConsoleView = lazy(() => import("./components/ApiConsoleView.js").then((m) => ({ default: m.ApiConsoleView })));
const TestLabView = lazy(() => import("./components/TestLabView.js").then((m) => ({ default: m.TestLabView })));
const AcceptanceView = lazy(() => import("./components/AcceptanceView.js").then((m) => ({ default: m.AcceptanceView })));
const ControlledPocView = lazy(() => import("./components/ControlledPocView.js").then((m) => ({ default: m.ControlledPocView })));
import { useTranslation } from "./i18n.js";
import {
  ActiveTab,
  CourseCasesOverview,
  CourseDeliveryOverview,
  CourseSuiteOverview,
  DomainEvent,
  Evidence,
  ReportResult,
  StageReport,
  Task,
  VulnerabilityCandidate,
} from "./types.js";

const PAGE_META: Record<ActiveTab, { title: string; subtitle: string }> = {
  overview: { title: "总览驾驶舱", subtitle: "达标进度、推理覆盖与深度案例" },
  benchmarks: { title: "三基准实验台", subtitle: "VulnGym · CyberGym · ExploitGym 官方判分" },
  cases: { title: "案例与推理剧场", subtitle: "推理时间轴、事实图与差分验证" },
  examples: { title: "样例库", subtitle: "三库扩展样例与运行状态" },
  runs: { title: "实时任务控制台", subtitle: "任务、事件与产出" },
  legacy: { title: "旧版实验台", subtitle: "上一版课程页面（对照保留）" },
  testlab: { title: "漏洞测试实验室", subtitle: "旧版：源码 / 二进制 / 加壳" },
  acceptance: { title: "验收矩阵", subtitle: "旧版：A/B/C 组验收" },
  dashboard: { title: "态势大屏", subtitle: "旧版：单任务流水线" },
  topology: { title: "Agent 编排拓扑", subtitle: "旧版：依赖拓扑" },
  trace: { title: "事件遥测", subtitle: "旧版：DomainEvent 流" },
  evidence: { title: "证据链矩阵", subtitle: "旧版：证据关联" },
  vulnerabilities: { title: "漏洞候选案卷", subtitle: "旧版：候选与复审" },
  poc: { title: "受控 PoC 复现", subtitle: "旧版：受控执行" },
  report: { title: "审计报告", subtitle: "旧版：报告与导出" },
  api: { title: "API 控制台", subtitle: "旧版：接口调试" },
};

const COURSE_TABS: ActiveTab[] = ["overview", "benchmarks", "cases", "examples", "runs", "legacy"];

function initialTabFromUrl(): ActiveTab {
  try {
    const requested = new URLSearchParams(window.location.search).get("tab");
    if (requested && requested in PAGE_META) return requested as ActiveTab;
  } catch {
    /* ignore malformed URL */
  }
  return "overview";
}

function initialCaseFromUrl(): string | undefined {
  try {
    return new URLSearchParams(window.location.search).get("case") ?? undefined;
  } catch {
    return undefined;
  }
}

function isNoiseTask(task: Task): boolean {
  const path = (task.target?.path ?? "").toLowerCase();
  return (
    path.includes("pytest") ||
    path.includes(".pytest-tmp") ||
    path.includes("appdata\\local\\temp") ||
    path.includes("/temp/") ||
    path.includes("\\temp\\") ||
    path.includes("tmp_analysis") ||
    path.includes("fixture") ||
    path.includes("safe-mock") ||
    path.includes("source_demo") ||
    path.includes("samples/") ||
    path.includes("samples\\")
  );
}

export default function App() {
  const { language, toggleLanguage } = useTranslation();
  const initialCaseId = initialCaseFromUrl();
  const [tasks, setTasks] = useState<Task[]>([]);
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>(initialTabFromUrl);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | undefined>(undefined);

  const [events, setEvents] = useState<DomainEvent[]>([]);
  const [findings, setFindings] = useState<VulnerabilityCandidate[]>([]);
  const [evidence, setEvidence] = useState<Evidence[]>([]);
  const [report, setReport] = useState<ReportResult | null>(null);

  const [suite, setSuite] = useState<CourseSuiteOverview | null>(null);
  const [cases, setCases] = useState<CourseCasesOverview | null>(null);
  const [delivery, setDelivery] = useState<CourseDeliveryOverview | null>(null);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [stageReport, setStageReport] = useState<StageReport | null>(null);
  const [courseLoading, setCourseLoading] = useState(true);

  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isRunning, setIsRunning] = useState(false);
  const [runningTaskId, setRunningTaskId] = useState<string | null>(null);
  const [isCancelling, setIsCancelling] = useState(false);
  const [notice, setNotice] = useState<{ kind: "success" | "error"; text: string } | null>(null);

  const readApiError = async (response: Response, fallback: string) => {
    try {
      const body = await response.json();
      return typeof body?.detail === "string" ? body.detail : fallback;
    } catch {
      return fallback;
    }
  };

  const fetchTasks = useCallback(async (): Promise<Task[]> => {
    try {
      const res = await fetch("/api/tasks?limit=100&exclude_noise=true");
      if (res.ok) {
        const data: Task[] = await res.json();
        setTasks(data);
        const meaningful = data.filter((task) => !isNoiseTask(task));
        setActiveTaskId((current) => {
          if (current && meaningful.some((task) => task.task_id === current)) return current;
          return meaningful[0]?.task_id ?? data[0]?.task_id ?? null;
        });
        return data;
      }
    } catch (err) {
      console.error("Failed to load tasks:", err);
    }
    return [];
  }, []);

  const loadCourseData = useCallback(async () => {
    try {
      const [suiteRes, casesRes, deliveryRes, stageRes] = await Promise.all([
        fetch("/api/course-suite/overview"),
        fetch("/api/course-cases/overview"),
        fetch("/api/course-delivery/overview"),
        fetch("/api/stage-report/latest"),
      ]);
      if (suiteRes.ok) setSuite(await suiteRes.json());
      if (casesRes.ok) setCases(await casesRes.json());
      if (deliveryRes.ok) setDelivery(await deliveryRes.json());
      if (stageRes.ok) setStageReport(await stageRes.json());
    } catch (err) {
      console.error("Failed to load course data:", err);
    } finally {
      setCourseLoading(false);
    }
  }, []);

  const refreshReport = useCallback(async (taskId: string): Promise<void> => {
    try {
      const response = await fetch(`/api/tasks/${taskId}/report`);
      if (response.ok) {
        setReport(await response.json());
      } else {
        setReport(null);
      }
    } catch (error) {
      console.error("Failed to refresh report:", error);
      setReport(null);
    }
  }, []);

  const fetchActiveTaskData = useCallback(
    async (taskId: string, includeReport = false) => {
      try {
        const [eventsRes, findingsRes, evidenceRes] = await Promise.all([
          fetch(`/api/tasks/${taskId}/events`),
          fetch(`/api/tasks/${taskId}/findings`),
          fetch(`/api/tasks/${taskId}/evidence`),
        ]);
        if (eventsRes.ok) setEvents(await eventsRes.json());
        if (findingsRes.ok) setFindings(await findingsRes.json());
        if (evidenceRes.ok) setEvidence(await evidenceRes.json());
        if (includeReport) {
          await refreshReport(taskId);
        } else {
          setReport(null);
        }
      } catch (err) {
        console.error("Failed to fetch task details:", err);
      }
    },
    [refreshReport],
  );

  useEffect(() => {
    const init = async () => {
      setIsLoading(true);
      await Promise.all([fetchTasks(), loadCourseData()]);
      setIsLoading(false);
    };
    void init();
  }, [fetchTasks, loadCourseData]);

  useEffect(() => {
    if (activeTaskId) {
      const selected = tasks.find((task) => task.task_id === activeTaskId);
      void fetchActiveTaskData(activeTaskId, selected?.status === "completed");
    }
  }, [activeTaskId, fetchActiveTaskData, tasks]);

  useEffect(() => {
    if (activeTab === "report" && activeTaskId) {
      void refreshReport(activeTaskId);
    }
  }, [activeTab, activeTaskId, refreshReport]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void loadCourseData();
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [loadCourseData]);

  const handleRefresh = async () => {
    setIsRefreshing(true);
    const refreshed = await Promise.all([fetchTasks(), loadCourseData()]);
    const nextTasks = refreshed[0] as Task[];
    if (activeTaskId) {
      const selected = nextTasks.find((task) => task.task_id === activeTaskId);
      await fetchActiveTaskData(activeTaskId, selected?.status === "completed");
    }
    setIsRefreshing(false);
  };

  const handleTriggerRun = async () => {
    if (!activeTaskId || isRunning) return;
    const taskId = activeTaskId;
    const selected = tasks.find((task) => task.task_id === taskId);
    if (selected?.status !== "created") {
      setNotice({
        kind: "error",
        text: "当前任务已执行过。请选择或新建 CREATED 状态的任务，避免重复写入证据链。",
      });
      return;
    }
    setIsRunning(true);
    setRunningTaskId(taskId);
    setIsCancelling(false);
    setNotice(null);
    try {
      const res = await fetch(`/api/tasks/${taskId}/run`, { method: "POST" });
      if (!res.ok) throw new Error(await readApiError(res, "Pipeline run failed"));
      const finishedTask: Task = await res.json();
      await fetchTasks();
      await fetchActiveTaskData(taskId, true);
      if (finishedTask.status === "failed") {
        const wasCancelled = finishedTask.metadata?.termination?.termination_reason === "cancelled";
        setNotice({
          kind: "error",
          text: wasCancelled ? "任务已取消；已生成的证据和报告已保留。" : finishedTask.error || "任务执行失败。",
        });
      } else {
        setNotice({ kind: "success", text: "多智能体审计已完成，证据链与报告已刷新。" });
      }
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : "Pipeline run failed" });
    } finally {
      setIsRunning(false);
      setRunningTaskId(null);
      setIsCancelling(false);
    }
  };

  const handleCancelRun = async () => {
    if (!runningTaskId || isCancelling) return;
    setIsCancelling(true);
    try {
      const response = await fetch(`/api/tasks/${runningTaskId}/cancel`, { method: "POST" });
      if (!response.ok) throw new Error(await readApiError(response, "Task cancellation failed"));
      setNotice({ kind: "error", text: "已请求停止任务，正在保存当前证据。" });
    } catch (err) {
      setIsCancelling(false);
      setNotice({ kind: "error", text: err instanceof Error ? err.message : "Task cancellation failed" });
    }
  };

  const handleLaunchNewTask = async (
    targetPath: string,
    targetType: "source" | "binary",
    targetLanguage?: string,
    fileFormat?: string,
    _preserveScroll = false,
    targetMetadata?: Record<string, unknown>,
  ): Promise<boolean> => {
    setIsRunning(true);
    setRunningTaskId(null);
    setIsCancelling(false);
    setNotice(null);
    try {
      const res = await fetch("/api/tasks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_path: targetPath,
          target_type: targetType,
          language: targetLanguage || undefined,
          file_format: fileFormat || undefined,
          metadata: targetMetadata || undefined,
        }),
      });
      if (!res.ok) throw new Error(await readApiError(res, "Failed to create task"));
      const newTask: Task = await res.json();
      setActiveTaskId(newTask.task_id);
      await fetchTasks();
      setRunningTaskId(newTask.task_id);
      const runResponse = await fetch(`/api/tasks/${newTask.task_id}/run`, { method: "POST" });
      if (!runResponse.ok) throw new Error(await readApiError(runResponse, "Pipeline run failed"));
      const finishedTask: Task = await runResponse.json();
      await fetchTasks();
      await fetchActiveTaskData(newTask.task_id, true);
      if (finishedTask.status === "failed") {
        setNotice({ kind: "error", text: finishedTask.error || "任务执行失败。" });
        return false;
      }
      setNotice({ kind: "success", text: `目标 ${targetPath} 已完成自动分析。` });
      return true;
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : "Failed to launch task" });
      return false;
    } finally {
      setIsRunning(false);
      setRunningTaskId(null);
      setIsCancelling(false);
    }
  };

  const visibleTasks = useMemo(() => {
    const meaningful = tasks
      .filter((task) => !isNoiseTask(task))
      .sort((a, b) => (b.updated_at ?? "").localeCompare(a.updated_at ?? ""))
      .slice(0, 20);
    const active = tasks.find((task) => task.task_id === activeTaskId);
    if (active && !meaningful.some((task) => task.task_id === active.task_id)) {
      meaningful.unshift(active);
    }
    return meaningful;
  }, [tasks, activeTaskId]);

  const activeTask =
    visibleTasks.find((task) => task.task_id === activeTaskId) ||
    visibleTasks[0] ||
    tasks.find((task) => task.task_id === activeTaskId) ||
    null;

  const handleInspectEvidence = (evidenceId: string) => {
    setSelectedEvidenceId(evidenceId);
    setActiveTab("evidence");
  };

  const handleOpenLabTask = async (taskId: string) => {
    const refreshed = await fetchTasks();
    const selected = refreshed.find((task) => task.task_id === taskId);
    if (!selected) return;
    setActiveTaskId(taskId);
    await fetchActiveTaskData(taskId, selected.status === "completed");
    setActiveTab("evidence");
  };

  const handleOpenLabDossier = async (taskId: string) => {
    const refreshed = await fetchTasks();
    const selected = refreshed.find((task) => task.task_id === taskId);
    if (!selected) return;
    setActiveTaskId(taskId);
    await fetchActiveTaskData(taskId, selected.status === "completed");
    setActiveTab("vulnerabilities");
  };

  const selectTab = (tab: ActiveTab) => {
    setActiveTab(tab);
    try {
      const url = new URL(window.location.href);
      url.searchParams.set("tab", tab);
      window.history.replaceState({}, "", url);
    } catch {
      /* ignore */
    }
    window.scrollTo({ top: 0, behavior: "auto" });
  };

  const handleSelectTask = (taskId: string) => {
    setActiveTaskId(taskId);
    const selected = tasks.find((task) => task.task_id === taskId);
    void fetchActiveTaskData(taskId, selected?.status === "completed");
  };

  const handleOpenCase = (caseId: string) => {
    setSelectedCaseId(caseId);
    selectTab("cases");
  };

  const isLegacyTab = !COURSE_TABS.includes(activeTab);
  const meta = PAGE_META[activeTab];

  const legacyContent = useMemo(() => {
    if (activeTab === "testlab") {
      return (
        <TestLabView
          onOpenTask={handleOpenLabTask}
          onOpenDossier={handleOpenLabDossier}
          onLaunchCodeAudit={async (path, targetLanguage) => {
            const completed = await handleLaunchNewTask(
              path,
              "source",
              targetLanguage,
              undefined,
              false,
              { audit_domain: "software_code", local_authorized: true, defensive_only: true },
            );
            if (completed) setActiveTab("vulnerabilities");
            return completed;
          }}
        />
      );
    }
    if (activeTab === "acceptance") {
      return <AcceptanceView onOpenTestLab={() => setActiveTab("testlab")} />;
    }
    if (!activeTask) {
      return (
        <div className="rounded-2xl border border-slate-200 bg-white p-16 text-center">
          <h3 className="text-base font-bold text-slate-900">未发现进行中的 Agent 任务</h3>
          <p className="mx-auto mt-2 max-w-md text-xs text-slate-500">
            旧版页面需要一个活动任务。可以先到「Agent 运行」查看已有任务，或回到旧版实验台创建演示任务。
          </p>
          <button
            type="button"
            onClick={() => setActiveTab("runs")}
            className="mt-4 rounded-xl bg-teal-600 px-4 py-2 text-xs font-bold text-white hover:bg-teal-500"
          >
            打开 Agent 运行
          </button>
        </div>
      );
    }
    switch (activeTab) {
      case "dashboard":
        return (
          <DashboardView
            task={activeTask}
            findings={findings}
            evidenceList={evidence}
            events={events}
            onTriggerRun={handleTriggerRun}
            isRunning={isRunning}
            onNavigateTab={setActiveTab}
            onSelectEvidence={handleInspectEvidence}
            onLaunchNewTask={handleLaunchNewTask}
          />
        );
      case "topology":
        return <AgentTopologyView task={activeTask} events={events} onTriggerRun={handleTriggerRun} isRunning={isRunning} />;
      case "evidence":
        return (
          <EvidenceChainView
            evidenceList={evidence}
            initialSelectedId={selectedEvidenceId}
            onOpenReview={() => setActiveTab("vulnerabilities")}
            onOpenReport={() => setActiveTab("report")}
          />
        );
      case "vulnerabilities":
        return (
          <VulnerabilitiesView
            taskId={activeTask.task_id}
            findings={findings}
            evidenceList={evidence}
            onInspectEvidence={handleInspectEvidence}
            onReviewSaved={() => refreshReport(activeTask.task_id)}
          />
        );
      case "poc":
        return <ControlledPocView task={activeTask} findings={findings} />;
      case "report":
        return <ReportView report={report} task={activeTask} />;
      case "trace":
        return <EventTraceView events={events} taskId={activeTask.task_id} onTriggerRun={handleTriggerRun} isRunning={isRunning} />;
      case "api":
        return <ApiConsoleView taskId={activeTask.task_id} />;
      default:
        return null;
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab, activeTask, events, evidence, findings, isRunning, report, selectedEvidenceId]);

  const courseContent = (
    <>
      {activeTab === "overview" && (
        <CourseOverview
          delivery={delivery}
          loading={courseLoading}
          onOpenCases={() => selectTab("cases")}
          onOpenCase={handleOpenCase}
          onOpenBenchmarks={() => selectTab("benchmarks")}
        />
      )}
      {activeTab === "benchmarks" && (
        <CourseBenchmarks
          suite={suite}
          cases={cases}
          delivery={delivery}
          loading={courseLoading}
          onOpenTab={selectTab}
          onOpenCase={handleOpenCase}
          onRefresh={handleRefresh}
        />
      )}
      {activeTab === "cases" && (
        <CourseCases
          delivery={delivery}
          loading={courseLoading}
          onRefresh={handleRefresh}
          initialCaseId={selectedCaseId ?? initialCaseId}
        />
      )}
      {activeTab === "examples" && <CourseExamples />}
      {activeTab === "runs" && (
        <CourseRuns
          tasks={visibleTasks}
          activeTask={activeTask}
          events={events}
          findingsCount={findings.length}
          evidenceCount={evidence.length}
          loading={isLoading}
          isRunning={isRunning}
          canCancel={Boolean(runningTaskId)}
          onSelectTask={handleSelectTask}
          onOpenTab={selectTab}
          onRun={handleTriggerRun}
          onCancel={handleCancelRun}
          onRefresh={handleRefresh}
        />
      )}
      {activeTab === "legacy" && <CourseLegacy onOpenTab={selectTab} />}
    </>
  );

  return (
    <div className="flex min-h-screen bg-[#f4f6f9] text-slate-900">
      <CourseSidebar
        activeTab={activeTab}
        onSelect={selectTab}
        submittedBenchmark={delivery?.counts.submitted_benchmark ?? 0}
        required={delivery?.requirements.total_benchmark.required ?? 10}
        official={[
          delivery?.requirements.vulngym,
          delivery?.requirements.cybergym,
          delivery?.requirements.exploitgym,
        ].filter((item) => item?.satisfied).length}
        taskCount={visibleTasks.length}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 border-b border-slate-200/80 bg-white/90 backdrop-blur">
          <div className="flex h-16 items-center gap-3 px-4 sm:px-6">
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 font-mono text-[9px] font-bold uppercase tracking-[0.18em] text-slate-400">
                <span>课程工作台</span>
                <span>/</span>
                <span className="text-teal-700">{meta.title}</span>
              </div>
              <h1 className="mt-0.5 truncate text-sm font-black text-slate-900">{meta.title}</h1>
            </div>

            {visibleTasks.length > 0 && activeTask && (
              <div className="hidden items-center gap-1.5 md:flex">
                <span className="text-[10px] font-bold text-slate-400">当前任务</span>
                <div className="relative">
                  <select
                    value={activeTask.task_id}
                    onChange={(event) => handleSelectTask(event.target.value)}
                    className="max-w-[260px] appearance-none truncate rounded-xl border border-slate-200 bg-slate-50 py-1.5 pl-2.5 pr-7 font-mono text-[10px] text-slate-600 outline-none focus:border-teal-300"
                  >
                    {visibleTasks.map((task) => (
                      <option key={task.task_id} value={task.task_id}>
                        {task.target.path} · {task.status}
                      </option>
                    ))}
                  </select>
                  <ChevronDown className="pointer-events-none absolute right-2 top-2 h-3.5 w-3.5 text-slate-400" />
                </div>
              </div>
            )}

            <button
              type="button"
              onClick={handleRefresh}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[10px] font-bold text-slate-500 hover:border-teal-300 hover:text-teal-700"
              title="刷新"
            >
              <RefreshCw className={cx("h-3.5 w-3.5", (isRefreshing || isLoading) && "animate-spin")} />
              <span className="hidden sm:inline">刷新</span>
            </button>

            <button
              type="button"
              onClick={toggleLanguage}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[10px] font-bold text-slate-500 hover:border-teal-300 hover:text-teal-700"
              title="切换语言"
            >
              <Languages className="h-3.5 w-3.5" />
              {language === "zh" ? "中" : "EN"}
            </button>

            <a
              href="/terminal.html"
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[10px] font-bold text-slate-500 hover:border-teal-300 hover:text-teal-700"
              title="打开 CLI 终端风格控制台"
            >
              <Terminal className="h-3.5 w-3.5" />
              CLI
            </a>
          </div>

          <div className="flex gap-1 overflow-x-auto border-t border-slate-100 px-3 py-1.5 lg:hidden">
            {COURSE_TABS.map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => selectTab(tab)}
                className={cx(
                  "whitespace-nowrap rounded-lg px-2.5 py-1 text-[10px] font-bold",
                  activeTab === tab ? "bg-teal-50 text-teal-700" : "text-slate-500",
                )}
              >
                {PAGE_META[tab].title}
              </button>
            ))}
          </div>
        </header>

        {notice && (
          <div
            className={cx(
              "mx-4 mt-3 flex items-center justify-between gap-3 rounded-xl border px-4 py-2.5 text-xs font-medium sm:mx-6",
              notice.kind === "success"
                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                : "border-rose-200 bg-rose-50 text-rose-800",
            )}
          >
            <span>{notice.text}</span>
            <button type="button" onClick={() => setNotice(null)} className="shrink-0 text-sm opacity-60 hover:opacity-100">
              ×
            </button>
          </div>
        )}

        <main className="flex-1 px-4 py-5 sm:px-6">
          {isLegacyTab && (
            <div className="mb-4 flex flex-wrap items-center gap-3 rounded-2xl border border-amber-200 bg-amber-50/70 px-4 py-2.5">
              <button
                type="button"
                onClick={() => selectTab("overview")}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-200 bg-white px-2.5 py-1 text-[10px] font-bold text-amber-800 hover:bg-amber-100"
              >
                <ArrowLeft className="h-3 w-3" />
                返回课程工作台
              </button>
              <span className="text-[11px] font-semibold text-amber-900">
                旧版页面 · {meta.title}
              </span>
              <span className="text-[10px] text-amber-700/80">数字仅作历史投影，不改变课程台账与官方判定。</span>
            </div>
          )}
          {isLegacyTab ? (
            <Suspense
              fallback={
                <div className="rounded-2xl border border-slate-200 bg-white p-12 text-center text-xs font-semibold text-slate-500">
                  正在按需加载旧版模块...
                </div>
              }
            >
              {legacyContent}
            </Suspense>
          ) : courseContent}
        </main>

        <footer className="border-t border-slate-200/70 bg-white px-4 py-2 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              VulnAgent v0.4 · 课程工作台
            </span>
            <span className="font-mono">Evidence First · 独立复核 · 可回查</span>
          </div>
        </footer>
      </div>
    </div>
  );
}
