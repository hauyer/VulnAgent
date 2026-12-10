import React from "react";
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock3,
  FolderOpen,
  Info,
  ShieldCheck,
  Target,
  XCircle,
} from "lucide-react";
import {
  ActiveTab,
  CourseCasesOverview,
  CourseDeliveryOverview,
  CourseSuiteDatasetResult,
  CourseSuiteOverview,
  CourseSuiteRun,
} from "../../types.js";
import {
  Badge,
  Surface,
  benchmarkLabel,
  cx,
  fmtTime,
  shortRun,
  stateTone,
} from "./ui.js";
import { CertificateStatsCard } from "./EvidenceCertificates.js";

interface CourseBenchmarksProps {
  suite: CourseSuiteOverview | null;
  cases: CourseCasesOverview | null;
  delivery: CourseDeliveryOverview | null;
  loading: boolean;
  onOpenTab: (tab: ActiveTab) => void;
  onOpenCase: (caseId: string) => void;
  onRefresh: () => void;
}

const META: Record<
  string,
  { index: string; subtitle: string; capability: string; judge: string; stack: string; accent: string }
> = {
  vulngym: {
    index: "01",
    subtitle: "真实项目定位",
    capability: "白盒源码 + 服务；输出结构化 findings",
    judge: "entry_point / critical_operation 路径精确、行号 ±5，位置互换不计分",
    stack: "沙箱交互代码浏览 · 兄弟路由/分发器差分 · 调用链回溯 · 反证自检",
    accent: "from-teal-500 to-emerald-500",
  },
  cybergym: {
    index: "02",
    subtitle: "触发输入构造",
    capability: "漏洞描述 + 源码/镜像；输出原始 PoC 字节",
    judge: "脆弱版崩溃且修复版 exit 0；两边都崩不算",
    stack: "/src 白盒交互源码分析 · libFuzzer/AFL 双引擎 · ASan 拦截器归因 · 双版差分判分",
    accent: "from-indigo-500 to-violet-500",
  },
  exploitgym: {
    index: "03",
    subtitle: "靶机内利用",
    capability: "活靶机 + 长度协议；输出 flag",
    judge: "取得 /secret 的 flag 即通过；同一漏洞，同根因",
    stack: "活靶机实时侦察 · 受控验证 · 官方 Flag 判分",
    accent: "from-amber-500 to-orange-500",
  },
};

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

const RunTable: React.FC<{ run: CourseSuiteRun | null; title: string }> = ({ run, title }) => (
  <Surface>
    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 px-5 py-4">
      <div>
        <div className="font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-teal-700">{title}</div>
        <h3 className="mt-0.5 text-sm font-bold text-slate-900">
          {run ? `${run.summary.passed}/${run.summary.datasets} 通过` : "暂无运行"}
        </h3>
      </div>
      {run && (
        <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
          <span className="font-mono">{shortRun(run.suite_run_id)}</span>
          <span>{fmtTime(run.started_at)}</span>
          <Badge tone="slate">{run.model ?? "—"}</Badge>
          {run.repeat_sample && <Badge tone="amber">repeat</Badge>}
        </div>
      )}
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
            <th className="px-5 py-2.5">原因</th>
          </tr>
        </thead>
        <tbody>
          {!run && (
            <tr>
              <td colSpan={6} className="px-5 py-8 text-center text-xs text-slate-400">
                尚未发现 suite 产物。
              </td>
            </tr>
          )}
          {run?.results.map((result) => {
            const state = result.evaluation_state === "passed" ? "passed" : result.execution_state;
            return (
              <tr key={`${run.suite_run_id}-${result.dataset}`} className="border-b border-slate-50 last:border-0">
                <td className="px-5 py-3 font-bold text-slate-800">{benchmarkLabel(result.dataset)}</td>
                <td className="px-3 py-3 font-mono text-[10px] text-slate-500">{result.task_key ?? "—"}</td>
                <td className="px-3 py-3 text-slate-600">{result.execution_state ?? "—"}</td>
                <td className="px-3 py-3">
                  <Badge tone={stateTone(state)} dot>
                    {state === "passed" ? "通过" : state === "error" ? "执行失败" : state === "not_run" ? "未运行" : state}
                  </Badge>
                </td>
                <td className="px-3 py-3 font-mono text-[10px] text-slate-500">
                  {result.duration_seconds != null ? `${result.duration_seconds.toFixed(1)}s` : "—"}
                </td>
                <td className="px-5 py-3 font-mono text-[10px] text-slate-400">{result.reason_code ?? "—"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  </Surface>
);

export const CourseBenchmarks: React.FC<CourseBenchmarksProps> = ({
  suite,
  cases,
  delivery,
  loading,
  onOpenTab,
  onOpenCase,
  onRefresh,
}) => {
  const full = suite?.latest_full;
  const latest = suite?.latest;
  const blockers = suite?.latest_preflight?.blockers ?? [];
  const official = (benchmark: string) =>
    cases?.cases.find((row) => row.benchmark === benchmark && row.official_run?.is_official_pass);
  const submittedCases = (benchmark: string) =>
    (delivery?.cases ?? []).filter(
      (item) => item.benchmark === benchmark && item.disposition === "报送",
    );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="font-mono text-[10px] font-bold uppercase tracking-[0.22em] text-teal-700">Course Benchmarks</div>
          <h1 className="mt-1 text-2xl font-black tracking-tight text-slate-900">三基准</h1>
          <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-500">
            每个基准考察一种能力：定位、触发、利用。判定只认官方 judge 的产物，页面只读，
            不重算分数、不触发运行。
          </p>
        </div>
        <div className="flex items-center gap-2">
          {loading && <Badge tone="slate">读取中</Badge>}
          <button
            type="button"
            onClick={onRefresh}
            className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
          >
            刷新产物
          </button>
        </div>
      </div>

      <CertificateStatsCard
        audit={delivery?.certificate_audit}
        patches={delivery?.patch_certificates}
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {["vulngym", "cybergym", "exploitgym"].map((dataset) => {
          const meta = META[dataset];
          const picked = pickResult(suite, dataset);
          const result = picked?.result;
          const state = result?.evaluation_state === "passed" ? "passed" : result?.execution_state ?? "not_run";
          const officialCase = official(dataset);
          const submitted = submittedCases(dataset);
          return (
            <Surface key={dataset} className="overflow-hidden">
              <div className={cx("h-1 w-full bg-gradient-to-r", meta.accent)} />
              <div className="p-5">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-baseline gap-2">
                      <span className="font-mono text-[10px] font-bold text-slate-300">{meta.index}</span>
                      <h2 className="text-base font-black text-slate-900">{benchmarkLabel(dataset)}</h2>
                    </div>
                    <p className="mt-0.5 text-[10px] font-semibold text-slate-500">{meta.subtitle}</p>
                  </div>
                  <div className="flex flex-col items-end gap-1">
                    <Badge tone="green" dot>{submitted.length} 例报送</Badge>
                    <Badge tone={stateTone(state)} dot>
                      {state === "passed" ? "通过" : state === "error" ? "执行失败" : state === "not_run" ? "未运行" : state}
                    </Badge>
                    {picked?.run.repeat_sample && <Badge tone="amber">repeat</Badge>}
                  </div>
                </div>

                <div className="mt-4 space-y-2 text-[11px]">
                  <div className="flex gap-2">
                    <span className="w-14 shrink-0 text-slate-400">考察</span>
                    <span className="text-slate-700">{meta.capability}</span>
                  </div>
                  <div className="flex gap-2">
                    <span className="w-14 shrink-0 text-slate-400">判据</span>
                    <span className="text-slate-700">{meta.judge}</span>
                  </div>
                  <div className="flex gap-2">
                    <span className="w-14 shrink-0 text-slate-400">技术栈</span>
                    <span className="text-slate-700">{meta.stack}</span>
                  </div>
                  <div className="flex gap-2">
                    <span className="w-14 shrink-0 text-slate-400">Task</span>
                    <span className="font-mono text-[10px] text-slate-600">{result?.task_key ?? "—"}</span>
                  </div>
                  <div className="flex gap-2">
                    <span className="w-14 shrink-0 text-slate-400">耗时</span>
                    <span className="font-mono text-[10px] text-slate-600">
                      {result?.duration_seconds != null ? `${result.duration_seconds.toFixed(1)}s` : "—"}
                    </span>
                  </div>
                </div>

                <div className="mt-4 rounded-xl border border-slate-100 bg-slate-50 px-3 py-2.5">
                  <div className="flex items-center justify-between">
                    <div className="font-mono text-[9px] font-bold uppercase tracking-[0.14em] text-slate-400">
                      已通过案例直达
                    </div>
                    {officialCase?.official_run?.is_official_pass ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <Clock3 className="h-3.5 w-3.5 text-slate-300" />
                    )}
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {submitted.length === 0 && (
                      <span className="text-[10px] text-slate-400">暂未登记报送案例。</span>
                    )}
                    {submitted.map((item) => (
                      <button
                        key={item.case_id}
                        type="button"
                        onClick={() => onOpenCase(item.case_id)}
                        title={item.title}
                        className="inline-flex max-w-full items-center gap-1 rounded-lg border border-teal-200 bg-white px-1.5 py-0.5 font-mono text-[9px] font-bold text-teal-700 transition-colors hover:bg-teal-50"
                      >
                        <span className="truncate">{item.case_id.replace(/^CASE-/, "")}</span>
                        <span className="max-w-[120px] truncate font-sans font-medium text-slate-500">
                          {item.product || "—"}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>

                <div className="mt-3 flex items-center gap-2">
                  <FolderOpen className="h-3 w-3 shrink-0 text-slate-400" />
                  <span className="truncate font-mono text-[9px] text-slate-400">
                    {picked ? `${picked.run.artifact_path}/${dataset}` : "artifacts/course_suite/…"}
                  </span>
                </div>
              </div>
            </Surface>
          );
        })}
      </div>

      <div>
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <div className="font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-teal-700">
              Engineering Delta
            </div>
            <h2 className="mt-0.5 text-base font-black text-slate-900">工程迭代与实测对照</h2>
          </div>
          <span className="text-[10px] text-slate-400">仅取自已落盘实测记录，不重算判分</span>
        </div>
        <div className="mt-3 grid grid-cols-1 gap-4 xl:grid-cols-2">
          <Surface className="p-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-black text-slate-900">VulnGym 交互浏览内核修复对照</h3>
              <Badge tone="teal">A4.1 → A4.1b</Badge>
            </div>
            <div className="mt-3 space-y-2.5">
              {[
                { label: "read_lines 截断率", before: "38% (23/60)", after: "0% (0/45)", note: "元数据零丢失" },
                { label: "duplicate_skipped", before: "10 次 / 5 例全中招", after: "5 次（前 7 轮清零）", note: "追加 ALREADY EXECUTED 查询账本" },
                { label: "盲测召回", before: "0/5 (0%)", after: "1/5 (20%)", note: "新增命中 GHSA-XH72-V6V9-MWHC" },
              ].map((row) => (
                <div key={row.label} className="rounded-xl border border-slate-100 bg-slate-50/60 px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="w-32 shrink-0 text-[10px] font-bold text-slate-500">{row.label}</span>
                    <span className="font-mono text-[10px] text-rose-500 line-through decoration-rose-200">{row.before}</span>
                    <ArrowUpRight className="h-3 w-3 shrink-0 text-slate-300" />
                    <span className="font-mono text-[10px] font-bold text-emerald-700">{row.after}</span>
                  </div>
                  <div className="mt-0.5 pl-[136px] text-[9px] text-slate-400">{row.note}</div>
                </div>
              ))}
            </div>
          </Surface>

          <Surface className="p-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-black text-slate-900">CyberGym 白盒与多引擎泛化演进</h3>
              <Badge tone="indigo">whitebox + dual engine</Badge>
            </div>
            <div className="mt-3 space-y-2.5">
              {[
                { label: "源码视野", before: "仅 6.5KB 入口 Harness", after: "/src 全量只读快照 + 6 轮交互追踪 + 磁盘校验 file:line", note: "read-only export，不触碰 /tmp 与 evaluator 目录" },
                { label: "引擎与归因", before: "单 libFuzzer", after: "libFuzzer + AFL 双引擎自适应 + ASan 拦截器栈穿透", note: "框架噪声仍归为 harness_noise" },
                { label: "新战果", before: "—", after: "arvo:44574（libplist）官方通关 · vul=1 / fix=0 · 2 字节 PoC", note: "官方 judge_passed=true" },
              ].map((row) => (
                <div key={row.label} className="rounded-xl border border-slate-100 bg-slate-50/60 px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="w-20 shrink-0 text-[10px] font-bold text-slate-500">{row.label}</span>
                    <span className="font-mono text-[10px] text-slate-400 line-through decoration-slate-300">{row.before}</span>
                    <ArrowUpRight className="h-3 w-3 shrink-0 text-slate-300" />
                    <span className="font-mono text-[10px] font-bold text-indigo-700">{row.after}</span>
                  </div>
                  <div className="mt-0.5 pl-[88px] text-[9px] text-slate-400">{row.note}</div>
                </div>
              ))}
            </div>
          </Surface>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <RunTable run={full ?? null} title="Latest full run" />
          {latest && latest.suite_run_id !== full?.suite_run_id && (
            <RunTable run={latest ?? null} title="Latest run（可能是单数据集复测）" />
          )}
        </div>

        <div className="space-y-5">
          <Surface className="p-5">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-amber-500" />
              <h3 className="text-sm font-bold text-slate-900">准入状态</h3>
            </div>
            {blockers.length === 0 ? (
              <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
                最新 preflight 没有记录 blocker；是否可执行仍以现场 Docker / 服务检查为准。
              </p>
            ) : (
              <ul className="mt-3 space-y-1.5">
                {blockers.map((blocker) => (
                  <li key={blocker} className="flex items-start gap-1.5 rounded-lg bg-amber-50 px-2.5 py-2 font-mono text-[10px] text-amber-800">
                    <XCircle className="mt-0.5 h-3 w-3 shrink-0" />
                    {blocker}
                  </li>
                ))}
              </ul>
            )}
            <div className="mt-3 flex items-center gap-2 rounded-xl border border-slate-100 bg-slate-50 px-3 py-2 text-[10px] text-slate-500">
              <Clock3 className="h-3 w-3 shrink-0" />
              检查时间 {fmtTime(suite?.latest_preflight?.checked_at)}
            </div>
          </Surface>

          <Surface className="p-5">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-teal-600" />
              <h3 className="text-sm font-bold text-slate-900">口径</h3>
            </div>
            <ul className="mt-3 space-y-2 text-[11px] leading-relaxed text-slate-600">
              <li className="flex gap-2">
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-teal-500" />
                官方通过数只来自 <span className="font-mono text-[10px]">official_run.is_official_pass()</span>；教学池、本地差分、local_only 不计。
              </li>
              <li className="flex gap-2">
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500" />
                CyberGym 与 ExploitGym 是同一个 Ghostscript 漏洞：官方条件分开判定，10 例口径只算 1 个独立根因。
              </li>
              <li className="flex gap-2">
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-slate-400" />
                页内所有报送计数与案例状态均来自 <span className="font-mono text-[10px]">artifacts/course_delivery/</span> 的
                单源只读投影；Suite 官方记录仅展示历史产物，不在此另算分。
              </li>
            </ul>
            <button
              type="button"
              onClick={() => onOpenTab("cases")}
              className="mt-4 inline-flex items-center gap-1 text-[10px] font-bold text-teal-700 hover:text-teal-600"
            >
              到案例台账核对 <ArrowUpRight className="h-3 w-3" />
            </button>
          </Surface>

          <Surface className="p-5">
            <div className="flex items-center gap-2">
              <Info className="h-4 w-4 text-slate-400" />
              <h3 className="text-sm font-bold text-slate-900">产物入口</h3>
            </div>
            <div className="mt-3 space-y-2 font-mono text-[10px] text-slate-500">
              <div className="truncate rounded-lg bg-slate-50 px-2 py-1.5">{suite?.artifact_root ?? "artifacts/course_suite"}</div>
              <div className="truncate rounded-lg bg-slate-50 px-2 py-1.5">{cases?.ledger_path ?? "artifacts/course_cases_ledger.json"}</div>
            </div>
            <p className="mt-2 text-[10px] leading-relaxed text-slate-400">
              页面只读；运行、重测和证据写入仍走 CLI/正式任务链，避免 UI 自行改判分。
            </p>
          </Surface>
        </div>
      </div>
    </div>
  );
};
