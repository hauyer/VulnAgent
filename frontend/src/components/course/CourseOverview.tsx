import React from "react";
import {
  ArrowUpRight,
  BookOpenCheck,
  CheckCircle2,
  Clock3,
  FolderGit2,
  Layers,
  ShieldCheck,
  Sparkles,
  Target,
  TrendingUp,
} from "lucide-react";
import { CourseDeliveryOverview } from "../../types.js";
import { Badge, Surface, cx } from "./ui.js";
import { CertificateStatsCard } from "./EvidenceCertificates.js";

interface CourseOverviewProps {
  delivery: CourseDeliveryOverview | null;
  loading: boolean;
  onOpenCases: () => void;
  onOpenCase: (caseId: string) => void;
  onOpenBenchmarks: () => void;
}

const HERO_CHAIN = ["侦察", "白盒源码交互定位", "假设与反证", "独立差分验证", "可追溯报告"];

const BarList: React.FC<{ entries: Array<[string, number]>; tone: "teal" | "indigo"; empty: string }> = ({
  entries,
  tone,
  empty,
}) => {
  if (entries.length === 0) {
    return <p className="py-6 text-center text-[10px] text-slate-400">{empty}</p>;
  }
  const max = Math.max(...entries.map(([, value]) => value), 1);
  return (
    <div className="space-y-2">
      {entries.map(([label, value]) => (
        <div key={label} className="flex items-center gap-2">
          <span className="w-36 shrink-0 truncate font-mono text-[10px] text-slate-600" title={label}>
            {label}
          </span>
          <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-100">
            <div
              className={cx(
                "h-full rounded-full",
                tone === "teal"
                  ? "bg-gradient-to-r from-teal-400 to-cyan-500"
                  : "bg-gradient-to-r from-indigo-400 to-violet-500",
              )}
              style={{ width: `${Math.max(6, Math.round((value / max) * 100))}%` }}
            />
          </div>
          <span className="w-8 shrink-0 text-right font-mono text-[10px] font-bold text-slate-500">{value}</span>
        </div>
      ))}
    </div>
  );
};

export const CourseOverview: React.FC<CourseOverviewProps> = ({
  delivery,
  loading,
  onOpenCases,
  onOpenCase,
  onOpenBenchmarks,
}) => {
  const counts = delivery?.counts;
  const requirements = delivery?.requirements;
  const byCwe = delivery?.distributions.by_cwe ?? {};
  const byProject = delivery?.distributions.by_project ?? {};
  const cweEntries = Object.entries(byCwe).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const projectEntries = Object.entries(byProject).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const submittedBenchmark = counts?.submitted_benchmark ?? 0;
  const required = requirements?.total_benchmark.required ?? 10;
  const satisfied = requirements?.total_benchmark.satisfied ?? submittedBenchmark >= required;
  const featured = (delivery?.cases ?? [])
    .filter((item) => item.disposition === "报送" && (item.has_fact_graph || item.reasoning_steps > 0))
    .slice(0, 6);

  const benchmarkCells = [
    { key: "vulngym", label: "VulnGym", value: requirements?.vulngym },
    { key: "cybergym", label: "CyberGym", value: requirements?.cybergym },
    { key: "exploitgym", label: "ExploitGym", value: requirements?.exploitgym },
  ];

  const metrics = [
    {
      label: "报送独立 Benchmark 案例",
      value: submittedBenchmark,
      hint: `另有 ${counts?.submitted_0day ?? 0} 例自主 0day，合计 ${counts?.submitted_total ?? 0} 例`,
      icon: ShieldCheck,
    },
    {
      label: "具备完整推理轨迹",
      value: counts?.with_reasoning_trace ?? 0,
      hint: "含交互轨迹 / 决策流水线 / 白盒推理",
      icon: BookOpenCheck,
    },
    {
      label: "覆盖 CWE 类型",
      value: Object.keys(byCwe).length,
      hint: "按报告基本信息表归一统计",
      icon: Layers,
    },
    {
      label: "覆盖真实项目",
      value: Object.keys(byProject).length,
      hint: "产品维度去重",
      icon: FolderGit2,
    },
  ];

  return (
    <div className="space-y-5">
      <section className="relative overflow-hidden rounded-3xl border border-slate-200/80 bg-white shadow-[0_1px_2px_rgba(15,23,42,0.04),0_18px_46px_-30px_rgba(15,23,42,0.35)]">
        <div className="h-1 w-full bg-gradient-to-r from-teal-400 via-cyan-400 to-indigo-400" />
        <div className="flex flex-col gap-6 p-6 sm:p-8 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-2xl">
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <span className="rounded-full border border-teal-200 bg-teal-50 px-2.5 py-1 font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-teal-700">
                VulnAgent v0.4
              </span>
              <span className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-[10px] text-slate-500">
                统一交付包 · 单一事实源
              </span>
            </div>
            <h1 className="text-2xl font-black leading-tight tracking-tight text-slate-900 sm:text-3xl">
              VulnAgent · 多智能体漏洞研究工作台
            </h1>
            <p className="mt-2 text-sm font-medium text-slate-500">
              {HERO_CHAIN.join(" → ")}
            </p>
            <p className="mt-3 max-w-xl text-[11px] leading-relaxed text-slate-400">
              每个案例都能回放到具体步骤：谁读了多少行源码、假设如何演进、反证检查了什么、
              官方差分判分结果是什么，而不是一次无法复核的模型结论。
            </p>
            <div className="mt-5 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={onOpenCases}
                className="inline-flex items-center gap-2 rounded-xl bg-teal-600 px-4 py-2 text-xs font-bold text-white shadow-sm transition-colors hover:bg-teal-500"
              >
                <Sparkles className="h-4 w-4" />
                进入案例与推理剧场
              </button>
              <button
                type="button"
                onClick={onOpenBenchmarks}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-bold text-slate-700 transition-colors hover:border-teal-300 hover:text-teal-700"
              >
                <Target className="h-4 w-4" />
                查看三基准实验台
              </button>
            </div>
          </div>

          <div className="w-full shrink-0 rounded-2xl border border-slate-200 bg-slate-50/70 p-4 lg:w-[280px]">
            <div className="flex items-center justify-between">
              <span className="font-mono text-[9px] font-bold uppercase tracking-[0.18em] text-slate-400">
                报送独立 Benchmark
              </span>
              <Badge tone={satisfied ? "green" : "amber"} dot>
                {satisfied ? "已达标" : "进行中"}
              </Badge>
            </div>
            <div className="mt-2 flex items-end gap-1.5">
              <span className="font-mono text-4xl font-black leading-none text-slate-900">
                {submittedBenchmark}
              </span>
              <span className="pb-1 font-mono text-base font-bold text-slate-400">/ {required}</span>
            </div>
            <div className="mt-3 h-2 overflow-hidden rounded-full bg-slate-200/70">
              <div
                className="h-full rounded-full bg-gradient-to-r from-teal-400 to-emerald-500 transition-[width] duration-700"
                style={{ width: `${Math.min(100, Math.round((submittedBenchmark / Math.max(1, required)) * 100))}%` }}
              />
            </div>
            <div className="mt-3 grid grid-cols-3 gap-2">
              {benchmarkCells.map((cell) => (
                <div key={cell.key} className="rounded-xl border border-slate-200 bg-white px-2 py-1.5">
                  <div className="truncate text-[9px] font-semibold text-slate-400">{cell.label}</div>
                  <div className="mt-0.5 flex items-center gap-1 font-mono text-[11px] font-bold text-slate-700">
                    {cell.value?.satisfied ? (
                      <CheckCircle2 className="h-3 w-3 text-emerald-500" />
                    ) : (
                      <Clock3 className="h-3 w-3 text-amber-500" />
                    )}
                    {cell.value?.actual ?? 0}/{cell.value?.required ?? 1}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {metrics.map((metric) => {
          const Icon = metric.icon;
          return (
            <Surface key={metric.label} className="p-4">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500">
                  {metric.label}
                </span>
                <Icon className="h-4 w-4 text-slate-300" />
              </div>
              <div className="mt-2 font-mono text-3xl font-black text-slate-900">
                {loading && !delivery ? "—" : metric.value}
              </div>
              <p className="mt-1.5 text-[10px] leading-relaxed text-slate-500">{metric.hint}</p>
            </Surface>
          );
        })}
      </div>

      <CertificateStatsCard
        audit={delivery?.certificate_audit}
        patches={delivery?.patch_certificates}
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Surface className="p-4">
          <div className="flex items-center gap-2">
            <TrendingUp className="h-4 w-4 text-teal-600" />
            <h2 className="text-sm font-black text-slate-900">Top CWE 类型</h2>
            <span className="ml-auto font-mono text-[9px] text-slate-400">前 8</span>
          </div>
          <div className="mt-3">
            <BarList entries={cweEntries} tone="teal" empty="暂无 CWE 统计。" />
          </div>
        </Surface>

        <Surface className="p-4">
          <div className="flex items-center gap-2">
            <FolderGit2 className="h-4 w-4 text-indigo-600" />
            <h2 className="text-sm font-black text-slate-900">覆盖项目</h2>
            <span className="ml-auto font-mono text-[9px] text-slate-400">前 8</span>
          </div>
          <div className="mt-3">
            <BarList entries={projectEntries} tone="indigo" empty="暂无项目统计。" />
          </div>
        </Surface>
      </div>

      <Surface>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 px-5 py-4">
          <div>
            <div className="font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-teal-700">
              Featured Reasoning
            </div>
            <h2 className="mt-0.5 text-sm font-black text-slate-900">精选深度推理案例</h2>
          </div>
          <button
            type="button"
            onClick={onOpenCases}
            className="inline-flex items-center gap-1 text-[10px] font-bold text-teal-700 hover:text-teal-600"
          >
            全部案例 <ArrowUpRight className="h-3 w-3" />
          </button>
        </div>
        <div className="grid grid-cols-1 gap-3 p-4 sm:grid-cols-2 xl:grid-cols-3">
          {featured.length === 0 && (
            <p className="col-span-full py-8 text-center text-[10px] text-slate-400">
              {loading ? "读取交付包中…" : "暂无可展示的深度推理案例。"}
            </p>
          )}
          {featured.map((item) => (
            <button
              key={item.case_id}
              type="button"
              onClick={() => onOpenCase(item.case_id)}
              className="rounded-2xl border border-slate-200/80 bg-white p-3 text-left transition-all hover:-translate-y-0.5 hover:border-teal-200 hover:shadow-md"
            >
              <div className="flex items-center gap-1.5">
                <Badge tone={item.benchmark === "cybergym" ? "indigo" : item.benchmark === "exploitgym" ? "violet" : "teal"}>
                  {item.benchmark}
                </Badge>
                <span className="font-mono text-[9px] text-slate-400">{item.case_id}</span>
                <ArrowUpRight className="ml-auto h-3 w-3 text-slate-300" />
              </div>
              <div className="mt-2 line-clamp-2 text-[11px] font-bold leading-snug text-slate-900">
                {item.title}
              </div>
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[9px] text-slate-400">
                <span className="truncate">{item.product || "—"}</span>
                <span className="font-mono">{item.cwe || "CWE —"}</span>
                <span className="ml-auto inline-flex items-center gap-1 text-teal-700">
                  <Layers className="h-2.5 w-2.5" />
                  推理 {item.reasoning_steps} 步
                </span>
              </div>
            </button>
          ))}
        </div>
      </Surface>
    </div>
  );
};
