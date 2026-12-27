import React from "react";
import {
  Activity,
  BookOpen,
  ChevronDown,
  Coins,
  FlaskConical,
  LayoutDashboard,
  ListChecks,
  ShieldCheck,
  Target,
} from "lucide-react";
import { ActiveTab } from "../../types.js";
import { cx } from "./ui.js";

interface CourseSidebarProps {
  activeTab: ActiveTab;
  onSelect: (tab: ActiveTab) => void;
  eligible: number | null;
  required: number;
  official: number | null;
  taskCount: number;
}

const NAV: Array<{
  id: ActiveTab;
  label: string;
  hint: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "overview", label: "总览驾驶舱", hint: "达标进度与推理覆盖", icon: LayoutDashboard },
  { id: "cases", label: "案例与推理剧场", hint: "时间轴 · 事实图 · 差分验证", icon: ListChecks },
  { id: "benchmarks", label: "三基准实验台", hint: "VulnGym · CyberGym · ExploitGym", icon: Target },
  { id: "runs", label: "实时任务控制台", hint: "任务、事件与产出", icon: Activity },
  { id: "usage", label: "模型用量中心", hint: "授权 · 预算 · 计量 · 对账", icon: Coins },
];

export const CourseSidebar: React.FC<CourseSidebarProps> = ({
  activeTab,
  onSelect,
  eligible,
  required,
  official,
  taskCount,
}) => {
  const pct = required > 0 ? Math.min(100, Math.round(((eligible ?? 0) / required) * 100)) : 0;
  const legacyActive =
    activeTab !== "overview" && activeTab !== "cases" && activeTab !== "benchmarks" &&
    activeTab !== "runs" && activeTab !== "usage";

  return (
    <aside className="hidden w-[248px] shrink-0 flex-col border-r border-slate-200/80 bg-white text-slate-700 lg:flex">
      <div className="flex items-center gap-3 px-5 py-5">
        <div className="relative flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-teal-500 to-cyan-600 text-white shadow-sm">
          <ShieldCheck className="h-5 w-5" />
          <span className="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 border-white bg-emerald-500" />
        </div>
        <div className="min-w-0">
          <div className="flex items-baseline gap-1.5">
            <span className="text-sm font-black tracking-tight text-slate-900">VulnAgent</span>
            <span className="rounded border border-teal-200 bg-teal-50 px-1 py-0.5 font-mono text-[9px] font-bold text-teal-700">
              v0.4
            </span>
          </div>
          <div className="mt-0.5 truncate text-[10px] font-medium text-slate-400">
            多智能体漏洞研究工作台
          </div>
        </div>
      </div>

      <nav className="flex-1 space-y-4 overflow-y-auto px-3 py-2">
        <div>
          <div className="mb-2 px-2 font-mono text-[9px] font-bold uppercase tracking-[0.24em] text-slate-400">
            课程工作台
          </div>
          <div className="space-y-1">
            {NAV.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelect(item.id)}
                  className={cx(
                    "group relative flex w-full items-start gap-3 rounded-xl border px-3 py-2.5 text-left transition-colors",
                    active
                      ? "border-teal-200 bg-teal-50 text-teal-800"
                      : "border-transparent text-slate-600 hover:border-slate-200 hover:bg-slate-50",
                  )}
                >
                  <Icon className={cx("mt-0.5 h-4 w-4 shrink-0", active ? "text-teal-700" : "text-slate-400")} />
                  <span className="min-w-0">
                    <span className="block text-xs font-bold">{item.label}</span>
                    <span className="mt-0.5 block truncate text-[10px] font-normal text-slate-400">
                      {item.hint}
                    </span>
                  </span>
                  {item.id === "cases" && (
                    <span className="ml-auto rounded-full bg-emerald-50 px-1.5 py-0.5 font-mono text-[9px] font-bold text-emerald-700">
                      {eligible ?? "待核验"}/{required}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        <div>
          <div className="mb-2 px-2 font-mono text-[9px] font-bold uppercase tracking-[0.24em] text-slate-400">
            台账核验
          </div>
          <div className="rounded-xl border border-slate-200 bg-slate-50/60 p-3">
            <div className="flex items-end justify-between">
              <span className="text-[10px] font-semibold text-slate-500">合格独立案例</span>
              <span className="font-mono text-sm font-black text-teal-700">
                {eligible ?? "待核验"}
                <span className="text-[10px] font-normal text-slate-400"> / {required}</span>
              </span>
            </div>
            <div className="mt-2 h-1 overflow-hidden rounded-full bg-slate-200/70">
              <div
                className="h-full rounded-full bg-gradient-to-r from-teal-400 to-cyan-500"
                style={{ width: `${pct}%` }}
              />
            </div>
            <div className="mt-2 flex items-center justify-between text-[9px] text-slate-400">
              <span>专项官方通过记录</span>
              <span className="font-mono text-slate-600">{official ?? "待核验"}</span>
            </div>
            <div className="mt-1 flex items-center justify-between text-[9px] text-slate-400">
              <span>最近任务</span>
              <span className="font-mono text-slate-600">{taskCount}</span>
            </div>
          </div>
        </div>

        <details className="group rounded-xl border border-slate-200 bg-white">
          <summary className="flex cursor-pointer list-none items-center gap-2 px-3 py-2 text-[10px] font-bold text-slate-400 hover:text-slate-600">
            <ChevronDown className="h-3 w-3 -rotate-90 transition-transform group-open:rotate-0" />
            历史调试工具（旧版页面）
          </summary>
          <div className="border-t border-slate-100 p-1.5">
            <button
              type="button"
              onClick={() => onSelect("legacy")}
              className={cx(
                "flex w-full items-start gap-2 rounded-lg px-2.5 py-2 text-left transition-colors",
                legacyActive ? "bg-amber-50 text-amber-800" : "text-slate-500 hover:bg-slate-50",
              )}
            >
              <FlaskConical className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                <span className="block text-[11px] font-bold">旧版实验台</span>
                <span className="mt-0.5 block text-[9px] text-slate-400">
                  测试实验室 / 验收矩阵 / 态势大屏等 10 个历史页面
                </span>
              </span>
            </button>
          </div>
        </details>
      </nav>

      <div className="border-t border-slate-200/80 px-5 py-4">
        <div className="flex items-center gap-2 text-[10px] text-slate-400">
          <BookOpen className="h-3.5 w-3.5" />
          <span className="font-mono">artifacts/course_delivery</span>
        </div>
        <div className="mt-2 flex items-center gap-1.5 text-[10px] text-slate-400">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
          Evidence First · 独立复核 · 可回查
        </div>
      </div>
    </aside>
  );
};
