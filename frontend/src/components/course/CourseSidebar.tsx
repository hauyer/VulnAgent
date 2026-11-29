import React from "react";
import {
  Activity,
  BookOpen,
  Boxes,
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
  eligible: number;
  required: number;
  official: number;
  taskCount: number;
}

const NAV: Array<{
  id: ActiveTab;
  label: string;
  hint: string;
  icon: React.ComponentType<{ className?: string }>;
  group: "course" | "legacy";
}> = [
  { id: "overview", label: "课程总览", hint: "10 例进度与三基准", icon: LayoutDashboard, group: "course" },
  { id: "benchmarks", label: "三基准", hint: "VulnGym · CyberGym · ExploitGym", icon: Target, group: "course" },
  { id: "cases", label: "案例台账", hint: "逐例资格与证据", icon: ListChecks, group: "course" },
  { id: "examples", label: "样例库", hint: "三库扩展样例与状态", icon: Boxes, group: "course" },
  { id: "runs", label: "Agent 运行", hint: "任务、事件与产出", icon: Activity, group: "course" },
  { id: "legacy", label: "旧版实验台", hint: "上一版课程页面（对照保留）", icon: FlaskConical, group: "legacy" },
];

export const CourseSidebar: React.FC<CourseSidebarProps> = ({
  activeTab,
  onSelect,
  eligible,
  required,
  official,
  taskCount,
}) => {
  const pct = required > 0 ? Math.min(100, Math.round((eligible / required) * 100)) : 0;
  return (
    <aside className="hidden w-[248px] shrink-0 flex-col border-r border-white/10 bg-[#0b1220] text-slate-300 lg:flex">
      <div className="flex items-center gap-3 px-5 py-5">
        <div className="relative flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-teal-400 to-cyan-600 text-[#04121a] shadow-lg shadow-teal-500/20">
          <ShieldCheck className="h-5 w-5" />
          <span className="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 border-[#0b1220] bg-emerald-400" />
        </div>
        <div className="min-w-0">
          <div className="flex items-baseline gap-1.5">
            <span className="text-sm font-black tracking-tight text-white">VulnAgent</span>
            <span className="rounded border border-teal-400/30 bg-teal-400/10 px-1 py-0.5 font-mono text-[9px] font-bold text-teal-300">
              v0.4
            </span>
          </div>
          <div className="mt-0.5 truncate text-[10px] font-medium text-slate-500">
            多智能体漏洞研究
          </div>
        </div>
      </div>

      <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-2">
        <div>
          <div className="mb-2 px-2 font-mono text-[9px] font-bold uppercase tracking-[0.24em] text-slate-600">
            课程工作台
          </div>
          <div className="space-y-1">
            {NAV.filter((item) => item.group === "course").map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelect(item.id)}
                  className={cx(
                    "group relative flex w-full items-start gap-3 rounded-xl px-3 py-2.5 text-left transition-colors",
                    active
                      ? "bg-white/[0.07] text-white"
                      : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-200",
                  )}
                >
                  {active && (
                    <span className="absolute left-0 top-2.5 h-6 w-0.5 rounded-full bg-teal-400" />
                  )}
                  <Icon className={cx("mt-0.5 h-4 w-4 shrink-0", active ? "text-teal-300" : "text-slate-500")} />
                  <span className="min-w-0">
                    <span className="block text-xs font-bold">{item.label}</span>
                    <span className="mt-0.5 block truncate text-[10px] font-normal text-slate-500">
                      {item.hint}
                    </span>
                  </span>
                  {item.id === "cases" && (
                    <span className="ml-auto rounded-full bg-teal-400/15 px-1.5 py-0.5 font-mono text-[9px] font-bold text-teal-300">
                      {eligible}/{required}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        <div>
          <div className="mb-2 px-2 font-mono text-[9px] font-bold uppercase tracking-[0.24em] text-slate-600">
            课程要求
          </div>
          <div className="rounded-xl border border-white/10 bg-white/[0.03] p-3">
            <div className="flex items-end justify-between">
              <span className="text-[10px] font-semibold text-slate-400">独立高危案例</span>
              <span className="font-mono text-sm font-black text-teal-300">
                {eligible}
                <span className="text-[10px] font-normal text-slate-500"> / {required}</span>
              </span>
            </div>
            <div className="mt-2 h-1 overflow-hidden rounded-full bg-white/10">
              <div className="h-full rounded-full bg-gradient-to-r from-teal-400 to-cyan-400" style={{ width: `${pct}%` }} />
            </div>
            <div className="mt-2 flex items-center justify-between text-[9px] text-slate-500">
              <span>官方基准通过</span>
              <span className="font-mono text-slate-300">{official} / 3</span>
            </div>
            <div className="mt-1 flex items-center justify-between text-[9px] text-slate-500">
              <span>最近任务</span>
              <span className="font-mono text-slate-300">{taskCount}</span>
            </div>
          </div>
        </div>

        <div>
          <div className="mb-2 px-2 font-mono text-[9px] font-bold uppercase tracking-[0.24em] text-slate-600">
            对照 / 归档
          </div>
          {NAV.filter((item) => item.group === "legacy").map((item) => {
            const Icon = item.icon;
            const active = activeTab === "legacy" || activeTab === "testlab" || activeTab === "acceptance";
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelect(item.id)}
                className={cx(
                  "flex w-full items-start gap-3 rounded-xl px-3 py-2.5 text-left transition-colors",
                  active ? "bg-white/[0.07] text-white" : "text-slate-500 hover:bg-white/[0.04] hover:text-slate-300",
                )}
              >
                <Icon className="mt-0.5 h-4 w-4 shrink-0" />
                <span>
                  <span className="block text-xs font-bold">{item.label}</span>
                  <span className="mt-0.5 block text-[10px] font-normal text-slate-600">{item.hint}</span>
                </span>
              </button>
            );
          })}
        </div>
      </nav>

      <div className="border-t border-white/10 px-5 py-4">
        <div className="flex items-center gap-2 text-[10px] text-slate-500">
          <Boxes className="h-3.5 w-3.5 text-slate-600" />
          <span className="font-mono">artifacts/</span>
          <BookOpen className="ml-auto h-3.5 w-3.5 text-slate-600" />
        </div>
        <div className="mt-2 flex items-center gap-1.5 text-[10px] text-slate-600">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
          Evidence First · 独立复核 · 可回查
        </div>
      </div>
    </aside>
  );
};
