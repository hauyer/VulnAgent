import React from "react";
import {
  Activity,
  ArrowUpRight,
  ClipboardCheck,
  Code2,
  Database,
  FileText,
  FlaskConical,
  Layers,
  LayoutDashboard,
  Shield,
  Terminal,
} from "lucide-react";
import { ActiveTab } from "../../types.js";
import { Surface } from "./ui.js";

interface CourseLegacyProps {
  onOpenTab: (tab: ActiveTab) => void;
}

const ITEMS: Array<{
  tab: ActiveTab;
  title: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  tone: string;
}> = [
  {
    tab: "testlab",
    title: "漏洞测试实验室",
    description: "上一版的源码 / 二进制 / 加壳三类工作台与 Ollama canary。",
    icon: FlaskConical,
    tone: "bg-teal-50 text-teal-700",
  },
  {
    tab: "acceptance",
    title: "验收矩阵",
    description: "A/B/C 组验收、三基准只读卡片与历史批次。",
    icon: ClipboardCheck,
    tone: "bg-indigo-50 text-indigo-700",
  },
  {
    tab: "dashboard",
    title: "态势大屏",
    description: "单任务的多智能体流水线、阶段与指标。",
    icon: LayoutDashboard,
    tone: "bg-emerald-50 text-emerald-700",
  },
  {
    tab: "topology",
    title: "Agent 编排拓扑",
    description: "Supervisor / Agent / 工具的依赖拓扑。",
    icon: Layers,
    tone: "bg-violet-50 text-violet-700",
  },
  {
    tab: "trace",
    title: "事件遥测",
    description: "原始 DomainEvent 流与阶段时间线。",
    icon: Activity,
    tone: "bg-amber-50 text-amber-700",
  },
  {
    tab: "evidence",
    title: "证据链矩阵",
    description: "输入、日志、栈、构建身份的关联视图。",
    icon: Database,
    tone: "bg-sky-50 text-sky-700",
  },
  {
    tab: "vulnerabilities",
    title: "漏洞候选案卷",
    description: "候选状态、复审与人工判定入口。",
    icon: Shield,
    tone: "bg-rose-50 text-rose-700",
  },
  {
    tab: "poc",
    title: "受控 PoC 复现",
    description: "受控执行与复现记录的旧版视图。",
    icon: Code2,
    tone: "bg-slate-100 text-slate-700",
  },
  {
    tab: "report",
    title: "审计报告",
    description: "HTML/PDF 报告与导出入口。",
    icon: FileText,
    tone: "bg-orange-50 text-orange-700",
  },
  {
    tab: "api",
    title: "API 控制台",
    description: "直接查看当前任务的 API 返回与调试。",
    icon: Terminal,
    tone: "bg-zinc-100 text-zinc-700",
  },
];

export const CourseLegacy: React.FC<CourseLegacyProps> = ({ onOpenTab }) => (
  <div className="space-y-5">
    <div>
      <div className="font-mono text-[10px] font-bold uppercase tracking-[0.22em] text-teal-700">Legacy Views</div>
      <h1 className="mt-1 text-2xl font-black tracking-tight text-slate-900">旧版实验台</h1>
      <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-500">
        这些页面来自上一版课程（源码 / 二进制 / 加壳三类测试），保留用于对照与现有任务查看，
        不再是课程工作台的默认入口。新的课程交付请使用左侧的「课程总览 / 三基准 / 案例台账 / Agent 运行」。
      </p>
    </div>

    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
      {ITEMS.map((item) => {
        const Icon = item.icon;
        return (
          <button key={item.tab} type="button" onClick={() => onOpenTab(item.tab)} className="text-left">
            <Surface className="group h-full p-4 transition-all hover:-translate-y-0.5 hover:border-teal-200 hover:shadow-lg">
              <div className="flex items-start gap-3">
                <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ${item.tone}`}>
                  <Icon className="h-5 w-5" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center justify-between gap-2">
                    <span className="text-sm font-bold text-slate-900">{item.title}</span>
                    <ArrowUpRight className="h-3.5 w-3.5 text-slate-300 transition-colors group-hover:text-teal-600" />
                  </span>
                  <span className="mt-1 block text-[11px] leading-relaxed text-slate-500">{item.description}</span>
                </span>
              </div>
            </Surface>
          </button>
        );
      })}
    </div>

    <Surface className="border-amber-200 bg-amber-50/60 p-4">
      <p className="text-[11px] leading-relaxed text-amber-900">
        <strong>口径提醒：</strong>旧版页面的数字与卡片是历史投影，不改变课程 10 例台账、
        三基准官方判定或 Evidence 状态；课程结论以「课程总览 / 案例台账」为准。
      </p>
    </Surface>
  </div>
);
