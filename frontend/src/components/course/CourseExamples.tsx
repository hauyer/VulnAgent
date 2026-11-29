import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Boxes,
  CheckCircle2,
  Clock3,
  ExternalLink,
  RefreshCw,
  XCircle,
} from "lucide-react";
import { CourseExample, CourseExamplesOverview } from "../../types.js";
import { Badge, Surface, benchmarkLabel, cx, shortSha, stateTone } from "./ui.js";

function statusTone(status: string): "green" | "amber" | "red" | "teal" | "slate" {
  if (status === "hit") return "green";
  if (status === "running") return "teal";
  if (status === "image_required") return "amber";
  if (status === "miss") return "slate";
  return "slate";
}

function statusLabel(status: string): string {
  const labels: Record<string, string> = {
    hit: "命中",
    miss: "未命中",
    running: "运行中",
    image_required: "需本地镜像",
  };
  return labels[status] ?? status;
}

const ExampleCard: React.FC<{ example: CourseExample; benchmark: string }> = ({ example, benchmark }) => (
  <Surface className="flex h-full flex-col p-4">
    <div className="flex flex-wrap items-center gap-1.5">
      <Badge tone={statusTone(example.status)} dot>{statusLabel(example.status)}</Badge>
      <Badge tone="slate">{benchmarkLabel(benchmark)}</Badge>
      {example.kind === "fresh" && <Badge tone="indigo">fresh</Badge>}
      {example.kind === "repeat" && <Badge tone="slate">repeat</Badge>}
      <span className="ml-auto font-mono text-[9px] text-slate-300">{example.id}</span>
    </div>

    <h3 className="mt-3 line-clamp-2 text-sm font-black leading-snug text-slate-900">
      {example.title || example.project || example.id}
    </h3>
    <p className="mt-1 truncate font-mono text-[10px] text-slate-400">
      {example.project || "—"}
      {example.commit ? ` · ${shortSha(example.commit, 12)}` : ""}
    </p>

    {example.description && (
      <p className="mt-2 line-clamp-4 text-[11px] leading-relaxed text-slate-500">{example.description}</p>
    )}

    <div className="mt-auto flex items-center justify-between gap-2 pt-3">
      <span className="font-mono text-[10px] text-slate-400">
        {example.findings > 0 ? `${example.findings} findings` : "—"}
      </span>
      {example.status === "image_required" ? (
        <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-amber-700">
          <AlertTriangle className="h-3 w-3" /> 未执行
        </span>
      ) : example.status === "running" ? (
        <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-teal-700">
          <Clock3 className="h-3 w-3" /> 跑批中
        </span>
      ) : example.status === "hit" ? (
        <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-emerald-700">
          <CheckCircle2 className="h-3 w-3" /> 定位命中
        </span>
      ) : (
        <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-slate-400">
          <XCircle className="h-3 w-3" /> 未命中
        </span>
      )}
    </div>
  </Surface>
);

export const CourseExamples: React.FC = () => {
  const [data, setData] = useState<CourseExamplesOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/course-examples/overview");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setData(await res.json());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "failed to load examples");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="font-mono text-[10px] font-bold uppercase tracking-[0.22em] text-teal-700">Benchmark Examples</div>
          <h1 className="mt-1 text-2xl font-black tracking-tight text-slate-900">样例库</h1>
          <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-500">
            从三个课程库扩出来的样例：VulnGym 是可运行的静态定位样例（卡片带公开公告标题/描述，
            属于 description-assisted，不是盲测）；CyberGym / ExploitGym 的任务卡片来自本地公开
            任务描述，执行前需要对应镜像。这里不读取参考 PoC/patch。
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
        >
          <RefreshCw className={cx("h-3.5 w-3.5", loading && "animate-spin")} />
          刷新样例
        </button>
      </div>

      {error && (
        <Surface className="border-rose-200 bg-rose-50 p-4 text-xs text-rose-700">
          读取样例失败：{error}
        </Surface>
      )}
      {!data && loading && (
        <Surface className="p-10 text-center text-xs text-slate-400">读取样例中…</Surface>
      )}
      {data && !data.available && (
        <Surface className="p-10 text-center text-xs text-slate-400">
          尚无样例快照；运行 <span className="font-mono">.tmp_analysis/build_examples.py</span> 生成。
        </Surface>
      )}

      {data?.available && (
        <>
          <Surface className="flex flex-wrap items-center gap-3 p-4">
            <Boxes className="h-5 w-5 text-teal-600" />
            <div className="text-[11px] leading-relaxed text-slate-500">
              {data.note || "只展示公开任务元数据。"}
            </div>
            <span className="ml-auto font-mono text-[10px] text-slate-400">{data.path}</span>
          </Surface>

          {data.groups.map((group) => (
            <section key={group.benchmark} className="space-y-3">
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-black text-slate-900">{group.label}</h2>
                <Badge tone="slate">{group.examples.length}</Badge>
                {group.benchmark === "vulngym" ? (
                  <span className="text-[10px] text-slate-400">静态定位 + 官方 label 打分</span>
                ) : (
                  <span className="text-[10px] text-slate-400">任务卡片 · 需镜像</span>
                )}
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {[...group.examples]
                  .sort((a, b) => Number(a.status !== "hit") - Number(b.status !== "hit"))
                  .map((example) => (
                  <ExampleCard key={`${group.benchmark}-${example.id}-${example.run}`} example={example} benchmark={group.benchmark} />
                ))}
              </div>
            </section>
          ))}
        </>
      )}
    </div>
  );
};
