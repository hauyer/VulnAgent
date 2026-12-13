import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Coins, Gauge, RefreshCw, ShieldAlert } from "lucide-react";
import { formatCenterTotal, formatTokenUsage, usageConsistencyProblems } from "../../usage.js";
import { cx } from "./ui.js";

interface UsageRow {
  model: string | null;
  operation: string | null;
  logical_calls: number | null;
  http_attempts: number;
  settled_attempts: number;
  pending_attempts: number;
  released_attempts: number;
  metered_calls: number;
  unknown_usage_calls: number;
  known_total_tokens: number;
  total_tokens: number | null;
  usage_state: "complete" | "partial" | "unknown";
  estimated_cost: string | null;
  estimated_currency: string | null;
  actual_cost: string | null;
  actual_currency: string | null;
  reconciled: boolean;
}

interface ManifestRow {
  source: string | null;
  run_id: string | null;
  schema: string | null;
  legacy: boolean;
  known_total_tokens: number | null;
  total_tokens: number | null;
  usage_state: string;
  billing: {
    estimated_cost: number | null;
    estimated_currency: string | null;
    actual_charged_points: number | null;
    reconciled: boolean;
  };
}

interface QuotaRow {
  scope: string;
  calls_left: number;
  bytes_left: number;
  tokens_left: number | null;
  calls_limit: number;
  bytes_limit: number;
  tokens_limit: number;
  tokens_settled?: number;
  tokens_inflight?: number;
  tokens_pending_reconciliation?: number;
  tokens_available?: number | null;
}

interface AgentRow {
  agent: string;
  http_attempts: number;
  metered_calls: number;
  unknown_usage_calls: number;
  pending_attempts: number;
  known_total_tokens: number;
}

interface UnresolvedRow {
  id: string;
  state: string;
  reason: string | null;
  created_at: string;
  metadata: Record<string, unknown>;
}

interface UsageCenterPayload {
  schema: string;
  generated_at: string;
  policy: Record<string, boolean>;
  ledger: {
    available: boolean;
    path: string;
    quotas: QuotaRow[];
    attempt_states: Record<string, number>;
    unresolved: UnresolvedRow[];
  };
  models: UsageRow[];
  agents: AgentRow[];
  manifests: ManifestRow[];
  totals: {
    known_total_tokens: number;
    total_tokens: number | null;
    usage_state: string;
    http_attempts: number;
    pending_attempts: number;
    unknown_usage_calls: number;
  };
  enforcement?: Record<string, string>;
  notes: string[];
}

const STATE_STYLE: Record<string, string> = {
  complete: "bg-emerald-50 text-emerald-700 border-emerald-200",
  partial: "bg-amber-50 text-amber-800 border-amber-200",
  unknown: "bg-slate-100 text-slate-600 border-slate-200",
};

const STATE_LABEL: Record<string, string> = {
  complete: "完整计量",
  partial: "部分计量",
  unknown: "用量未知",
};

export const UsageCenter: React.FC = () => {
  const [data, setData] = useState<UsageCenterPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [reconcileNote, setReconcileNote] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/usage?manifest_limit=20");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setData(await res.json());
      setError(null);
    } catch (err) {
      setData(null);
      setError(err instanceof Error ? err.message : "加载失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const reconcile = useCallback(
    async (attemptId: string) => {
      const input = window.prompt(
        "按平台账单填写该请求的 Token 数（只填真实观测值）", "0");
      if (input === null) return;
      const tokens = Number(input);
      if (!Number.isInteger(tokens) || tokens < 0) {
        setReconcileNote("Token 必须是非负整数，未提交。");
        return;
      }
      try {
        const res = await fetch("/api/usage/reconcile", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ attempt_id: attemptId, tokens, source: "usage-center" }),
        });
        const body = await res.json().catch(() => ({}));
        setReconcileNote(
          res.ok
            ? `已核对 ${attemptId}：${tokens} Token`
            : `核对失败：${body?.detail ?? res.status}`);
        if (res.ok) await load();
      } catch (err) {
        setReconcileNote(err instanceof Error ? err.message : "核对失败");
      }
    },
    [load],
  );

  const totals = data?.totals;
  const totalDisplay = totals
    ? formatCenterTotal({
        known_total_tokens: totals.known_total_tokens,
        total_tokens: totals.total_tokens,
        usage_state:
          totals.usage_state === "complete" ||
          totals.usage_state === "partial" ||
          totals.usage_state === "inconsistent"
            ? totals.usage_state
            : "unknown",
      })
    : "—";
  const consistency = data
    ? usageConsistencyProblems({
        models: data.models,
        totals: data.totals,
        ledger: data.ledger,
      })
    : [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-base font-black text-slate-900">模型用量中心</h2>
          <p className="mt-1 max-w-2xl text-[11px] leading-relaxed text-slate-500">
            只展示账本与 Manifest 真实记录的事实。未知保持未知，本地估算与平台扣点分列，不做加总。
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-[10px] font-bold text-slate-500 hover:border-teal-300 hover:text-teal-700"
        >
          <RefreshCw className={cx("h-3.5 w-3.5", loading && "animate-spin")} />
          刷新
        </button>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
          <AlertTriangle className="h-4 w-4" />
          用量接口不可用：{error}
        </div>
      )}

      {consistency.length > 0 && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-2.5 text-[11px] text-amber-900">
          <div className="flex items-center gap-2 font-bold">
            <AlertTriangle className="h-4 w-4" />
            页面与账本不一致，请以账本为准
          </div>
          <ul className="mt-1 space-y-0.5">
            {consistency.map((problem) => (
              <li key={problem}>· {problem}</li>
            ))}
          </ul>
        </div>
      )}

      {reconcileNote && (
        <div className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-[11px] text-slate-600">
          {reconcileNote}
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Metric label="总量（已知）" value={totalDisplay} hint={`状态：${STATE_LABEL[totals?.usage_state ?? "unknown"] ?? "用量未知"}`} />
        <Metric label="HTTP 尝试" value={String(totals?.http_attempts ?? "—")} hint="每次重试单独计数" />
        <Metric label="待核对请求" value={String(totals?.pending_attempts ?? "—")} hint="超时/取消不退还额度" />
        <Metric label="未计量调用" value={String(totals?.unknown_usage_calls ?? "—")} hint="按未知处理，不当作 0" />
      </div>

      <section className="rounded-2xl border border-slate-200 bg-white">
        <header className="flex items-center gap-2 border-b border-slate-100 px-4 py-3">
          <Gauge className="h-4 w-4 text-teal-600" />
          <h3 className="text-xs font-black text-slate-800">按模型 / 操作</h3>
        </header>
        {data && data.models.length === 0 ? (
          <p className="px-4 py-6 text-center text-[11px] text-slate-500">
            账本中还没有任何远程调用记录。能力开关默认关闭，这通常是预期状态。
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-[11px]">
              <thead className="bg-slate-50/80 text-[10px] uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-4 py-2 font-bold">模型</th>
                  <th className="px-4 py-2 font-bold">操作</th>
                  <th className="px-4 py-2 font-bold">逻辑调用</th>
                  <th className="px-4 py-2 font-bold">HTTP 尝试</th>
                  <th className="px-4 py-2 font-bold">已知 Token</th>
                  <th className="px-4 py-2 font-bold">状态</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(data?.models ?? []).map((row, index) => (
                  <tr key={`${row.model}-${row.operation}-${index}`}>
                    <td className="px-4 py-2 font-mono text-slate-700">{row.model ?? "未知模型"}</td>
                    <td className="px-4 py-2 text-slate-600">{row.operation ?? "—"}</td>
                    <td className="px-4 py-2 font-mono text-slate-600">{row.logical_calls ?? "—"}</td>
                    <td className="px-4 py-2 font-mono text-slate-600">
                      {row.http_attempts}
                      {row.pending_attempts > 0 && (
                        <span className="ml-1 text-amber-700">({row.pending_attempts} 待核对)</span>
                      )}
                    </td>
                    <td className="px-4 py-2 font-mono text-slate-700">
                      {formatTokenUsage({
                        usage_state: row.usage_state,
                        total_tokens: row.total_tokens,
                        known_total_tokens: row.known_total_tokens,
                      })}
                    </td>
                    <td className="px-4 py-2">
                      <span
                        className={cx(
                          "inline-flex rounded-full border px-2 py-0.5 text-[9px] font-bold",
                          STATE_STYLE[row.usage_state] ?? STATE_STYLE.unknown,
                        )}
                      >
                        {STATE_LABEL[row.usage_state] ?? "用量未知"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white">
        <header className="flex items-center gap-2 border-b border-slate-100 px-4 py-3">
          <Gauge className="h-4 w-4 text-indigo-500" />
          <h3 className="text-xs font-black text-slate-800">按 Agent 归因</h3>
          <span className="ml-auto text-[9px] text-slate-400">
            运行时声明，非按时间推断
          </span>
        </header>
        {data && data.agents.length === 0 ? (
          <p className="px-4 py-6 text-center text-[11px] text-slate-500">
            还没有带 Agent 身份的调用记录。
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-[11px]">
              <thead className="bg-slate-50/80 text-[10px] uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-4 py-2 font-bold">Agent</th>
                  <th className="px-4 py-2 font-bold">HTTP 尝试</th>
                  <th className="px-4 py-2 font-bold">已计量</th>
                  <th className="px-4 py-2 font-bold">未知用量</th>
                  <th className="px-4 py-2 font-bold">待核对</th>
                  <th className="px-4 py-2 font-bold">已知 Token</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(data?.agents ?? []).map((row) => (
                  <tr key={row.agent}>
                    <td className="px-4 py-2 font-mono text-slate-700">{row.agent}</td>
                    <td className="px-4 py-2 font-mono text-slate-600">{row.http_attempts}</td>
                    <td className="px-4 py-2 font-mono text-slate-600">{row.metered_calls}</td>
                    <td className="px-4 py-2 font-mono text-slate-600">{row.unknown_usage_calls}</td>
                    <td className="px-4 py-2 font-mono text-slate-600">{row.pending_attempts}</td>
                    <td className="px-4 py-2 font-mono text-slate-700">
                      {row.known_total_tokens.toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {data && data.ledger.unresolved.length > 0 && (
        <section className="rounded-2xl border border-amber-200 bg-white">
          <header className="flex items-center gap-2 border-b border-amber-100 px-4 py-3">
            <AlertTriangle className="h-4 w-4 text-amber-600" />
            <h3 className="text-xs font-black text-slate-800">待人工对账请求</h3>
            <span className="ml-auto text-[9px] text-slate-400">
              核对完成前不会继续新增付费调用
            </span>
          </header>
          <ul className="divide-y divide-slate-100">
            {data.ledger.unresolved.map((row) => (
              <li key={row.id} className="flex flex-wrap items-center gap-2 px-4 py-2">
                <span className="truncate font-mono text-[10px] text-slate-600">{row.id}</span>
                <span className="rounded-full border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[9px] font-bold text-amber-800">
                  {row.state === "pending_reconciliation" ? "待核对" : "未知用量"}
                </span>
                <span className="text-[10px] text-slate-500">
                  {String(row.metadata.model ?? "未知模型")} · {String(row.metadata.agent ?? "未归因")}
                  {row.reason ? ` · ${row.reason}` : ""}
                </span>
                <button
                  type="button"
                  onClick={() => void reconcile(row.id)}
                  className="ml-auto rounded-lg border border-slate-200 px-2 py-0.5 text-[10px] font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
                >
                  填入账单 Token
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      <div className="grid gap-3 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 bg-white">
          <header className="flex items-center gap-2 border-b border-slate-100 px-4 py-3">
            <Coins className="h-4 w-4 text-amber-600" />
            <h3 className="text-xs font-black text-slate-800">预算余量</h3>
            <span className="ml-auto text-[9px] text-slate-400">
              {data?.ledger.available ? data.ledger.path : "账本未创建"}
            </span>
          </header>
          {data && data.ledger.quotas.length === 0 ? (
            <p className="px-4 py-6 text-center text-[11px] text-slate-500">暂无配额记录。</p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {(data?.ledger.quotas ?? []).map((quota) => (
                <li key={quota.scope} className="flex items-center justify-between gap-3 px-4 py-2">
                  <span className="truncate font-mono text-[10px] text-slate-600">{quota.scope}</span>
                  <span className="shrink-0 font-mono text-[10px] text-slate-700">
                    请求 {quota.calls_left}/{quota.calls_limit < 0 ? "?" : quota.calls_limit}
                    {" · "}字节 {quota.bytes_left}/{quota.bytes_limit < 0 ? "?" : quota.bytes_limit}
                    {quota.tokens_left !== null &&
                      ` · Token ${quota.tokens_left}/${quota.tokens_limit < 0 ? "?" : quota.tokens_limit}`}
                    {!!quota.tokens_inflight &&
                      ` · 在途 ${quota.tokens_inflight}`}
                    {!!quota.tokens_pending_reconciliation &&
                      ` · 待核对 ${quota.tokens_pending_reconciliation}`}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white">
          <header className="flex items-center gap-2 border-b border-slate-100 px-4 py-3">
            <ShieldAlert className="h-4 w-4 text-slate-500" />
            <h3 className="text-xs font-black text-slate-800">远程授权与边界</h3>
          </header>
          <ul className="space-y-1.5 px-4 py-3 text-[11px] text-slate-600">
            <li>远程调用总开关：{data?.policy.remote_model_calls_enabled ? "已开启" : "关闭"}</li>
            <li>向量化：{data?.policy.remote_embedding_enabled ? "已授权" : "未授权"}</li>
            <li>精排：{data?.policy.remote_rerank_enabled ? "已授权" : "未授权"}</li>
            <li>源码出境：{data?.policy.remote_code_upload_enabled ? "已授权" : "未授权"}</li>
            <li>预算强制：{data?.policy.model_budget_enforced ? "开启" : "关闭"}</li>
            <li>
              请求/字节配额：
              {data?.enforcement?.requests === "enforced_pre_send"
                ? "发送前硬限制"
                : "未知"}
            </li>
            <li>
              Token 配额：
              {data?.enforcement?.tokens === "enforced_post_hoc"
                ? "按服务端回报事后扣减，超额即阻断下一次请求"
                : "未知"}
            </li>
            <li>平台点数：{data?.enforcement?.platform_points === "not_reconciled" ? "未接入平台对账" : "未知"}</li>
          </ul>
          <div className="border-t border-slate-100 px-4 py-2">
            {(data?.notes ?? []).map((note) => (
              <p key={note} className="text-[10px] leading-relaxed text-slate-500">
                · {note}
              </p>
            ))}
          </div>
        </section>
      </div>

      <section className="rounded-2xl border border-slate-200 bg-white">
        <header className="flex items-center gap-2 border-b border-slate-100 px-4 py-3">
          <h3 className="text-xs font-black text-slate-800">最近 Manifest 用量</h3>
          <span className="ml-auto text-[9px] text-slate-400">按修改时间倒序，最多 20 条</span>
        </header>
        {data && data.manifests.length === 0 ? (
          <p className="px-4 py-6 text-center text-[11px] text-slate-500">没有可读的 Manifest。</p>
        ) : (
          <ul className="divide-y divide-slate-100">
            {(data?.manifests ?? []).map((row, index) => (
              <li key={`${row.source}-${index}`} className="px-4 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="truncate font-mono text-[10px] text-slate-600">
                    {row.source ?? row.run_id ?? "未知来源"}
                  </span>
                  <span
                    className={cx(
                      "rounded-full border px-1.5 py-0.5 text-[9px] font-bold",
                      STATE_STYLE[row.usage_state] ?? STATE_STYLE.unknown,
                    )}
                  >
                    {STATE_LABEL[row.usage_state] ?? "用量未知"}
                  </span>
                  {row.legacy && (
                    <span className="rounded-full border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[9px] font-bold text-slate-500">
                      早于 model-usage/2
                    </span>
                  )}
                  <span className="ml-auto font-mono text-[10px] text-slate-700">
                    {row.total_tokens !== null
                      ? row.total_tokens.toLocaleString()
                      : row.known_total_tokens !== null
                        ? `至少 ${row.known_total_tokens.toLocaleString()}`
                        : "未获得计量数据"}
                  </span>
                </div>
                <p className="mt-1 text-[9px] text-slate-400">
                  本地估算{" "}
                  {row.billing.estimated_cost !== null
                    ? `${row.billing.estimated_cost} ${row.billing.estimated_currency ?? ""}`
                    : "未估算"}{" "}
                  · 平台扣点{" "}
                  {row.billing.actual_charged_points !== null
                    ? `${row.billing.actual_charged_points} 点`
                    : "未获得"}{" "}
                  · {row.billing.reconciled ? "已对账" : "未对账"}
                </p>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
};

const Metric: React.FC<{ label: string; value: string; hint: string }> = ({ label, value, hint }) => (
  <div className="rounded-2xl border border-slate-200 bg-white px-4 py-3">
    <div className="text-[10px] font-bold uppercase tracking-wide text-slate-400">{label}</div>
    <div className="mt-1 font-mono text-lg font-black text-slate-900">{value}</div>
    <div className="mt-0.5 text-[9px] text-slate-400">{hint}</div>
  </div>
);

export default UsageCenter;
