/**
 * Model-usage presentation contract (COST-05 / COST-17).
 *
 * The backend distinguishes "the provider reported zero" (`total_tokens === 0`)
 * from "the provider reported nothing" (`total_tokens === null`). The UI must
 * keep that distinction: rendering an unknown as `0` is the exact failure the
 * cost audit found in the manifests.
 */

export type UsageState = "complete" | "partial" | "unknown" | "inconsistent";

export interface ModelUsageSummary {
  model: string;
  provider: string;
  logical_calls: number;
  http_attempts: number | null;
  successful_responses: number | null;
  retries: number;
  known_total_tokens: number;
  total_tokens: number | null;
  unknown_usage_calls: number;
  usage_state: UsageState;
  estimated_cost: string | null;
  estimated_currency: string | null;
  actual_cost: string | null;
  actual_currency: string | null;
  reconciled: boolean;
}

/** Human-readable token count that never turns "unknown" into zero. */
export function formatTokenUsage(
  usage: Pick<ModelUsageSummary, "usage_state" | "total_tokens" | "known_total_tokens">,
): string {
  if (usage.usage_state === "inconsistent") {
    return "计量冲突";
  }
  if (usage.usage_state === "complete" && usage.total_tokens !== null) {
    return usage.total_tokens.toLocaleString();
  }
  if (usage.known_total_tokens > 0) {
    return `至少 ${usage.known_total_tokens.toLocaleString()}`;
  }
  if (usage.usage_state === "complete" && usage.total_tokens === 0) {
    return "0";
  }
  return "未获得计量数据";
}

/**
 * Local estimate and platform charge are different units. Show them side by
 * side; never add them, and never imply reconciliation that did not run.
 */
export function formatBilling(
  usage: Pick<
    ModelUsageSummary,
    "estimated_cost" | "estimated_currency" | "actual_cost" | "actual_currency" | "reconciled"
  >,
): string {
  const estimated =
    usage.estimated_cost !== null && usage.estimated_currency !== null
      ? `${usage.estimated_cost} ${usage.estimated_currency}`
      : "未估算";
  const actual =
    usage.actual_cost !== null && usage.actual_currency !== null
      ? `${usage.actual_cost} ${usage.actual_currency}`
      : "未获得";
  const reconciliation = usage.reconciled ? "已对账" : "未对账";
  return `本地估算 ${estimated} · 平台扣点 ${actual} · ${reconciliation}`;
}

export interface UsageTotalsLike {
  known_total_tokens: number;
  total_tokens: number | null;
  usage_state: UsageState;
}

/**
 * Aggregate banner for the usage center. A definite total is shown only when
 * every recorded call was metered; otherwise the known sum is a lower bound.
 */
export function formatCenterTotal(totals: UsageTotalsLike): string {
  if (totals.usage_state === "inconsistent") {
    return "计量冲突";
  }
  if (totals.total_tokens !== null) {
    return totals.total_tokens.toLocaleString();
  }
  if (totals.known_total_tokens > 0) {
    return `至少 ${totals.known_total_tokens.toLocaleString()}`;
  }
  return "未获得计量数据";
}

export interface UsageCenterLike {
  models: Array<{
    known_total_tokens: number;
    http_attempts: number;
    pending_attempts: number;
    usage_state: string;
  }>;
  totals: {
    known_total_tokens: number;
    total_tokens: number | null;
    usage_state: string;
    http_attempts: number;
    pending_attempts: number;
    unknown_usage_calls: number;
  };
  ledger?: { attempt_states?: Record<string, number>; available?: boolean };
}

/**
 * Cross-check the page against the ledger it read.
 *
 * The banner is built from `totals` while the table is built from `models`; if
 * they disagree the page is showing two different facts and must say so instead
 * of picking one silently. Returns human-readable problems, empty when clean.
 */
export function usageConsistencyProblems(payload: UsageCenterLike): string[] {
  const problems: string[] = [];
  const known = payload.models.reduce(
    (sum, row) => sum + (row.known_total_tokens || 0), 0);
  if (known !== payload.totals.known_total_tokens) {
    problems.push(
      `明细合计 ${known} 与总计 ${payload.totals.known_total_tokens} 不一致`);
  }
  const attempts = payload.models.reduce(
    (sum, row) => sum + (row.http_attempts || 0), 0);
  if (attempts !== payload.totals.http_attempts) {
    problems.push(
      `明细请求数 ${attempts} 与总计 ${payload.totals.http_attempts} 不一致`);
  }
  const pending = payload.models.reduce(
    (sum, row) => sum + (row.pending_attempts || 0), 0);
  if (pending !== payload.totals.pending_attempts) {
    problems.push(
      `明细待核对 ${pending} 与总计 ${payload.totals.pending_attempts} 不一致`);
  }
  if (payload.totals.usage_state === "complete" && pending > 0) {
    problems.push("存在待核对请求时不能标记为完整");
  }
  const states = payload.ledger?.attempt_states;
  if (states) {
    const ledgerPending = (states.reserved || 0) + (states.pending_reconciliation || 0);
    const ledgerUnknown = states.settled_unmetered || 0;
    if (payload.ledger?.available && ledgerPending !== payload.totals.pending_attempts) {
      problems.push(
        `账本未结算 ${ledgerPending} 与页面 ${payload.totals.pending_attempts} 不一致`);
    }
    if (payload.ledger?.available && ledgerUnknown !== payload.totals.unknown_usage_calls) {
      problems.push(
        `账本未知用量 ${ledgerUnknown} 与页面 ${payload.totals.unknown_usage_calls} 不一致`);
    }
  }
  return problems;
}
