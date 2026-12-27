// Usage presentation must never show an unknown as 0 (COST-05).
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { buildSync } = require("esbuild");

function compiled(entry) {
  const { outputFiles } = buildSync({
    entryPoints: ["frontend/src/" + entry], bundle: true, write: false,
    platform: "node", format: "cjs", packages: "external", jsx: "automatic",
  });
  const mod = { exports: {} };
  new Function("module", "exports", "require", outputFiles[0].text)(mod, mod.exports, require);
  return mod.exports;
}

const { formatTokenUsage, formatBilling, formatCenterTotal, usageConsistencyProblems } = compiled("usage.ts");

function summary(overrides = {}) {
  return {
    model: "bge-m3", provider: "gateway",
    logical_calls: 10, http_attempts: 12, successful_responses: 12, retries: 2,
    known_total_tokens: 0, total_tokens: null, unknown_usage_calls: 2,
    usage_state: "partial",
    estimated_cost: null, estimated_currency: null,
    actual_cost: null, actual_currency: null, reconciled: false,
    ...overrides,
  };
}

test("a complete total is shown exactly", () => {
  assert.equal(
    formatTokenUsage(summary({ usage_state: "complete", total_tokens: 122338558 })),
    (122338558).toLocaleString(),
  );
});

test("a verified zero is shown as zero, not as unknown", () => {
  assert.equal(
    formatTokenUsage(summary({ usage_state: "complete", total_tokens: 0 })),
    "0",
  );
});

test("partial metering shows a lower bound", () => {
  assert.equal(
    formatTokenUsage(summary({ usage_state: "partial", known_total_tokens: 10347174 })),
    `至少 ${(10347174).toLocaleString()}`,
  );
});

test("no metering data is never rendered as zero", () => {
  assert.equal(
    formatTokenUsage(summary({ usage_state: "unknown", known_total_tokens: 0 })),
    "未获得计量数据",
  );
  assert.equal(
    formatTokenUsage(summary({ usage_state: "partial", known_total_tokens: 0 })),
    "未获得计量数据",
  );
});

test("contradicting fields are labelled as a conflict", () => {
  assert.equal(
    formatTokenUsage(summary({ usage_state: "inconsistent", total_tokens: 10 })),
    "计量冲突",
  );
});

test("billing keeps estimate and platform points in separate units", () => {
  assert.equal(
    formatBilling(summary({
      estimated_cost: "0.129683", estimated_currency: "USD",
      actual_cost: null, actual_currency: null, reconciled: false,
    })),
    "本地估算 0.129683 USD · 平台扣点 未获得 · 未对账",
  );
  assert.equal(
    formatBilling(summary({})),
    "本地估算 未估算 · 平台扣点 未获得 · 未对账",
  );
});

test("center total only prints a definite number when metering is complete", () => {
  assert.equal(
    formatCenterTotal({ known_total_tokens: 1000, total_tokens: 1000, usage_state: "complete" }),
    (1000).toLocaleString(),
  );
  assert.equal(
    formatCenterTotal({ known_total_tokens: 1000, total_tokens: null, usage_state: "partial" }),
    `至少 ${(1000).toLocaleString()}`,
  );
  assert.equal(
    formatCenterTotal({ known_total_tokens: 0, total_tokens: null, usage_state: "unknown" }),
    "未获得计量数据",
  );
  assert.equal(
    formatCenterTotal({ known_total_tokens: 0, total_tokens: null, usage_state: "inconsistent" }),
    "计量冲突",
  );
});

function center(overrides = {}) {
  return {
    models: [
      { known_total_tokens: 30, http_attempts: 1, pending_attempts: 0, usage_state: "partial" },
      { known_total_tokens: 0, http_attempts: 1, pending_attempts: 1, usage_state: "partial" },
    ],
    totals: {
      known_total_tokens: 30, total_tokens: null, usage_state: "partial",
      http_attempts: 2, pending_attempts: 1, unknown_usage_calls: 0,
    },
    ledger: {
      available: true,
      attempt_states: { settled: 1, pending_reconciliation: 1 },
    },
    ...overrides,
  };
}

test("a page that agrees with its ledger reports no problem", () => {
  assert.deepEqual(usageConsistencyProblems(center()), []);
});

test("detail rows that do not add up to the banner are reported", () => {
  const drifted = center();
  drifted.totals.known_total_tokens = 999;
  const problems = usageConsistencyProblems(drifted);
  assert.equal(problems.length, 1);
  assert.match(problems[0], /明细合计 30 与总计 999 不一致/);
});

test("a complete banner is rejected while reconciliation is still pending", () => {
  const lied = center();
  lied.totals.usage_state = "complete";
  assert.ok(
    usageConsistencyProblems(lied).some((item) => item.includes("不能标记为完整")),
  );
});

test("ledger pending counts must match the page", () => {
  const stale = center();
  stale.ledger.attempt_states = { settled: 2 };
  assert.ok(
    usageConsistencyProblems(stale).some((item) => item.includes("账本未结算")),
  );
});

test("an absent ledger is not treated as zero pending", () => {
  const absent = center({ ledger: { available: false } });
  assert.deepEqual(usageConsistencyProblems(absent), []);
});
