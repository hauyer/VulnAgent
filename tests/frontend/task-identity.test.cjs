// Run against the same React components and request coordinator used by App.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { buildSync } = require("esbuild");
const { createElement } = require("react");
const { renderToStaticMarkup } = require("react-dom/server");

function compiled(entry) {
  const { outputFiles } = buildSync({
    entryPoints: ["frontend/src/" + entry], bundle: true, write: false,
    platform: "node", format: "cjs", packages: "external", jsx: "automatic",
  });
  const mod = { exports: {} };
  new Function("module", "exports", "require", outputFiles[0].text)(mod, mod.exports, require);
  return mod.exports;
}

const { createTaskReader, createStopRequest, canStopTask } = compiled("taskDetails.ts");
const { CourseRuns } = compiled("components/course/CourseRuns.tsx");
const { CourseOverview } = compiled("components/course/CourseOverview.tsx");

function reply(id, part, version) {
  const row = { task_id: id, version };
  return { ok: true, json: async () => part === "report" ? row : [row] };
}

for (const last of ["B", "A"]) {
  test("late A cannot overwrite selection A -> B" + (last === "A" ? " -> A" : ""), async () => {
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    let version = 1;
    const reader = createTaskReader(async url => {
      const [, , , id, part] = url.split("/");
      const issued = version;
      // Simulate a client that ignores AbortSignal.
      if (issued === 1) await gate;
      return reply(id, part, issued);
    });
    const history = [];
    const publish = value => history.push(value);
    const old = reader.load("A", "first", true, publish);
    version++;
    await reader.load("B", "current", true, publish);
    if (last === "A") {
      version++;
      await reader.load("A", "again", true, publish);
    }
    release();
    await old;
    assert.equal(history.length, version - 1);
    const view = history.at(-1);
    for (const row of [view.events[0], view.findings[0], view.evidence[0], view.report]) {
      assert.deepEqual(row, { task_id: last, version });
    }
  });
}

test("failed or foreign sections never reuse the previous task", async () => {
  const reader = createTaskReader(async url => {
    const [, , , id, part] = url.split("/");
    if (id === "B" && part === "evidence") return { ok: false };
    if (id === "B" && part === "events") return reply("A", part);
    if (id === "B" && part === "report") return {
      ok: true, json: async () => ({ task_id: "B", content: { task: { task_id: "A" } } }),
    };
    return reply(id, part);
  });
  let state;
  await reader.load("A", "A", true, x => { state = x; });
  await reader.load("B", "B", true, x => { state = x; });
  assert.equal(state.findings[0].task_id, "B");
  assert.deepEqual(state.evidence, []);
  assert.deepEqual(state.events, []);
  assert.equal(state.report, null);
  assert.deepEqual(state.unavailable.sort(), ["events", "evidence", "report"]);
});

test("invalidation during body decode prevents publication", async () => {
  const reader = createTaskReader(async url => reply("A", url.split("/").at(-1)));
  const pending = reader.load("A", "old", true, () => assert.fail("stale publication"));
  reader.invalidate();
  await pending;
});

test("stop controls and callback agree on the task and suppress duplicate clicks", async () => {
  const ids = [];
  const stop = createStopRequest(async url => { ids.push(url); return { ok: true }; });
  assert.equal(canStopTask("B", "A", false), false);
  assert.equal(canStopTask("A", "A", true), false);
  await stop.send("B", "A");
  assert.deepEqual(ids, []);
  await Promise.all([stop.send("A", "A"), stop.send("A", "A")]);
  assert.deepEqual(ids, ["/api/tasks/A/cancel"]);
  stop.clear();
  await stop.send("B", "B");
  assert.equal(ids.at(-1), "/api/tasks/B/cancel");
  const task = { task_id: "B", target: { path: "fixture" }, status: "analyzing" };
  function render(runningTaskId) {
    return renderToStaticMarkup(createElement(CourseRuns, {
      tasks: [task], activeTask: task, events: [], findingsCount: 0, evidenceCount: 0,
      isRunning: true, canCancel: true, runningTaskId,
    }));
  }
  assert.doesNotMatch(render("A"), /停止任务/);
  assert.match(render("B"), /停止任务 B/);
});

test("submission thresholds are never presented as course qualification", () => {
  const delivery = {
    counts: { submitted_benchmark: 10, submitted_total: 14, submitted_0day: 4 },
    requirements: { total_benchmark: { required: 10, actual: 10, satisfied: true } },
    distributions: { by_project: {}, by_cwe: {} }, cases: [],
  };
  const render = ledger => renderToStaticMarkup(createElement(CourseOverview, { delivery, ledger }));
  const inventory = render(null);
  assert.match(inventory, /待核验/);
  assert.doesNotMatch(inventory, /已达标|台账条件满足|自主 0day|报送独立/);
  const ledger = {
    source: "course_ledger", qualification_status: "evaluated", counts: { eligible: 10 },
    requirements: { independent_high_risk: { required: 10 } }, course_requirements_met: false,
  };
  assert.match(render(ledger), /台账条件未满足/);
  assert.match(render({ ...ledger, course_requirements_met: true }), /台账条件满足/);
});

test("a historical patch flag cannot render a current approval", () => {
  const { PatchRegressionCard } = compiled("components/course/EvidenceCertificates.tsx");
  const render = (review_status) => renderToStaticMarkup(createElement(PatchRegressionCard, {
    record: { verified: true, candidate_id: "sample", review_status, semantic_audit: { flags: [] } },
  }));
  assert.doesNotMatch(render(undefined), /完整验收通过/);
  assert.match(render("partial"), /部分检查通过/);
  assert.match(render("conflict"), /复核冲突/);
  assert.match(render("verified"), /完整验收通过/);
});

test("historical claim, current acceptance and missing originals stay separate", () => {
  const { PatchRegressionCard } = compiled("components/course/EvidenceCertificates.tsx");
  const record = {
    verified: true,
    candidate_id: "sample",
    review_status: "partial",
    semantic_audit: { flags: [] },
    acceptance_projection: {
      historical_claim: { recorded_verified: true },
      current_acceptance: { review_status: "partial", verified: false, fix_validated: false, reasons: ["missing receipt"] },
      missing_originals: ["behavior_receipt", "poc_sha256"],
    },
  };
  const html = renderToStaticMarkup(createElement(PatchRegressionCard, { record }));
  assert.match(html, /历史声明/);
  assert.match(html, /曾标记通过/);
  assert.match(html, /当前验收/);
  assert.match(html, /缺失原件/);
  assert.match(html, /behavior_receipt/);
  assert.doesNotMatch(html, /完整验收通过/);
});
