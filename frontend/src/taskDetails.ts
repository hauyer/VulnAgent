import type { DomainEvent, Evidence, ReportResult, VulnerabilityCandidate } from "./types.js";

export interface TaskDetails {
  key: string;
  events: DomainEvent[];
  findings: VulnerabilityCandidate[];
  evidence: Evidence[];
  report: ReportResult | null;
  unavailable: string[];
}

export function emptyDetails(key: string): TaskDetails {
  return { key, events: [], findings: [], evidence: [], report: null, unavailable: [] };
}

// Only the most recent selection can publish. Aborting alone cannot invalidate
// a response whose body is already being decoded, especially on A -> B -> A.
export function createTaskReader(request: typeof fetch = fetch) {
  let active: AbortController | undefined;
  function invalidate() {
    active?.abort();
    active = undefined;
  }

  async function load(taskId: string, key: string, withReport: boolean, publish: (value: TaskDetails) => void) {
    invalidate();
    const controller = new AbortController();
    active = controller;
    const next = emptyDetails(key);
    async function read(part: "events" | "findings" | "evidence" | "report") {
      try {
        const res = await request(`/api/tasks/${encodeURIComponent(taskId)}/${part}`, { signal: controller.signal });
        if (!res.ok) throw new Error("unavailable");
        const data = await res.json();
        if (part === "report") {
          if (data?.task_id !== taskId || (data.content?.task && data.content.task.task_id !== taskId)) {
            throw new Error("wrong task");
          }
          next.report = data;
        } else {
          if (!Array.isArray(data) || !data.every(item => item?.task_id === taskId)) throw new Error("wrong task");
          next[part] = data;
        }
      } catch {
        next.unavailable.push(part);
      }
    }
    await Promise.all([read("events"), read("findings"), read("evidence"), withReport && read("report")]);
    if (active === controller && !controller.signal.aborted) publish(next);
  }
  return { load, invalidate };
}

export function canStopTask(selected: string | undefined, running: string | null, pending: boolean) {
  return Boolean(selected && selected === running && !pending);
}

export function createStopRequest(request: typeof fetch = fetch) {
  let pending: object | null = null;
  return {
    clear() {
      pending = null;
    },
    async send(selected: string | undefined, running: string | null) {
      if (!selected || !canStopTask(selected, running, pending !== null)) return null;
      const token = {};
      pending = token;
      try {
        const response = await request(`/api/tasks/${encodeURIComponent(selected)}/cancel`, { method: "POST" });
        if (pending !== token) return null;
        if (!response.ok) pending = null;
        return response;
      } catch (err) {
        if (pending !== token) return null;
        pending = null;
        throw err;
      }
    },
  };
}
