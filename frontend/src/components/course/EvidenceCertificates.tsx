import React, { useState } from "react";
import {
  BadgeCheck,
  ChevronDown,
  ChevronRight,
  FileTerminal,
  GitBranch,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import {
  CertificateAuditEntry,
  CertificateAuditProjection,
  CourseDeliveryCaseDetail,
  PatchCertificateRecord,
  PatchCertificatesProjection,
  TaskCertificatesProjection,
} from "../../types.js";
import { Badge, CopyText, Tone, cx, shortSha } from "./ui.js";

const bucketTone = (status?: string | null): Tone => {
  if (status === "complete" || status === "executed" || status === "supported") return "green";
  if (status === "partial" || status === "ablated" || status === "uncertain") return "amber";
  if (status === "failed" || status === "refuted") return "red";
  return "slate";
};

const bucketLabel = (status?: string | null): string => {
  if (status === "complete") return "complete";
  if (status === "partial") return "partial";
  if (status === "unavailable") return "unavailable";
  return status ?? "unknown";
};

export const CertificateBadge: React.FC<{
  status?: string | null;
  className?: string;
  dot?: boolean;
}> = ({ status, className, dot = true }) => (
  <Badge tone={bucketTone(status)} dot={dot} className={className}>
    {bucketLabel(status)}
  </Badge>
);

const KeyValue: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <div className="min-w-0">
    <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-slate-400">{label}</div>
    <div className="mt-0.5 truncate text-[11px] font-semibold text-slate-800">{children}</div>
  </div>
);

const fmtNumber = (value?: number | null, suffix = ""): string =>
  typeof value === "number" ? `${value}${suffix}` : "—";

/** Collapsible hash card for one `execution-certificate/1` payload. */
export const ExecutionCertificateCard: React.FC<{ entry: CertificateAuditEntry }> = ({ entry }) => {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-3">
      <div className="flex flex-wrap items-center gap-2">
        <CertificateBadge status={entry.status} />
        <span className="font-mono text-[10px] font-bold text-slate-700">{shortSha(entry.run_id, 18)}</span>
        <span className="text-[10px] text-slate-500">复现 {fmtNumber(entry.repro_count)} 次</span>
        <span className="text-[10px] text-slate-500">
          vuln→fix {fmtNumber(entry.vul_exit)}→{fmtNumber(entry.fix_exit)}
        </span>
        {entry.judge_passed != null && (
          <Badge tone={entry.judge_passed ? "green" : "red"} className="ml-auto">
            judge {entry.judge_passed ? "passed" : "failed"}
          </Badge>
        )}
        <button
          type="button"
          onClick={() => setOpen((value) => !value)}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2 py-1 text-[10px] font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
        >
          {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
          哈希明细
        </button>
      </div>
      {open && (
        <div className="mt-2 grid gap-2 border-t border-slate-100 pt-2 sm:grid-cols-2">
          <KeyValue label="run_id">
            {entry.run_id ? <CopyText value={entry.run_id} label={shortSha(entry.run_id, 22)} /> : "—"}
          </KeyValue>
          <KeyValue label="缺失字段">{(entry.missing ?? []).join(", ") || "无"}</KeyValue>
          <KeyValue label="未通过原因">
            {(entry.reasons ?? []).join("；") || "无"}
          </KeyValue>
          <KeyValue label="证书来源">artifacts/certificate_audit_2026-12</KeyValue>
        </div>
      )}
    </div>
  );
};

const DiffPreview: React.FC<{ diff?: string }> = ({ diff }) => {
  if (!diff) return <p className="text-[10px] text-slate-400">无 diff 预览。</p>;
  return (
    <pre className="max-h-52 overflow-auto rounded-lg bg-slate-900 p-2 font-mono text-[10px] leading-relaxed text-slate-100">
      {diff.slice(0, 4000)}
    </pre>
  );
};

/** Patch regression gate panel for a real `patch-certificate/1`. */
export const PatchRegressionCard: React.FC<{ record: PatchCertificateRecord }> = ({ record }) => {
  const [open, setOpen] = useState(false);
  const gates = record.regression_gates ?? {};
  // Older certificates predate the LSan/anti-pseudofix fields: say "未记录"
  // instead of inventing a pass for a run that never measured them.
  const semantic = (record.semantic_audit ?? {}) as {
    passed?: boolean;
    flags?: unknown;
  };
  const semanticFlags = Array.isArray(semantic.flags) ? semantic.flags.map(String) : [];
  const semanticLabel =
    Object.keys(semantic).length === 0
      ? "未记录"
      : semantic.passed === false
        ? `拦截 ${semanticFlags.join("/") || ""}`.trim()
        : "通过";
  const pct =
    typeof record.ft_baseline === "number" && record.ft_baseline > 0 && typeof record.ft_fixed === "number"
      ? Math.round(((record.ft_fixed - record.ft_baseline) / record.ft_baseline) * 10000) / 100
      : null;
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-3">
      <div className="flex flex-wrap items-center gap-2">
        {record.verified ? (
          <Badge tone="green" dot><ShieldCheck className="h-3 w-3" />verified</Badge>
        ) : (
          <Badge tone="amber" dot><ShieldX className="h-3 w-3" />未通过</Badge>
        )}
        <span className="font-mono text-[10px] font-bold text-slate-700">
          {record.candidate_id ?? record.target ?? "—"}
        </span>
        {record.round && <span className="text-[10px] text-slate-500">{record.round}</span>}
        <button
          type="button"
          onClick={() => setOpen((value) => !value)}
          className="ml-auto inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2 py-1 text-[10px] font-bold text-slate-600 hover:border-teal-300 hover:text-teal-700"
        >
          {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
          回归明细 / diff
        </button>
      </div>
      <div className="mt-2 grid gap-2 sm:grid-cols-4">
        <KeyValue label="PoC before→after">
          {fmtNumber(record.poc_exit_code_before)}→{fmtNumber(record.poc_exit_code_after)}
        </KeyValue>
        <KeyValue label="ft baseline→fixed">
          {fmtNumber(record.ft_baseline)}→{fmtNumber(record.ft_fixed)}
          {pct != null && <span className={cx("ml-1", pct < 0 ? "text-amber-700" : "text-emerald-700")}>({pct}%)</span>}
        </KeyValue>
        <KeyValue label="build identity">
          {record.build_identity_changed ? "已变化" : "未变化"}
        </KeyValue>
        <KeyValue label="LSan / 语义审计">
          {record.leak_check_status ?? "证书未记录"} · {semanticLabel}
        </KeyValue>
      </div>
      {open && (
        <div className="mt-2 space-y-2 border-t border-slate-100 pt-2">
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(gates).map(([gate, passed]) => (
              <Badge key={gate} tone={passed ? "green" : "red"} className="lowercase">
                {gate} {passed ? "pass" : "fail"}
              </Badge>
            ))}
            {Object.keys(gates).length === 0 && (
              <span className="text-[10px] text-slate-400">证书未记录回归门布尔值。</span>
            )}
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <KeyValue label="patch sha256">{shortSha(record.patch_sha256, 24)}</KeyValue>
            <KeyValue label="poc sha256">{shortSha(record.poc_sha256, 24)}</KeyValue>
          </div>
          <DiffPreview diff={record.diff_preview} />
          {record.diff_source && (
            <p className="font-mono text-[9px] text-slate-400">diff: {record.diff_source}</p>
          )}
          {record.certificate_path && (
            <p className="font-mono text-[9px] text-slate-400">{record.certificate_path}</p>
          )}
        </div>
      )}
    </div>
  );
};

/** Case-level evidence panel (certificate badge + hashes + patch gate). */
export const CaseEvidencePanel: React.FC<{ detail: CourseDeliveryCaseDetail | null }> = ({ detail }) => {
  if (!detail) return null;
  const certificate = detail.execution_certificate;
  const patches = detail.patch_certificates;
  // The API already narrows certificates to this case; never widen the list
  // here, otherwise a case would borrow another target's regression evidence.
  const visiblePatches = patches?.certificates ?? [];
  return (
    <div className="space-y-3">
      <div className="rounded-2xl border border-slate-200/80 bg-white p-4">
        <div className="flex flex-wrap items-center gap-2">
          <BadgeCheck className="h-4 w-4 text-teal-700" />
          <h3 className="text-sm font-bold text-slate-900">可验证证据证书</h3>
          {certificate && <CertificateBadge status={certificate.status} />}
          <span className="ml-auto font-mono text-[9px] text-slate-400">
            {patches?.count ?? 0} 张补丁证书（仓库内实测）
          </span>
        </div>
        <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
          徽章与哈希直接投影后端 audit 产物；本页面不重新判定漏洞状态，也不自行计算案例数。
        </p>
        <div className="mt-3">
          {certificate ? (
            <ExecutionCertificateCard entry={certificate} />
          ) : (
            <p className="rounded-xl border border-dashed border-slate-200 px-3 py-4 text-[11px] text-slate-400">
              该案例暂无执行证书（后端返回 unavailable）。
            </p>
          )}
        </div>
      </div>

      <div className="rounded-2xl border border-slate-200/80 bg-white p-4">
        <div className="flex flex-wrap items-center gap-2">
          <FileTerminal className="h-4 w-4 text-indigo-700" />
          <h3 className="text-sm font-bold text-slate-900">补丁回归门（PatchCertificate）</h3>
          {patches?.status ? <CertificateBadge status={patches.status} /> : null}
          <span className="ml-auto font-mono text-[9px] text-slate-400">
            verified {patches?.verified_count ?? 0} / {patches?.count ?? 0}
          </span>
        </div>
        {visiblePatches.length > 0 ? (
          <div className="mt-3 space-y-2">
            {visiblePatches.slice(0, 6).map((record, index) => (
              <PatchRegressionCard key={`${record.certificate_path ?? record.candidate_id}-${index}`} record={record} />
            ))}
          </div>
        ) : (
          <p className="mt-3 rounded-xl border border-dashed border-slate-200 px-3 py-4 text-[11px] text-slate-400">
            {patches?.reason ?? "无补丁证书：补丁验证是显式 opt-in 能力，未开启时不视为已修复。"}
          </p>
        )}
      </div>
    </div>
  );
};

/** Aggregate certificate counters for the overview / benchmark screens. */
export const CertificateStatsCard: React.FC<{
  audit?: CertificateAuditProjection | null;
  patches?: PatchCertificatesProjection | null;
}> = ({ audit, patches }) => {
  const counts = audit?.counts ?? {};
  const total =
    (counts.complete ?? 0) + (counts.partial ?? 0) + (counts.unavailable ?? 0);
  const items = [
    { label: "complete", value: counts.complete ?? 0, tone: "green" as Tone },
    { label: "partial", value: counts.partial ?? 0, tone: "amber" as Tone },
    { label: "unavailable", value: counts.unavailable ?? 0, tone: "slate" as Tone },
  ];
  return (
    <div className="rounded-2xl border border-slate-200/80 bg-white p-4">
      <div className="flex flex-wrap items-center gap-2">
        <GitBranch className="h-4 w-4 text-teal-700" />
        <h3 className="text-sm font-bold text-slate-900">执行证书与补丁回归（后端真实产物）</h3>
        <span className="ml-auto font-mono text-[9px] text-slate-400">
          {audit?.status === "ok" ? `${audit.generated || "—"} · ${total} 例` : "audit 缺失"}
        </span>
      </div>
      <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
        {items.map((item) => (
          <div key={item.label} className="rounded-xl border border-slate-200 bg-slate-50/70 px-3 py-2">
            <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-slate-400">{item.label}</div>
            <div className="mt-0.5 flex items-center gap-1.5">
              <span className="text-lg font-black text-slate-900">{item.value}</span>
              <Badge tone={item.tone} className="px-1.5 py-0 text-[9px]">
                证书
              </Badge>
            </div>
          </div>
        ))}
        <div className="rounded-xl border border-slate-200 bg-slate-50/70 px-3 py-2">
          <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-slate-400">patch verified</div>
          <div className="mt-0.5 text-lg font-black text-slate-900">
            {patches?.verified_count ?? 0}
            <span className="ml-1 text-[10px] font-bold text-slate-400">/ {patches?.count ?? 0}</span>
          </div>
        </div>
      </div>
      <p className="mt-2 text-[10px] leading-relaxed text-slate-500">
        数字来自 artifacts/certificate_audit_2026-12/certificates.json 与
        artifacts/patch_loop_2026-12/**/patch_certificate.json；前端不估算、不补零。
      </p>
    </div>
  );
};

/** Task-level projection served by `/api/tasks/{id}/certificates`. */
export const TaskCertificatesPanel: React.FC<{ data: TaskCertificatesProjection | null }> = ({ data }) => {
  if (!data) return null;
  const execution = data.execution_certificates;
  const patches = data.patch_certificates;
  const lineage = data.stage_lineage;
  return (
    <div className="space-y-3">
      <div className="rounded-2xl border border-slate-200/80 bg-white p-4">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-teal-700" />
          <h3 className="text-sm font-bold text-slate-900">任务证书</h3>
          <span className="ml-auto font-mono text-[9px] text-slate-400">{data.task_id}</span>
        </div>
        <div className="mt-2 flex flex-wrap gap-2">
          <Badge tone="green">complete {execution.counts?.complete ?? 0}</Badge>
          <Badge tone="amber">partial {execution.counts?.partial ?? 0}</Badge>
          <Badge tone="slate">unavailable {execution.counts?.unavailable ?? 0}</Badge>
          <Badge tone={patches.verified_count > 0 ? "green" : "slate"}>
            patch verified {patches.verified_count}/{patches.count}
          </Badge>
        </div>
        <div className="mt-3 space-y-2">
          {execution.certificates.map((item) => (
            <ExecutionCertificateCard
              key={`${item.vulnerability_id}-${item.poc_sha256 ?? ""}`}
              entry={{
                case: item.vulnerability_id,
                status: item.status,
                reasons: item.reasons,
                run_id: item.root_cause_fingerprint,
                vul_exit: item.vul_exit_code,
                fix_exit: item.fix_exit_code,
                repro_count: item.repro_count,
              }}
            />
          ))}
          {execution.certificates.length === 0 && (
            <p className="rounded-xl border border-dashed border-slate-200 px-3 py-4 text-[11px] text-slate-400">
              {execution.reason ?? "本任务没有执行证书。"}
            </p>
          )}
        </div>
      </div>
      {lineage && lineage.stages.length > 0 && (
        <div className="rounded-2xl border border-slate-200/80 bg-white p-4">
          <div className="flex items-center gap-2">
            <GitBranch className="h-4 w-4 text-indigo-700" />
            <h3 className="text-sm font-bold text-slate-900">阶段血缘（消融对照）</h3>
          </div>
          <div className="mt-2 divide-y divide-slate-100">
            {lineage.stages.map((stage) => (
              <div key={stage.stage} className="flex flex-wrap items-center gap-2 py-1.5">
                <span className="font-mono text-[10px] font-bold text-slate-700">{stage.stage}</span>
                <CertificateBadge status={stage.status} />
                <span className="text-[10px] text-slate-500">事件 {stage.events}</span>
                <span className="ml-auto text-[10px] text-slate-500">
                  {stage.elapsed_seconds != null ? `${stage.elapsed_seconds}s` : "耗时未知"}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};