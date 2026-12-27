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
  reviewPresentation,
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

/**
 * One badge vocabulary for patch acceptance.
 *
 * A certificate carrying `verified: true` is NOT enough: `review_status` decides
 * the claim, so a rejection or a conflict is never rendered as a pass.  A
 * simulated record is labelled as simulated regardless of its other flags.
 */
export const PatchReviewBadge: React.FC<{ record: PatchCertificateRecord }> = ({ record }) => {
  const presentation = reviewPresentation(record.review_status, {
    simulated: record.simulated === true,
  });
  return (
    <Badge tone={presentation.tone} dot>
      {presentation.label}
    </Badge>
  );
};

export const projectionWarning = (record: PatchCertificateRecord): string | null => {
  if (record.projection_valid !== false) return null;
  const count = typeof record.original_record_count === "number"
    ? `（原始 ${record.original_record_count} 条）`
    : "";
  return `投影不自洽${count}：已按当前证据重新计算，不沿用历史统计。`;
};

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
        : semantic.passed === true ? "通过" : "未记录";
  const pct =
    typeof record.ft_baseline === "number" && record.ft_baseline > 0 && typeof record.ft_fixed === "number"
      ? Math.round(((record.ft_fixed - record.ft_baseline) / record.ft_baseline) * 10000) / 100
      : null;
  const warning = projectionWarning(record);
  const acceptance = record.behavior_regression?.acceptance;
  const acceptanceTone: Tone =
    acceptance?.status === "verified" && acceptance.accepted
      ? "green"
      : acceptance?.status === "unverified"
        ? "amber"
        : "slate";
  const acceptanceErrors = acceptance?.errors ?? [];
  const projection = record.acceptance_projection;
  const missingOriginals = projection?.missing_originals ?? [];
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-3">
      <div className="flex flex-wrap items-center gap-2">
        <PatchReviewBadge record={record} />
        {record.recorded_verified === true && record.review_status !== "verified" && (
          <Badge tone="slate" className="px-1.5 py-0 text-[9px]">历史记录曾标记通过</Badge>
        )}
        {record.counted_with && (
          <Badge tone="slate" className="px-1.5 py-0 text-[9px]">并入 {shortSha(record.counted_with, 10)}</Badge>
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
      {warning && <p className="mt-2 break-words text-xs text-amber-800">{warning}</p>}
      {acceptance && (
        <div className="mt-2 rounded-lg border border-slate-200 bg-slate-50/70 px-2.5 py-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone={acceptanceTone} className="px-1.5 py-0 text-[9px]">
              严格验收 {acceptance.status}
            </Badge>
            <span className="text-[10px] text-slate-600">
              必测 {acceptance.required_passed ?? 0}/{acceptance.required_total ?? 0} pass · 失败{" "}
              {acceptance.required_failed ?? 0} · 未知 {acceptance.required_unknown ?? 0}
            </span>
            <span className="text-[10px] text-slate-500">
              功能有效 {acceptance.functional_validation ? "true" : "false"}
            </span>
          </div>
          {acceptanceErrors.length > 0 && (
            <p className="mt-1 break-words font-mono text-[9px] text-amber-800">
              {acceptanceErrors.slice(0, 4).join(" · ")}
              {acceptanceErrors.length > 4 ? ` · +${acceptanceErrors.length - 4}` : ""}
            </p>
          )}
        </div>
      )}
      {projection && (
        <div className="mt-2 rounded-lg border border-slate-200 bg-white px-2.5 py-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-slate-600">
            <span>
              <b>历史声明</b>{" "}
              {projection.historical_claim.recorded_verified ? "曾标记通过" : "未声明通过"}
            </span>
            <span>
              <b>当前验收</b> {projection.current_acceptance.review_status}
              {projection.current_acceptance.verified ? " / verified" : " / 不计通过"}
              {projection.current_acceptance.verified
                ? projection.current_acceptance.strict_verified
                  ? " / 严格"
                  : " / 非严格"
                : ""}
            </span>
            <span className={missingOriginals.length ? "text-amber-800" : "text-emerald-700"}>
              <b>缺失原件</b> {missingOriginals.length ? missingOriginals.join("、") : "无"}
            </span>
          </div>
          {projection.current_acceptance.reasons.length > 0 && (
            <p className="mt-1 break-words font-mono text-[9px] text-amber-800">
              {projection.current_acceptance.reasons.slice(0, 4).join(" · ")}
              {projection.current_acceptance.reasons.length > 4
                ? ` · +${projection.current_acceptance.reasons.length - 4}`
                : ""}
            </p>
          )}
        </div>
      )}
      {record.review_status === "conflict" && (
        <p className="mt-2 break-words text-xs text-amber-800">
          同一候选/输入出现互相矛盾的记录，等待人工裁定，不按通过计数。
          {(record.conflicting_records ?? []).length > 0 &&
            ` 冲突记录：${(record.conflicting_records ?? []).map((id) => shortSha(id, 10)).join("、")}`}
        </p>
      )}
      {record.review_reasons?.length ? (
        <p className="mt-2 break-words text-xs text-amber-800">{record.review_reasons.join(" · ")}</p>
      ) : null}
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
          {record.repair_quality?.summary_zh && (
            <KeyValue label="修复质量参考">{record.repair_quality.summary_zh}</KeyValue>
          )}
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
            完整验收 {patches?.policy === "patch-review/2" ? patches.verified_count : "待核"} · 严格原件齐备{" "}
            {patches?.policy === "patch-review/2" ? patches.strict_verified_count ?? "—" : "—"} · 部分检查{" "}
            {patches?.partial_count ?? "—"}
          </span>
        </div>
        {patches?.association === "candidate_input_only" && (
          <p className="mt-2 text-xs text-amber-800">候选和输入一致，交付材料缺少原构建哈希，尚未核对构建身份。</p>
        )}
        {visiblePatches.length > 0 ? (
          <div className="mt-3 space-y-2">
            {visiblePatches.map((record, index) => (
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
  const reviewRows = [
    { label: "原始证书", value: patches?.raw_count },
    { label: "去重记录", value: patches?.count },
    { label: "独立候选", value: patches?.candidate_count },
    { label: "历史通过", value: patches?.historical_verified_count },
    { label: "缺失原件", value: patches?.missing_original_count },
    { label: "部分检查", value: patches?.partial_count },
    { label: "完整通过", value: patches?.verified_count },
    { label: "严格原件齐备", value: patches?.strict_verified_count },
    { label: "冲突", value: patches?.conflict_count },
    { label: "重复", value: patches?.duplicate_count },
    { label: "无法读取", value: patches?.unreadable_count },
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
          <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-slate-400">严格修复验收</div>
          <div className="mt-0.5 text-lg font-black text-slate-900">
            {patches?.policy === "patch-review/2" ? patches.strict_verified_count ?? 0 : "待核"}
            <span className="ml-1 text-[10px] font-bold text-slate-400">项</span>
          </div>
        </div>
      </div>
      <div className="mt-3 grid grid-cols-3 gap-2 sm:grid-cols-5">
        {reviewRows.map((row) => (
          <div key={row.label} className="rounded-lg border border-slate-100 bg-white px-2 py-1.5">
            <div className="text-[9px] text-slate-400">{row.label}</div>
            <div className="font-mono text-[12px] font-bold text-slate-800">
              {typeof row.value === "number" ? row.value : "—"}
            </div>
          </div>
        ))}
      </div>
      <p className="mt-2 text-[10px] leading-relaxed text-slate-500">
        计数全部来自后端投影；「历史通过」只表示旧记录曾声明通过，
        「完整通过」才表示当前证据完整。缺字段显示破折号，不按 0 处理。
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
          <Badge tone={patches.policy === "patch-review/2" && (patches.strict_verified_count ?? 0) > 0 ? "green" : "slate"}>
            完整补丁验收 {patches.policy === "patch-review/2" ? patches.verified_count : "待核"} · 严格{" "}
            {patches.policy === "patch-review/2" ? patches.strict_verified_count ?? "—" : "—"}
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
