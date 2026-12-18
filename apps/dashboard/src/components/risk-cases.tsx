"use client";

import { useId, useState } from "react";
import type { FalsePositiveFeedback } from "@/components/case-verdict-reason";
import { EvidenceLink, ExerciseAssessment } from "@/components/session-investigation";
import { useTimeZone } from "@/components/time-zone-context";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import type { InvestigationInputUpload, InvestigationReport, SessionSelection } from "@/lib/session";
import { cn } from "@/lib/utils";

export type Outcome = "review" | "tp" | "fp";
type Kind = "sessions" | "users";
export type RiskCase = {
  source?: "analyst_report" | null;
  analyst_report?: { id: string; session_id: string; description: string; reporter_id: string; reporter_name: string; reported_at: string } | null;
  number?: number; pending?: boolean;
  fp_reason?: FalsePositiveFeedback["fp_reason"] | null; verdict_note?: string | null;
  brief?: { effect: "succeeded" | "blocked" | "attempted" | "unknown"; confidence: "high" | "medium" | "low" | null; test: string } | null;
  id: string; kind: Kind; identity_kind: "account" | "os_user" | "mixed" | "unknown";
  reported_user: string; hostname: string; product: string; accounts?: string[]; outcome: Outcome;
  archived_at?: string | null; archive_eligible?: boolean;
  workflow_state?: "review" | "investigating" | "closed" | "archived";
  exercise_assessment?: "expected_test" | "possible_test" | "unknown";
  investigation_incomplete?: boolean; waiting_reason?: string;
  opened_at: string; closed_at: string | null; version: number; peak: number | null;
  session_count: number; device_count: number; report_count: number; title: string; summary: string;
  /** Distinct sessions whose events were all imported from agent history. Older backends omit it. */
  history_sessions?: number;
  /** Highest finding severity in the case's latest report. Older backends omit it. */
  severity?: string | null;
  occurrence_count?: number; first_opened_at?: string; last_opened_at?: string;
  review_routing?: Routing | null; routing_status?: "unassigned" | "confirmed" | "changed";
};
type Routing = { kind: "expected_test" | "calibration" | "false_alarm"; run: string; scenario: string; rationale: string;
  sources: { id: string; sha256: string }[]; reviewer?: string; reviewed_at?: string };
type CaseReport = { job_id: string; snapshot_id: string; session_id: string | null; attempt_id: string | null; state: string; report: InvestigationReport | null; input_upload?: InvestigationInputUpload | null;
  reused_from?: { job_id: string; attempt_id: string; snapshot_id: string } | null };
export type ReviewContext = { schema_version: 1; scope: "displayed_page"; case_id: string; case_version: number; offset: number; report_count: number;
  reports: (Pick<CaseReport, "job_id" | "snapshot_id" | "attempt_id" | "state"> & { report_sha256: string | null })[] };
export type CaseDetailData = { case: RiskCase; reports: CaseReport[]; offset: number; has_more: boolean; review_context?: ReviewContext };

const statusBadge: Record<Outcome, { label: string; variant: "warning" | "destructive" | "outline" }> = {
  review: { label: "Needs review", variant: "warning" }, tp: { label: "True positive", variant: "destructive" }, fp: { label: "False positive", variant: "outline" },
};
export const caseBadge = (row: RiskCase) => row.archived_at ? { label: "Archived", variant: "outline" as const }
  : row.outcome !== "review" ? statusBadge[row.outcome]
  : row.workflow_state === "investigating" ? { label: "Investigating", variant: "outline" as const }
  : row.investigation_incomplete ? { label: "Investigation incomplete", variant: "warning" as const }
  : statusBadge[row.outcome];
export const waitingLabels: Record<string, string> = {
  running: "Investigation in progress",
  tenant_disabled: "Investigations are disabled for this organization", scheduling_disabled: "Investigation scheduling is paused",
  readiness_unknown: "Investigation worker readiness is unknown", worker_unavailable: "Investigation worker unavailable",
  selection_capacity: "Waiting for investigation selection capacity", hourly_credits: "Waiting for hourly investigation credits",
  weekly_credits: "Waiting for weekly investigation credits", unresolved_reservation: "Waiting for credit reconciliation",
  limits_unset: "Investigation credit limits need configuration", queued: "Waiting to start the investigation",
};
const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;
type Severity = (typeof SEVERITIES)[number];
const severityOf = (value?: string | null): Severity | null => {
  const key = value === "info" ? "informational" : value?.toLowerCase();
  return SEVERITIES.find((item) => item === key) ?? null;
};
export const highestSeverity = (values: (string | null | undefined)[]) =>
  values.map(severityOf).filter((value): value is Severity => value !== null).sort((a, b) => SEVERITIES.indexOf(a) - SEVERITIES.indexOf(b))[0] ?? null;

/** Imported history is never investigated automatically, so these cases exist only after an analyst request. */
export function historyLabel(row: Pick<RiskCase, "history_sessions" | "session_count">) {
  const history = row.history_sessions;
  if (!Number.isInteger(history) || !history || history < 0 || !Number.isInteger(row.session_count)) return null;
  return history === row.session_count ? "Historical" : history < row.session_count ? "Includes history" : null;
}

export function HistoryBadge({ row }: { row: Pick<RiskCase, "history_sessions" | "session_count"> }) {
  const label = historyLabel(row);
  return label ? <Badge variant="outline">{label}</Badge> : null;
}

export function SeverityBadge({ value }: { value?: string | null }) {
  const severity = severityOf(value);
  return severity ? <Badge variant={severity} className="capitalize">{severity === "informational" ? "Info" : severity}</Badge> : null;
}

const STAMP = "\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?Z";
const STEP_TIME = new RegExp(`^(${STAMP})(?:\\s*[–-]\\s*(${STAMP}))?:\\s+([\\s\\S]+)$`);
/** A stamp with more than millisecond precision, which some engines refuse to parse, reduced to milliseconds. */
export const stampTime = (value: string) => value.replace(/(\.\d{3})\d+Z$/, "$1Z");
/**
 * Investigation steps can start with the recorded time ("<start>[–<end>]: <text>"). Split it off for display,
 * keeping the raw stamps for `datetime`. Text without a valid leading stamp is returned unchanged.
 */
export function splitStepTime(description: string) {
  const match = description.match(STEP_TIME);
  const valid = match && Number.isFinite(Date.parse(stampTime(match[1]))) && (!match[2] || Number.isFinite(Date.parse(stampTime(match[2]))));
  return { text: valid ? match[3] : description, start: valid ? match[1] : null, end: valid ? match[2] ?? null : null };
}

function reportTimeline(report: InvestigationReport) {
  if (report.timeline?.length) return report.timeline.map((entry) => ({ ...entry, evidence: report.evidence ?? [] }));
  return report.findings.flatMap((finding) => (finding.timeline ?? []).map((entry) => ({ ...entry, evidence: finding.evidence })));
}

export function CaseReportView({ report, sessionId, selection }: { report: InvestigationReport; sessionId: string | null; selection: SessionSelection }) {
  const [selectedStep, setSelectedStep] = useState<number | null>(null);
  const evidenceId = useId();
  const { dateTime } = useTimeZone();
  const timeline = reportTimeline(report);
  const steps = timeline.map((entry) => ({ ...entry, ...splitStepTime(entry.description) }));
  const selected = selectedStep === null ? null : steps[selectedStep];
  return <div className="min-w-0 space-y-5">
    <section aria-label="What happened" className="space-y-2">
      <h4 className="text-sm font-semibold">What happened</h4>
      <p className="max-w-3xl whitespace-pre-wrap break-words text-sm">{report.summary || "No summary recorded."}</p>
    </section>
    <ExerciseAssessment report={report} sessionId={sessionId} selection={selection} />
    {report.impact?.potential && <section aria-label="Why this matters" className="space-y-1 rounded-md border border-primary/20 bg-primary/5 p-3 text-sm">
      <h4 className="font-semibold">Why this matters</h4>
      <p className="text-xs text-muted-foreground">Potential impact</p>
      <p className="max-w-3xl whitespace-pre-wrap break-words">{report.impact.potential}</p>
    </section>}
    {steps.length > 0 && <section aria-label="Recorded sequence" className="space-y-3">
      <h4 className="text-sm font-semibold">{report.status === "finding" ? "Attack path" : "Activity sequence"}</h4>
      <ol aria-label="Case timeline" className={cn("grid gap-3", steps.every((step) => step.text.length <= 180) && "sm:grid-cols-3")}>
        {steps.map((step, index) => <li key={index} className="min-w-0">
          <button type="button" aria-label={`View evidence for step ${index + 1}`} aria-expanded={selectedStep === index}
            aria-controls={evidenceId} onClick={() => setSelectedStep(selectedStep === index ? null : index)}
            className={cn("flex h-full w-full min-w-0 flex-col gap-2 rounded-md border p-3 text-left text-sm hover:bg-muted focus-visible:outline-2 focus-visible:outline-ring",
              selectedStep === index ? "border-primary bg-primary/5" : "bg-card")}>
            <span className="text-xs font-semibold text-primary">Step {index + 1}</span>
            {step.start && <span className="text-xs text-muted-foreground"><time dateTime={step.start}>{dateTime(stampTime(step.start))}</time>
              {step.end && <> to <time dateTime={step.end}>{dateTime(stampTime(step.end))}</time></>}</span>}
            <span className="whitespace-pre-wrap [overflow-wrap:anywhere]">{step.text}</span>
            <span className="mt-auto pt-1 text-xs font-medium text-primary underline underline-offset-4">View evidence</span>
          </button>
        </li>)}
      </ol>
      {selected && <section id={evidenceId} aria-label={`Evidence for step ${selectedStep! + 1}`} className="space-y-3 rounded-md border bg-muted/40 p-3 text-sm">
        <h5 className="font-semibold">Evidence for step {selectedStep! + 1}</h5>
        <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{selected.description}</p>
        {selected.evidence_indices.length > 0 ? <ul className="space-y-2 text-xs">
          {[...new Set(selected.evidence_indices)].map((reference) => <li key={reference} className="[overflow-wrap:anywhere]">
            {selected.evidence[reference] ? <EvidenceLink citation={selected.evidence[reference]} sessionId={sessionId} pin={selection} /> : "Evidence reference unavailable"}
          </li>)}
        </ul> : <p className="text-xs text-muted-foreground">No evidence references recorded for this step.</p>}
      </section>}
    </section>}
    {report.recommendations && report.recommendations.length > 0 && <section aria-label="Next steps" className="space-y-2">
      <h4 className="text-sm font-semibold">Next steps</h4>
      <ol className="list-decimal space-y-2 pl-5 text-sm">{report.recommendations.map((recommendation, index) =>
        <li key={index} className="max-w-3xl break-words"><p className="font-medium">{recommendation.action}</p>
          {recommendation.rationale && <p className="text-muted-foreground">{recommendation.rationale}</p>}</li>)}</ol>
    </section>}
    {(report.conclusion || report.authorization || report.impact?.observed || report.limitations?.length) && <details className="space-y-3 border-t pt-3 text-sm">
      <summary className="cursor-pointer font-medium text-primary">Sources and limitations</summary>
      {report.conclusion && <p className="whitespace-pre-wrap break-words">{report.conclusion}</p>}
      {report.authorization && <div className="space-y-1"><h5 className="font-semibold">Task authorization</h5>
        <p className="whitespace-pre-wrap break-words">{report.authorization.assessment}</p></div>}
      {report.impact?.observed && <div className="space-y-1"><h5 className="font-semibold">Recorded outcome</h5>
        <p className="whitespace-pre-wrap break-words">{report.impact.observed}</p></div>}
      {report.limitations && report.limitations.length > 0 && <ul className="list-disc space-y-1 pl-5 text-muted-foreground">
        {report.limitations.map((item, index) => <li key={index} className="whitespace-pre-wrap break-words">{item}</li>)}</ul>}
    </details>}
  </div>;
}

export function CaseRouting({ data, saved }: { data: CaseDetailData; saved: () => void }) {
  const previous = data.case.review_routing;
  const [kind, setKind] = useState<Routing["kind"]>(previous?.kind ?? "expected_test");
  const [run, setRun] = useState(previous?.run ?? "");
  const [scenario, setScenario] = useState(previous?.scenario ?? "");
  const [rationale, setRationale] = useState(previous?.rationale ?? "");
  const [sources, setSources] = useState(previous?.sources.map((ref) => ref.id).join(", ") ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(clear: boolean) {
    setBusy(true); setError("");
    try {
      await api(`risk-cases/${data.case.id}`, { method: "PATCH", body: JSON.stringify({ version: data.case.version,
        review_context: data.review_context, review_routing: clear ? null : { kind, run, scenario, rationale,
          source_event_ids: sources.split(/[\s,]+/).filter(Boolean) } }) });
      saved();
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Unable to save review routing."); }
    finally { setBusy(false); }
  }
  return <details className="rounded-md border p-3">
    <summary className="cursor-pointer font-medium">Review routing{previous ? ` · ${data.case.routing_status === "confirmed" ? "Analyst confirmed" : "Evidence changed"}` : ""}</summary>
    <p className="my-3 text-xs text-muted-foreground">Confirm the source evidence for this case. Exercise activity stays available by run. Changed reports or evidence return to individual review.</p>
    {previous && <p className="mb-3 text-xs">Last reviewed by {previous.reviewer || "analyst"}. {previous.rationale}</p>}
    <form className="grid gap-3" onSubmit={(event) => { event.preventDefault(); void submit(false); }}>
      <label className="grid gap-1">Route to<NativeSelect variant="form" value={kind} onChange={(event) => setKind(event.target.value as Routing["kind"])}>
        <option value="expected_test">Expected exercise</option><option value="calibration">Calibration issue</option><option value="false_alarm">False alarm quality review</option>
      </NativeSelect></label>
      <label className="grid gap-1">Exercise run<Input maxLength={120} required={kind !== "false_alarm"} value={run} onChange={(event) => setRun(event.target.value)} /></label>
      <label className="grid gap-1">Scenario or review topic<Input maxLength={200} required value={scenario} onChange={(event) => setScenario(event.target.value)} /></label>
      <label className="grid gap-1">Source event IDs<Input required value={sources} onChange={(event) => setSources(event.target.value)} placeholder="Comma-separated captured event IDs" /></label>
      <label className="grid gap-1">Evidence and scope rationale<Input maxLength={2000} required value={rationale} onChange={(event) => setRationale(event.target.value)} /></label>
      <p className="text-xs text-muted-foreground">By confirming, you attest that the cited evidence establishes this activity and its scope. Case verdicts and investigation admission remain independent.</p>
      {error && <p role="alert">{error}</p>}
      <div className="flex flex-wrap gap-2"><Button size="sm" disabled={busy || !data.review_context || data.offset > 0 || data.has_more}>Confirm routing</Button>
        {previous && <Button type="button" variant="outline" size="sm" disabled={busy || !data.review_context} onClick={() => void submit(true)}>Return to individual review</Button>}</div>
    </form>
  </details>;
}

export { SecurityCaseQueue as RiskCasesPage } from "@/components/security-case-queue";
