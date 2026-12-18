"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { Archive, ArrowLeft, ArrowRight, Download } from "lucide-react";
import { AgentLogo } from "@/components/agent-logo";
import type { CaseActivity } from "@/components/case-activity";
import { CaseBriefView, effectLabels, type CaseBrief } from "@/components/case-brief";
import { CaseDrawerOccurrences } from "@/components/case-drawer-occurrences";
import { CaseVerdictReason, falsePositiveReasons, type FalsePositiveFeedback } from "@/components/case-verdict-reason";
import { useDashboard } from "@/components/dashboard-context";
import { ErrorState, LoadingState } from "@/components/page-layout";
import { CaseReportView, CaseRouting, HistoryBadge, SeverityBadge, caseBadge, highestSeverity, historyLabel, waitingLabels,
  type CaseDetailData, type Outcome, type ReviewContext, type RiskCase } from "@/components/risk-cases";
import { useTimeZone } from "@/components/time-zone-context";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { api, apiResponse, number, productLabel } from "@/lib/api";
import { SECURITY_CASES_PATH } from "@/lib/navigation";
import { humanize, investigationHref, investigationUploadLabel } from "@/lib/session";
import { useResource } from "@/lib/use-resource";
import { cn } from "@/lib/utils";

export const caseHref = (id: string) => `${SECURITY_CASES_PATH}/${encodeURIComponent(id)}`;
/** The queue records its current filters here so "All security cases" returns to the same queue view. */
export const QUEUE_RETURN_KEY = "openaidr:security-cases:return";
function queueReturnHref() {
  try {
    const search = sessionStorage.getItem(QUEUE_RETURN_KEY);
    return search && search.startsWith("?") ? `${SECURITY_CASES_PATH}${search}` : SECURITY_CASES_PATH;
  } catch { return SECURITY_CASES_PATH; }
}

const notices: Record<string, string> = {
  created: "Missed-incident report saved. A new case was created.",
  attached: "Missed-incident report saved and attached to the existing open case.",
};

/** Plain-language status for the decision rail. It never claims more than the case data establishes. */
function decisionHint(row: Pick<RiskCase, "archived_at" | "outcome" | "workflow_state">) {
  if (row.archived_at) return "Archived without a verdict. Evidence and usage history are retained.";
  if (row.outcome === "tp") return "Closed as a confirmed incident.";
  if (row.outcome === "fp") return "Closed as not an incident.";
  if (row.workflow_state === "investigating") return "The automated investigation has not finished. You can still decide now from the recorded activity.";
  return "Read what happened, follow the recommended steps, then record your decision.";
}

type Occurrences = { items: RiskCase[]; total: number; limit: number; offset: number };

export function SecurityCasePage({ id }: { id: string }) {
  const { user } = useDashboard();
  const router = useRouter();
  const params = useSearchParams();
  const [offset, setOffset] = useState(0);
  const resource = useResource<Omit<CaseDetailData, "case"> & { case: Omit<RiskCase, "brief"> & { brief?: CaseBrief | null }; activity?: CaseActivity | null }>(user ? `risk-cases/${id}?offset=${offset}` : null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [notice, setNotice] = useState(notices[params.get("notice") ?? ""] ?? "");
  const [reasonStep, setReasonStep] = useState(false);
  const reasonTrigger = useRef<HTMLButtonElement>(null);
  const [downloadError, setDownloadError] = useState("");
  const [downloading, setDownloading] = useState(false);
  const [backHref, setBackHref] = useState<string | null>(null);
  useEffect(() => { setBackHref(queueReturnHref()); }, []);
  const queueFilters = new URLSearchParams(backHref?.split("?")[1]);
  const queue = queueFilters.get("queue") ?? "attention";
  const nextParams = new URLSearchParams({ queue, after: id });
  for (const name of ["q", "severity"]) {
    const value = queueFilters.get(name);
    if (value) nextParams.set(name, value);
  }
  const nextCase = useResource<{ next_case_id: string | null }>(user && backHref &&
    ["attention", "investigating", "closed"].includes(queue) ? `risk-cases/queue?${nextParams}` : null);
  const nextId = nextCase.data?.next_case_id;
  // Show the missed-report notice once; drop it from the URL so a refresh or shared link does not repeat it.
  useEffect(() => { if (params.has("notice")) router.replace(caseHref(id), { scroll: false }); }, [params, router, id]);
  const { dateTime } = useTimeZone();
  const data = resource.data?.case?.id === id && resource.data.offset === offset && Array.isArray(resource.data.reports) ? resource.data : null;
  const row = data?.case;
  const readError = resource.error || (resource.updated && !data ? "The server did not return the requested case." : "");
  const reviewing = row?.outcome === "review" && !row.archived_at;
  const occurrencePath = `risk-cases/queue?${new URLSearchParams({ queue: "attention", repeat_of: id, limit: "20" })}`;
  // Only cases in the attention queue have a repeat group there; the queue answers 404 for others.
  const inAttention = reviewing && row.workflow_state !== "investigating"
    && !(row.routing_status === "confirmed" && row.review_routing?.kind === "expected_test");
  const occurrences = useResource<Occurrences>(user && inAttention ? `${occurrencePath}&offset=0` : null);
  const seen = inAttention && occurrences.data && Number.isInteger(occurrences.data.total) ? occurrences.data.total : 1;
  useEffect(() => { setReasonStep(false); }, [row?.outcome, row?.archived_at]);
  // Case detail omits the queue's case-level severity. Keep the last value read from this case's queue entry,
  // so the header does not change when a verdict removes the case from the attention queue.
  const [queueSeverity, setQueueSeverity] = useState<string | null>(null);
  const queuedSeverity = occurrences.data?.items?.find((item) => item.id === id)?.severity;
  useEffect(() => { if (queuedSeverity) setQueueSeverity(queuedSeverity); }, [queuedSeverity]);
  useEffect(() => { document.title = row ? `${row.number !== undefined ? `C-${row.number} · ` : ""}${row.title} · OpenAIDR` : "Security case · OpenAIDR"; }, [row]);

  async function save(value: Outcome | boolean, context?: ReviewContext, feedback?: FalsePositiveFeedback) {
    if (!row) return;
    setSaving(true); setSaveError(""); setNotice("");
    try {
      await api(`risk-cases/${row.id}`, { method: "PATCH", body: JSON.stringify({ version: row.version,
        ...(typeof value === "boolean" ? { archived: value } : { outcome: value, ...feedback, ...(context ? { review_context: context } : {}) }) }) });
      setNotice("Case saved. Evidence and usage history retained."); await resource.reload();
    } catch (cause) { setSaveError(cause instanceof Error ? cause.message : "Unable to save case."); }
    finally { setSaving(false); }
  }
  async function download() {
    setDownloading(true); setDownloadError("");
    try {
      const response = await apiResponse(`risk-cases/${id}/download`);
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a"); link.href = url; link.download = `case-${id}.html`; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (cause) { setDownloadError(cause instanceof Error ? cause.message : "Unable to download the case."); }
    finally { setDownloading(false); }
  }

  if (!user) return <LoadingState label="Checking access…" />;
  const briefReport = data?.reports.find((item) => {
    const source = item.reused_from ?? item;
    return row?.brief?.report && source.job_id === row.brief.report.job_id && source.attempt_id === row.brief.report.attempt_id && source.snapshot_id === row.brief.report.snapshot_id;
  });
  const brief = briefReport ? row?.brief : null;
  // Before a report exists, "View full record" opens the snapshot through the job that holds it.
  const activityJob = data?.activity && data.reports.find((item) => item.snapshot_id === data.activity!.snapshot_id);
  const activityPin = activityJob ? { investigation: activityJob.job_id, snapshot: activityJob.snapshot_id } : null;
  const displayRow = row ? { ...row, brief: undefined } as RiskCase : undefined;
  const severity = data ? highestSeverity([queueSeverity, row?.severity, ...data.reports.flatMap((item) => item.report?.findings.map((finding) => finding.severity) ?? [])]) : null;
  const busy = saving || resource.loading;
  const summary = brief ? brief.happened || "Unavailable in the retained report."
    : row && row.summary !== row.analyst_report?.description ? row.summary : "";

  return <div role="region" aria-label="Security case" className="min-w-0 space-y-4 text-sm">
    <nav aria-label="Case navigation" className="flex flex-wrap items-center justify-between gap-x-4">
      <Link href={backHref ?? SECURITY_CASES_PATH} className="inline-flex min-h-10 items-center gap-1 text-primary underline-offset-4 hover:underline sm:min-h-8">
        <ArrowLeft className="size-4" aria-hidden="true" />All security cases</Link>
      {row && !saving && typeof nextId === "string" && nextId && nextId !== id &&
        <Link href={caseHref(nextId)} className="inline-flex min-h-10 items-center gap-1 text-primary underline-offset-4 hover:underline sm:min-h-8">
          Next case<ArrowRight className="size-4" aria-hidden="true" /></Link>}
    </nav>
    {notice && <p role="status" className="rounded-md border bg-card px-4 py-3">{notice}</p>}
    {readError && <ErrorState message={readError} onRetry={resource.reload} />}
    {!row && <h1 className="sr-only">Security case</h1>}
    {!data && !readError && <LoadingState label="Loading case…" />}
    {data && row && displayRow && <>
      <Card role="region" aria-label="Case summary" className={cn("gap-3 border-t-4 p-5 text-sm sm:px-6", {
        "border-t-severity-critical": severity === "critical", "border-t-severity-high": severity === "high",
        "border-t-severity-medium": severity === "medium", "border-t-severity-low": severity === "low",
      })}>
        <div className="flex flex-wrap items-center gap-2"><SeverityBadge value={severity} /><Badge variant={caseBadge(displayRow).variant}>{caseBadge(displayRow).label}</Badge>
          <HistoryBadge row={row} />
          <span className="text-xs text-muted-foreground">{[row.number !== undefined && `C-${row.number}`, seen > 1 && `Seen ${number(seen)} times`].filter(Boolean).join(" · ")}</span></div>
        <h1 className="text-display font-semibold break-words">{row.title}</h1>
        {summary && <p className="max-w-4xl whitespace-pre-wrap [overflow-wrap:anywhere]">{summary}</p>}
        <dl className="flex flex-wrap gap-x-5 gap-y-1 text-muted-foreground">
          <div className="flex gap-1"><dt>Person</dt><dd className="font-medium text-foreground">{row.reported_user || "Unreported user"}</dd></div>
          <div className="flex min-w-0 gap-1"><dt>Computer</dt><dd className="font-medium text-foreground [overflow-wrap:anywhere]">{row.hostname || "Unnamed device"}</dd></div>
          <div className="flex items-center gap-1"><dt>Agent</dt><dd className="inline-flex items-center gap-1 font-medium text-foreground"><AgentLogo product={row.product} />{productLabel(row.product)}</dd></div>
          <div className="flex gap-1"><dt>Opened</dt><dd className="font-medium text-foreground">{dateTime(row.opened_at)}</dd></div>
        </dl>
        {brief && <p className="flex flex-wrap items-center gap-x-2"><span aria-hidden="true" className={cn("size-2 rounded-full", brief.effect === "succeeded" ? "bg-destructive" : "bg-muted-foreground")} />
          <span className="font-semibold">{effectLabels[brief.effect ?? "unknown"] ?? "Unknown"}.</span>
          {brief.confidence && <span className="text-muted-foreground">Investigation confidence: {brief.confidence}.</span>}</p>}
      </Card>
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <aside aria-label="Case decision" className="min-w-0 space-y-4 lg:sticky lg:top-16 lg:order-last">
          <Card className="gap-3 p-4">
            <h2 className="text-base font-semibold">Your decision</h2>
            <p className="text-muted-foreground">{decisionHint(row)}</p>
            {saveError && <ErrorState title="Outcome was not saved" message={saveError} onRetry={resource.reload} />}
            <div className="flex flex-col gap-2">{row.archived_at ? <Button variant="outline" size="responsive" disabled={busy} onClick={() => void save(false)}>Restore case</Button>
                : reviewing ? <>
                  <Button size="responsive" disabled={busy} onClick={() => void save("tp", data.review_context)}>Confirm incident</Button>
                  <Button ref={reasonTrigger} variant="outline" size="responsive" disabled={busy} onClick={() => setReasonStep(true)}>Not an incident…</Button>
                  {row.archive_eligible && <Button variant="outline" size="responsive" disabled={busy} onClick={() => void save(true)}><Archive />Archive case</Button>}
                </> : <Button variant="outline" size="responsive" disabled={busy} onClick={() => void save("review", data.review_context)}>Reopen case</Button>}</div>
            {reasonStep && reviewing && <CaseVerdictReason busy={busy} save={(feedback) => void save("fp", data.review_context, feedback)}
              cancel={() => { setReasonStep(false); reasonTrigger.current?.focus(); }} />}
            <Button variant="ghost" size="responsive" disabled={downloading} onClick={() => void download()}><Download />{downloading ? "Downloading…" : "Download"}</Button>
            {downloadError && <ErrorState message={downloadError} onRetry={download} />}
          </Card>
          {row.outcome !== "review" && <Card role="region" aria-label="Analyst verdict" className="gap-2 p-4"><h2 className="text-base font-semibold">Analyst verdict</h2>
            <p>{row.outcome === "tp" ? "Confirmed incident (true positive)" : "Not an incident (false positive)"}</p>
            {row.outcome === "fp" && <><p>Reason: {row.fp_reason ? falsePositiveReasons[row.fp_reason] ?? "Unavailable" : "Not recorded"}</p>
              <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">Note: {row.verdict_note || "Not recorded"}</p></>}
          </Card>}
          <Card role="region" aria-label="Prevent a repeat" className="gap-2 p-4">
            <h2 className="text-base font-semibold">Prevent a repeat</h2>
            <p className="text-muted-foreground">In Enforce mode, Guardrail can block actions that match your policies before they run.</p>
            <Link href="/guardrail/configuration" className="inline-flex min-h-10 items-center gap-1 text-primary underline-offset-4 hover:underline sm:min-h-8">
              Guardrail Configuration<ArrowRight className="size-4" aria-hidden="true" /></Link>
          </Card>
        </aside>
        <div className="min-w-0 space-y-4">
          {row.source === "analyst_report" && <Card role="region" aria-label="Analyst report" className="gap-2 p-4">
            <h2 className="text-base font-semibold">Reported by an analyst</h2>
            {row.report_count === 0 && <p className="text-muted-foreground">Not assessed. No investigation report, severity, or score is available.</p>}
            {row.analyst_report && <><p className="text-xs text-muted-foreground">{row.analyst_report.reporter_name || "Analyst"} · {dateTime(row.analyst_report.reported_at)}</p>
              <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{row.analyst_report.description}</p></>}
          </Card>}
          {historyLabel(row) && <p className="text-muted-foreground">{historyLabel(row) === "Historical" ? "This case comes from imported agent history." : "Some sessions in this case come from imported agent history."} The activity can be weeks old. Treat it as context, not an active incident.</p>}
          {row.workflow_state === "investigating" && <p className="text-muted-foreground">This lead's investigation is unfinished. {waitingLabels[row.waiting_reason ?? "queued"] ?? "Investigation is pending"}. Details may change.</p>}
          <CaseBriefView brief={brief} report={briefReport?.report} activity={data.activity} activityPin={activityPin}
            person={row.reported_user || "Unreported user"} product={row.product} />
          {row.brief && !briefReport && <p className="text-xs text-muted-foreground">The brief source is not on this report page. Open its contributing report to assess it. Verdicts remain bound to the displayed report page.</p>}
          {row.archived_at && <p className="text-muted-foreground">Archived without an analyst verdict. Evidence and usage history are retained.</p>}
          {seen > 1 && <CaseDrawerOccurrences path={occurrencePath} open={(item) => router.push(caseHref(item.id))} />}
          <details open={!brief} className="min-w-0 space-y-4 rounded-lg border bg-card p-4"><summary className="cursor-pointer font-semibold">Contributing reports ({number(row.report_count)})</summary>
            {data.reports.map((item, index) => {
              const source = item.reused_from ?? item;
              const selection = { investigation: source.job_id, attempt: source.attempt_id ?? undefined, snapshot: source.snapshot_id };
              const report = item.report;
              return <section key={item.job_id} aria-label={report?.title || "Session investigation"} className={cn("space-y-5", index > 0 && "border-t pt-5")}>
                {data.reports.length > 1 && (index > 0 || report?.title !== row.title) && <h3 className="break-words text-base font-semibold">{report?.title || "Session investigation"}</h3>}
                {item.reused_from && <p className="text-muted-foreground">This evidence was already investigated. The report and citations refer to the original investigation. No additional investigation was submitted.</p>}
                {item.input_upload && <p className="text-muted-foreground">{investigationUploadLabel(item.input_upload)}</p>}
                {report ? <>
                  {report.reason && <p>Stopped: {humanize(report.reason)}.</p>}
                  {report.status === "inconclusive" && report.gaps.length > 0 && <p className="text-muted-foreground">Evidence gaps: {report.gaps.map(humanize).join(", ")}.</p>}
                  <CaseReportView report={report} sessionId={item.session_id} selection={selection} />
                </> : <p className="text-muted-foreground">The investigation has not finished. State: {humanize(item.state)}.</p>}
                <Link href={investigationHref(source.job_id, selection)} className="inline-flex min-h-10 items-center gap-1 text-primary underline-offset-4 hover:underline sm:min-h-8">
                  Open full investigation<ArrowRight className="size-4" aria-hidden="true" />
                </Link>
              </section>;
            })}
            {(offset > 0 || data.has_more) && <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
              <span>{offset + 1}–{offset + data.reports.length} of {number(row.report_count)} investigations</span>
              <div className="flex gap-2"><Button variant="ghost" size="responsive" disabled={offset === 0 || resource.loading} onClick={() => setOffset(Math.max(0, offset - 20))}>Previous</Button>
                <Button variant="ghost" size="responsive" disabled={!data.has_more || resource.loading} onClick={() => setOffset(offset + 20)}>Next</Button></div>
            </div>}
          </details>
          {row.kind === "sessions" && reviewing && <CaseRouting key={`${row.id}-${row.version}`} data={{ ...data, case: displayRow }} saved={() => void resource.reload()} />}
        </div>
      </div>
    </>}
  </div>;
}
