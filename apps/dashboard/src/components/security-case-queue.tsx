"use client";

import { SECURITY_CASES_PATH, SECURITY_FINDINGS_PATH } from "@/lib/navigation";
import { UserRiskPage } from "@/components/security-pages";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Fragment, useEffect, useRef, useState } from "react";
import { Archive, RefreshCw, Search } from "lucide-react";
import { Tooltip } from "radix-ui";
import { AgentLogo } from "@/components/agent-logo";
import { CaseMissedDialog } from "@/components/case-missed-dialog";
import { useDashboard } from "@/components/dashboard-context";
import { EmptyState, ErrorState, LoadingState, PageNotice, TableLayout } from "@/components/page-layout";
import { HistoryBadge, SeverityBadge, waitingLabels, type RiskCase } from "@/components/risk-cases";
import { QUEUE_RETURN_KEY, caseHref } from "@/components/security-case-page";
import { useTimeZone } from "@/components/time-zone-context";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Status } from "@/components/ui/status";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, number, productLabel } from "@/lib/api";
import { useResource } from "@/lib/use-resource";
import { cn } from "@/lib/utils";

type Queue = "attention" | "investigating" | "tests" | "closed";
type Counts = { attention: number; investigating: number; expected_test_cases: number; expected_test_runs: number; closed: number; closed_tp: number; closed_fp: number };
type QueueData = { queue: string; items: RiskCase[]; total: number; offset: number; limit: number; counts: Counts;
  coverage: { window_days: number; flagged_sessions: number; investigated_sessions: number; waiting_sessions: number } | null; since: string; until: string };
type Run = { name: string; scenario_count: number; case_count: number };
type Runs = { runs: Run[] };
const queues = ["attention", "investigating", "tests", "closed"] as const;
const countKeys = ["attention", "investigating", "expected_test_cases", "expected_test_runs", "closed", "closed_tp", "closed_fp"] as const;
const nonnegative = (value: unknown) => Number.isInteger(value) && Number(value) >= 0;
const validRows = (data: { items: RiskCase[] }) => Array.isArray(data?.items) && data.items.every((row) =>
  typeof row.id === "string" && typeof row.title === "string" && ["review", "tp", "fp"].includes(row.outcome) && Number.isInteger(row.version));
const validQueue = (data: QueueData) => Boolean(data && validRows(data) && ["attention", "investigating", "closed"].includes(data.queue) &&
  nonnegative(data.total) && nonnegative(data.offset) && Number.isInteger(data.limit) && data.limit > 0 &&
  countKeys.every((key) => nonnegative(data.counts?.[key])) && typeof data.until === "string" &&
  (data.coverage === null || data.coverage && ["window_days", "flagged_sessions", "investigated_sessions", "waiting_sessions"].every((key) => nonnegative(data.coverage?.[key as keyof NonNullable<QueueData["coverage"]>]))));
const validRuns = (data: Runs) => Array.isArray(data?.runs) && data.runs.every((run) => typeof run.name === "string" && nonnegative(run.scenario_count) && nonnegative(run.case_count));
const tiles = [
  { queue: "attention", label: "Needs your decision", tone: "critical", color: "text-status-critical", selected: "bg-status-critical/10 border-status-critical" },
  { queue: "investigating", label: "Investigating", tone: "info", color: "text-primary", selected: "bg-primary/10 border-primary" },
  { queue: "tests", label: "Expected tests", tone: "info", color: "text-chart-1", selected: "bg-chart-1/10 border-chart-1" },
  { queue: "closed", label: "Closed", tone: "neutral", color: "text-muted-foreground", selected: "bg-muted border-status-neutral" },
] as const;

function QueueTime({ value }: { value: string | null | undefined }) {
  const { compactDateTime, dateTime } = useTimeZone();
  const exact = dateTime(value, true);
  if (!value || Number.isNaN(new Date(value).getTime())) return <span>Not reported</span>;
  return <Tooltip.Provider delayDuration={200}><Tooltip.Root>
    <Tooltip.Trigger asChild><time dateTime={value} tabIndex={0} aria-label={exact} onClick={(event) => event.stopPropagation()}
      className="whitespace-nowrap focus-visible:outline-2 focus-visible:outline-ring">{compactDateTime(value)}</time></Tooltip.Trigger>
    <Tooltip.Portal><Tooltip.Content sideOffset={4} className="z-50 rounded-md border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-overlay">{exact}</Tooltip.Content></Tooltip.Portal>
  </Tooltip.Root></Tooltip.Provider>;
}

function QueueChildren({ path, title, revision, severity, open }: { path: string; title: string; revision: number; severity?: string;
  open: (row: RiskCase) => void }) {
  const [offset, setOffset] = useState(0);
  const repeat = path.includes("repeat_of=");
  const resource = useResource<QueueData>(`${path}&offset=${offset}`, 0, false, { validate: repeat ? validQueue : validRows });
  const previous = useRef(revision);
  useEffect(() => { if (previous.current !== revision) { previous.current = revision; setOffset(0); void resource.reload(); } }, [revision, resource.reload]);
  const data = resource.data && (repeat ? validQueue(resource.data) : validRows(resource.data)) ? resource.data : null;
  const rows = data?.items.filter((row) => !severity || row.severity === severity);
  const error = resource.error || (resource.updated && !data ? "The server did not return complete case data." : "");
  return <div role="region" aria-label={title} className="space-y-3 p-4">
    <p className="text-xs text-muted-foreground">Each case keeps its own evidence, report, and review decision.</p>
    {error && <ErrorState message={`${error}${data ? " Showing the last successful response." : ""}`} onRetry={resource.reload} />}
    {!data && !error && <LoadingState label="Loading cases…" />}
    {rows?.map((row) => <div key={row.id} className="flex min-w-0 cursor-pointer flex-wrap items-start justify-between gap-2 border-t pt-3"
      onClick={() => open(row)}>
      <div className="min-w-0 flex-1"><button type="button" data-case-title aria-label={`Open case: ${row.title}`}
        className="break-words text-left font-medium hover:underline focus-visible:outline-2 focus-visible:outline-ring"
        onClick={(event) => { event.stopPropagation(); open(row); }}>{row.title}</button><p className="text-xs text-muted-foreground"><QueueTime value={row.opened_at} /></p></div>
      {row.number !== undefined && <span className="font-mono text-sm">C-{row.number}</span>}
    </div>)}
    {data && !rows?.length && <p className="text-sm text-muted-foreground">No matching cases.</p>}
    {repeat && data && <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
      <span>{data.total ? offset + 1 : 0}–{offset + data.items.length} of {number(data.total)} occurrences</span>
      {data.total > data.limit && <div className="flex gap-2"><Button variant="ghost" size="sm" disabled={!offset || resource.loading} onClick={() => setOffset(Math.max(0, offset - data.limit))}>Previous occurrences</Button>
        <Button variant="ghost" size="sm" disabled={offset + data.items.length >= data.total || resource.loading} onClick={() => setOffset(offset + data.limit)}>Next occurrences</Button></div>}
    </div>}
  </div>;
}

export function SecurityCaseQueue() {
  const url = useSearchParams();
  return url.get("view") === "findings" ? <UserRiskPage /> : <CaseQueue url={url} />;
}

function CaseQueue({ url }: { url: ReturnType<typeof useSearchParams> }) {
  const { user } = useDashboard();
  const router = useRouter();
  const pathname = usePathname();
  // Queue position lives in the URL so returning from a case page restores it.
  const [queue, setQueue] = useState<Queue>(() => queues.find((item) => item === url.get("queue")) ?? "attention");
  const [search, setSearch] = useState(() => url.get("q") ?? "");
  const [query, setQuery] = useState(() => url.get("q") ?? "");
  const [severity, setSeverity] = useState(() => url.get("severity") ?? "");
  const [offset, setOffset] = useState(() => Math.max(0, Number.parseInt(url.get("offset") ?? "0", 10) || 0));
  const [archived, setArchived] = useState(false);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [revision, setRevision] = useState(0);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [notice, setNotice] = useState("");
  const refreshButton = useRef<HTMLButtonElement | null>(null);
  // Also recheck on first load: returning from a case can land on a page that no longer has rows.
  const recheckPage = useRef(true);
  useEffect(() => {
    const next = new URLSearchParams(url);
    for (const [key, value, fallback] of [["queue", queue, "attention"], ["q", query, ""], ["severity", severity, ""], ["offset", String(offset), "0"]]) {
      if (value === fallback) next.delete(key); else next.set(key, value);
    }
    try { sessionStorage.setItem(QUEUE_RETURN_KEY, next.size ? `?${next}` : ""); } catch { /* storage is optional */ }
    if (next.toString() !== url.toString()) router.replace(`${pathname}${next.size ? `?${next}` : ""}`, { scroll: false });
  }, [queue, query, severity, offset, url, router, pathname]);
  useEffect(() => { if (search !== query) { const timer = setTimeout(() => { setQuery(search); setOffset(0); setExpanded(null); }, 250); return () => clearTimeout(timer); } }, [search, query]);
  const params = new URLSearchParams({ queue: queue === "tests" ? "attention" : queue, q: queue === "tests" ? "" : query, offset: String(offset), limit: "20" });
  if (severity && queue !== "tests") params.set("severity", severity);
  const resource = useResource<QueueData>(user ? `risk-cases/queue?${params}` : null, 0, false, { validate: validQueue });
  const review = useResource<Runs>(user && queue === "tests" ? "risk-cases/review?offset=0" : null, 0, false, { validate: validRuns });
  const archives = useResource<{ groups: { sessions: { items: RiskCase[]; total: number; offset: number; limit: number } } }>(user && archived ?
    `risk-cases?view=cases&outcome=archived&q=${encodeURIComponent(query)}&sessions_offset=${offset}` : null);
  const data = resource.data && validQueue(resource.data) ? resource.data : null;
  const archivePage = archived ? archives.data?.groups?.sessions : null;
  const page = archived ? archivePage && validRows(archivePage) ? archivePage : null : data;
  const runs = review.data && validRuns(review.data) ? review.data.runs.filter((run) => run.name.toLowerCase().includes(query.toLowerCase())) : null;
  const readError = resource.error || (resource.updated && !data ? "The server did not return complete queue data." : "");
  const archiveError = archives.error || (archived && archives.updated && !page ? "The server did not return archived cases." : "");
  const runError = review.error || (review.updated && !runs ? "The server did not return exercise runs." : "");
  const unsupported = [400, 404, 405, 501].includes(resource.errorStatus ?? 0);
  const counts = data?.counts;
  const coverage = data?.coverage;
  const coverageText = coverage ? `${number(coverage.investigated_sessions)} of ${number(coverage.flagged_sessions)} selected sessions investigated in ${coverage.window_days} days; ${number(coverage.waiting_sessions)} waiting` : "Investigation coverage unavailable";
  useEffect(() => {
    if (!recheckPage.current || !page || resource.loading || archives.loading || page.offset !== offset) return;
    recheckPage.current = false;
    if (offset > 0 && !page.items.length) setOffset(page.total ? Math.floor((page.total - 1) / page.limit) * page.limit : 0);
  }, [page, offset, resource.loading, archives.loading]);
  function open(row: RiskCase) { router.push(caseHref(row.id)); }
  function reload() { recheckPage.current = true; setRevision((value) => value + 1); void resource.reload(); if (queue === "tests") void review.reload(); if (archived) void archives.reload(); }
  async function archiveIncomplete() {
    setSaving(true); setSaveError(""); setNotice("");
    try {
      const result = await api<{ archived: number }>("risk-cases/archive-incomplete", { method: "POST", body: "{}" });
      setNotice(`Archived ${number(result.archived)} incomplete cases. Evidence and usage history retained. Active investigations and cases with findings were kept.`); setOffset(0); reload();
    } catch (cause) { setSaveError(cause instanceof Error ? cause.message : "Unable to archive cases."); }
    finally { setSaving(false); }
  }
  if (!user) return <LoadingState label="Checking access…" />;
  const columns = archived ? ["Severity", "What happened", "Who · where", "Status", "Opened", "Case"] : queue === "investigating"
    ? ["Risk signal", "Flagged activity", "Who · where", "Why it is waiting", "Opened", "Case"] : queue === "closed"
      ? ["Severity", "What happened", "Who · where", "Verdict", "Closed", "Case"] : ["Severity", "What happened", "Who · where", "Outcome", "Last seen", "Case"];
  return <div className="min-w-0 space-y-4 text-sm">
    <CaseMissedDialog reported={(row, created) => router.push(`${caseHref(row.id)}?notice=${created ? "created" : "attached"}`)} />
    <div role="group" aria-label="Case queues" className="grid grid-cols-2 gap-3 xl:grid-cols-4">
      {tiles.map((tile) => <button key={tile.queue} type="button" aria-pressed={queue === tile.queue}
        onClick={() => { setQueue(tile.queue); setArchived(false); setOffset(0); setExpanded(null); }}
        className={cn("min-w-0 space-y-1 rounded-lg border bg-card p-4 text-left text-sm focus-visible:outline-2 focus-visible:outline-ring", queue === tile.queue && tile.selected)}>
        <span className={cn("block text-xs font-medium", tile.color)}>{tile.label}</span>
        <span className={`number block font-semibold ${counts ? "text-display" : "text-sm"} ${tile.color}`}>{counts ? number(tile.queue === "tests" ? counts.expected_test_cases : counts[tile.queue]) : "Unavailable"}</span>
        <span className="block break-words text-xs text-muted-foreground">{tile.queue === "attention" ? "Open reviews and pending high-risk leads" : tile.queue === "investigating" ? coverageText : tile.queue === "tests"
          ? counts ? `cases in ${number(counts.expected_test_runs)} confirmed runs` : "Confirmed run count unavailable" : counts ? `Last 30 days · ${number(counts.closed_tp)} true positives · ${number(counts.closed_fp)} false positives` : "Last 30 days"}</span>
      </button>)}
    </div>
    <div className="flex flex-wrap items-center gap-2">
      <label className="relative w-full sm:w-72"><span className="sr-only">Search cases</span><Search aria-hidden="true" className="absolute top-3 left-2 size-4 text-muted-foreground sm:top-2" />
        <Input type="search" maxLength={200} value={search} onChange={(event) => setSearch(event.target.value)} placeholder={queue === "tests" ? "Search exercise runs" : "Search cases, people, devices"} className="h-10 pl-8 sm:h-8" /></label>
      <NativeSelect aria-label="Severity" disabled={archived} value={severity} onChange={(event) => { setSeverity(event.target.value); setOffset(0); setExpanded(null); }}>
        <option value="">All severities</option>{["critical", "high", "medium", "low", "informational"].map((value) => <option key={value} value={value}>{value[0].toUpperCase() + value.slice(1)}</option>)}
      </NativeSelect>
      {queue === "closed" && <Button variant="outline" size="responsive" aria-pressed={archived} onClick={() => { setArchived(!archived); setOffset(0); setExpanded(null); }}>{archived ? "Show closed cases" : "Archived cases"}</Button>}
      {(queue === "attention" || queue === "investigating") && Boolean(page?.total) && <Button variant="outline" size="responsive" disabled={saving || resource.loading} onClick={() => void archiveIncomplete()}><Archive />Archive incomplete</Button>}
      <Button asChild variant="outline" size="responsive"><Link href={`${SECURITY_FINDINGS_PATH}?status=active`}>All findings</Link></Button>
      <Button asChild variant="outline" size="responsive"><Link href={`${SECURITY_CASES_PATH}?view=findings`}>Findings by user</Link></Button>
      <Button ref={refreshButton} variant="ghost" size="icon" aria-label="Refresh cases" disabled={resource.loading || saving} onClick={reload}><RefreshCw /></Button>
    </div>
    {unsupported && <PageNotice title="Unsupported backend">Security Cases requires GET /risk-cases/queue. Deploy the queue API (B4), then refresh this page. {data ? "Previously loaded counts are stale." : "Case counts are unavailable."}</PageNotice>}
    {readError && <ErrorState message={`${readError}${data ? " Showing the last successful response." : ""}`} onRetry={resource.reload} />}
    {saveError && <ErrorState title="Case was not saved" message={saveError} onRetry={reload} />}
    {notice && <p role="status">{notice}</p>}
    {!data && !readError && <LoadingState label="Loading security cases…" />}
    {queue === "tests" ? <>
      <p className="text-xs text-muted-foreground">Run summaries include calibration routing; calibration-only runs are excluded from the Expected tests tile counts. Summaries count recorded scenarios and cases, not detection rates or approved scope. Severity filters cases within an expanded run.</p>
      {runError && <ErrorState message={`${runError}${runs ? " Showing the last successful response." : ""}`} onRetry={review.reload} />}
      {!runs && !runError && <LoadingState label="Loading exercise runs…" />}
      {runs && (runs.length ? <TableLayout><Table aria-label="Expected test runs"><TableHeader><TableRow>
        {["Exercise run", "Recorded scenarios", "Scope", "Cases", ""].map((label) => <TableHead key={label}>{label}</TableHead>)}
      </TableRow></TableHeader><TableBody>{runs.map((run) => <Fragment key={run.name}><TableRow>
        <TableCell className="max-w-lg whitespace-normal break-words font-medium">{run.name}</TableCell><TableCell>{number(run.scenario_count)} scenarios</TableCell>
        <TableCell>Unavailable in run summary</TableCell><TableCell className="number text-right">{number(run.case_count)}</TableCell>
        <TableCell><Button variant="ghost" size="sm" aria-expanded={expanded === run.name} onClick={() => setExpanded(expanded === run.name ? null : run.name)}>View run {run.name}</Button></TableCell>
      </TableRow>{expanded === run.name && <TableRow><TableCell colSpan={5} className="whitespace-normal p-0" data-page-chat-exclude>
        <QueueChildren key={run.name} path={`risk-cases/exercise-run?run=${encodeURIComponent(run.name)}`} title={`Exercise run ${run.name}`} revision={revision} severity={severity} open={open} />
      </TableCell></TableRow>}</Fragment>)}</TableBody></Table></TableLayout> : <EmptyState title="No matching exercise runs" description="Only analyst-confirmed runs appear here. Change the search or review case routing." />)}
    </> : <>
      {archiveError && <ErrorState message={`${archiveError}${page ? " Showing the last successful response." : ""}`} onRetry={archives.reload} />}
      {archived && !page && !archiveError && <LoadingState label="Loading archived cases…" />}
      {page && (page.items.length ? <TableLayout footer={<div className="flex flex-wrap items-center justify-between gap-2">
        <span>{offset + 1}–{offset + page.items.length} of {number(page.total)} rows</span>
        {page.total > page.limit && <div className="flex gap-2"><Button variant="ghost" size="sm" disabled={!offset || resource.loading || archives.loading} onClick={() => { setOffset(Math.max(0, offset - page.limit)); setExpanded(null); }}>Previous</Button>
          <Button variant="ghost" size="sm" disabled={offset + page.items.length >= page.total || resource.loading || archives.loading} onClick={() => { setOffset(offset + page.limit); setExpanded(null); }}>Next</Button></div>}
      </div>}><Table aria-label="Security cases"><TableHeader><TableRow>{columns.map((label) => <TableHead key={label} title={label === "Severity" || label === "Risk signal" ? "Highest recognized finding severity across completed jobs' latest completed reports. A high action score alone does not establish severity." : undefined}>{label}</TableHead>)}</TableRow></TableHeader>
        <TableBody>{page.items.map((row) => <Fragment key={row.id}><TableRow className="cursor-pointer" data-page-chat-exclude onClick={() => open(row)}>
          <TableCell className="align-top"><SeverityBadge value={row.severity} />{!row.severity && <span className="text-xs text-muted-foreground">{row.source === "analyst_report" && row.report_count === 0 ? "Not assessed" : "Unavailable"}</span>}</TableCell>
          <TableCell className="min-w-64 max-w-xl align-top whitespace-normal"><button type="button" data-case-title aria-label={`Open case: ${row.title}`} className="text-left font-medium hover:underline focus-visible:outline-2 focus-visible:outline-ring" onClick={(event) => { event.stopPropagation(); open(row); }}>{row.title}</button>
            <p className="line-clamp-2 break-words text-xs text-muted-foreground">{row.summary}</p>
            {row.source === "analyst_report" && <Badge variant="outline">Reported by an analyst</Badge>}
            <HistoryBadge row={row} />
            {row.pending && <Badge variant="warning">Pending investigation · lead only</Badge>}
            {(row.brief?.test === "possible_test" || row.exercise_assessment === "possible_test") && <Badge variant="outline">Possible test · advisory</Badge>}
            {(row.occurrence_count ?? 1) > 1 && <Button variant="ghost" size="sm" aria-expanded={expanded === row.id} onClick={(event) => { event.stopPropagation(); setExpanded(expanded === row.id ? null : row.id); }}>{number(row.occurrence_count!)} occurrences</Button>}
          </TableCell>
          <TableCell className="align-top whitespace-normal"><div className="flex items-start gap-2"><AgentLogo product={row.product} /><div><p>{row.reported_user || "Unreported user"}</p><p className="text-xs text-muted-foreground">{row.hostname || "Unnamed device"} · {productLabel(row.product)}</p></div></div></TableCell>
          <TableCell className="align-top whitespace-normal">{archived ? <Status tone="neutral">Archived</Status> : queue === "investigating" ? waitingLabels[row.waiting_reason ?? "queued"] ?? "Investigation status unavailable" : queue === "closed" ? <Badge variant={row.outcome === "tp" ? "destructive" : "outline"}>{row.outcome === "tp" ? "True positive" : "False positive"}</Badge> : <>
            <Status title={row.brief?.effect === "blocked" ? "Recorded non-execution; the cause is unavailable. This does not establish guardrail enforcement." : undefined} tone={row.brief?.effect === "succeeded" ? "critical" : row.brief?.effect === "blocked" ? "ok" : "neutral"}>{row.brief && row.brief.effect !== "unknown" ? `${row.brief.effect[0].toUpperCase()}${row.brief.effect.slice(1)} (derived)` : row.source === "analyst_report" && row.report_count === 0 ? "Not assessed" : "Outcome unavailable"}</Status>
            <p className="text-xs text-muted-foreground">Confidence: {row.brief?.confidence ? `${row.brief.confidence} (reported)` : row.source === "analyst_report" && row.report_count === 0 ? "Not assessed" : "Unavailable"}</p>
          </>}</TableCell>
          <TableCell className="align-top text-xs">{queue === "closed" && !archived ? row.closed_at ? <QueueTime value={row.closed_at} /> : "Unavailable" : <QueueTime value={row.last_opened_at ?? row.opened_at} />}</TableCell>
          <TableCell className="align-top text-right">{row.number !== undefined && <p className="font-mono text-sm font-normal">C-{row.number}</p>}</TableCell>
        </TableRow>{expanded === row.id && (row.occurrence_count ?? 1) > 1 && <TableRow><TableCell colSpan={6} className="whitespace-normal p-0" data-page-chat-exclude>
          <QueueChildren key={`${row.id}-${params}`} path={`risk-cases/queue?${new URLSearchParams({ queue, q: query, ...(severity ? { severity } : {}), repeat_of: row.id, limit: "20" })}`} title={`Occurrences of ${row.title}`} revision={revision} open={open} />
        </TableCell></TableRow>}</Fragment>)}</TableBody>
      </Table></TableLayout> : <EmptyState title={queue === "attention" && !query && !severity ? "Nothing needs a decision" : "No matching cases"}
        description={queue === "attention" && !query && !severity ? `${counts ? number(counts.investigating) : "Unavailable"} investigating. ${coverageText}. An empty queue does not mean no activity occurred.` : "Change the search or filter, or refresh the queue."} />)}
    </>}
  </div>;
}
