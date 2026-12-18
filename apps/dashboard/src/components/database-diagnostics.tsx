"use client";

import { RefreshCw, TriangleAlert } from "lucide-react";
import { EmptyState, ErrorState, LoadingState, PageNotice, PageSection, TableLayout } from "@/components/page-layout";
import { useTimeZone } from "@/components/time-zone-context";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { useResource } from "@/lib/use-resource";

type QuerySource = { page: string; card: string; endpoint: string; job: string };
type Query = { query_id: string; label: string; calls: number; total_exec_time: number; shared_blks_hit: number; shared_blks_read: number; sampled_sources?: QuerySource[] };
type Scan = { relid: number; relname: string; seq_scan: number; seq_tup_read: number; idx_scan: number };
type Observed<T> = { status: "ok" | "warming" | "disabled" | "limited"; items: T[]; without_baseline: number };
type SourceObservation = {
  query_id: string; label: string; calls: number; failures: number; total_time_ms: number;
  source: QuerySource;
};
type WorkloadSignal =
  | { kind: "calls_per_second" | "buffers_per_call"; query_id: string; current: number; baseline: number }
  | { kind: "new_material_query"; query_id: string; calls: number; buffers_per_call: number; elapsed_ms: number }
  | { kind: "cancellations"; source: string; current: number };
type WorkloadHistory =
  | { status: "disabled" | "warming" | "unavailable" }
  | { status: "ok"; interval_end: string; release: string; signals: WorkloadSignal[]; omitted_signals: number };
export type Diagnostics = {
  status: "ok" | "warming" | "disabled" | "unavailable";
  message?: string;
  stale?: boolean;
  checked_at: string;
  window_start: string;
  window_seconds: number;
  workload_history?: WorkloadHistory;
  queries: Observed<Query>;
  sources?: {
    status: "ok" | "limited"; items: SourceObservation[]; window_seconds: number;
    omitted_groups: number; dropped_observations: number; collection_started_at: string;
  };
  scans: Observed<Scan>;
  active_total: number;
  active: { pid: number; query_id: string | null; label: string; seconds: number; wait_event_type: string | null; wait_event: string | null }[];
};
const count = (value: number) => value.toLocaleString();
const elapsed = (ms: number) => ms > 0 && ms < 0.1 ? "<0.1 ms" : ms < 1000 ? `${ms.toFixed(1)} ms` : `${(ms / 1000).toFixed(2)} s`;

function SourceLabel({ source }: { source: QuerySource }) {
  return <div>
    <p className="font-medium">{source.job ? `Background job: ${source.job}` : source.page || (source.endpoint ? "API request" : "Unknown source")}</p>
    {source.card && <p>{source.card}</p>}
    {source.page && !source.card && <p className="text-muted-foreground">Card not reported</p>}
    {source.endpoint && <p className="break-all font-mono text-sm font-normal text-muted-foreground">{source.endpoint}</p>}
  </div>;
}

function SampledSources({ sources }: { sources?: QuerySource[] }) {
  if (!sources?.length) return <span className="text-muted-foreground">{sources ? "No caller sampled" : "Source unavailable"}</span>;
  return <>
    <SourceLabel source={sources[0]} />
    {sources.length > 1 && <details className="mt-1">
      <summary className="cursor-pointer text-sm font-medium">Show {count(sources.length - 1)} more {sources.length === 2 ? "source" : "sources"}</summary>
      <div className="mt-1 space-y-2">{sources.slice(1).map(source => <SourceLabel key={JSON.stringify(source)} source={source} />)}</div>
    </details>}
  </>;
}

function ObservationState({ status, empty, kind }: { status: Observed<unknown>["status"]; empty: boolean; kind: "queries" | "scans" }) {
  if (status === "disabled") return <EmptyState title="Query statistics unavailable" description="An operator must load and enable pg_stat_statements in this database. Active queries and table scans do not require the extension." />;
  if (status === "limited") return <EmptyState title="Statistics limit reached" description="The database contains more entries than this bounded diagnostic can compare. No partial ranking is shown." />;
  if (status === "warming") return <EmptyState title="Collecting a baseline" description="The server collects samples in the background about every 30 seconds. Resets, restarts, and query eviction require a new observation window." />;
  if (empty) return <EmptyState title={`No ${kind === "queries" ? "completed queries" : "scan activity"} measured`} description="No comparable counter increases were recorded in this observation window." />;
  return null;
}

export function WorkloadWarning({ data, failed }: { data: Diagnostics | null; failed: boolean }) {
  const { dateTime } = useTimeZone();
  const history = data?.workload_history;
  if (data?.status !== "ok" || history?.status !== "ok" || !history.signals.length) return null;
  const rows = history.signals.map(signal => {
    if (signal.kind === "cancellations") {
      return <li key={`cancel:${signal.source}`}><strong>{signal.source}</strong> · {count(signal.current)} cancellations in the last interval</li>;
    }
    const id = <span className="font-mono">Query {signal.query_id}</span>;
    if (signal.kind === "new_material_query") {
      return <li key={`${signal.kind}:${signal.query_id}`}>{id} · New workload with {count(signal.calls)} calls, {count(signal.buffers_per_call)} buffers per call and {elapsed(signal.elapsed_ms)} total execution time</li>;
    }
    if (signal.kind === "calls_per_second" || signal.kind === "buffers_per_call") {
      const unit = signal.kind === "calls_per_second" ? "calls per second" : "buffers per call";
      return <li key={`${signal.kind}:${signal.query_id}`}>{id} · {count(signal.current)} {unit} (baseline {count(signal.baseline)})</li>;
    }
    return null;
  }).filter(Boolean);
  if (!rows.length) return null;
  const historical = failed || data.stale;
  return <aside role="status" aria-label="Database workload warning" className="flex scroll-mt-16 gap-3 rounded-md border-l-4 border-status-warning bg-status-warning/10 px-4 py-3 text-sm">
    <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-status-warning" />
    <div className="min-w-0 space-y-1 break-words">
      <h2 className="font-semibold">{historical ? "Last observed database workload warning" : "Sustained database workload change"}</h2>
      <p className="text-muted-foreground">Observed across two intervals ending {dateTime(history.interval_end)}{history.release && ` · Release ${history.release}`}.{historical && " Current activity is unknown."}</p>
      <ul className="list-disc space-y-1 pl-5">{rows.slice(0, 3)}</ul>
      {rows.length > 3 && <details><summary className="cursor-pointer font-medium">Show {rows.length - 3} more {rows.length === 4 ? "signal" : "signals"}</summary><ul className="list-disc space-y-1 pl-5">{rows.slice(3)}</ul></details>}
      {history.omitted_signals > 0 && <p className="text-muted-foreground">{count(history.omitted_signals)} additional signals omitted by the collector.</p>}
      <a href="#postgresql-diagnostics" className="font-medium text-primary underline">View PostgreSQL diagnostics</a>
    </div>
  </aside>;
}

export function DatabaseDiagnosticsPanel({ resource }: { resource: ReturnType<typeof useResource<Diagnostics>> }) {
  const { dateTime } = useTimeZone();
  const data = resource.data;
  const available = data?.status === "ok";
  const historical = Boolean(resource.error || data?.stale);
  const maximum = available ? Math.max(...data.queries.items.map((item) => item.total_exec_time), 1) : 1;
  const sourceRows = data?.sources?.items.slice(0, 10) ?? [];
  const omittedSourceGroups = data?.sources ? data.sources.omitted_groups + data.sources.items.length - sourceRows.length : 0;
  return <PageSection title="PostgreSQL diagnostics" description="Query execution, waits, and scans sampled in the background about every 30 seconds."
    action={<Button variant="outline" size="sm" onClick={resource.reload} disabled={resource.loading} aria-label="Refresh database diagnostics"><RefreshCw className={`size-3.5 ${resource.loading ? "animate-spin" : ""}`} />Refresh</Button>}>
    <div className="space-y-4">
      {resource.error && <ErrorState message={`${resource.error}${data ? " Showing historical observations; current activity is unknown." : ""}`} onRetry={resource.reload} />}
      {!data && !resource.error && <LoadingState label="Loading database diagnostics" />}
      {data && !available && <EmptyState title={data.status === "warming" ? "Starting database diagnostics" : data.status === "disabled" ? "Database diagnostics not enabled" : "Database diagnostics unavailable"} description={data.message || "Database diagnostics could not be collected."} />}
      {available && <>
        {data.workload_history?.status === "disabled" && <PageNotice title="Workload history disabled">Configure a private workload history file to detect sustained changes on this server.</PageNotice>}
        {data.workload_history?.status === "unavailable" && <PageNotice title="Workload history unavailable">The server could not archive the latest interval. Workload changes cannot be checked for this interval.</PageNotice>}
        {data.stale && !resource.error && <PageNotice title="Database diagnostics are delayed">Showing historical observations; current activity is unknown. The server will continue collecting in the background.</PageNotice>}
        <div role="region" aria-label="Queries by source">
          <h3 className="mb-1 text-sm font-semibold">Queries by source</h3>
          <p className="mb-3 text-xs text-muted-foreground">Page, card, API request, or background job recorded for each application query. Timings include database waits and transport; they are separate from the PostgreSQL totals below.</p>
          {!data.sources ? <p className="text-sm text-muted-foreground">Source attribution is unavailable on this backend.</p> : <>
            <p className="mb-3 text-xs text-muted-foreground">Observed {Math.round(data.sources.window_seconds)} seconds in this API process. Counts include failed calls. Page and card labels are reported by the dashboard; a shared request can serve several cards.</p>
            {data.sources.dropped_observations > 0 && <p className="mb-3 text-sm text-muted-foreground">Partial observations: {count(data.sources.dropped_observations)} calls were not retained since collection started.</p>}
            {!data.sources.items.length ? <p className="text-sm text-muted-foreground">No application queries observed in this sample. Collection continues in the background.</p> : <TableLayout><Table>
              <TableHeader><TableRow><TableHead>Query group</TableHead><TableHead>Source</TableHead><TableHead className="text-right">Calls</TableHead><TableHead className="text-right">Failed</TableHead><TableHead className="text-right">Total time</TableHead><TableHead className="text-right">Mean time</TableHead></TableRow></TableHeader>
              <TableBody>{sourceRows.map((row) => <TableRow key={`${row.query_id}:${JSON.stringify(row.source)}`}>
                <TableCell><span className="font-medium">{row.label}</span><p className="font-mono text-sm font-normal text-muted-foreground">{row.query_id}</p></TableCell>
                <TableCell className="min-w-48 max-w-80 whitespace-normal">
                  <SourceLabel source={row.source} />
                </TableCell>
                <TableCell className="number text-right">{count(row.calls)}</TableCell><TableCell className="number text-right">{count(row.failures)}</TableCell>
                <TableCell className="number text-right">{elapsed(row.total_time_ms)}</TableCell><TableCell className="number text-right">{elapsed(row.total_time_ms / row.calls)}</TableCell>
              </TableRow>)}</TableBody>
            </Table></TableLayout>}
            {omittedSourceGroups > 0 && <p className="mt-2 text-xs text-muted-foreground">Showing the {count(sourceRows.length)} source groups with the most elapsed time; {count(omittedSourceGroups)} more groups are not shown.</p>}
          </>}
        </div>
        <p className="text-xs text-muted-foreground">Observed {Math.round(data.window_seconds)} seconds within the last 5 minutes · {dateTime(data.window_start)} to {dateTime(data.checked_at)}{historical ? " · Historical readings" : ""}</p>
        <div>
          <h3 className="mb-1 text-sm font-semibold">Top queries by execution time</h3>
          <p className="mb-3 text-xs text-muted-foreground">Up to 10 completed query groups for the API database role. Total time includes waits. Sources identify callers in this API process observed while the query was active. Sampling can miss callers, especially for short queries.</p>
          <ObservationState status={data.queries.status} empty={!data.queries.items.length} kind="queries" />
          {data.queries.status === "ok" && data.queries.items.length > 0 && <TableLayout><Table>
            <TableHeader><TableRow><TableHead>Query group</TableHead><TableHead>Sampled sources</TableHead><TableHead className="text-right">Calls</TableHead><TableHead className="text-right">Total time</TableHead><TableHead className="text-right">Mean time</TableHead><TableHead className="text-right">Buffer hits</TableHead><TableHead className="text-right">Buffer reads</TableHead></TableRow></TableHeader>
            <TableBody>{data.queries.items.map((row) => <TableRow key={row.query_id}>
              <TableCell><span className="font-medium">{row.label}</span><p className="font-mono text-sm font-normal text-muted-foreground">{row.query_id}</p></TableCell>
              <TableCell className="min-w-48 max-w-80 whitespace-normal"><SampledSources sources={row.sampled_sources} /></TableCell>
              <TableCell className="number text-right">{count(row.calls)}</TableCell>
              <TableCell className="number text-right">{elapsed(row.total_exec_time)}<div className="mt-1 h-2 w-full overflow-hidden rounded-xs bg-muted" aria-hidden="true"><div className="h-full rounded-xs bg-chart-1" style={{ width: `${100 * row.total_exec_time / maximum}%` }} /></div></TableCell>
              <TableCell className="number text-right">{elapsed(row.total_exec_time / row.calls)}</TableCell>
              <TableCell className="number text-right">{count(row.shared_blks_hit)}</TableCell><TableCell className="number text-right">{count(row.shared_blks_read)}</TableCell>
            </TableRow>)}</TableBody>
          </Table></TableLayout>}
          {data.queries.without_baseline > 0 && <p className="mt-2 text-xs text-muted-foreground">{count(data.queries.without_baseline)} query groups lack a comparable baseline and are excluded.</p>}
        </div>
        <div>
          <h3 className="mb-1 text-sm font-semibold">{historical ? "Last observed active queries" : "Active queries and waits"}</h3>
          <p className="mb-3 text-xs text-muted-foreground">{count(data.active_total)} active · Snapshot at {dateTime(data.checked_at)} · Up to 10 oldest client queries for the API database role.</p>
          {!data.active.length ? <p className="text-sm text-muted-foreground">No active queries observed in this sample.</p> : <TableLayout><Table>
            <TableHeader><TableRow><TableHead>Query group</TableHead><TableHead className="text-right">PID</TableHead><TableHead className="text-right">Elapsed</TableHead><TableHead>Wait</TableHead></TableRow></TableHeader>
            <TableBody>{data.active.map((row) => <TableRow key={row.pid}><TableCell><span className="font-medium">{row.label}</span><p className="font-mono text-sm font-normal text-muted-foreground">{row.query_id || "Query ID unavailable"}</p></TableCell><TableCell className="number text-right">{row.pid}</TableCell><TableCell className="number text-right">{elapsed(row.seconds * 1000)}</TableCell><TableCell>{row.wait_event_type ? `${row.wait_event_type}: ${row.wait_event}` : "No wait reported"}</TableCell></TableRow>)}</TableBody>
          </Table></TableLayout>}
        </div>
        <div>
          <h3 className="mb-1 text-sm font-semibold">Table scan activity</h3>
          <p className="mb-3 text-xs text-muted-foreground">Up to 10 application tables or partitions, ranked by rows read in sequential scans. Scans are not attributed to individual queries.</p>
          <ObservationState status={data.scans.status} empty={!data.scans.items.length} kind="scans" />
          {data.scans.status === "ok" && data.scans.items.length > 0 && <TableLayout><Table>
            <TableHeader><TableRow><TableHead>Table or partition</TableHead><TableHead className="text-right">Sequential scans</TableHead><TableHead className="text-right">Rows read</TableHead><TableHead className="text-right">Index scans</TableHead></TableRow></TableHeader>
            <TableBody>{data.scans.items.map((row) => <TableRow key={row.relid}><TableCell className="max-w-80 break-all whitespace-normal font-mono text-sm font-normal">{row.relname}</TableCell><TableCell className="number text-right">{count(row.seq_scan)}</TableCell><TableCell className="number text-right">{count(row.seq_tup_read)}</TableCell><TableCell className="number text-right">{count(row.idx_scan)}</TableCell></TableRow>)}</TableBody>
          </Table></TableLayout>}
          {data.scans.without_baseline > 0 && <p className="mt-2 text-xs text-muted-foreground">{count(data.scans.without_baseline)} tables lack a comparable baseline and are excluded.</p>}
        </div>
      </>}
      <PageNotice title="About database diagnostics" collapsible>
        Application source rows measure cursor execute calls in this API process, including failed calls, and use template hashes unrelated to PostgreSQL query IDs. They cover a rolling 5-minute window and continue while this page is closed. A failed or stopped background collector clears source history. Live rankings use samples collected about every 30 seconds and retained in memory for 5 minutes. You can close this page; collection continues. Refresh reads the latest sample without starting collection. API restarts clear live observations. When workload history is enabled, completed intervals survive API restarts and cover up to seven days. Samples older than 60 seconds are marked as delayed. These observations cannot explain spikes from before collection started or capture every brief wait. Query labels are inferred from known query shapes; query IDs support operator investigation without exposing SQL text or values. Buffer reads can be served by the operating system cache. An operator must enable diagnostics for a database dedicated to one tenant; shared databases are not supported. See the <a className="text-primary underline" href="https://github.com/opensecurainc/openaidr/blob/main/docs/guide.md#postgresql-diagnostics" target="_blank" rel="noreferrer">server guide</a> for setup and reset limitations.
      </PageNotice>
    </div>
  </PageSection>;
}
