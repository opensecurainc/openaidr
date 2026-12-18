"use client";

import Link from "next/link";
import { useState } from "react";
import type { CaseBrief } from "@/components/case-brief";
import { HistoryBadge, type RiskCase } from "@/components/risk-cases";
import { ErrorState, LoadingState } from "@/components/page-layout";
import { useTimeZone } from "@/components/time-zone-context";
import { Button } from "@/components/ui/button";
import { investigationHref } from "@/lib/session";
import { useResource } from "@/lib/use-resource";

function Occurrence({ row, open }: { row: RiskCase; open: (row: RiskCase) => void }) {
  const { dateTime } = useTimeZone();
  const resource = useResource<{ case: Omit<RiskCase, "brief"> & { brief?: CaseBrief | null }; reports: { report: unknown; job_id: string; attempt_id: string | null; snapshot_id: string;
    reused_from?: { job_id: string; attempt_id: string; snapshot_id: string } | null }[] }>(`risk-cases/${row.id}?offset=0`);
  const data = resource.data?.case?.id === row.id && Array.isArray(resource.data.reports) ? resource.data : null;
  const first = data?.reports.find((report) => report.report);
  const source = first ? first.reused_from ?? first : data?.case.brief?.report;
  return <li className="flex min-w-0 flex-wrap items-center justify-between gap-2 border-t py-3">
    <span className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">{row.number !== undefined ? `C-${row.number} · ` : ""}{dateTime(row.opened_at)}<HistoryBadge row={row} /></span>
    <div className="flex flex-wrap items-center gap-3">
      {source && <Link className="text-primary underline" href={investigationHref(source.job_id, { investigation: source.job_id, attempt: source.attempt_id ?? undefined, snapshot: source.snapshot_id })}>Report</Link>}
      {!source && <span className="text-xs text-muted-foreground">{resource.loading ? "Loading report…" : "Report unavailable"}</span>}
      <Button variant="ghost" size="responsive" onClick={() => open(row)}>View occurrence</Button>
    </div>
  </li>;
}

export function CaseDrawerOccurrences({ path, open }: { path: string; open: (row: RiskCase) => void }) {
  const [offset, setOffset] = useState(0);
  const resource = useResource<{ items: RiskCase[]; total: number; limit: number; offset: number }>(`${path}&offset=${offset}`);
  const data = resource.data?.offset === offset && Array.isArray(resource.data.items) ? resource.data : null;
  return <section aria-label="Grouped occurrences" className="rounded-lg border bg-card p-4 text-sm">
    <h3 className="font-semibold">Occurrences</h3><p className="my-2 text-xs text-muted-foreground">Each occurrence has independent reports and an analyst verdict.</p>
    {resource.error && <ErrorState message={resource.error} onRetry={resource.reload} />}
    {!data && !resource.error && <LoadingState label="Loading occurrences…" />}
    {data && <><ul>{data.items.map((row) => <Occurrence key={row.id} row={row} open={open} />)}</ul>
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <span>{data.total ? offset + 1 : 0} to {offset + data.items.length} of {data.total} occurrences</span>
        <div className="flex gap-2"><Button variant="ghost" size="responsive" disabled={!offset || resource.loading} onClick={() => setOffset(Math.max(0, offset - data.limit))}>Previous occurrences</Button>
          <Button variant="ghost" size="responsive" disabled={offset + data.items.length >= data.total || resource.loading} onClick={() => setOffset(offset + data.limit)}>Next occurrences</Button></div>
      </div></>}
  </section>;
}
