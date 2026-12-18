"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Popover, PopoverClose, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Status } from "@/components/ui/status";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

export type AppRow = {
  id: string;
  name: string;
  display_name?: string;
  reported_names?: string[];
  device_names?: string[];
  category: string | null;
  device_count: number;
  users: { user: string; device_count: number }[];
  /** Generated score, kept even when the organization sets its own level. */
  riskScore: number | null;
  /** Level shown and used for sorting, filters, and bulk eligibility. */
  riskLevel: RiskLevel | null;
  /** The shown level comes from the organization rather than the generated score. */
  riskOverride?: { level: RiskLevel; reason: string } | null;
  assessment?: { report?: { harms: { damage: string }[] }; risk?: { score: number | null; provisional_score?: number | null; reason: string } } | null;
  approval_status: "approved" | "unapproved" | "monitoring";
  approval_conflict?: boolean;
  review_required?: boolean;
};
export type RiskLevel = "high" | "moderate" | "low";
export const riskLevels: RiskLevel[] = ["high", "moderate", "low"];
export const decisionLabels = { approved: "Approved", unapproved: "Not approved", monitoring: "Needs decision" };
export const decisionTones = { approved: "ok", unapproved: "critical", monitoring: "warning" } as const;
export const scoreLevel = (score: number | null): RiskLevel | null => score === null ? null : score >= 50 ? "high" : score >= 25 ? "moderate" : "low";
export const riskName = (level: RiskLevel | null) => level === null ? "Not yet rated" : level === "high" ? "High risk" : level === "moderate" ? "Moderate risk" : "Low risk";
const rank = (level: RiskLevel | null) => level === null ? 0 : 3 - riskLevels.indexOf(level);
const name = (app: AppRow) => app.display_name || app.name;
const needsDecision = (app: AppRow) => app.approval_status === "monitoring" && app.review_required !== false;
const decisionLabel = (app: AppRow) => app.approval_status === "monitoring" && !needsDecision(app) ? "Monitoring" : decisionLabels[app.approval_status];
const types: Record<string, string> = { coding_agent: "Coding agent", chat_assistant: "Chat assistant", local_model_runtime: "Local model runtime", other_ai: "Other AI tool" };
// Bulk decisions need a definite moderate or low level: an organization-set
// level, or a sourced (not provisional) generated score.
const selectable = (app: AppRow) => needsDecision(app) && !app.approval_conflict && (app.riskLevel === "moderate" || app.riskLevel === "low") &&
  (Boolean(app.riskOverride) || app.assessment?.risk?.score != null);
const riskReason = (app: AppRow) => app.riskOverride ? app.riskOverride.reason : app.assessment?.risk?.reason ?? "";

export function AppRisk({ app }: { app: AppRow }) {
  return <span className="inline-flex flex-wrap items-center gap-1">
    <Badge wrap variant={app.riskLevel === null ? "outline" : app.riskLevel === "moderate" ? "medium" : app.riskLevel}>{riskName(app.riskLevel)}</Badge>
    {app.riskOverride ? <span className="text-xs text-muted-foreground">Set by your organization</span>
      : app.assessment?.risk?.provisional_score != null && <span className="text-xs text-muted-foreground">Provisional</span>}
  </span>;
}

function exportApps(apps: AppRow[]) {
  // Quoting alone does not prevent a spreadsheet from evaluating a formula.
  const cell = (value: unknown) => {
    const text = String(value);
    return `"${(/^[\s]*[=+@-]/.test(text) ? "'" + text : text).replace(/"/g, '""')}"`;
  };
  const generated = (app: AppRow) => riskName(scoreLevel(app.riskScore)) + (app.assessment?.risk?.provisional_score != null ? " (provisional)" : "");
  const rows = [["App", "Type", "Risk", "Why", "Generated risk", "Your decision", "Computers", "Users"], ...apps.map(app => [
    name(app), types[app.category ?? ""] ?? "", app.riskOverride ? riskName(app.riskLevel) + " (set by your organization)" : generated(app),
    riskReason(app), generated(app), decisionLabel(app), app.device_count,
    app.users.map(entry => entry.user).filter(Boolean).join("; "),
  ])];
  const url = URL.createObjectURL(new Blob(["\uFEFF" + rows.map(row => row.map(cell).join(",")).join("\r\n")], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url; link.download = "ai-apps.csv"; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function AiAppsTable<T extends AppRow>({ apps, canEdit, disabled, recordOnly, overrides = 0, showGenerated = false, onShowGenerated, onOpen, onDecide }: {
  apps: T[];
  canEdit: boolean;
  recordOnly: boolean;
  disabled: boolean;
  /** Number of apps with an organization-set risk level. */
  overrides?: number;
  showGenerated?: boolean;
  onShowGenerated?: (value: boolean) => void;
  onOpen: (app: T, trigger: HTMLElement) => void;
  onDecide: (apps: T[], approved: boolean) => Promise<void>;
}) {
  const [showAllHigh, setShowAllHigh] = useState(false);
  const [query, setQuery] = useState("");
  const [risk, setRisk] = useState("");
  const [decision, setDecision] = useState("");
  const [selecting, setSelecting] = useState(false);
  const [selection, setSelection] = useState<string[]>([]);
  const [exported, setExported] = useState(false);
  const sorted = [...apps].sort((a, b) => rank(b.riskLevel) - rank(a.riskLevel) || (b.riskScore ?? -1) - (a.riskScore ?? -1) || b.device_count - a.device_count || name(a).localeCompare(name(b)) || a.id.localeCompare(b.id));
  const highRisk = sorted.filter(app => app.riskLevel === "high");
  const awaiting = highRisk.filter(needsDecision);
  const filtered = sorted.filter(app => (!risk || riskName(app.riskLevel) === risk) && (!decision || (app.approval_status === decision && (decision !== "monitoring" || needsDecision(app)))) &&
    [name(app), app.name, ...(app.reported_names ?? []), ...(app.device_names ?? []), ...app.users.map(entry => entry.user)].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  // Hidden, newly high-risk, or already decided rows never participate in a bulk write.
  const eligible = filtered.filter(selectable);
  const selected = eligible.filter(app => selection.includes(app.id));
  const clear = () => { setQuery(""); setRisk(""); setDecision(""); setSelection([]); };
  const selectAll = () => <input type="checkbox" aria-label="Select all shown moderate- and low-risk apps awaiting a decision" checked={eligible.length > 0 && selected.length === eligible.length} disabled={disabled || !eligible.length} onChange={event => setSelection(event.target.checked ? eligible.map(app => app.id) : [])} />;
  const selectApp = (app: T) => selectable(app) && <input type="checkbox" aria-label={`Select ${name(app)}`} checked={selection.includes(app.id)} disabled={disabled} onChange={event => setSelection(current => event.target.checked ? [...current, app.id] : current.filter(id => id !== app.id))} />;
  return <div className="space-y-4">
    <section aria-labelledby="high-risk-title" className="min-w-0 rounded-lg border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3">
        <h2 id="high-risk-title" className="text-base font-semibold">High-risk apps needing a decision <span className="text-muted-foreground">({awaiting.length.toLocaleString()})</span></h2>
        {recordOnly && <div className="flex flex-wrap items-center gap-2 text-xs"><Badge variant="outline">Guardrail: record only</Badge><a href="/guardrail/configuration" className="text-primary hover:underline">Settings</a></div>}
      </div>
      <ul className="divide-y" aria-label="High-risk apps needing a decision">
        {(showAllHigh ? awaiting : awaiting.slice(0, 3)).map(app => {
          const reason = app.riskOverride?.reason || app.assessment?.report?.harms[0]?.damage || app.assessment?.risk?.reason || "Risk details are not available yet.";
          return <li key={app.id} className="grid min-w-0 gap-3 p-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)_minmax(0,1fr)_auto] lg:items-center">
            <div className="min-w-0 wrap-anywhere"><p className="font-semibold">{name(app)}</p><p className="text-xs text-muted-foreground">{types[app.category ?? ""]}</p></div>
            <div className="min-w-0"><AppRisk app={app} /><p title={reason} className="mt-1 truncate text-sm">{reason}</p></div>
            <p className="text-sm">{app.device_count} {app.device_count === 1 ? "computer" : "computers"} · {app.users.filter(entry => entry.user).length} {app.users.filter(entry => entry.user).length === 1 ? "user" : "users"}</p>
            <Button className="justify-self-start" onClick={event => onOpen(app, event.currentTarget)}>Review and decide</Button>
          </li>;
        })}
      </ul>
      {!awaiting.length && <p className="p-4 text-sm font-medium">No high-risk apps need a decision.</p>}
      {awaiting.length > 3 && <div className="border-t px-4 py-2"><Button variant="link" aria-expanded={showAllHigh} onClick={() => setShowAllHigh(value => !value)}>{showAllHigh ? "Show top 3" : `Show all ${awaiting.length}`}</Button></div>}
    </section>
    <section aria-labelledby="ai-apps-title" className="min-w-0 rounded-lg border bg-card">
    <div className="border-b px-4 py-3"><h2 id="ai-apps-title" className="text-base font-semibold">All AI apps <span className="text-muted-foreground">({apps.length.toLocaleString()})</span></h2></div>
    <div className="flex flex-wrap items-center gap-2 p-4">
      <NativeSelect aria-label="App filter" value={decision} onChange={event => { setDecision(event.target.value); setSelection([]); }}>
        <option value="">All apps</option><option value="monitoring">Needs decision</option><option value="approved">Approved</option><option value="unapproved">Not approved</option>
      </NativeSelect>
      <Input type="search" aria-label="Search apps, computers, or users" placeholder="Search apps, computers, or users" className="w-full sm:w-72" value={query} onChange={event => { setQuery(event.target.value); setSelection([]); }} />
      <NativeSelect aria-label="Risk level" value={risk} onChange={event => { setRisk(event.target.value); setSelection([]); }}>
        <option value="">All risk levels</option>{["High risk", "Moderate risk", "Low risk", "Not yet rated"].map(label => <option key={label}>{label}</option>)}
      </NativeSelect>
      {overrides > 0 && onShowGenerated && <label className="inline-flex items-center gap-2 text-sm" title="Levels set by your organization stay saved.">
        <input type="checkbox" checked={showGenerated} disabled={disabled} onChange={event => { onShowGenerated(event.target.checked); setSelection([]); }} />
        Show generated risk
        <span className="text-xs text-muted-foreground">({overrides.toLocaleString()} set by your organization)</span>
      </label>}
      <Popover><PopoverTrigger asChild><Button variant="outline">More actions</Button></PopoverTrigger>
        <PopoverContent align="end" className="w-72 space-y-2">
          {canEdit && <PopoverClose asChild><Button variant="ghost" disabled={disabled} onClick={() => { setSelecting(true); setSelection([]); }}>Select apps</Button></PopoverClose>}
          {canEdit && <p className="text-xs text-muted-foreground">Record a decision for several moderate- or low-risk apps at once.</p>}
          <PopoverClose asChild><Button variant="ghost" disabled={disabled || !apps.length} onClick={() => { exportApps(sorted); setExported(true); }}>Export all apps (CSV)</Button></PopoverClose>
          <p className="text-xs text-muted-foreground">Every AI app, with risk and decision</p>
        </PopoverContent>
      </Popover>
      {(query || risk || decision) && <Button variant="link" onClick={clear}>Clear search and filters</Button>}
    </div>
    {exported && <p role="status" className="px-4 pb-3 text-xs text-muted-foreground">Exported {apps.length.toLocaleString()} apps.</p>}
    {selecting && <div className="flex flex-wrap items-center gap-2 border-y bg-muted/50 p-4" aria-label="Bulk decisions">
      <b className="text-sm">{selected.length} selected</b>
      {[true, false].map(approved => <Button key={String(approved)} variant={approved ? "default" : "outline"} disabled={disabled || !selected.length} onClick={async () => {
        await onDecide(selected, approved); setSelection([]); setSelecting(false);
      }}>Mark selected {approved ? "approved" : "not approved"}</Button>)}
      <Button variant="link" disabled={disabled} onClick={() => { setSelecting(false); setSelection([]); }}>Cancel selection</Button>
      <p className="basis-full text-xs text-muted-foreground">Decisions only; no enforcement. Review high-risk, provisional, and unrated apps individually.</p>
    </div>}
    <Table aria-label="All AI apps" className="table-fixed [&_td]:px-2 [&_th]:px-2 sm:[&_td]:px-3 sm:[&_th]:px-3">
      <TableHeader><TableRow>
        {selecting && <TableHead className="hidden w-10 sm:table-cell">{selectAll()}</TableHead>}
        <TableHead className="w-[28%]">{selecting && <span className="mr-2 sm:hidden">{selectAll()}</span>}App</TableHead><TableHead className="w-24 sm:w-auto">Risk</TableHead><TableHead className="hidden md:table-cell">Found on</TableHead><TableHead className="whitespace-normal">Your decision</TableHead><TableHead className="w-18 sm:w-28">Details</TableHead>
      </TableRow></TableHeader>
      <TableBody>{filtered.map(app => <TableRow key={app.id}>
        {selecting && <TableCell className="hidden sm:table-cell">{selectApp(app)}</TableCell>}
        <TableCell className="whitespace-normal wrap-anywhere">{selecting && <span className="mr-2 sm:hidden">{selectApp(app)}</span>}<button data-open-app={app.id} className="text-left font-semibold text-primary hover:underline focus-visible:outline-2 focus-visible:outline-ring" onClick={event => onOpen(app, event.currentTarget)}>{name(app)}</button><p className="text-xs text-muted-foreground">{types[app.category ?? ""]}</p><p className="mt-1 text-xs text-muted-foreground md:hidden">{app.device_count} computers</p></TableCell>
        <TableCell className="whitespace-normal"><AppRisk app={app} /></TableCell>
        <TableCell className="hidden whitespace-normal md:table-cell">{app.device_count} {app.device_count === 1 ? "computer" : "computers"} · {app.users.filter(entry => entry.user).length} users</TableCell>
        <TableCell className="whitespace-normal"><Status className="max-w-full" tone={app.approval_status === "monitoring" && !needsDecision(app) ? "neutral" : decisionTones[app.approval_status]}><span className="whitespace-normal">{decisionLabel(app)}</span></Status></TableCell>
        <TableCell><Button size="xs" variant={needsDecision(app) ? "default" : "outline"} aria-label={`Details for ${name(app)}`} onClick={event => onOpen(app, event.currentTarget)}>{needsDecision(app) ? "Review" : "Details"}</Button></TableCell>
      </TableRow>)}</TableBody>
    </Table>
    {!filtered.length && <p className="p-8 text-center text-sm">{apps.length ? "No apps match this search or filters." : "No AI apps have been identified in the computer reports received."}</p>}
    <p className="border-t px-4 py-3 text-xs text-muted-foreground">Showing {filtered.length.toLocaleString()} of {apps.length.toLocaleString()} apps</p>
  </section></div>;
}
