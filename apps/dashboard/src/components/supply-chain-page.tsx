"use client";

import Link from "next/link";
import { useContext, useRef, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { EmptyState, ErrorState, LoadingState, PageSection } from "@/components/page-layout";
import { Badge } from "@/components/ui/badge";
import { RiskGlance, SeverityPill, agentsFor, plainKind, riskStory, typeNames, typeStories, StorySteps, TodoStrip } from "@/components/supply-chain-risk";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, relative } from "@/lib/api";
import { displayText } from "@/lib/display";
import { hasRole } from "@/lib/roles";
import { ResourceCacheContext } from "@/lib/resource-cache";
import { useResource } from "@/lib/use-resource";

type Kind = "mcp" | "plugin" | "npm" | "python";
type Decision = "pending" | "approved" | "rejected";
type Level = "critical" | "high" | "medium" | "low" | "none" | "unknown";
type Item = {
  id: string; type: Kind; name: string; bundled_by: string; packages: string[];
  catalog_only: boolean; computer_count: number | null; installed_with: string[];
  decision: Decision; retained: boolean; last_seen_at: string; action: string;
  risk: { kind: "Vulnerability" | "Capability"; level: Level; reason: string; method?: string; status?: string; checked_at?: string | null;
    evidence: { rule: string; description: string; reason: string }[];
    findings: { id: string; summary?: string; severity?: string; package: string; version: string; fixed_versions?: string[] }[] };
};
type Detail = Item & { computers: { id: string; hostname: string }[];
  instances: { name: string; version: string; path: string; publisher: string; hostname: string;
    metadata: { description?: string; repository_url?: string }; root_status: string; last_seen_at: string }[] };
type Summary = {
  items: Item[]; total: number; offset: number; counts: Record<Kind, Record<Decision | "all", number>>;
  catalog_count: number; high_risk: Item[]; high_total: number; high_counts: Record<Kind, number>;
  scan_failures: { id: string; root: string; status: string; message: string; hostname: string }[];
  updated_at: string | null;
};
const types: [Kind, string][] = [["mcp", "MCP servers"], ["plugin", "Agent plugins"], ["npm", "npm packages"], ["python", "Python packages"]];
const decisions: [Decision | "all", string][] = [["all", "All"], ["pending", "Needs decision"], ["approved", "Approved"], ["rejected", "Not approved"]];
const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const count = (value: unknown) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const strings = (value: unknown) => Array.isArray(value) && value.every((entry) => typeof entry === "string");
function validItem(value: unknown): boolean {
  if (!record(value) || !record(value.risk)) return false;
  const risk = value.risk;
  return ["id", "name", "bundled_by", "last_seen_at", "action"].every((key) => typeof value[key] === "string")
    && types.some(([kind]) => kind === value.type) && decisions.some(([decision]) => decision !== "all" && decision === value.decision)
    && strings(value.packages) && strings(value.installed_with)
    && typeof value.catalog_only === "boolean" && typeof value.retained === "boolean"
    && (value.computer_count === null || count(value.computer_count))
    && typeof risk.kind === "string" && ["Vulnerability", "Capability"].includes(risk.kind)
    && typeof risk.level === "string" && ["critical", "high", "medium", "low", "none", "unknown"].includes(risk.level)
    && typeof risk.reason === "string" && (risk.status === undefined || typeof risk.status === "string")
    && (risk.method === undefined || typeof risk.method === "string")
    && (risk.checked_at == null || typeof risk.checked_at === "string")
    && Array.isArray(risk.evidence) && risk.evidence.every((entry) => record(entry)
      && ["rule", "description", "reason"].every((key) => typeof entry[key] === "string"))
    && Array.isArray(risk.findings) && risk.findings.every((entry) => record(entry)
      && ["id", "severity", "package", "version"].every((key) => typeof entry[key] === "string")
      && (entry.summary === undefined || typeof entry.summary === "string")
      && (entry.fixed_versions === undefined || strings(entry.fixed_versions)));
}
function validate(value: unknown): value is Summary {
  if (!record(value) || !record(value.counts) || !record(value.high_counts)) return false;
  const counts = value.counts, highCounts = value.high_counts;
  return Array.isArray(value.items) && value.items.every(validItem)
    && Array.isArray(value.high_risk) && value.high_risk.every(validItem)
    && [value.total, value.offset, value.catalog_count, value.high_total].every(count)
    && types.every(([kind]) => {
      const group = counts[kind];
      return record(group) && decisions.every(([decision]) => count(group[decision])) && count(highCounts[kind]);
    }) && Object.values(highCounts).every(count)
    && Array.isArray(value.scan_failures) && value.scan_failures.every((scan) => record(scan)
      && ["id", "root", "status", "message", "hostname"].every((key) => typeof scan[key] === "string"))
    && (value.updated_at === null || typeof value.updated_at === "string");
}
const cell = "block min-w-0 whitespace-normal wrap-anywhere md:table-cell md:align-top";
const rowClass = "grid grid-cols-2 gap-y-1 py-3 md:table-row md:py-0";

function Risk({ item }: { item: Item }) {
  if (item.catalog_only) return <Badge variant="outline">Not installed</Badge>;
  const { kind } = item.risk, level = riskStory(item).level ?? item.risk.level;
  return <div className="space-y-1">
    <Badge variant={level === "unknown" || level === "none" ? "outline" : level}>
      {level === "unknown" ? "Not rated" : level === "none" ? "None known" : level[0].toUpperCase() + level.slice(1)} · {kind}
    </Badge>
    {item.risk.status === "incomplete" && <p className="text-xs text-muted-foreground">Vulnerability check incomplete</p>}
    {item.retained && <p className="text-xs text-muted-foreground">Last confirmed {relative(item.last_seen_at)} · latest scan incomplete</p>}
  </div>;
}

// Table rows summarize bundled packages; the detail drawer lists every name.
function Context({ item, full = false }: { item: Item; full?: boolean }) {
  const affected = [...new Set(item.risk.findings.map((f) => f.package))];
  const summary = item.packages.length > 0 && <span className="block">
    {item.packages.length} bundled {item.packages.length === 1 ? "package" : "packages"}
    {affected.length > 0 && ` · Affected: ${affected.slice(0, 3).map(displayText).join(", ")}${affected.length > 3 ? ` +${affected.length - 3} more` : ""}`}
  </span>;
  return <p className="mt-1 text-xs text-muted-foreground">
    {item.catalog_only ? "Marketplace listing" : item.bundled_by ? `Comes with ${displayText(item.bundled_by)}`
      : item.installed_with.length ? `${item.type === "mcp" ? "Configured in" : "Installed with"} ${item.installed_with.map(displayText).join(", ")}`
      : item.catalog_only ? "Marketplace listing" : item.type === "mcp" ? "Configuration reported" : "Installation reported"}
    {full ? item.packages.length > 0 && <span className="block">{item.packages.map(displayText).join(", ")}</span> : summary}
  </p>;
}

export function SupplyChainPage() {
  const { user } = useDashboard();
  const cache = useContext(ResourceCacheContext);
  const generation = cache?.generation ?? 0;
  const [previous, setPrevious] = useState<{ data: Summary; cache: typeof cache; generation: number } | null>(null);
  const [kind, setKind] = useState<Kind>("mcp");
  const [decision, setDecision] = useState<Decision | "all">("all");
  const [catalog, setCatalog] = useState(false);
  const [offset, setOffset] = useState(0);
  const [highType, setHighType] = useState<Kind | "all">("all");
  const [highLimit, setHighLimit] = useState(3);
  const [query, setQuery] = useState("");
  const detailTrigger = useRef<HTMLButtonElement>(null);
  const scanTrigger = useRef<HTMLButtonElement>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [explained, setExplained] = useState<Kind | null>(null);
  const typeTrigger = useRef<HTMLButtonElement>(null);
  const [showScans, setShowScans] = useState(false);
  const [saving, setSaving] = useState<string | null>(null);
  const [saveError, setSaveError] = useState("");
  const [saved, setSaved] = useState("");
  const params = new URLSearchParams({ type: kind, decision, catalog: String(catalog), offset: String(offset),
    high_type: highType, high_limit: String(highLimit), q: query });
  const resource = useResource<Summary>(user ? `inventory/supply-chain?${params}` : null, 60000, false, { validate });
  const detail = useResource<Detail>(user && selected ? `inventory/supply-chain/${selected}` : null);
  const typeParams = explained && new URLSearchParams({ type: explained, decision: "all", catalog: "false", offset: "0", high_type: explained, high_limit: "10", q: "" });
  const typeResource = useResource<Summary>(user && typeParams ? `inventory/supply-chain?${typeParams}` : null, 60000, false, { validate });
  const valid = validate(resource.data);
  const current = user && valid ? resource.data : null;
  // The validated resource cache intentionally clears data on query changes.
  // Keep the controls mounted, but never carry results across session resets.
  if (current && (previous?.data !== current || previous.cache !== cache || previous.generation !== generation)) {
    setPrevious({ data: current, cache, generation });
  }
  const data = current ?? (user && previous?.cache === cache && previous.generation === generation ? previous.data : null);
  const stale = data !== null && current === null;
  const busy = !current || resource.loading || Boolean(resource.error);
  const invalid = user && !resource.loading && !valid && resource.updated !== null;
  const canEdit = hasRole(user, "it_admin") || hasRole(user, "security_analyst");
  if (current && current.offset === offset && offset > 0 && current.total <= offset) {
    setOffset(Math.max(0, Math.floor((current.total - 1) / 50) * 50));
  }

  async function choose(item: Item, approved: boolean | null) {
    if (busy || !current?.items.some((row) => row.id === item.id)) return;
    setSaving(item.id); setSaveError(""); setSaved("");
    try {
      await api(`inventory/supply-chain/${item.id}/approval`, { method: "PUT", body: JSON.stringify({ approved }) });
      setSaved(`${displayText(item.name)}: ${approved === null ? "decision cleared" : approved ? "approved" : "not approved"}.`);
      await resource.reload();
    } catch { setSaveError("The decision could not be saved. Please try again."); }
    finally { setSaving(null); }
  }
  const name = (item: Item) => <>
    <button type="button" className="text-left font-semibold wrap-anywhere underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
      onClick={(event) => { detailTrigger.current = event.currentTarget; setSelected(item.id); }}>{displayText(item.name)}</button>
    <Context item={item} />
  </>;

  return <div className="min-w-0 space-y-5">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <Link href="/ai-supply-chain?view=records" className="text-sm font-medium text-primary underline-offset-4 hover:underline">
        Scan records and device alerts
      </Link>
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        {data?.updated_at && <span>Updated {relative(data.updated_at)}</span>}
        <Button variant="ghost" size="xs" onClick={() => void resource.reload()} disabled={resource.loading}>Refresh</Button>
      </div>
    </div>
    {(resource.error || invalid) && <ErrorState message="Supply chain results could not be refreshed." onRetry={() => void resource.reload()} />}
    {stale && <p role="status" className="text-sm text-muted-foreground">{resource.loading ? "Updating results. Showing previous results." : "Showing previous results. Retry to load the selected filters."}</p>}
    {saveError && <p role="alert" className="text-sm text-status-critical">{saveError}</p>}
    <p role="status" className="sr-only">{saved}</p>
    {data && data.scan_failures.length > 0 && <div role="note" className="flex flex-wrap items-center gap-2 rounded-md border-l-4 border-status-warning bg-status-warning/10 px-4 py-2 text-sm">
      <span>Some scans failed, so results may be incomplete.</span>
      <Button ref={scanTrigger} variant="ghost" size="xs" onClick={() => setShowScans(true)}>Details ›</Button>
    </div>}
    {!data && resource.loading && <LoadingState label="Loading supply chain" />}
    {data && <>
      <PageSection title="High-risk components" action={<Input className="w-full sm:w-60" placeholder="Search components" aria-label="Search high-risk components"
        value={query} onChange={(e) => { setQuery(e.target.value); setHighLimit(3); }} />}>
        <div className="-mx-4 -mb-4">
        <div role="group" aria-label="High-risk component type" className="flex flex-wrap gap-1 border-y bg-muted/30 px-4 py-2">
          {([["all", "All"], ...types] as [Kind | "all", string][]).map(([value, label]) => <Button key={value}
            variant={highType === value ? "default" : "ghost"} size="sm" aria-pressed={highType === value}
            onClick={() => { setHighType(value); setHighLimit(3); }}>{label} {value === "all" ? Object.values(data.high_counts).reduce((a, b) => a + b, 0) : data.high_counts[value]}</Button>)}
        </div>
        <Table className="block md:table md:table-fixed">
          <TableHeader className="hidden md:table-header-group"><TableRow>
            <TableHead className="w-[26%]">Component</TableHead><TableHead className="w-[19%]">Risk</TableHead>
            <TableHead className="w-[27%]">What could happen</TableHead><TableHead className="w-[10%]">Computers</TableHead><TableHead>What to do</TableHead>
          </TableRow></TableHeader>
          <TableBody className="block md:table-row-group">{data.high_risk.map((item) => <TableRow key={item.id} className={rowClass}>
            <TableCell className={`${cell} col-span-2 md:col-span-1`}>{name(item)}<span className="text-xs text-muted-foreground">{types.find(([k]) => k === item.type)?.[1]}</span></TableCell>
            <TableCell className={cell}><Risk item={item} /></TableCell>
            <TableCell className={`${cell} col-span-2 md:col-span-1`}>{riskStory(item).headline}</TableCell>
            <TableCell className={cell}><Button variant="ghost" size="xs" onClick={(event) => { detailTrigger.current = event.currentTarget; setSelected(item.id); }} aria-label={`View ${item.computer_count ?? "reported"} computers for ${displayText(item.name)}`}>{item.computer_count ?? "Not reported"}<span className="md:hidden"> computers</span></Button></TableCell>
            <TableCell className={cell}><Button variant="outline" size="xs" className="h-auto min-h-6 max-w-full whitespace-normal" onClick={(event) => { detailTrigger.current = event.currentTarget; setSelected(item.id); }}>{displayText(item.action)} ›</Button></TableCell>
          </TableRow>)}</TableBody>
        </Table>
        {!data.high_risk.length && <EmptyState title="No high-risk components match" description="Components with lower or unknown ratings remain in All components." />}
        {(data.high_total > 3 || highLimit > 3) && <div className="flex justify-center gap-2 border-t bg-muted/30 p-3">
          {data.high_risk.length < data.high_total && <Button variant="outline" size="sm" onClick={() => setHighLimit(highLimit + 50)}>Show more ({data.high_total - data.high_risk.length})</Button>}
          {highLimit > 3 && <Button variant="ghost" size="sm" onClick={() => setHighLimit(3)}>Show top 3 only</Button>}
        </div>}
        </div>
      </PageSection>
      <PageSection title="All components">
        <div className="-mx-4 -mb-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-y bg-muted/30 px-4 py-2">
          <div role="group" aria-label="Component type" className="flex flex-wrap gap-1">{types.map(([value, label]) => <Button key={value} variant={kind === value ? "default" : "ghost"} size="sm" aria-pressed={kind === value}
            onClick={() => { setKind(value); setOffset(0); setDecision("all"); }}>{label} {data.counts[value].all}</Button>)}</div>
          <Button ref={typeTrigger} variant="ghost" size="xs" onClick={() => setExplained(kind)}>What are {types.find(([k]) => k === kind)?.[1]}? ›</Button>
          {kind === "plugin" && <label className="flex items-center gap-2 text-xs text-muted-foreground"><input type="checkbox" checked={catalog} onChange={(e) => { setCatalog(e.target.checked); setOffset(0); }} />Show {data.catalog_count} not installed</label>}
        </div>
        <div role="group" aria-label="Decision filter" className="flex flex-wrap gap-2 border-b px-4 py-2">{decisions.map(([value, label]) => <Button key={value} size="sm" variant={decision === value ? "default" : "outline"} aria-pressed={decision === value}
          onClick={() => { setDecision(value); setOffset(0); }}>{label} {data.counts[kind][value]}</Button>)}</div>
        <Table className="block md:table md:table-fixed">
          <TableHeader className="hidden md:table-header-group"><TableRow><TableHead className="w-[32%]">Name</TableHead><TableHead className="w-[24%]">Risk</TableHead><TableHead className="w-[12%]">Computers</TableHead><TableHead>Decision</TableHead></TableRow></TableHeader>
          <TableBody className="block md:table-row-group">{data.items.map((item) => <TableRow key={item.id} className={rowClass}>
            <TableCell className={`${cell} col-span-2 md:col-span-1`}>{name(item)}</TableCell>
            <TableCell className={cell}><Risk item={item} />{item.risk.level === "unknown" && !item.catalog_only && <p className="mt-1 text-xs text-muted-foreground">Not enough information to rate</p>}</TableCell>
            <TableCell className={cell}>{item.catalog_only ? "—" : <Button variant="ghost" size="xs" onClick={(event) => { detailTrigger.current = event.currentTarget; setSelected(item.id); }} aria-label={`View ${item.computer_count ?? "reported"} computers for ${displayText(item.name)}`}>{item.computer_count ?? "Not reported"}<span className="md:hidden"> computers</span></Button>}</TableCell>
            <TableCell className={`${cell} col-span-2 md:col-span-1`}>{!item.catalog_only && <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs">{decisions.find(([k]) => k === item.decision)?.[1]}</span>
              {canEdit && <>
                <Button variant="outline" size="xs" disabled={busy || saving !== null || item.decision === "approved"} onClick={() => void choose(item, true)}>Approve</Button>
                <Button variant="outline" size="xs" disabled={busy || saving !== null || item.decision === "rejected"} onClick={() => void choose(item, false)}>Not approve</Button>
                {item.decision !== "pending" && <Button variant="ghost" size="xs" disabled={busy || saving !== null} onClick={() => void choose(item, null)}>Undo</Button>}
              </>}
            </div>}</TableCell>
          </TableRow>)}</TableBody>
        </Table>
        {!data.items.length && <EmptyState title="Nothing here" description="No components match this filter." />}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-3 text-xs text-muted-foreground">
          <span>Approval is a record for your team. It doesn’t block anything.</span>
          {data.total > 50 && <div className="flex items-center gap-2"><Button size="xs" variant="outline" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</Button><span>{data.offset + 1}–{Math.min(data.offset + 50, data.total)} of {data.total}</span><Button size="xs" variant="outline" disabled={offset + 50 >= data.total} onClick={() => setOffset(offset + 50)}>Next</Button></div>}
        </div>
        </div>
      </PageSection>
    </>}
    <Dialog open={showScans} onOpenChange={setShowScans}><DialogContent variant="drawer" onCloseAutoFocus={(event) => { event.preventDefault(); scanTrigger.current?.focus(); }}>
      <DialogHeader className="border-b p-5 pr-12"><DialogTitle>Scan failures</DialogTitle><DialogDescription>Some scans failed, so results may be incomplete.</DialogDescription></DialogHeader>
      <div className="min-h-0 overflow-y-auto p-5">{data?.scan_failures.map((scan) => <div key={scan.id} className="space-y-2 border-b py-3 text-sm wrap-anywhere">
        <p className="font-semibold">{scan.hostname}</p><p className="font-mono text-sm font-normal">{scan.root}</p><p>{scan.message || "Scan incomplete"}</p>
      </div>)}</div>
    </DialogContent></Dialog>
    <Dialog open={selected !== null} onOpenChange={(open) => { if (!open) setSelected(null); }}><DialogContent variant="drawer" onCloseAutoFocus={(event) => { event.preventDefault(); detailTrigger.current?.focus(); }}>
      <DialogHeader className="border-b p-5 pr-12"><DialogTitle>{detail.data?.id === selected ? displayText(detail.data.name) : "Component details"}</DialogTitle><DialogDescription>{detail.data?.id === selected && detail.data ? `${typeNames[detail.data.type]} · ${plainKind(detail.data)}` : "What it is and what could go wrong."}</DialogDescription></DialogHeader>
      <div className="min-h-0 space-y-5 overflow-y-auto p-5 text-sm wrap-anywhere">
        {detail.loading && <LoadingState label="Loading component" />}
        {detail.error && <ErrorState message="Component details could not be loaded." onRetry={() => void detail.reload()} />}
        {!detail.loading && detail.data?.id === selected && detail.data && <ComponentDetail item={detail.data} />}
      </div>
    </DialogContent></Dialog>
    <Dialog open={explained !== null} onOpenChange={(open) => { if (!open) setExplained(null); }}><DialogContent variant="drawer" onCloseAutoFocus={(event) => { event.preventDefault(); typeTrigger.current?.focus(); }}>
      {explained && <TypeExplainer kind={explained} data={validate(typeResource.data) ? typeResource.data : null} loading={typeResource.loading}
        error={Boolean(typeResource.error)} onRetry={() => void typeResource.reload()}
        onOpen={(id) => { detailTrigger.current = typeTrigger.current; setExplained(null); setSelected(id); }} />}
    </DialogContent></Dialog>
  </div>;
}

function level(item: Item) { return item.catalog_only ? "none" as const : item.risk.level; }

function ComponentDetail({ item }: { item: Detail }) {
  const description = [...new Set(item.instances.map((i) => typeof i.metadata?.description === "string" ? i.metadata.description.trim() : "").filter(Boolean))];
  const byPackage = new Map<string, Item["risk"]["findings"]>();
  for (const f of item.risk.findings) byPackage.set(f.package, [...(byPackage.get(f.package) ?? []), f]);
  const advisories = [...new Set(item.risk.findings.map((f) => f.id))].length;
  return <>
    <RiskGlance item={{ ...item, instances: item.instances }} level={level(item)} />
    <section className="space-y-2" aria-label="What it is">
      <h3 className="font-semibold">What it is</h3>
      {item.type === "plugin" && description.length ? <>
        <blockquote className="border-l-2 pl-3">{description[0]}</blockquote>
        <p className="text-xs text-muted-foreground">The plugin&apos;s own description{description.length > 1 ? "; installations describe it differently" : ""}.</p>
      </> : <p>{whatItIs(item)}</p>}
    </section>
    <details className="rounded-lg border bg-muted/30">
      <summary className="cursor-pointer px-3 py-2.5 font-semibold">Details for security teams</summary>
      <div className="space-y-4 px-3 pb-3">
        {byPackage.size > 0 && <div className="space-y-2"><h4 className="text-xs font-semibold text-muted-foreground">Published flaws · {advisories}</h4>
          {[...byPackage].map(([pkg, list]) => <div key={pkg} className="space-y-1 rounded-md border bg-card p-2">
            <p className="font-semibold">{displayText(pkg)} <span className="font-normal text-muted-foreground">{[...new Set(list.map((f) => f.version))].join(", ") || "Version not reported"}</span></p>
            {list.map((f, i) => <div key={i} className="text-xs"><p><b>{f.id}</b> · {f.severity || "Unrated"} · Fixed in {f.fixed_versions?.join(", ") || "not reported"}</p><p>{f.summary}</p></div>)}
          </div>)}
        </div>}
        {item.packages.length > 0 && <details><summary className="cursor-pointer text-xs font-semibold text-muted-foreground">Bundled packages · {item.packages.length}</summary>
          <p className="mt-1 text-xs text-muted-foreground">{item.packages.map(displayText).join(", ")}</p></details>}
        {item.risk.evidence.length > 0 && <div><h4 className="text-xs font-semibold text-muted-foreground">Rule matched</h4>
          <p className="text-xs">{[...new Set(item.risk.evidence.map((e) => e.reason))].join("; ")} · from the plugin&apos;s own description</p></div>}
        <div><h4 className="text-xs font-semibold text-muted-foreground">Computers · {item.computer_count ?? "Identity not reported"}</h4>
          {item.computers.map((c) => <p key={c.id} className="font-mono text-xs">{c.hostname || "Name not reported"}</p>)}</div>
        <div><h4 className="text-xs font-semibold text-muted-foreground">Installations</h4>{item.instances.map((instance, index) => <div key={index} className="space-y-0.5 border-b py-2 text-xs">
          <p>{displayText(instance.name)} · {instance.version || "Version not reported"} · {displayText(instance.publisher) || "Publisher not reported"}</p>
          <p className="font-mono">{instance.path}</p><p className="text-muted-foreground">{instance.hostname}</p>
        </div>)}</div>
        {item.retained && <p className="text-xs text-muted-foreground">Last confirmed {relative(item.last_seen_at)}. The latest scan was incomplete.</p>}
      </div>
    </details>
  </>;
}

function whatItIs(item: Detail) {
  const name = displayText(item.bundled_by || item.name);
  if (item.type === "mcp") return `An MCP server is a connector that lets an AI agent use tools in another program or online service${agentsFor(item).length ? `; this one is set up in ${agentsFor(item).join(", ")}` : ""}. Once connected, the AI could read or change data there with whatever access the connector has.`;
  if (item.type === "plugin") return "An agent plugin adds new skills or tools to an AI agent. It did not include a description.";
  const general = plainKind(item);
  const lang = item.type === "npm" ? "JavaScript" : "Python";
  return item.bundled_by
    ? general === "tool that carries its own packages"
      ? `We don't know what ${name} does: it isn't a tool we recognize, and its purpose wasn't reported. It carries its own copy of ${item.packages.length} ${lang} packages, and a flaw in any of them travels with ${name}.`
      : `${name} (${general}) carries its own copy of ${item.packages.length} ${lang} packages. A flaw in any of them travels with ${name}.`
    : `${name} is a ${lang} package: ${general}. Apps and AI agents on these computers can use it.`;
}

function TypeExplainer({ kind, data, loading, error, onRetry, onOpen }: { kind: Kind; data: Summary | null; loading: boolean; error: boolean; onRetry: () => void; onOpen: (id: string) => void }) {
  const story = typeStories[kind];
  const items = data?.high_risk.filter((i) => i.type === kind) ?? [];
  // Items whose evidence doesn't support their rating are shown as unknown, never counted as high risk.
  const shown = (i: Item) => riskStory(i).level ?? i.risk.level;
  const unsupported = items.filter((i) => shown(i) === "unknown").length;
  const rated = items.filter((i) => shown(i) !== "unknown");
  const risks = rated.map((i) => ({ name: displayText(i.bundled_by || i.name), short: riskStory(i).short }));
  const counts = data?.counts[kind];
  const total = (data?.high_counts[kind] ?? 0) - unsupported;
  const partial = items.length < (data?.high_counts[kind] ?? 0);
  return <>
    <DialogHeader className="border-b p-5 pr-12"><DialogTitle>{story.title}{counts ? ` (${counts.all})` : ""}</DialogTitle><DialogDescription>Component type · {story.plain}</DialogDescription></DialogHeader>
    <div className="min-h-0 space-y-4 overflow-y-auto p-5 text-sm">
      {loading && !data && <LoadingState label="Loading components" />}
      {error && <ErrorState message="Components could not be loaded." onRetry={onRetry} />}
      {data && <>
        <div className="flex flex-wrap items-center gap-2">
          {kind === "mcp" ? <SeverityPill level="unknown" label={`${counts?.all ?? 0} configured · access not checked`} />
            : partial ? <SeverityPill level="high" label={`${total} high risk or above`} />
            : items.length ? (["critical", "high"] as const).map((lvl) => { const n = rated.filter((i) => shown(i) === lvl).length;
              return n ? <SeverityPill key={lvl} level={lvl} label={`${n} ${lvl === "critical" ? "Critical" : "High"} risk`} /> : null; })
            : <SeverityPill level="none" label="None high risk" />}
        </div>
        <p className="text-base font-semibold leading-snug">{story.headline(total, risks)}</p>
        <StorySteps steps={story.steps} level={kind === "mcp" ? "unknown" : "high"} />
        {items.length > 0 && <div className="space-y-2">
          <p className="text-xs font-semibold text-muted-foreground">{partial ? `Showing ${items.length} of ${data.high_counts[kind]} that need attention` : `${items.length} need attention`}{kind === "npm" || kind === "python" ? " · published flaws, not detected attacks" : ""}</p>
          {items.map((item) => { const s = riskStory(item); return <button key={item.id} type="button" onClick={() => onOpen(item.id)}
            className="flex w-full items-center gap-3 rounded-lg border bg-card p-3 text-left hover:bg-muted/40 focus-visible:outline-2 focus-visible:outline-ring">
            <span className="text-muted-foreground">{s.icon}</span>
            <span className="min-w-0 flex-1"><span className="block font-semibold">{displayText(item.name)} <span className="font-normal text-muted-foreground">· {item.computer_count ?? "reported"} computer{item.computer_count === 1 ? "" : "s"}</span></span>
              <span className="block text-xs">{s.headline}</span>{s.caveat && <span className="block text-xs text-muted-foreground">{s.caveat}</span>}</span>
            <SeverityPill level={shown(item)} /></button>; })}
        </div>}
        <section className="space-y-2" aria-label={`About ${story.title}`}><h3 className="font-semibold">What these are</h3><p>{story.what}</p></section>
        <TodoStrip text={story.todo} />
      </>}
    </div>
  </>;
}
