"use client";

import { useContext, useRef, useState, type ReactNode } from "react";
import { ChevronLeft, ChevronRight, RefreshCw } from "lucide-react";
import type { Root } from "@/components/component-inventory";
import { useDashboard } from "@/components/dashboard-context";
import { ResourceCacheContext } from "@/lib/resource-cache";
import { EndpointAlerts } from "@/components/endpoint-alerts";
import { SkillLlmControls } from "@/components/skill-llm-controls";
import { SkillFactLabel, levelText, validLabel } from "@/components/skill-fact-label";
import { useInventoryPages } from "@/lib/use-inventory-pages";
import { useResource } from "@/lib/use-resource";
import { api, APIError, relative } from "@/lib/api";
import { displayText } from "@/lib/display";
import { hasRole } from "@/lib/roles";
import { SkillAssessmentSummary, useSkillHistory } from "@/components/skill-history";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { useTimeZone } from "@/components/time-zone-context";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { NativeSelect } from "@/components/ui/native-select";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Status } from "@/components/ui/status";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogClose, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogTrigger } from "@/components/ui/dialog";
import { EmptyState, ErrorState, LoadingState, PageNotice, PageSection, TableLayout } from "@/components/page-layout";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

type ScanStatus = "pending" | "awaiting_upload" | "queued" | "running" | "complete" | "partial" | "failed" | "stale";
const approvalLabels = { none: "No decision", approved: "Approved", unapproved: "No decision", monitoring: "No decision" };
type ApprovalStatus = keyof typeof approvalLabels;
type ApprovalDecision = "approved" | "none";
type ReviewSkill = Pick<Skill, "id" | "name" | "sha256" | "bundle_complete" | "approval_status" | "approval_updated_at">;
type Recovery = { code: string; message: string; owner: "system" | "administrator" | "engineering" };
type RulePreview = { rule: string; title: string };
type Skill = {
  id: string; name: string; installations: number; devices: number; users?: number | null; last_seen_at: string;
  needs_attention: boolean; scan_status: ScanStatus; risk_score: number | null;
  scopes: string[]; collection_incomplete: boolean;
  sha256?: string | null; size_bytes?: number | null; bundle_complete?: boolean | null;
  approval_status: ApprovalStatus; approval_updated_at: string | null;
  agents?: string[]; description?: string; publisher?: string | null; author?: string | null; finding?: { title: string; remediation: string } | null;
  recovery?: Recovery | null; label_headline?: string | null; label_action?: string | null; label_notice?: string | null;
  label_owner?: string | null; label_audience?: string | null;
  locations?: number; matches?: number; match_rules?: RulePreview[]; match_rules_more?: number;
};
type Counts = { total: number; approved: number; none: number };
type Inventory = {
  agents?: (Counts & { agent: string })[]; decisions?: Counts & { checked_at: string | null };
  enabled: boolean; items: Skill[]; next_cursor: string; total: number;
  summary: { installed: number; installations: number; attention: number; assessed: number; pending: number; incomplete?: number };
};
type Finding = {
  rule: string; severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"; scored?: boolean;
  title: string; description: string; file: string; line: number; remediation: string;
  rule_name?: string; category?: string; pattern?: string; confidence?: number;
  review?: string; review_confidence?: number;
};
type Coverage = {
  reasons: { code: string; message: string; file: string; analyzer: string; line?: number; target?: string }[]; truncated: boolean;
  files_scanned?: number; files_total?: number; percent?: number; scope?: "redacted_text";
};
type Details = {
  id: string; name: string; sha256: string | null; scan_status: ScanStatus; completed_at: string | null; error: string;
  approval_status: ApprovalStatus; approval_updated_at: string | null;
  recovery?: Recovery | null;
  size_bytes?: number | null;
  metadata: { repository_url?: string; source_url?: string; tools?: string[]; description?: string };
  manifest: { complete: boolean; files: { path: string; size?: number; sha256?: string; skip?: string }[] } | null;
  report: { complete: boolean; mode: "static" | "llm"; model?: string; llm_cache?: boolean; score: number; scanner_version: string; needs_attention: boolean; issues: Finding[]; coverage?: Coverage; finding_text_truncated?: boolean; label?: unknown; label_status?: string } | null;
  installations_truncated: boolean; users?: number;
  installations: { id: string; hostname: string; sensor_id: string; agent?: string; path: string; scope: string; version: string; root_status: string; last_seen_at: string; users?: string[]; locations?: number }[];
};
const labels: Record<ScanStatus, string> = {
  pending: "Not assessed", awaiting_upload: "Waiting for upload", queued: "Queued", running: "Scanning",
  complete: "Fully assessed", partial: "Coverage incomplete", failed: "Scan failed", stale: "Rescan due",
};
const filters = { all: "All risk", critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Not assessed" };
const scopes = { all: "All scopes", user: "Personal", project: "Project", system: "System" };
const scopeLabel = (scope: string) => scopes[scope as keyof typeof scopes] || scope || "Unknown";
const severity = { CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", LOW: "low", INFO: "informational" } as const;
const validScore = (score: unknown): score is number => typeof score === "number" && Number.isInteger(score) && score >= 0 && score <= 100;
const validRecovery = (value: Recovery | null | undefined) => value == null || (typeof value.code === "string"
  && typeof value.message === "string" && ["system", "administrator", "engineering"].includes(value.owner));
const recoveryLabels: Record<string, string> = {
  scanning_disabled: "Scanning disabled", scanning: "Scanning", service_confirmation_needed: "Assessment blocked",
  service_result_missing: "Assessment blocked", collection_disabled: "Collection disabled", collection_incomplete: "Collection incomplete",
  analysis_incomplete: "Assessment incomplete", attempt_limit: "Assessment stopped", awaiting_collection: "Waiting for collection",
  awaiting_upload: "Waiting for upload", queue_delayed: "Assessment delayed", awaiting_scanner: "Waiting for scanner",
  awaiting_scanner_profile: "Waiting for scanner",
};
function bundleSize(size: number | null | undefined, sha256: string | null | undefined) {
  if (size == null) return sha256 ? "Not reported" : "Not collected";
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KiB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MiB`;
}
// The list API adds the label's one-line risk sentence when a fact label exists.
const labelHeadline = (skill: Skill) => typeof skill.label_headline === "string" && skill.label_headline.trim() ? displayText(skill.label_headline) : null;
const validCounts = (counts: Counts) => counts && [counts.total, counts.approved, counts.none].every(value => Number.isInteger(value) && value >= 0) && counts.approved + counts.none === counts.total;
const count = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const optionalCount = (value: unknown) => value === undefined || count(value);
const optionalFraction = (value: unknown) => value === undefined || typeof value === "number" && value >= 0 && value <= 1;
function validInventory(data: Inventory) {
  return Boolean(data?.summary && ["installed", "installations", "attention", "assessed", "pending"].every(key =>
    count(data.summary[key as keyof Inventory["summary"]])) && optionalCount(data.summary.incomplete)
    && (data.decisions && validCounts(data.decisions))
    && (Array.isArray(data.agents) && data.agents.every(item => typeof item.agent === "string" && validCounts(item)))
    && typeof data.enabled === "boolean" && Number.isInteger(data.total) && data.total >= 0
    && typeof data.next_cursor === "string" && Array.isArray(data.items)
    && data.items.every(item => item && typeof item.id === "string" && typeof item.name === "string"
      && item.scan_status in labels && Array.isArray(item.scopes)
      && Object.hasOwn(approvalLabels, item.approval_status)
      && (item.agents === undefined || Array.isArray(item.agents) && item.agents.every(agent => typeof agent === "string"))
      && (!item.finding || typeof item.finding.title === "string" && typeof item.finding.remediation === "string")
      && [item.author, item.publisher, item.label_action, item.label_notice, item.label_owner, item.label_audience].every(value => value == null || typeof value === "string")
      && (item.users == null || count(item.users))
      && [item.locations, item.matches, item.match_rules_more].every(optionalCount)
      && (item.match_rules === undefined || Array.isArray(item.match_rules) && item.match_rules.every(rule =>
        rule && typeof rule.rule === "string" && typeof rule.title === "string"))
      && validRecovery(item.recovery)
      && (item.risk_score === null || validScore(item.risk_score))));
}
function validDetails(data: Details) {
  return Boolean(data && typeof data.id === "string" && typeof data.name === "string"
    && Object.hasOwn(approvalLabels, data.approval_status)
    && validRecovery(data.recovery)
    && data.scan_status in labels && optionalCount(data.users) && Array.isArray(data.installations)
    && data.installations.every(item => item && typeof item.sensor_id === "string" && typeof item.hostname === "string"
      && optionalCount(item.locations) && (item.users === undefined || Array.isArray(item.users) && item.users.every(name => typeof name === "string")))
    && (!data.manifest || Array.isArray(data.manifest.files))
    && (!data.report || (validScore(data.report.score) && Array.isArray(data.report.issues)
      && data.report.issues.every(issue => issue && [issue.rule_name, issue.category, issue.pattern].every(value => value === undefined || typeof value === "string")
        && optionalFraction(issue.confidence) && optionalFraction(issue.review_confidence)
        && (issue.review === undefined || ["confirmed", "disagreed", "low-confidence", "missing", "failed"].includes(issue.review)))
      && (data.report.finding_text_truncated === undefined || typeof data.report.finding_text_truncated === "boolean")
      && (!data.report.coverage || (Array.isArray(data.report.coverage.reasons)
        && typeof data.report.coverage.truncated === "boolean"
        && optionalCount(data.report.coverage.files_scanned) && optionalCount(data.report.coverage.files_total)
        && (data.report.coverage.scope === undefined || data.report.coverage.scope === "redacted_text")
        && (data.report.coverage.percent === undefined || typeof data.report.coverage.percent === "number" && data.report.coverage.percent >= 0 && data.report.coverage.percent <= 100)
        && data.report.coverage.reasons.every(reason => reason && [reason.code, reason.message, reason.file, reason.analyzer].every(value => typeof value === "string")
          && (reason.line === undefined || (Number.isInteger(reason.line) && reason.line > 0 && reason.line <= 10_000_000))
          && (reason.target === undefined || typeof reason.target === "string")))))));
}

// Bands from the pinned SkillSpector release. Finding severity is independent.
// The level always follows the score, so the two cannot disagree; the AI fact
// label explains the skill and never sets the level.
const band = (score: number) => score > 80 ? "critical" : score > 50 ? "high" : score > 20 ? "medium" : "low";
function currentScore(skill: Skill) {
  return skill.scan_status === "complete" && validScore(skill.risk_score) ? skill.risk_score : null;
}
const agentsText = (skill: Skill) => skill.agents?.join(", ") || "Unknown agent";
const attribution = (skill: Skill) => skill.author ? `Author · ${skill.author}` : skill.publisher ? `Publisher · ${skill.publisher}` : null;
const reviewStatus = (level: ReturnType<typeof band> | null) => level === "critical" ? "Fix needed" : level ? "No action needed" : "Not assessed";
const inventoryPageSize = 20;
const sorts = { critical_first: "Review status, then risk", name: "Skill name A to Z", findings: "Most findings first", coverage: "Lowest coverage first" };
const quantity = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;

// The server orders and pages both tables; each holds the cursors that lead to its page.
type PageCursor = { value: string; rows: number };
const listPath = (params: Record<string, string>, cursors: PageCursor[]) =>
  `inventory/skills?${new URLSearchParams({ ...params, ...(cursors.length ? { cursor: cursors.at(-1)!.value } : {}) })}`;
function Pager({ label, cursors, setCursors, data, pageSize, showButtonText = false }: {
  label: string; cursors: PageCursor[]; setCursors: (cursors: PageCursor[]) => void; data: Inventory | null; pageSize: number; showButtonText?: boolean;
}) {
  const page = cursors.length + 1;
  if (page === 1 && !data?.next_cursor) return null;
  // Older servers ignore limit and send 50 rows. Use the size they actually returned.
  const effectiveSize = Math.max(pageSize, cursors[0]?.rows ?? data?.items.length ?? 0);
  return <div className="flex items-center gap-2" role="group" aria-label={label}>
    <Button size={showButtonText ? "xs" : "icon-xs"} variant="ghost" aria-label="Previous page" disabled={page === 1} onClick={() => setCursors(cursors.slice(0, -1))}><ChevronLeft />{showButtonText && "Previous"}</Button>
    <span>Page {page}{data ? ` of ${Math.max(page, Math.ceil(data.total / effectiveSize))}` : ""}</span>
    <Button size={showButtonText ? "xs" : "icon-xs"} variant="ghost" aria-label="Next page" disabled={!data?.next_cursor} onClick={() => setCursors([...cursors, { value: data!.next_cursor, rows: data!.items.length }])}>{showButtonText && "Next"}<ChevronRight /></Button>
  </div>;
}

function RiskScore({ score }: { score: number | null }) {
  if (score === null) return <span className="text-muted-foreground" aria-label="Risk score and risk level unavailable">-/-</span>;
  const level = band(score);
  return <span className="inline-flex flex-col items-start gap-1 sm:items-end">
    <strong className="number font-semibold" aria-label={`Risk score ${score} out of 100`}>{score}/100</strong>
    <Badge variant={level}>{levelText[level]}</Badge>
  </span>;
}

const noticeReminder = "Copy only after checking who uses this skill.";
function NoticeDraft({ skill, notice }: { skill: Skill; notice: string }) {
  const field = useRef<HTMLTextAreaElement>(null);
  const [status, setStatus] = useState(noticeReminder);
  async function copy() {
    const draft = field.current;
    if (!draft) return;
    try {
      await navigator.clipboard.writeText(draft.value);
      setStatus("Draft copied.");
    } catch {
      draft.focus();
      draft.select();
      setStatus("Draft selected. Use your keyboard to copy it.");
    }
  }
  return <>
    <div className="flex min-w-0 items-start justify-between gap-3">
      <DialogHeader className="min-w-0 text-left">
        <DialogTitle>Draft user notice</DialogTitle>
        <DialogDescription className="wrap-anywhere">{skill.name}</DialogDescription>
      </DialogHeader>
      <DialogClose asChild><Button variant="outline">Close</Button></DialogClose>
    </div>
    {skill.label_audience && <p className="text-sm text-muted-foreground wrap-anywhere">Intended recipients · {skill.label_audience}</p>}
    <label className="grid min-w-0 gap-1.5 text-sm font-medium">Notification draft
      <Textarea ref={field} rows={10} spellCheck={false} className="font-normal"
        defaultValue={`Subject: Action needed for ${skill.name}\n\nThis guidance applies to ${skill.name} in ${agentsText(skill)}.\n${notice}`}
        onChange={() => setStatus(noticeReminder)} />
    </label>
    <div className="flex flex-wrap items-center gap-2">
      <Button variant="outline" onClick={copy}>Copy draft</Button>
      <span role="status" className="text-xs text-muted-foreground">{status}</span>
    </div>
  </>;
}

function SkillAction({ skill }: { skill: Skill }) {
  const action = skill.label_action?.trim();
  const notice = skill.label_notice?.trim() ? displayText(skill.label_notice) : null;
  return <>
    <p className="font-medium">Do this</p>
    <p>{action && action !== "No action needed." ? displayText(action) : "Review the critical findings, then approve or remove this version."}</p>
    {notice && <Dialog>
      <DialogTrigger asChild><Button variant="outline" size="xs" className="mt-2">Draft user notice</Button></DialogTrigger>
      <DialogContent showCloseButton={false} className="max-h-[calc(100dvh-2rem)] overflow-y-auto">
        <NoticeDraft skill={skill} notice={notice} />
      </DialogContent>
    </Dialog>}
  </>;
}

function AffectedComputers({ skill, agent }: { skill: Skill; agent?: string }) {
  const path = `inventory/skills/${encodeURIComponent(skill.id)}${agent ? `?${new URLSearchParams({ agent })}` : ""}`;
  const total = skill.users ?? skill.devices;
  const unit = skill.users == null ? "computer" : "user";
  return <Popover><PopoverTrigger asChild>
    <Button size="xs" variant="ghost" className="h-auto min-h-6 max-w-full whitespace-normal" aria-label={`${quantity(total, `affected ${unit}`)} for ${skill.name}`}>
      {quantity(total, unit)}
    </Button>
  </PopoverTrigger>
    <PopoverContent aria-label={`Affected computers for ${skill.name}`}><ComputerList path={path} skill={skill} agent={agent} /></PopoverContent>
  </Popover>;
}

function ComputerList({ path, skill, agent }: { path: string; skill: Skill; agent?: string }) {
  const resource = useResource<Details>(path, 0, false, { validate: validDetails });
  const detail = resource.data;
  if (resource.error || (detail && (!validDetails(detail) || detail.id !== skill.id))) {
    return <ErrorState message={resource.error || "Computer list unavailable."} onRetry={resource.reload} />;
  }
  if (!detail) return <LoadingState label="Loading computers…" />;
  if (agent && detail.installations.some(record => typeof record.agent !== "string")) {
    return <p>Computer list for {agent} unavailable.</p>;
  }
  const installations = agent ? detail.installations.filter(record => record.agent === agent) : detail.installations;
  const hosts = new Map(installations.map(record => [record.sensor_id, record]));
  return <>
    <ul className="space-y-1 wrap-anywhere">{Array.from(hosts, ([id, record]) => <li key={id}>
      {record.hostname || id}
      <p className="text-xs text-muted-foreground empty:hidden">{[record.users?.join(", "), record.locations === undefined ? null : quantity(record.locations, "location")].filter(Boolean).join(" · ")}</p>
    </li>)}</ul>
    {!hosts.size && !detail.installations_truncated && <p>No installations reported.</p>}
    {detail.installations_truncated && <p className="mt-2 text-xs text-muted-foreground">Showing computers from the first 200 installations.</p>}
  </>;
}

const notScoredReason = (issue: Finding) => `Not scored · ${issue.rule === "AE1" ? "coverage gap" : "rejected by AI review"}`;
function reviewLine(issue: Finding) {
  // Older reports already explain unscored matches in the group or individual match heading.
  if ([issue.rule_name, issue.category, issue.pattern, issue.confidence, issue.review, issue.review_confidence].every(value => value === undefined)) return null;
  if (issue.scored === false) return issue.rule === "AE1" ? "Coverage gap · not counted" : "Rejected · not counted";
  return issue.review === "disagreed" ? "Disputed · still counted because Critical findings always count" : null;
}
function FindingFields({ issue }: { issue: Finding }) {
  const location = issue.file && (issue.line ? `${issue.file}:${issue.line}` : issue.file);
  const evidence = issue.title || issue.pattern;
  return (
    <dl className="mt-3 grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[max-content_minmax(0,1fr)] sm:gap-y-2">
      {[
        ["Category", issue.category], ["Location", location], ["Finding", evidence],
        ["Scanner signal", issue.pattern !== evidence && issue.pattern !== issue.rule_name ? issue.pattern : null],
        ["Confidence", issue.confidence === undefined ? null : `${Math.round(issue.confidence * 100)}%`],
        ["AI review", reviewLine(issue)],
        ["Explanation", issue.description], ["Scanner suggested fix", issue.remediation],
      ].map(([label, value]) => value && <div key={label} className="contents">
        <dt className="font-medium text-muted-foreground">{label}</dt>
        <dd className="whitespace-pre-wrap max-sm:mb-1">{label === "Location" || label === "Finding"
          ? <code className="font-mono text-sm font-normal">{value}</code> : value}</dd>
      </div>)}
    </dl>
  );
}

function FindingSeverity({ issue }: { issue: Finding }) {
  return <Badge variant={severity[issue.severity]}>{issue.severity[0] + issue.severity.slice(1).toLowerCase()}</Badge>;
}

function FindingGroups({ issues, openFirst = false }: { issues: Finding[]; openFirst?: boolean }) {
  const groups = new Map<string, Finding[]>();
  for (const issue of issues) {
    const key = JSON.stringify([issue.rule, issue.file]);
    const group = groups.get(key);
    if (group) group.push(issue);
    else groups.set(key, [issue]);
  }
  return <div className="divide-y border-y">{Array.from(groups, ([key, matches], index) => {
    const first = matches[0];
    const allUnscored = matches.every(issue => issue.scored === false);
    return <details key={key} open={openFirst && index === 0} className="py-2 wrap-anywhere">
      <summary className="cursor-pointer">
        <span className="inline-flex max-w-full flex-wrap items-center gap-2 align-middle">
          <FindingSeverity issue={first} />
          <span className="whitespace-pre-wrap">{first.rule_name && `${first.rule_name} (`}<code className="font-mono text-sm font-normal">{first.rule}</code>{first.rule_name && ")"}</span>
          {matches.length > 1 && <Badge variant="secondary">{matches.length} matches</Badge>}
          {allUnscored && <span className="text-xs text-muted-foreground">{notScoredReason(first)}</span>}
        </span>
      </summary>
      {first.file && <p className="mt-2 whitespace-pre-wrap font-mono text-sm font-normal text-muted-foreground">{first.file}</p>}
      {matches.length === 1 ? <FindingFields issue={first} /> : <details className="mt-2 border-t pt-2">
        <summary className="cursor-pointer font-medium">Show {matches.length} individual matches</summary>
        <div className="divide-y">{matches.map((issue, i) => <div key={i} className="space-y-1 py-2">
          <FindingSeverity issue={issue} />
          {!allUnscored && issue.scored === false && <p className="text-xs text-muted-foreground">{notScoredReason(issue)}</p>}
          <FindingFields issue={issue} />
        </div>)}</div>
      </details>}
    </details>;
  })}</div>;
}

function DetailList({ title, count, children }: { title: string; count: number; children: ReactNode }) {
  return <details className="min-w-0 py-2">
    <summary className="cursor-pointer py-1 font-medium">{title} ({count})</summary>
    <div className="space-y-2 pt-2">{children}</div>
  </details>;
}
function Assessment({ skill }: { skill: Pick<Skill, "scan_status" | "needs_attention" | "recovery"> }) {
  const recovery = skill.scan_status === "complete" ? null : skill.recovery;
  const label = recovery ? recoveryLabels[recovery.code] || "Assessment unavailable" : labels[skill.scan_status];
  return <div className="space-y-1">
    {skill.needs_attention ? <Status tone="warning">Needs attention</Status>
      : skill.scan_status === "complete" ? <span>No high-risk findings</span>
      : <Status tone={recovery?.owner === "engineering" || skill.scan_status === "failed" ? "critical" : ["partial", "stale"].includes(skill.scan_status) ? "warning" : "neutral"}>{label}</Status>}
    {skill.needs_attention && skill.scan_status !== "complete" && <p className="text-xs text-muted-foreground">{label}</p>}
  </div>;
}
function RuleList({ rules }: { rules: RulePreview[] }) {
  return <ul className="mt-1 space-y-1">{rules.map(({ rule, title }) =>
    <li key={JSON.stringify([rule, title])} className="whitespace-pre-wrap">
      <Badge variant="secondary" wrap className="font-mono text-sm font-normal">{rule}</Badge> {title}
    </li>)}</ul>;
}

function ScannerMatches({ skill }: { skill: Skill }) {
  if (skill.matches === undefined) return null;
  if (!skill.matches) return <p className="mt-1 text-xs text-muted-foreground">Zero scanner matches</p>;
  const rules = skill.match_rules;
  return <details className="mt-1 text-xs">
    <summary className="cursor-pointer text-muted-foreground">Scanner matches ({skill.matches})</summary>
    {rules && (rules.length ? <RuleList rules={rules.slice(0, 2)} /> : <p>Zero threat types flagged</p>)}
    {rules && rules.length > 2 && <details className="mt-1">
      <summary className="cursor-pointer">Show {rules.length - 2} more threat types</summary>
      <RuleList rules={rules.slice(2)} />
    </details>}
    {!!skill.match_rules_more && <p className="mt-1 text-muted-foreground">{quantity(skill.match_rules_more, "additional threat type")} beyond the preview.</p>}
  </details>;
}
const columns = ["Skill", "Issue", "Risk", "Affected users", "Review", "Action"] as const;
type OpenSkill = (skill: Skill, trigger: HTMLButtonElement) => void;
function SkillRow({ skill, agent, onOpen }: { skill: Skill; agent?: string; onOpen: OpenSkill }) {
  const score = currentScore(skill);
  const level = score === null ? null : band(score);
  const fixNeeded = level === "critical";
  const credit = attribution(skill);
  const issue = labelHeadline(skill) || (fixNeeded && skill.finding?.title) || skill.description || "Issue not reported.";
  return <TableRow className="max-sm:grid max-sm:py-2 [&>td]:min-w-0 [&>td]:align-top [&>td]:whitespace-normal [&>td]:wrap-anywhere max-sm:[&>td]:px-4 max-sm:[&>td]:py-1.5 max-sm:[&>td::before]:block max-sm:[&>td::before]:text-xs max-sm:[&>td::before]:font-medium max-sm:[&>td::before]:text-muted-foreground max-sm:[&>td::before]:content-[attr(data-label)]">
    <TableCell><strong className="font-semibold">{skill.name}</strong>
      <p className="text-xs text-muted-foreground">Agent · {agentsText(skill)}</p>
      {credit && <p className="text-xs text-muted-foreground">{credit}</p>}
      {skill.locations !== undefined && <p className="text-xs text-muted-foreground">{quantity(skill.locations, "location")}</p>}
      {skill.collection_incomplete && <p className="text-xs text-muted-foreground">Collection incomplete</p>}
    </TableCell>
    <TableCell data-label="Issue">{issue}<ScannerMatches skill={skill} /></TableCell>
    <TableCell data-label="Risk" className="sm:text-right"><RiskScore score={score} /></TableCell>
    <TableCell data-label="Affected users" className="sm:text-right"><AffectedComputers skill={skill} agent={agent} /></TableCell>
    <TableCell data-label="Review"><div className="flex flex-col items-start gap-1">
      {fixNeeded ? <Status tone="critical">{reviewStatus(level)}</Status> : <span>{reviewStatus(level)}</span>}
      {fixNeeded && skill.label_owner && <p className="text-xs text-muted-foreground">{skill.label_owner}</p>}
      <Button variant="link" size="xs" className="px-0 underline" aria-label={`Review ${skill.name}`}
        onClick={event => onOpen(skill, event.currentTarget)}>Review</Button>
    </div></TableCell>
    <TableCell data-label="Action" className="max-sm:empty:hidden">{fixNeeded ? <SkillAction skill={skill} /> : level && <strong className="font-medium">No action needed</strong>}</TableCell>
  </TableRow>;
}

function SkillsTable({ label, skills, agent, onOpen, sortedByRisk = false }: {
  label: string; skills: Skill[]; agent?: string; onOpen: OpenSkill; sortedByRisk?: boolean;
}) {
  return <Table aria-label={label} className="table-fixed sm:min-w-[44rem] sm:table-auto lg:table-fixed">
    <colgroup className="max-sm:hidden">{["17%", "24%", "10%", "12%", "14%", "23%"].map(width => <col key={width} style={{ width }} />)}</colgroup>
    <TableHeader className="max-sm:sr-only"><TableRow>{columns.map(name =>
      <TableHead key={name} scope="col" aria-sort={sortedByRisk && name === "Risk" ? "descending" : undefined}
        className={name === "Risk" || name === "Affected users" ? "text-right whitespace-normal" : undefined}>{name}</TableHead>
    )}</TableRow></TableHeader>
    <TableBody>{skills.map(skill => <SkillRow key={skill.id} skill={skill} agent={agent} onOpen={onOpen} />)}</TableBody>
  </Table>;
}

function CoverageGuide({ summary, viewIncomplete }: { summary?: Inventory["summary"]; viewIncomplete: () => void }) {
  return <PageSection title="Coverage">
    {summary?.incomplete !== undefined && <div className="mb-4 space-y-2 border-b pb-4 text-sm">
      <h3 className="font-semibold">Scan coverage</h3>
      <p>{summary.incomplete} of {summary.installed} bundles were only partly inspected.</p>
      <Button variant="outline" size="sm" onClick={viewIncomplete}>View incomplete bundles</Button>
    </div>}
    <h3 className="text-sm font-semibold">Severity levels</h3>
    <p className="mb-2 text-sm text-muted-foreground">Risk level follows the scanner score.</p>
    <TableLayout><Table aria-label="Severity levels">
      <TableHeader><TableRow><TableHead>Score</TableHead><TableHead>Severity</TableHead><TableHead className="whitespace-normal">Review status</TableHead></TableRow></TableHeader>
      <TableBody>{([["0 to 20", "low"], ["21 to 50", "medium"], ["51 to 80", "high"], ["81 to 100", "critical"]] as const).map(([range, level]) =>
        <TableRow key={level}><TableCell className="number">{range}</TableCell><TableCell><Badge variant={level}>{levelText[level]}</Badge></TableCell>
          <TableCell className="whitespace-normal">{reviewStatus(level)}</TableCell></TableRow>)}</TableBody>
    </Table></TableLayout>
  </PageSection>;
}

function ApprovalControl({ skill, disabled, onSave }: { skill: ReviewSkill; disabled: boolean; onSave: (skill: ReviewSkill, status: ApprovalDecision) => void }) {
  const canApprove = Boolean(skill.bundle_complete && skill.sha256 && skill.id === skill.sha256);
  return <div className="flex flex-wrap gap-2">
    <Button variant="outline" disabled={disabled || !canApprove || skill.approval_status === "approved"} onClick={() => onSave(skill, "approved")}>Approve</Button>
    {skill.approval_updated_at && <Button variant="outline" disabled={disabled} onClick={() => onSave(skill, "none")}>Clear decision</Button>}
    {!canApprove && <p className="text-xs text-muted-foreground">Complete collection is required to approve.</p>}
  </div>;
}

async function recipients(skill: Pick<Skill, "id">, signal: AbortSignal) {
  const result = await api<{ id: string; items: { id: string; name: string; versions: string[] }[] }>(`inventory/skills/${encodeURIComponent(skill.id)}/devices`, { signal });
  if (result?.id !== skill.id || !Array.isArray(result.items) || !result.items.every(item => item && typeof item.id === "string" && typeof item.name === "string"
    && Array.isArray(item.versions) && item.versions.every(version => typeof version === "string"))) throw new Error("The skill devices response is incompatible. Refresh and try again.");
  return result.items;
}

export function SkillsInventory() {
  const { user, refreshUser } = useDashboard();
  const cache = useContext(ResourceCacheContext);
  const canEdit = hasRole(user, "it_admin") || hasRole(user, "security_analyst");
  const [saving, setSaving] = useState(false);
  const pendingSave = useRef(false);
  const [saveError, setSaveError] = useState("");
  const [announcement, setAnnouncement] = useState("");
  const refreshButton = useRef<HTMLButtonElement | null>(null);
  const [query, setQuery] = useState("");
  const search = useRef<HTMLInputElement>(null);
  const inventorySection = useRef<HTMLElement>(null);
  const [sort, setSort] = useState("critical_first");
  const [incomplete, setIncomplete] = useState(false);
  const [filter, setFilter] = useState("all");
  const [status, setStatus] = useState("all");
  const [review, setReview] = useState("all");
  const [agent, setAgent] = useState("");
  const [cursors, setCursors] = useState<PageCursor[]>([]);
  const [criticalCursors, setCriticalCursors] = useState<PageCursor[]>([]);
  const [selectedSkill, setSelectedSkill] = useState<Skill | null>(null);
  const selected = selectedSkill?.id;
  const trigger = useRef<HTMLButtonElement | null>(null);
  const { dateTime } = useTimeZone();
  const resources = { validate: validInventory };
  // Two requests open the page. Each refresh repeats only the pages on screen.
  const action = useResource<Inventory>(listPath({ risk: "critical", sort: "critical_first" }, criticalCursors), 30_000, false, resources);
  const history = useSkillHistory();
  const params: Record<string, string> = { q: query, risk: filter, decision: review, agent, sort, limit: String(inventoryPageSize) };
  if (incomplete) params.coverage = "incomplete";
  if (status === "fix_needed" && filter === "all") params.risk = "critical";
  else if (status !== "all") params.status = status;
  const inventory = useResource<Inventory>(listPath(params, cursors), 30_000, false, resources);
  const details = useResource<Details>(selected ? `inventory/skills/${encodeURIComponent(selected)}` : null, 0, false, { validate: validDetails });
  const roots = useInventoryPages<Root>("roots", "openaidr-skills", new URLSearchParams({ limit: "50" }));
  const data = inventory.data && validInventory(inventory.data) ? inventory.data : null;
  const error = inventory.error || (inventory.data && !data ? "Inventory response is incompatible. Update the backend to show scanner assessments." : "");
  const criticalData = action.data && validInventory(action.data) ? action.data : null;
  const actionError = action.error || (action.data && !criticalData ? "Inventory response is incompatible." : "");
  // Every response carries the tenant-wide counts; show them from the first to arrive.
  const globalData = criticalData ?? data;
  const unavailable = action.loading ? "Loading…" : "Unavailable";
  const critical = criticalData?.items;
  const counts = agent ? globalData?.agents?.find(item => item.agent === agent) : globalData?.decisions;
  const checked = globalData?.decisions?.checked_at;
  const visibleSkills = data?.items;
  const pageOffset = data ? Math.min(cursors.reduce((total, cursor) => total + cursor.rows, 0), Math.max(0, data.total - data.items.length)) : 0;
  const chosen = details.data && validDetails(details.data) && details.data.id === selected ? details.data : null;
  const report = chosen?.report;
  const criticalFindings = report?.issues.filter(issue => issue.severity === "CRITICAL" && issue.scored !== false) ?? [];
  const findings = report ? [
    ...report.issues.filter(issue => issue.severity !== "CRITICAL" && issue.scored !== false),
    ...report.issues.filter(issue => issue.scored === false),
  ] : [];
  const label = report && validLabel(report.label) ? report.label : null;
  const row = data?.items.find(item => item.id === selected) ?? critical?.find(item => item.id === selected) ?? selectedSkill;
  const credit = row && attribution(row);
  const score = chosen?.scan_status === "complete" && report?.complete ? report.score : null;
  const level = score === null ? null : band(score);
  const collectionWarnings = roots.items.filter(root => root.status !== "ok").length;
  function changeFilter(value: string) { setFilter(value); setCursors([]); }
  const filtered = Boolean(query || filter !== "all" || review !== "all" || status !== "all" || incomplete);
  function reset() { setQuery(""); setStatus("all"); setReview("all"); changeFilter("all"); setIncomplete(false); }
  function viewIncomplete() {
    reset(); setAgent(""); setIncomplete(true);
    requestAnimationFrame(() => {
      inventorySection.current?.scrollIntoView({ block: "start" });
      search.current?.focus({ preventScroll: true });
    });
  }
  async function refresh() { await Promise.all([action.reload(), history.reload(), inventory.reload(), roots.reload(), ...(selected ? [details.reload()] : [])]); }
  function open(skill: Skill, control: HTMLButtonElement) { trigger.current = control; setSelectedSkill(skill); }
  const enabled = globalData?.enabled;
  async function save(skill: ReviewSkill, status: ApprovalDecision) {
    if (pendingSave.current || !canEdit) return;
    pendingSave.current = true; setSaving(true); setSaveError(""); setAnnouncement("");
    const generation = cache?.generation;
    const decision = status === "none" ? null : true;
    try {
      const result = await api<{ id: string; approved: boolean | null; sha256: string | null; approval_updated_at: string }>(`inventory/skills/${encodeURIComponent(skill.id)}/approval`, {
        method: "PUT", body: JSON.stringify({ approved: decision, sha256: skill.sha256 ?? null }),
      });
      if (cache?.generation !== generation) return;
      if (result?.id !== skill.id || result.approved !== decision || result.sha256 !== (skill.sha256 ?? null) || !Number.isFinite(Date.parse(result.approval_updated_at))) throw new Error("The approval response is incompatible. Refresh to confirm the saved choice.");
      await refresh();
      if (cache?.generation !== generation) return;
      setAnnouncement(status === "approved" ? `${skill.name} approved. This records your decision for this version across all agents; it does not make the skill safe or change what agents can do.` : `${skill.name}: decision cleared.`);
      setSaving(false);
      // Enable Refresh before moving focus away from the row that just moved.
      requestAnimationFrame(() => refreshButton.current?.focus());
    } catch (failure) {
      if (cache?.generation !== generation) return;
      if (failure instanceof APIError && [401, 403].includes(failure.status)) void refreshUser().catch(() => {});
      setSaveError(failure instanceof Error ? failure.message : "Could not save the approval decision.");
    } finally { pendingSave.current = false; setSaving(false); }
  }
  return <div className="min-w-0 space-y-5">
    <div className="flex flex-wrap items-center justify-end gap-3">
      <span className="text-xs text-muted-foreground" title="Latest assessment result across the inventory; Refresh reloads records, it does not run a new scan.">{checked ? `Checked ${relative(checked)}` : "No assessment time reported"}</span>
      <SkillLlmControls onChanged={refresh} />
      <Button ref={refreshButton} variant="outline" onClick={refresh} disabled={inventory.loading || action.loading || saving}><RefreshCw className="size-3.5" />Refresh</Button>
    </div>
    {enabled === false && <PageNotice title="Skill scanning is disabled">Installed skills and retained results remain visible. New assessments require the tenant scanner to be enabled.</PageNotice>}
    {!error && actionError && <ErrorState message={`${actionError}${criticalData ? " Showing previously loaded records." : ""}`} onRetry={action.reload} />}
    {error && <ErrorState message={`${error}${data ? " Showing previously loaded records." : ""}`} onRetry={inventory.reload} />}
    {saveError && <p role="alert" className="text-sm text-destructive">{saveError}</p>}
    <p role="status" className={announcement ? "text-sm" : "sr-only"}>{announcement}</p>
    <SkillAssessmentSummary critical={criticalData?.total ?? unavailable}
      scanned={globalData?.summary.assessed ?? (inventory.loading ? "Loading…" : unavailable)}
      installations={globalData?.summary.installations} history={history} />
    <PageSection title="Skills that need action">
      {!critical ? action.loading && <LoadingState label="Loading critical skills…" />
        : !critical.length && !criticalCursors.length ? <EmptyState title="No Critical skills" description="See all reported skills in the inventory below." />
        : <TableLayout label="Critical skills"><SkillsTable label="Skills that need action" skills={critical} sortedByRisk onOpen={open} /></TableLayout>}
      <div className="mt-2 flex justify-end text-xs text-muted-foreground empty:hidden"><Pager label="Critical skill pages" cursors={criticalCursors} setCursors={setCriticalCursors} data={criticalData} pageSize={50} /></div>
    </PageSection>
    <section ref={inventorySection} aria-label="Skill inventory" className="min-w-0 overflow-hidden rounded-lg border bg-card">
      <h2 className="px-4 pt-3 text-base font-semibold">Skill inventory</h2>
      <p className="px-4 text-sm text-muted-foreground">One row per installed skill bundle.</p>
      <Tabs value={agent || "all"} onValueChange={value => { setAgent(value === "all" ? "" : value); reset(); }}>
        <div className="overflow-x-auto border-b px-3 py-3"><TabsList variant="line" aria-label="AI agents">
          <TabsTrigger value="all">All skills <Badge variant="secondary">{globalData?.decisions?.total ?? "—"}</Badge></TabsTrigger>
          {globalData?.agents?.map(item => <TabsTrigger key={item.agent} value={item.agent}>{item.agent}<Badge variant="secondary">{item.total}</Badge></TabsTrigger>)}
        </TabsList></div>
      <TabsContent value={agent || "all"} className="min-w-0">
      <div className="flex flex-wrap items-center gap-2 border-b px-4 py-3">
        <div role="group" aria-label="Risk filters" className="flex flex-wrap gap-1">{Object.entries(filters).map(([value, label]) => <Button key={value} size="sm" variant={filter === value ? "default" : "outline"} aria-pressed={filter === value} onClick={() => changeFilter(value)}>{label}</Button>)}
          <Button size="sm" variant={incomplete ? "default" : "outline"} aria-pressed={incomplete} onClick={() => { setIncomplete(!incomplete); setCursors([]); }}>Incomplete coverage</Button>
        </div>
        <Input ref={search} type="search" aria-label="Search skills, authors, or threats" placeholder="Search skills, authors, or threats" maxLength={256} value={query} onChange={event => { setQuery(event.target.value); setCursors([]); }} className="w-full sm:w-64" />
        <NativeSelect className="[&>select]:h-8" aria-label="Review status" value={status} onChange={event => { setStatus(event.target.value); setCursors([]); }}>
          <option value="all">All statuses</option><option value="fix_needed">Fix needed</option><option value="no_action_needed">No action needed</option>
        </NativeSelect>
        <NativeSelect className="[&>select]:h-8" aria-label="Sort skills" value={sort} onChange={event => { setSort(event.target.value); setCursors([]); }}>
          {Object.entries(sorts).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </NativeSelect>
        <div role="group" aria-label="Decision filters" className="flex flex-wrap gap-1">
          {(["approved", "none"] as const).map(value => <Button key={value} size="sm" variant={review === value ? "default" : "outline"} aria-pressed={review === value}
            onClick={() => { setReview(review === value ? "all" : value); setCursors([]); }}>{approvalLabels[value]} {counts?.[value] ?? "Unavailable"}</Button>)}
        </div>
        {filtered && <Button variant="ghost" size="sm" onClick={reset}>Clear filters</Button>}
      </div>
      <p aria-live="polite" className="px-4 py-2 text-xs text-muted-foreground">{data
        ? `Showing ${data.items.length ? pageOffset + 1 : 0} to ${data.items.length ? pageOffset + data.items.length : 0} of ${data.total} skills`
        : "Count unavailable"}</p>
      {!data && !error ? <LoadingState label="Loading skills…" /> : visibleSkills?.length
        ? <SkillsTable label="All skills" skills={visibleSkills} agent={agent} onOpen={open} /> : data && <EmptyState title={filtered || agent ? "No matching skills" : "No skills reported"} description="Check collection details for reporting coverage." />}
      <div className="flex justify-end border-t px-4 py-3 text-xs text-muted-foreground empty:hidden">
        <Pager label="Skill inventory pages" cursors={cursors} setCursors={setCursors} data={data} pageSize={inventoryPageSize} showButtonText />
      </div>
      </TabsContent></Tabs>
    </section>
    <PageNotice title={`Collection details${collectionWarnings ? ` · ${collectionWarnings} loaded locations need attention` : ""}`} collapsible>
      <p>Unknown agent includes shared and custom locations. Identical complete bundles share one version and approval across agents. Monitoring and legacy unapproved records are shown as No decision; they never blocked execution. Refresh reloads inventory; AI scan controls assessment scheduling.</p>
      {roots.error && <ErrorState message={roots.error} onRetry={roots.reload} />}
      {roots.loading && !roots.items.length ? <LoadingState label="Loading locations…" /> : <TableLayout><Table><TableHeader><TableRow><TableHead>Computer</TableHead><TableHead>Location</TableHead><TableHead>Status</TableHead></TableRow></TableHeader><TableBody>{roots.items.map(root => <TableRow key={root.id}><TableCell>{root.hostname || root.sensor_id}</TableCell><TableCell className="whitespace-normal break-all">{root.root}</TableCell><TableCell>{root.status}</TableCell></TableRow>)}</TableBody></Table></TableLayout>}
      {roots.nextCursor && <Button variant="outline" disabled={roots.loadingMore} onClick={roots.loadMore}>Load more locations</Button>}
    </PageNotice>
    <CoverageGuide summary={globalData?.summary} viewIncomplete={viewIncomplete} />
    <Dialog open={Boolean(selected)} onOpenChange={open => { if (!open) setSelectedSkill(null); }}>
      <DialogContent showCloseButton={false} className="block max-h-[calc(100dvh-2rem)] space-y-4 overflow-y-auto overscroll-contain px-4 pt-0 pb-4 text-sm wrap-anywhere sm:max-w-[960px] sm:px-5 sm:pb-5"
        onCloseAutoFocus={event => { event.preventDefault(); (trigger.current?.isConnected ? trigger.current : refreshButton.current)?.focus(); }}>
        <div className="sticky top-0 z-10 -mx-4 flex items-start justify-between gap-3 border-b bg-card px-4 py-3 sm:-mx-5 sm:px-5">
          <DialogHeader className="max-h-[35dvh] min-w-0 gap-1 overflow-y-auto text-left wrap-anywhere">
            <DialogTitle>{chosen?.name || selectedSkill?.name || "Skill details"}</DialogTitle>
            <DialogDescription>Agent · {row ? agentsText(row) : "Unknown agent"}{credit && `  |  ${credit}`}</DialogDescription>
          </DialogHeader>
          <DialogClose asChild><Button variant="outline">Close</Button></DialogClose>
        </div>
        {details.error && <ErrorState message={details.error} onRetry={details.reload} />}
        {!details.loading && !details.error && !chosen && <p>Assessment unavailable. Close this dialog and refresh the inventory.</p>}
        {details.loading ? <LoadingState label="Loading assessment…" /> : chosen && <>
          <div role="group" aria-label="Assessment summary" className="flex flex-wrap gap-2">
            <Badge variant="secondary">{level ? `Risk ${score}/100 · ${levelText[level]}` : `Risk · ${chosen.scan_status === "complete" ? "Not assessed" : labels[chosen.scan_status]}`}</Badge>
            <Badge variant="secondary">{reviewStatus(level)}</Badge>
            <Badge variant="secondary">{report?.coverage?.percent === undefined ? labels[chosen.scan_status] : `Coverage ${report.coverage.percent}%`}</Badge>
          </div>
          <section aria-labelledby="critical-findings" className="space-y-2">
            <h3 id="critical-findings" className="text-base font-semibold">Critical findings ({criticalFindings.length})</h3>
            {criticalFindings.length > 0 && chosen.scan_status !== "complete" && <p className="text-muted-foreground">Retained findings from an incomplete or outdated assessment.</p>}
            {criticalFindings.length > 0 && <FindingGroups issues={criticalFindings} openFirst />}
            {!criticalFindings.length && <p className="text-muted-foreground">{report ? "None." : "No scanner report available."}</p>}
          </section>
          <section aria-label="Your decision" className="space-y-3 rounded-lg border bg-muted/40 p-4 text-sm"><h3 className="font-semibold">Your decision · {approvalLabels[chosen.approval_status]}</h3>
            {chosen.approval_status === "unapproved" && <p>Previously marked unapproved. This record did not block execution.</p>}
            {!canEdit && <p>An IT admin or security analyst can record a decision.</p>}
            <div className="flex flex-wrap items-center gap-2">
              {canEdit && <ApprovalControl skill={{ ...chosen, bundle_complete: chosen.manifest?.complete }} disabled={saving || Boolean(details.error) || Boolean(error)} onSave={save} />}
              {chosen.approval_status !== "approved" && <EndpointAlerts applicationId={`skill:${chosen.id}`} name={chosen.name}
                recipients={signal => recipients(chosen, signal)} scopeNote="Devices with this skill across the organization."
                notification={{ title: `Unapproved skill: ${chosen.name}`.slice(0, 160), message: `${chosen.name} is not approved by your organization. Stop using this skill and contact your IT or security team for guidance.` }} />}
            </div>
            <p className="text-xs text-muted-foreground">Records your decision for this version across all agents. It does not block the skill or change what agents can do.</p>
            {saveError && <p role="alert" className="text-destructive">{saveError}</p>}
            {announcement && <p role="status">{announcement}</p>}
          </section>
          <details className="min-w-0 rounded-md border p-3 text-sm">
            <summary className="cursor-pointer font-medium">More details</summary>
            <div className="mt-3">
              <SkillFactLabel label={label} pending={report?.label_status === "pending"} description={chosen.metadata?.description} incomplete={chosen.scan_status !== "complete"}
                scannerLevel={level}
                scannerEvidence={report?.issues}>
                {chosen.scan_status !== "complete" && chosen.recovery && <div className="space-y-1" aria-label="Assessment recovery">
                  <p>{chosen.recovery.message}</p>
                  <p className="text-xs text-muted-foreground">Recovery owner: {chosen.recovery.owner === "administrator" ? "Workspace administrator" : chosen.recovery.owner === "engineering" ? "OpenAIDR engineering and operations" : "OpenAIDR"}</p>
                </div>}
                {chosen.error && <p role="alert">{chosen.error}</p>}
              </SkillFactLabel>
            </div>
            <div className="mt-3 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3"><Assessment skill={{ scan_status: chosen.scan_status, needs_attention: report?.needs_attention || false, recovery: chosen.recovery }} />{score === null && <span className="flex items-center gap-2"><span className="text-xs text-muted-foreground">Risk score</span><RiskScore score={null} /></span>}</div>
            {report && <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1"><dt className="text-muted-foreground">Analysis</dt><dd>{report.mode === "static" ? "Static analysis only" : "Static and AI analysis"}</dd><dt className="text-muted-foreground">Last result</dt><dd>{dateTime(chosen.completed_at)}</dd></dl>}
            {report && chosen.scan_status !== "complete" && <p className="text-sm text-muted-foreground">This retained result does not establish a complete, current assessment. Coverage is incomplete or a new scan is needed.</p>}
            {report?.finding_text_truncated && <p className="text-sm text-muted-foreground">Some finding details were shortened to fit report limits. Scanner coverage is reported separately.</p>}
            {!report && <p className="text-muted-foreground">No assessment is available.</p>}
            </div>
          <div className="mt-3 divide-y border-y">
            <DetailList title="Installation locations" count={chosen.installations.length}>
              {chosen.installations.map(record => <dl key={record.id} className="grid min-w-0 grid-cols-1 gap-1 py-3 text-sm sm:grid-cols-[6rem_minmax(0,1fr)]">{Object.entries({ Device: record.hostname || record.sensor_id, Path: record.path, Scope: scopeLabel(record.scope), Version: record.version, Collection: record.root_status, "Last seen": dateTime(record.last_seen_at) }).map(([key, value]) => <div key={key} className="contents"><dt className="text-muted-foreground">{key}</dt><dd className={`min-w-0 [overflow-wrap:anywhere] ${key === "Path" ? "font-mono text-sm font-normal" : ""}`}>{value || "Not reported"}</dd></div>)}</dl>)}
              {chosen.installations_truncated && <p className="py-3 text-xs text-muted-foreground">Showing the first 200 installations.</p>}
            </DetailList>
            <DetailList title="Coverage notes" count={report?.coverage?.reasons.length ?? 0}>
              {chosen.installations.some(record => record.root_status !== "ok") && <p>Inventory collection is incomplete for one or more installations. See Installation locations for their status.</p>}
              {chosen.manifest?.complete === false && <p>Skill file collection is incomplete. See Files for skipped entries.</p>}
              {!report ? <p className="text-muted-foreground">No scanner report available.</p> : !report.coverage ? <p className="text-muted-foreground">Coverage details were not recorded for this result. A new scan with the updated scanner is required.</p>
                : <>
                  {report.coverage.scope === "redacted_text" && <p>File coverage measures the redacted text submitted for this scan.</p>}
                  {report.coverage.files_scanned !== undefined && <p>Files fully inspected · {report.coverage.files_scanned}</p>}
                  {report.coverage.files_total !== undefined && <p>Total in scope · {report.coverage.files_total}</p>}
                  {report.coverage.reasons.length > 0 ? <ul className="list-disc space-y-2 pl-5">
                    {report.coverage.reasons.map((reason, index) => <li key={index} className="wrap-anywhere">
                      <p>{reason.message}</p>
                      {reason.file && <p className="font-mono text-sm font-normal">{reason.file}{reason.line ? `:${reason.line}` : ""}</p>}
                      {reason.target && <p className="font-mono text-sm font-normal">Target: {reason.target}</p>}
                      {(reason.code || reason.analyzer) && <p className="text-xs text-muted-foreground">{[reason.code, reason.analyzer].filter(Boolean).join(" · ")}</p>}
                    </li>)}
                  </ul> : <p className="text-muted-foreground">{report.complete ? "The scanner reported no coverage limitations." : "The scanner did not provide a coverage reason."}</p>}
                  {report.coverage.truncated && <p className="text-muted-foreground">Coverage details were shortened to fit report limits.</p>}
                </>}
            </DetailList>
            <DetailList title="Files" count={chosen.manifest?.files.length ?? 0}>
              <p>{chosen.manifest ? chosen.manifest.complete ? "Collection complete" : "Collection incomplete" : "Bundle not collected"}</p>
              <div><h3 className="mb-1 font-semibold">Bundle size</h3><p>{bundleSize(chosen.size_bytes, chosen.sha256)}{chosen.size_bytes != null && ` (${chosen.size_bytes.toLocaleString()} bytes)`}</p></div>
              {chosen.sha256 && <div><h3 className="mb-1 font-semibold">Bundle SHA-256</h3><p className="break-all font-mono text-sm font-normal">{chosen.sha256}</p></div>}
              {chosen.manifest && <p className="text-muted-foreground">Size covers collected file contents. SHA-256 identifies the manifest of file paths, sizes, and hashes.{!chosen.manifest.complete && " Skipped or unreadable files are excluded from the size; this hash does not identify the full folder."}</p>}
              {chosen.metadata?.description && <p>{chosen.metadata.description}</p>}
              {(chosen.metadata?.repository_url || chosen.metadata?.source_url) && <p className="break-all font-mono text-sm font-normal">{chosen.metadata.repository_url || chosen.metadata.source_url}</p>}
              <p>Declared tools: {chosen.metadata?.tools?.join(", ") || "Not reported"}</p>
              <ul className="divide-y">{chosen.manifest?.files.map(file => <li key={file.path} className="py-2"><p className="break-all font-mono text-sm font-normal">{file.path}</p><p className="mt-1 text-xs text-muted-foreground">{file.skip ? `Skipped: ${file.skip.replaceAll("_", " ")}` : `${file.size} bytes`}</p></li>)}</ul>
            </DetailList>
            <DetailList title="Other scanner matches" count={findings.length}>
              {findings.length ? <FindingGroups issues={findings} /> : <p className="text-muted-foreground">{report ? "No other scanner matches." : "No scanner findings available."}</p>}
            </DetailList>
          </div>
          </details>
        </>}
      </DialogContent>
    </Dialog>
  </div>;
}
