"use client";

import Link from "next/link";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { FileText, Flag, Globe, Mail, MessageSquare, SquareTerminal, User, Wrench } from "lucide-react";
import { AgentLogo } from "@/components/agent-logo";
import { useTimeZone } from "@/components/time-zone-context";
import { productLabel } from "@/lib/api";
import { detectionCategoryLabel, investigationHref } from "@/lib/session";
import { cn } from "@/lib/utils";

/** One recorded action behind a case, as projected by the server: one allowlisted literal, never bodies or output. */
export type ActivityAction = {
  ordinal: number; kind: string; time?: string | null; tool?: string | null;
  preview?: string | null; truncated?: boolean; recipients?: string[];
  /** From the retained result record: absent when none exists, so the action is only requested. */
  result: "succeeded" | "failed" | null; steps: number[];
  citation?: { ordinal: number; start: number; end: number } | null;
  risk?: { score?: number | null; category?: string | null; level?: string | null } | null;
};
export type CaseActivity = { source: "report" | "risk"; snapshot_id: string; actions: ActivityAction[]; total: number };
/** Where "View record" opens: the report pin for cited actions, or the investigation job for the snapshot. */
export type ActivityPin = { investigation: string; attempt?: string; snapshot: string };

type Node = { id: string; lane: number; icon: ReactNode; label: string; values: string[]; more: number; steps: number[]; tone: string; tag?: string; ordinals: number[] };
type Edge = { from: string; to: string; steps: number[]; label: string };

const iconClass = "size-4 flex-none";
function kindIcon(action: ActivityAction) {
  if (action.kind === "prompt") return <MessageSquare className={iconClass} aria-hidden="true" />;
  if (action.kind === "command") return <SquareTerminal className={iconClass} aria-hidden="true" />;
  if (action.kind.startsWith("file.")) return <FileText className={iconClass} aria-hidden="true" />;
  if (action.kind === "network") return <Globe className={iconClass} aria-hidden="true" />;
  if (action.recipients?.length) return <Mail className={iconClass} aria-hidden="true" />;
  return <Wrench className={iconClass} aria-hidden="true" />;
}

const VERBS: Record<string, [string, string, string]> = {
  command: ["Ran command", "Command failed", "Requested command"],
  "file.read": ["Read file", "File read failed", "Requested file read"],
  "file.write": ["Wrote file", "File write failed", "Requested file write"],
  network: ["Fetched", "Web request failed", "Requested web request"],
  "tool.call": ["Called tool", "Tool call failed", "Requested tool call"],
};
/** A neutral verb. "Ran" and similar appear only when a successful result record exists. */
export function actionVerb(action: ActivityAction) {
  if (action.kind === "prompt") return "User asked";
  const [done, failed, requested] = VERBS[action.kind] ?? VERBS["tool.call"];
  return action.result === "succeeded" ? done : action.result === "failed" ? failed : requested;
}
const literal = (action: ActivityAction) => action.recipients?.length ? action.recipients.join(", ") : action.preview || action.tool || "Not recorded";
const union = (lists: number[][]) => [...new Set(lists.flat())].sort((a, b) => a - b);

/** Steps that only restate earlier ones: they cite two or more actions, each already cited by an earlier step.
 * A step about one repeated action is a focused step, not a summary, so it keeps its number.
 * Their numbers would repeat on every arrow, so the graph leaves them out; the step list still shows them. */
export function summarySteps(actions: ActivityAction[]) {
  const cited = new Map<number, ActivityAction[]>();
  for (const action of actions) for (const step of action.steps) cited.set(step, [...(cited.get(step) ?? []), action]);
  return new Set([...cited].filter(([step, items]) => items.length > 1
    && items.every((action) => action.steps.some((other) => other < step))).map(([step]) => step));
}

/** Build lanes by fixed rules on action kind, so every case gets the same layout without hand work. */
function layout(activity: CaseActivity, person: string, product: string) {
  const nodes: Node[] = [], edges: Edge[] = [];
  const risk = activity.source === "risk";
  const summary = summarySteps(activity.actions);
  const actions = activity.actions.map((action) => ({ ...action, steps: action.steps.filter((step) => !summary.has(step)) }));
  const prompts = actions.filter((action) => action.kind === "prompt");
  nodes.push({ id: "person", lane: 0, icon: <User className={iconClass} aria-hidden="true" />, label: "Person", values: [person], more: 0, steps: [], tone: "person", ordinals: [] });
  nodes.push({ id: "agent", lane: 1, icon: <AgentLogo product={product} />, label: "Agent", values: [productLabel(product)], more: 0, steps: [], tone: "agent", ordinals: [] });
  edges.push({ from: "person", to: "agent", steps: union(prompts.map((action) => action.steps)), label: prompts.length ? "asked" : "" });
  const groups = new Map<string, ActivityAction[]>();
  for (const action of actions) {
    if (action.kind === "prompt") continue;
    // Each web host gets its own box, so a fetch is never merged with a request to another site.
    const key = risk ? `risk:${detectionCategoryLabel(action.risk?.category || "unknown")}`
      : action.recipients?.length ? `send:${action.tool}:${action.recipients.join(",")}`
      : `touch:${action.kind}:${action.kind === "tool.call" ? action.tool : action.kind === "network" ? action.preview ?? "" : ""}`;
    groups.set(key, [...(groups.get(key) ?? []), action]);
  }
  for (const [key, actions] of groups) {
    const split = key.indexOf(":"), lane = key.slice(0, split), name = key.slice(split + 1);
    const first = actions[0];
    const values = [...new Set(actions.map(literal))];
    const id = `n${nodes.length}`;
    const tag = risk || lane !== "send" || actions.some((action) => action.result === "succeeded") ? undefined
      : actions.some((action) => action.result === "failed") ? "Failed" : "No result recorded";
    nodes.push({
      id, lane: lane === "send" ? 3 : 2, icon: risk ? <Flag className={iconClass} aria-hidden="true" /> : kindIcon(first),
      label: risk ? `${name} · ${actions.length}` : lane === "send" ? (/mail/i.test(first.tool ?? "") ? "Mail recipient" : "Recipient") : groupLabel(actions),
      values: values.slice(0, 3), more: Math.max(0, values.length - 3), steps: union(actions.map((action) => action.steps)),
      tone: risk ? "flag" : lane === "send" ? "dest" : "asset", tag, ordinals: actions.map((action) => action.ordinal),
    });
    edges.push({ from: "agent", to: id, steps: union(actions.map((action) => action.steps)), label: "" });
  }
  return { nodes, edges, lanes: risk ? ["Who", "Agent", "Flagged actions"] : nodes.some((node) => node.lane === 3) ? ["Who", "Agent", "Touched", "Sent to"] : ["Who", "Agent", "Touched"] };
}
/** A group claims execution only when every action in it has a successful result. */
function groupLabel(actions: ActivityAction[]) {
  const first = actions[0], suffix = actions.length > 1 ? ` · ${actions.length}` : "";
  const done = actions.every((action) => action.result === "succeeded");
  const names: Record<string, [string, string]> = {
    command: ["Ran commands", "Commands"], "file.read": ["Read files", "File reads"],
    "file.write": ["Wrote files", "File writes"], network: ["Fetched", "Web request"],
  };
  const name = names[first.kind];
  return (name ? name[done ? 0 : 1] : first.tool || "Tool calls") + suffix;
}

const tones: Record<string, string> = {
  person: "border-border", agent: "border-primary bg-secondary", asset: "border-muted-foreground/50",
  dest: "border-destructive/70 bg-destructive/5", flag: "border-destructive/70",
};

function StepBadge({ steps, className }: { steps: number[]; className?: string }) {
  return <span className={cn("number inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-primary px-1.5 text-xs font-semibold text-primary-foreground", className)}>{steps.join(", ")}</span>;
}

/** The activity graph: who asked, which agent acted, what it touched, and where it sent data. */
function ActivityGraph({ activity, person, product, focus }: { activity: CaseActivity; person: string; product: string; focus: (ordinals: number[], steps: number[]) => void }) {
  const { nodes, edges, lanes } = layout(activity, person, product);
  const frame = useRef<HTMLDivElement | null>(null);
  const [paths, setPaths] = useState<{ d: string; x: number; y: number; steps: number[]; label: string; key: string }[]>([]);
  const draw = useCallback(() => {
    const root = frame.current;
    if (!root) return;
    const box = root.getBoundingClientRect();
    const place = (id: string) => root.querySelector<HTMLElement>(`[data-node="${id}"]`)?.getBoundingClientRect();
    const lane = (id: string) => nodes.find((node) => node.id === id)?.lane ?? 0;
    setPaths(edges.flatMap((edge) => {
      const a = place(edge.from), b = place(edge.to);
      if (!a || !b) return [];
      const x1 = a.right - box.left, y1 = a.top + a.height / 2 - box.top, x2 = b.left - box.left - 2, y2 = b.top + b.height / 2 - box.top;
      const mx = (x1 + x2) / 2;
      // An arrow that skips a lane runs below it, so it never hides behind that lane's boxes;
      // its step number sits beside the target, where no box covers it.
      if (lane(edge.to) - lane(edge.from) > 1) {
        const low = box.height + 12;
        return [{ d: `M${x1} ${y1} C ${x1 + 40} ${y1}, ${x1 + 40} ${low}, ${mx} ${low} S ${x2 - 40} ${y2}, ${x2} ${y2}`,
          x: x2 - 26, y: y2 + 16, steps: edge.steps, label: edge.label, key: edge.from + edge.to }];
      }
      return [{ d: `M${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`, x: mx, y: (y1 + y2) / 2, steps: edge.steps, label: edge.label, key: edge.from + edge.to }];
    }));
    // Edges depend on measured node positions; the node set is fixed per render.
  }, [JSON.stringify(edges)]); // eslint-disable-line react-hooks/exhaustive-deps
  useLayoutEffect(draw, [draw]);
  useEffect(() => {
    const root = frame.current;
    if (!root || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(draw);
    observer.observe(root);
    return () => observer.disconnect();
  }, [draw]);
  return <div ref={frame} role="group" aria-label="Activity graph" className="relative grid gap-4 sm:gap-x-14 sm:gap-y-6 sm:pb-6" style={{ gridTemplateColumns: `repeat(${lanes.length}, minmax(0, 1fr))` }} data-lanes={lanes.length}>
    <svg aria-hidden="true" className="pointer-events-none absolute inset-0 hidden size-full overflow-visible sm:block">
      <defs><marker id="activity-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 8 4 0 8z" className="fill-muted-foreground" /></marker></defs>
      {paths.map((path) => <g key={path.key}>
        <path d={path.d} fill="none" strokeWidth="1.6" className="stroke-muted-foreground" markerEnd="url(#activity-arrow)" />
        {path.steps.length > 0 && <foreignObject x={path.x - 24} y={path.y - 10} width="48" height="20"><div className="flex justify-center"><StepBadge steps={path.steps} /></div></foreignObject>}
        {path.label && <text x={path.x} y={path.y + 24} textAnchor="middle" className="fill-muted-foreground text-xs" style={{ paintOrder: "stroke", stroke: "var(--card)", strokeWidth: 4 }}>{path.label}</text>}
      </g>)}
    </svg>
    {lanes.map((title, lane) => <div key={title} className="relative z-10 flex min-w-0 flex-col justify-center gap-3 max-sm:col-span-full">
      <p className="text-xs font-semibold text-muted-foreground">{title}</p>
      {nodes.filter((node) => node.lane === lane).map((node) => <button key={node.id} type="button" data-node={node.id}
        onClick={() => focus(node.ordinals, node.steps)}
        className={cn("min-w-0 rounded-lg border-2 bg-card p-2.5 text-left hover:border-primary focus-visible:outline-2 focus-visible:outline-ring", tones[node.tone])}>
        <span className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">{node.icon}<span className="min-w-0 [overflow-wrap:anywhere]">{node.label}</span></span>
        {/* Captured literals stay exact and are excluded from page chat. */}
        {/* Actions show one line each here; the full literal is in the tooltip and the step list. */}
        <span data-page-chat-exclude className={cn("mt-1 block text-sm font-semibold", node.lane >= 2 ? "font-mono text-xs font-medium" : "[overflow-wrap:anywhere]")}>
          {node.values.map((value) => <span key={value} title={node.lane >= 2 ? value : undefined} className={cn("block", node.lane >= 2 && "truncate")}>{value}</span>)}
          {node.more > 0 && <span className="block font-sans text-xs text-muted-foreground">and {node.more} more</span>}</span>
        {node.tag && <span className="mt-1.5 inline-block rounded-sm bg-muted px-1.5 text-xs text-muted-foreground">{node.tag}</span>}
        {node.steps.length > 0 && node.lane >= 1 && <span className="mt-1.5 flex gap-1 sm:hidden"><StepBadge steps={node.steps} /></span>}
      </button>)}
    </div>)}
  </div>;
}

function ActionRow({ action, pin, active }: { action: ActivityAction; pin: ActivityPin | null; active: boolean }) {
  const { clockTime, dateTime } = useTimeZone();
  const href = pin && investigationHref(pin.investigation, {
    ...pin, ordinal: action.citation?.ordinal ?? action.ordinal,
    ...(action.citation ? { start: action.citation.start, end: action.citation.end } : {}),
  }, "snapshot");
  return <li data-ordinal={action.ordinal} className={cn("grid grid-cols-[5.5rem_minmax(0,1fr)] gap-3 rounded-md px-2 py-2 transition-colors", active && "bg-primary/10")}>
    <span className="number pt-0.5 text-xs text-muted-foreground">{action.time ? <time dateTime={action.time} title={dateTime(action.time)}>{clockTime(action.time)}</time> : "Time not recorded"}</span>
    <div className="min-w-0 space-y-1">
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 font-semibold">{kindIcon(action)}{actionVerb(action)}
        {action.kind === "tool.call" && action.tool && <code data-page-chat-exclude className="rounded-sm bg-muted px-1 text-xs font-normal">{action.tool}</code>}
        {action.kind !== "prompt" && <span className={cn("rounded-sm px-1.5 text-xs font-semibold", action.result === "succeeded" ? "bg-status-ok/10 text-status-ok"
          : action.result === "failed" ? "bg-destructive/10 text-destructive" : "bg-muted text-muted-foreground")}>
          {action.result === "succeeded" ? "Result recorded" : action.result === "failed" ? "Failed" : "No result recorded"}</span>}
        {action.risk?.category && <span className="rounded-sm bg-destructive/10 px-1.5 text-xs font-semibold text-destructive">{detectionCategoryLabel(action.risk.category)}</span>}</p>
      <code data-page-chat-exclude className="block rounded-md border bg-muted/40 px-2 py-1 font-mono text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">
        {action.recipients?.length ? `to: ${action.recipients.join(", ")}` : action.preview ?? "Content not recorded"}</code>
      {href && <Link href={href} className="inline-block text-xs text-primary underline underline-offset-4">View full record</Link>}
    </div>
  </li>;
}

/** The case's recorded activity as a graph, then the same actions in order, grouped under the investigation's steps. */
export function CaseActivityView({ activity, person, product, steps, pin, callout, footer, stepText, hasReport = false }: {
  activity: CaseActivity; person: string; product: string; pin: ActivityPin | null;
  /** A report exists but cites no recorded action, so the graph shows flagged actions instead. */
  hasReport?: boolean;
  /** Investigation step descriptions, indexed from 1; empty before a report exists. */
  steps: { description?: string | null; evidence?: ReactNode }[];
  callout?: ReactNode; footer?: ReactNode; stepText: (description: string) => string;
}) {
  const [active, setActive] = useState<{ ordinals: number[]; steps: number[] }>({ ordinals: [], steps: [] });
  const list = useRef<HTMLDivElement | null>(null);
  const focus = (ordinals: number[], numbers: number[]) => {
    setActive({ ordinals, steps: numbers });
    requestAnimationFrame(() => list.current?.querySelector(`[data-ordinal="${ordinals[0]}"], [data-step="${numbers[0]}"]`)?.scrollIntoView({ behavior: "smooth", block: "nearest" }));
  };
  const risk = activity.source === "risk";
  const placed = new Set<number>();
  const grouped = steps.map((step, index) => ({ number: index + 1, step, actions: activity.actions.filter((action) => {
    if (!action.steps.includes(index + 1) || placed.has(action.ordinal)) return false;
    placed.add(action.ordinal);
    return true;
  }) }));
  return <>
    <section role="region" aria-label="What happened" className="flex flex-col gap-4 rounded-lg border bg-card p-5 text-sm">
      <h2 className="text-base font-semibold">What happened</h2>
      <ActivityGraph activity={activity} person={person} product={product} focus={focus} />
      <p className="text-xs text-muted-foreground">{risk && hasReport
        ? "The report's steps cite no recorded actions. These are the recorded actions Guardrail scored highest; the report's own steps follow below."
        : risk ? "The investigation has not produced a report yet. These are the recorded actions Guardrail scored highest. Relationships, impact, and next steps appear when the investigation finishes."
        : "Boxes show recorded actions. Numbers on arrows match the steps below. Select a box to find its actions."}
        {activity.total > activity.actions.length && ` Showing ${activity.actions.length} of ${activity.total} actions.`}</p>
      {callout}
    </section>
    <section ref={list} role="region" aria-label={risk ? "Flagged actions" : "Step by step"} className="flex flex-col gap-3 rounded-lg border bg-card p-5 text-sm">
      <h2 className="text-base font-semibold">{risk ? "Flagged actions, in order" : "Step by step"}</h2>
      {risk || !steps.length ? <ol className="divide-y">{activity.actions.map((action) => <ActionRow key={action.ordinal} action={action} pin={pin} active={active.ordinals.includes(action.ordinal)} />)}</ol>
        : <ol className="space-y-4">{grouped.map(({ number, step, actions }) => <li key={number} data-step={number}
            className={cn("grid grid-cols-[1.5rem_minmax(0,1fr)] gap-2 rounded-md", active.steps.includes(number) && !actions.length && "bg-primary/10")}>
          <StepBadge steps={[number]} className="mt-0.5 size-5" />
          <div className="min-w-0 space-y-1">
            <p className="text-muted-foreground [overflow-wrap:anywhere]">{step.description != null ? stepText(step.description) : "Description unavailable."}</p>
            {actions.length > 0 && <ol className="-mx-2">{actions.map((action) => <ActionRow key={action.ordinal} action={action} pin={pin} active={active.ordinals.includes(action.ordinal)} />)}</ol>}
            {!actions.length ? step.evidence : step.evidence && <details className="text-xs"><summary className="cursor-pointer text-primary">All cited evidence for this step</summary><div className="pt-1">{step.evidence}</div></details>}
          </div>
        </li>)}</ol>}
      {footer}
    </section>
  </>;
}

/** Readable, de-duplicated "what we do not know" items: internal gap codes become plain sentences. */
const GAPS: Record<string, string> = {
  content_redacted: "Some captured content was redacted.",
  insufficient_context: "Not enough surrounding context was captured.",
  outcome_unreported: "Results of some actions were not reported.",
  unverified_history: "Earlier session history could not be verified.",
  partial_case: "Only part of this case was reviewed.",
  missing_report: "A contributing report is missing.",
};
export function readableUnknowns(items: string[] = []) {
  const seen = new Set<string>();
  return items.flatMap((item) => {
    const code = item.replace(/^Evidence gap:\s*/i, "").trim();
    const text = /^[a-z][a-z0-9_]*$/.test(code) ? GAPS[code] ?? `${code.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase())}.` : item;
    const key = text.toLowerCase();
    if (seen.has(key)) return [];
    seen.add(key);
    return [text];
  });
}
