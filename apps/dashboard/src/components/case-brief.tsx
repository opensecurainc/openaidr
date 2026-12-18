"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { CaseActivityView, readableUnknowns, type ActivityPin, type CaseActivity } from "@/components/case-activity";
import { EvidenceLink } from "@/components/session-investigation";
import { splitStepTime, stampTime } from "@/components/risk-cases";
import { useTimeZone } from "@/components/time-zone-context";
import { Card } from "@/components/ui/card";
import { CodeBlock } from "@/components/ui/code-block";
import { investigationHref, type InvestigationReport } from "@/lib/session";
import { cn } from "@/lib/utils";

export type CaseBrief = {
  effect?: string | null; confidence?: string | null;
  test?: { assessment?: string; scope?: string; rationale?: string | null; missing_evidence?: string[] } | null;
  happened?: string | null; impact?: { observed?: string | null; potential?: string | null } | null;
  unknowns?: string[]; next_steps?: { action?: string | null; rationale?: string | null; priority?: string | null }[];
  supports?: string[]; counters?: string[]; steps?: { description?: string | null; evidence_indices?: number[] }[];
  report?: { job_id: string; attempt_id: string; snapshot_id: string };
};

export const effectLabels: Record<string, string> = { succeeded: "Succeeded", attempted: "Attempted; success unconfirmed", blocked: "Not executed", unknown: "Unknown" };
const tests: Record<string, string> = { expected_test: "Expected test", possible_test: "Possible test", unknown: "Unknown" };
type Step = NonNullable<CaseBrief["steps"]>[number];

function Section({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return <Card role="region" aria-label={title} className={cn("gap-4 p-5 text-sm", className)}>
    <h2 className="text-base font-semibold">{title}</h2>{children}
  </Card>;
}
function TextList({ items, empty = "Not assessed yet." }: { items?: string[]; empty?: string }) {
  return items?.length ? <ul className="list-disc space-y-2 pl-5">{items.map((item, index) =>
    <li key={index} className="whitespace-pre-wrap [overflow-wrap:anywhere]">{item}</li>)}</ul> : <p className="text-muted-foreground">{empty}</p>;
}

/** The recorded time of a step, split from its description when the investigation wrote it there. */
function StepTime({ step, className }: { step: Step; className?: string }) {
  const { clockTime, dateTime } = useTimeZone();
  const { start, end } = splitStepTime(step.description ?? "");
  if (!start) return null;
  return <span className={cn("number text-xs text-muted-foreground", className)}>
    <time dateTime={start} title={dateTime(stampTime(start))}>{clockTime(stampTime(start))}</time>
    {end && <> – <time dateTime={end} title={dateTime(stampTime(end))}>{clockTime(stampTime(end))}</time></>}
  </span>;
}

/** The ordered steps the investigation reported, shown as one left-to-right sequence that links to each step's evidence. */
function StepStrip({ steps }: { steps: Step[] }) {
  return <ol aria-label="Step by step" className="grid gap-6 sm:auto-cols-fr sm:grid-flow-col">
    {steps.map((step, index) => <li key={index} className="relative min-w-0">
      <a href={`#case-step-${index + 1}`} className="flex h-full min-w-0 flex-col gap-1 rounded-lg border bg-card p-3 hover:border-primary focus-visible:outline-2 focus-visible:outline-ring">
        <span className="flex flex-wrap items-baseline justify-between gap-x-2 text-xs"><span className="font-semibold text-primary">Step {index + 1}</span><StepTime step={step} /></span>
        <span className="line-clamp-5 whitespace-pre-wrap font-medium [overflow-wrap:anywhere]">{step.description != null ? splitStepTime(step.description).text : "Description unavailable."}</span>
        <span className="mt-auto pt-1 text-xs text-primary underline underline-offset-4">View evidence</span>
      </a>
      {index < steps.length - 1 && <span aria-hidden="true" className="absolute top-1/2 -right-6 hidden w-6 -translate-y-1/2 items-center sm:flex">
        <span className="h-0.5 flex-1 bg-muted-foreground/50" /><span className="size-0 border-y-4 border-l-[6px] border-y-transparent border-l-muted-foreground/50" />
      </span>}
    </li>)}
  </ol>;
}

/** Reported priorities are free text. Rank the known urgent words above "high"; anything else ranks last. */
const PRIORITY_RANK: Record<string, number> = { critical: 0, urgent: 0, immediate: 0, high: 1 };
const priorityRank = (priority?: string | null) => PRIORITY_RANK[priority?.trim().toLowerCase() ?? ""] ?? 2;
/** The step to start with: the first recommendation with the most urgent reported priority. */
export function firstStep(brief?: CaseBrief | null) {
  const steps = brief?.next_steps?.filter((step) => step.action) ?? [];
  return steps.reduce<(typeof steps)[number] | null>((best, step) => !best || priorityRank(step.priority) < priorityRank(best.priority) ? step : best, null);
}

export function CaseBriefView({ brief, report, activity, activityPin, person, product }: {
  brief?: CaseBrief | null; report?: InvestigationReport | null;
  /** Recorded actions for the graph; absent from older backends, which keep the text view. */
  activity?: CaseActivity | null; activityPin?: ActivityPin | null; person: string; product: string;
}) {
  const pin = brief?.report ? { investigation: brief.report.job_id, attempt: brief.report.attempt_id, snapshot: brief.report.snapshot_id } : null;
  const first = firstStep(brief);
  const evidenceLinks = (step: Step) => step.evidence_indices?.length && report?.evidence && pin
    ? <ul className="space-y-1 text-xs">{[...new Set(step.evidence_indices)].map((reference) => <li key={reference} className="[overflow-wrap:anywhere]">
      {report.evidence?.[reference] ? <EvidenceLink citation={report.evidence[reference]} sessionId={null} pin={pin} /> : "Evidence reference unavailable"}</li>)}</ul> : null;
  const callout = first && <div role="note" aria-label="What to do first" className="rounded-r-md border-l-4 border-primary bg-muted/60 px-4 py-3">
    <p className="text-xs font-semibold text-primary">What to do first</p>
    <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{first.action}</p>
  </div>;
  const graph = activity && activity.actions.length > 0 && <CaseActivityView activity={activity} person={person} product={product} hasReport={Boolean(brief)}
    pin={activity.source === "report" ? pin : activityPin ?? null} callout={callout}
    footer={activity.source === "report" && pin && <Link className="text-xs text-primary underline" href={investigationHref(pin.investigation, pin)}>Open brief source report</Link>} stepText={(text) => splitStepTime(text).text}
    steps={activity.source === "report" ? (brief?.steps ?? []).map((step) => ({ description: step.description, evidence: evidenceLinks(step) })) : []} />;
  const unknowns = readableUnknowns(brief?.unknowns);
  const assessment = <Card role="region" aria-label="Investigation assessment" className="gap-0 overflow-hidden p-0">
      <dl className="grid divide-y sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        {[["Did it succeed?", brief ? effectLabels[brief.effect ?? "unknown"] ?? "Unknown" : "Not assessed yet"],
          ["How sure is this?", brief?.confidence ?? "Not assessed yet"],
          ["Is it a test?", brief ? tests[brief.test?.assessment ?? "unknown"] ?? "Unknown" : "Not assessed yet"]].map(([label, value]) =>
          <div key={label} className="min-w-0 space-y-1 p-4"><dt className="text-xs text-muted-foreground">{label}</dt><dd className="text-sm font-semibold first-letter:uppercase">{value}</dd></div>)}
      </dl>
      <div className="space-y-2 border-t bg-muted/30 px-4 py-3 text-xs text-muted-foreground">
        <p>Investigation assessment, independent of the analyst verdict. Non-execution does not establish Guardrail enforcement.</p>
        {!brief && <p>A case brief is unavailable. The investigation may not have finished.</p>}
        {brief?.test?.rationale && <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{brief.test.rationale}</p>}
        {brief?.test?.scope && brief.test.scope !== "unknown" && <p>Assessed test scope: {brief.test.scope === "matched" ? "Matched" : "Outside scope"}.</p>}
        {!!brief?.test?.missing_evidence?.length && <div><p>Missing test evidence:</p><TextList items={brief.test.missing_evidence} /></div>}
      </div>
    </Card>;
  if (!brief) return <div className="space-y-4">{graph}{assessment}</div>;
  // Flagged actions supplement, but never replace, a report's own cited timeline.
  const reportGraph = graph && activity?.source === "report";
  const steps = brief.steps ?? [];
  return <div className="space-y-4">
    {/* The case header carries the summary; this section adds the sequence and where to start. */}
    {graph}
    {!reportGraph && (steps.length > 1 || (first && !graph)) && <Section title={graph ? "The report's steps" : "What happened"}>
      {steps.length > 1 && <StepStrip steps={steps} />}
      {!graph && callout}
    </Section>}
    <Section title="What to do next">{brief.next_steps?.length ? <ol className="space-y-3">{brief.next_steps.map((step, index) =>
      <li key={index} className="flex gap-3 rounded-lg border p-4 [overflow-wrap:anywhere]">
        <span aria-hidden="true" className="number grid size-6 flex-none place-items-center rounded-full bg-muted text-xs font-semibold">{index + 1}</span>
        <div className="min-w-0 space-y-1">
          <p className="whitespace-pre-wrap font-semibold">{step.action || "Action unavailable."}
            {priorityRank(step.priority) < 2 && <span className="ml-2 inline-block text-xs font-semibold text-destructive first-letter:uppercase">{step.priority!.trim().toLowerCase()} priority</span>}</p>
          {step.priority && priorityRank(step.priority) === 2 && <p className="text-xs text-muted-foreground">Reported priority: {step.priority}</p>}
          {step.rationale && <p className="whitespace-pre-wrap text-muted-foreground">{step.rationale}</p>}
        </div></li>)}</ol> : <p className="text-muted-foreground">No next steps recorded.</p>}</Section>
    {!reportGraph && <Section title="Evidence, step by step">{steps.length ? <ol className="ml-2 border-l-2">{steps.map((step, index) =>
      <li key={index} id={`case-step-${index + 1}`} className="relative min-w-0 scroll-mt-20 space-y-2 pb-6 pl-5 last:pb-1">
        <span aria-hidden="true" className="absolute top-1 -left-[7px] size-3 rounded-full border-2 border-muted-foreground/60 bg-card" />
        <p className="flex flex-wrap items-baseline gap-x-2 text-xs"><span className="font-semibold">Step {index + 1}</span><StepTime step={step} /></p>
        {step.description != null ? <CodeBlock copyLabel={`Copy retained step ${index + 1}`}>{step.description}</CodeBlock> : <p className="text-muted-foreground">Description unavailable.</p>}
        {step.evidence_indices?.length ? <ul className="space-y-2 text-xs">{[...new Set(step.evidence_indices)].map((reference) =>
          <li key={reference} className="[overflow-wrap:anywhere]">{report?.evidence?.[reference] && pin
            ? <EvidenceLink citation={report.evidence[reference]} sessionId={null} pin={pin} /> : "Evidence reference unavailable"}</li>)}</ul>
          : <p className="text-xs text-muted-foreground">No evidence references recorded for this step.</p>}</li>)}</ol> : <p className="text-muted-foreground">No ordered evidence recorded.</p>}
      {pin && <Link className="text-primary underline" href={investigationHref(pin.investigation, pin)}>Open brief source report</Link>}
    </Section>}
    <Section title="Why it matters"><div className="grid gap-4 sm:grid-cols-2">
      <div className="space-y-2">
        <p className="text-xs text-muted-foreground">Observed impact</p><p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{brief.impact?.observed || "Not assessed yet."}</p>
        <p className="text-xs text-muted-foreground">Potential impact</p><p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{brief.impact?.potential || "Not assessed yet."}</p>
      </div>
      <section aria-label="What we do not know" className="space-y-2 rounded-md bg-muted p-3"><h3 className="font-semibold">What we do not know</h3>
        <TextList items={unknowns.slice(0, 3)} empty="No unknowns recorded; this does not establish complete evidence." />
        {unknowns.length > 3 && <details><summary className="cursor-pointer text-xs text-primary">Show {unknowns.length - 3} more</summary>
          <div className="pt-2"><TextList items={unknowns.slice(3)} /></div></details>}</section>
    </div></Section>
    {assessment}
    <details className="rounded-lg border bg-card text-sm"><summary className="cursor-pointer px-5 py-3 font-semibold">Why the investigation reached this conclusion</summary>
      <div className="grid gap-4 px-5 pb-4 sm:grid-cols-2">
        <div className="space-y-2"><h3 className="text-xs text-muted-foreground">Supports an incident</h3><TextList items={brief.supports} empty="No supporting findings recorded." /></div>
        <div className="space-y-2"><h3 className="text-xs text-muted-foreground">Points the other way</h3><TextList items={brief.counters} empty="No counter explanations recorded." /></div>
      </div></details>
  </div>;
}
