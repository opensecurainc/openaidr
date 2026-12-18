import type { ReactNode } from "react";
import { AlignLeft, Clock, ExternalLink, Info, KeyRound, SquareTerminal, TriangleAlert, UserX, type LucideIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { displayText } from "@/lib/display";

// The tenant validates labels before storage. Check the format again so
// incompatible or damaged labels use the scanner fallback.
type Level = "critical" | "high" | "medium" | "low";
type FactStatus = "found" | "none_found" | "not_established";
type Evidence = { file: string; line: number | null; quote: string };
type TextRow = { text: string; evidence: Evidence[] };
type StatusRow = TextRow & { status: FactStatus; chip: string | null };
const statusKeys = ["execution", "data_flow", "credentials", "autonomy"] as const;
type StatusKey = typeof statusKeys[number];
export type SkillLabel = {
  level_reason: string; headline: string; main_risk: StatusKey | null;
  rows: { purpose: TextRow; activation: TextRow; scenario: TextRow } & Record<StatusKey, StatusRow>;
} & (
  | { version: "skill-label.1"; level: Level }
  | { version: "skill-label.2"; level: "low" | "medium"; action: "No action needed."; notice: null }
  | { version: "skill-label.2"; level: "high" | "critical"; action: string; notice: string }
);
type RowKey = keyof SkillLabel["rows"];

const rowOrder: { key: RowKey; label: string; icon: LucideIcon }[] = [
  { key: "purpose", label: "What it does", icon: AlignLeft },
  { key: "activation", label: "When it gets used", icon: Clock },
  { key: "execution", label: "Runs scripts or changes files", icon: SquareTerminal },
  { key: "data_flow", label: "Where data goes", icon: ExternalLink },
  { key: "credentials", label: "Sign-ins it uses", icon: KeyRound },
  { key: "autonomy", label: "Acts without asking a person", icon: UserX },
  { key: "scenario", label: "What could go wrong", icon: TriangleAlert },
];
const textLimits = { purpose: 300, activation: 300, execution: 360, data_flow: 360, credentials: 360, autonomy: 360, scenario: 400 } as const;
export const levelText: Record<Level, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

const isObject = (value: unknown): value is Record<string, unknown> => Boolean(value) && typeof value === "object" && !Array.isArray(value);
const exactKeys = (value: Record<string, unknown>, keys: string[]) => Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
// Limits are code points, matching the service; strings arrive stripped.
const text = (value: unknown, max: number): value is string => typeof value === "string" && value.trim() === value && value.length > 0 && [...value].length <= max;
const validEvidence = (value: unknown) => isObject(value) && exactKeys(value, ["file", "line", "quote"])
  && text(value.file, 1024) && text(value.quote, 200)
  && (value.line === null || (Number.isInteger(value.line) && (value.line as number) >= 1));

export function validLabel(value: unknown): value is SkillLabel {
  if (!isObject(value) || (value.version !== "skill-label.1" && value.version !== "skill-label.2")) return false;
  const v2 = value.version === "skill-label.2";
  const keys = ["version", "level", "level_reason", "headline", "main_risk", "rows"];
  // The prompt discourages scanner jargon, but a skill can legitimately scan or apply rules (matches the service).
  const prose = text;
  if (!exactKeys(value, v2 ? [...keys, "action", "notice"] : keys)
    || typeof value.level !== "string" || !Object.hasOwn(levelText, value.level)
    || !prose(value.level_reason, 200) || !prose(value.headline, 240) || !isObject(value.rows)) return false;
  if (v2) {
    if (value.level === "low" || value.level === "medium") {
      if (value.action !== "No action needed." || value.notice !== null) return false;
    } else if (!prose(value.action, 240) || /^no action needed\.*$/i.test(value.action)
      || !prose(value.notice, 600) || /^you can keep the skill installed\.*$/i.test(value.notice)) return false;
  }
  const rows = value.rows;
  if (!exactKeys(rows, rowOrder.map(row => row.key))) return false;
  for (const { key } of rowOrder) {
    const row = rows[key];
    const status = (statusKeys as readonly string[]).includes(key);
    if (!isObject(row) || !exactKeys(row, status ? ["status", "chip", "text", "evidence"] : ["text", "evidence"])) return false;
    if (!prose(row.text, textLimits[key]) || !Array.isArray(row.evidence) || row.evidence.length > 3 || !row.evidence.every(validEvidence)) return false;
    if (status && !(row.status === "found" ? prose(row.chip, 40) && row.evidence.length > 0
      : (row.status === "none_found" || row.status === "not_established") && row.chip === null)) return false;
  }
  if (value.main_risk === null) return value.level === "low" || value.level === "medium";
  return typeof value.main_risk === "string" && (statusKeys as readonly string[]).includes(value.main_risk)
    && (rows[value.main_risk] as StatusRow).status === "found";
}

function StatusChip({ row, main }: { row: StatusRow; main: boolean }) {
  if (row.status === "found") return main
    ? <Badge wrap className="max-w-44 bg-status-critical text-background">Main risk · {displayText(row.chip!)}</Badge>
    : <Badge wrap variant="warning" className="max-w-44">{displayText(row.chip!)}</Badge>;
  return row.status === "none_found" ? <Badge>None found</Badge>
    : <Badge variant="outline" className="border-dashed text-muted-foreground">Not established</Badge>;
}

const evidenceLocation = (item: Evidence) => item.line === null ? item.file : `${item.file}:${item.line}`;

export type FactLabelProps = {
  label: SkillLabel | null;
  /** The tenant is generating the label from stored scan results. */
  pending?: boolean;
  /** Shown as the unverified purpose when no label exists. */
  description?: string;
  incomplete: boolean;
  /** The skill's level: the band of its current scanner score, or null when the scan is incomplete. The label never sets it. */
  scannerLevel: Level | null;
  scannerEvidence?: { title: string; file: string; line?: number }[];
  children?: ReactNode;
};

/** The approved skill fact label: the score's level, one risk headline, seven fixed rows. */
export function SkillFactLabel({ label, pending = false, description, incomplete, scannerLevel, scannerEvidence = [], children }: FactLabelProps) {
  const level = incomplete ? null : scannerLevel;
  const risky = Boolean(label && level && level !== "low");
  const evidence = label ? rowOrder.flatMap(({ key, label: name }) => label.rows[key].evidence.map(item => ({ name, item }))) : [];
  return <div className="space-y-3 text-sm">
    <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground" aria-label="Risk level">
      {level ? <Badge variant={level}>{levelText[level]}</Badge> : <Badge variant="info">Risk level not set</Badge>}
      <span>{level ? "From the scanner score" : "Assessment incomplete"}</span>
    </div>
    <div role="note" aria-label="Risk for your company" className={cn("flex items-start gap-2.5 rounded-md p-3 text-base font-semibold", risky ? "bg-status-critical/10" : "bg-muted")}>
      {risky ? <TriangleAlert className="mt-0.5 size-5 shrink-0 text-status-critical" aria-hidden="true" /> : <Info className="mt-0.5 size-5 shrink-0 text-muted-foreground" aria-hidden="true" />}
      <span className="min-w-0 wrap-anywhere"><span className={cn("block text-xs font-semibold uppercase", risky ? "text-status-critical" : "text-muted-foreground")}>Risk for your company</span>
        {label ? displayText(label.headline) : pending ? "AI fact label is being generated for this version." : "AI fact label not generated yet for this version."}</span>
    </div>
    {label && incomplete && <p className="rounded-md border-l-4 border-status-info bg-status-info/10 p-3"><span className="font-semibold text-status-info">The behavior below is known; the risk level is not.</span> The assessment is incomplete, so problems it would report may be missing.</p>}
    {children}
    <section aria-label="Skill facts" className="overflow-hidden rounded-md border">
      <h3 className="border-b-2 border-foreground px-3 py-1.5 text-xs font-semibold uppercase text-muted-foreground">Skill facts</h3>
      <div className="md:grid md:grid-cols-2">
      {rowOrder.map(({ key, label: name, icon: Icon }) => {
        const row = label?.rows[key];
        const statusRow = row && "status" in row ? row as StatusRow : null;
        const main = Boolean(label && label.main_risk === key);
        const fallbackText = key === "purpose" && description ? description : "Not established.";
        const status = (statusKeys as readonly string[]).includes(key);
        return <div key={key} role="group" aria-label={name} data-main-risk={main || undefined}
          className={cn("grid grid-cols-[1.25rem_minmax(0,1fr)] content-start gap-x-2.5 gap-y-1 border-t px-3 py-2.5 first-of-type:border-t-0 sm:grid-cols-[1.25rem_minmax(0,1fr)_auto] md:[&:nth-child(2)]:border-t-0 md:[&:nth-child(odd):not(:last-child)]:border-r",
            key === "scenario" && "border-t-2 md:border-t", main && "border-l-4 border-l-status-critical bg-status-critical/10")}>
          <Icon className={cn("mt-0.5 size-5", main ? "text-status-critical" : "text-muted-foreground")} aria-hidden="true" />
          <div className="min-w-0 wrap-anywhere">
            <p className={cn("text-xs font-semibold uppercase", main ? "text-status-critical" : "text-muted-foreground")}>{name}</p>
            <p className="mt-0.5">{key === "scenario" && label && <Badge variant="outline" className="mr-1.5 align-text-bottom uppercase text-muted-foreground">Example</Badge>}{row ? displayText(row.text) : fallbackText}</p>
            {!label && key === "purpose" && description && <p className="mt-1 text-xs text-muted-foreground">Publisher description, unverified</p>}
          </div>
          <div className="col-start-2 sm:col-start-3 sm:justify-self-end">
            {statusRow ? <StatusChip row={statusRow} main={main} />
              : (!label && (status || key === "scenario" || key === "activation" || !description)) && <Badge variant="outline" className="border-dashed text-muted-foreground">Not established</Badge>}
          </div>
        </div>;
      })}
      </div>
    </section>
    <details className="rounded-md border px-3 py-2">
      <summary className="cursor-pointer font-medium">Evidence</summary>
      {label ? evidence.length ? <ul className="mt-2 list-disc space-y-2 pl-5">{evidence.map(({ name, item }, index) => <li key={index} className="wrap-anywhere">
        <span className="font-mono text-xs">{evidenceLocation(item)}</span>{item.line === null && <span className="text-xs text-muted-foreground"> · location unverified</span>}
        <span className="text-xs text-muted-foreground"> · {name}</span>
        <p className="mt-0.5 whitespace-pre-wrap">“{item.quote}”</p>
      </li>)}</ul> : <p className="mt-2 text-muted-foreground">The label cites no file evidence.</p>
        : scannerEvidence.length ? <ul className="mt-2 list-disc space-y-2 pl-5">{scannerEvidence.map((item, index) => <li key={index} className="wrap-anywhere">
          {item.title}{item.file && <span className="font-mono text-xs"> · {item.file}{item.line ? `:${item.line}` : ""}</span>}
        </li>)}</ul> : <p className="mt-2 text-muted-foreground">No retained scanner findings.</p>}
    </details>
  </div>;
}
