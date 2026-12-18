"use client";

import type { ReactNode } from "react";
import {
  ArrowRight, Check, Code, CreditCard, Database, FileWarning, FolderX, Globe, HelpCircle, Image as ImageIcon,
  KeyRound, ListChecks, Mail, MessageSquare, Monitor, MousePointer2, Package, PauseCircle, Plug, RefreshCw, Route,
  Send, ShieldAlert, Terminal, TriangleAlert, User,
} from "lucide-react";
import { displayText } from "@/lib/display";

// Turns a supply-chain component into a plain risk story: the concrete thing
// that could happen, as three steps, plus what to do. Typical consequences of a
// flaw type are hedged with "could"; names never change a rating, and an MCP
// server's service is never guessed from its local name.

export type Kind = "mcp" | "plugin" | "npm" | "python";
export type Level = "critical" | "high" | "medium" | "low" | "none" | "unknown";
export type Finding = { id: string; summary?: string; severity?: string; package: string; version: string; fixed_versions?: string[] };
export type RiskComponent = {
  type: Kind; name: string; bundled_by: string; packages: string[]; catalog_only: boolean;
  computer_count: number | null; installed_with: string[]; retained: boolean;
  instances?: { path: string }[];
  risk: { kind: "Vulnerability" | "Capability"; level: Level; status?: string;
    evidence: { rule: string; description: string; reason: string }[]; findings: Finding[] };
};
export type RiskDetail = Omit<RiskComponent, "instances"> & {
  computers: { id: string; hostname: string }[];
  instances: { name: string; version: string; path: string; publisher: string; hostname: string;
    metadata: { description?: string; repository_url?: string } }[];
};

type Step = { icon: ReactNode; text: string; tone?: "unknown" | "harm" };
export type Story = {
  headline: string; short: string; steps: Step[]; note: string; todo: string; icon: ReactNode; level?: Level;
  // When the consequence depends on something OpenAIDR cannot confirm.
  caveat?: string;
};

const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, moderate: 2, low: 3 };
const ic = (Icon: typeof Package) => <Icon className="size-5" aria-hidden />;
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const PUBLISHED = "This is a published flaw, not a detected attack. The steps show what it could allow.";
const DESCRIBED = "Based on the plugin's own description. Its actual permissions and use are not verified.";

export const severityLabel: Record<Level, string> = {
  critical: "Critical risk", high: "High risk", medium: "Moderate risk", low: "Low risk", none: "No known risk", unknown: "Risk unknown",
};
export const typeNames: Record<Kind, string> = { mcp: "MCP server", plugin: "Agent plugin", npm: "npm package", python: "Python package" };

// General descriptions for exact names only; they never identify the installed copy.
const known: Record<string, string> = {
  "npm:npm CLI": "the code installer",
  "npm:axios": "code for making web requests",
  "npm:express": "code for building web servers",
  "npm:lodash": "general-purpose helper code",
  "npm:undici": "code for making web requests",
  "python:certifi": "website ID check list",
  "python:cryptography": "code for encryption and certificates",
  "python:pillow": "code for opening and saving images",
  "python:pypdf": "code for reading PDF files",
  "python:requests": "code for making web requests",
  "python:urllib3": "code for making web requests",
};
export function plainKind(item: RiskComponent) {
  const key = `${item.type}:${item.bundled_by || item.name}`;
  const general = Object.hasOwn(known, key) ? known[key] : undefined;
  if (general) return general;
  if (item.type === "mcp") return agentsFor(item).length ? `AI connector in ${agentsFor(item).join(", ")}` : "AI connector";
  if (item.type === "plugin") return "add-on for an AI agent";
  return item.bundled_by ? "tool that carries its own packages" : "ready-made code";
}

export function topFinding(item: RiskComponent) {
  return [...item.risk.findings].sort((a, b) => (rank[a.severity ?? ""] ?? 5) - (rank[b.severity ?? ""] ?? 5))[0];
}

// Recognized agent config locations; relationships reported by the sensor win.
const agentPaths: [RegExp, string][] = [
  [/(?:^|\/)\.claude\.json$|\/\.claude\//, "Claude Code"], [/claude_desktop_config\.json$/, "Claude Desktop"],
  [/\/\.cursor\//, "Cursor"], [/\/\.codex\//, "Codex"], [/\/\.gemini\//, "Gemini CLI"],
];
export function agentsFor(item: RiskComponent) {
  if (item.installed_with.length) return item.installed_with.map(displayText);
  return [...new Set((item.instances ?? []).flatMap(({ path }) => {
    const normalized = path.replace(/\\/g, "/");
    return agentPaths.filter(([pattern]) => pattern.test(normalized)).map(([, agent]) => agent).slice(0, 1);
  }))];
}

const where = (item: RiskComponent) => item.computer_count === null ? "these computers" : plural(item.computer_count, "computer");

// One entry per flaw type an advisory states. Patterns need explicit wording.
// Bare "token" also means a parser token, so only sign-in kinds count.
const SECRET = String.raw`\b(?:credentials?|(?:access|auth\w*|bearer|session|OAuth|API|refresh) tokens?|secrets?|passwords?)\b`;
type Pattern = { test: RegExp; build: (name: string, pkg: string) => Omit<Story, "note" | "todo"> };
const patterns: Pattern[] = [
  // Sending to a server only when the advisory says so; plain exposure gets its own story below.
  { test: new RegExp(`\\b(?:send|sent|sends|forward\\w*)\\b.{0,60}${SECRET}.{0,60}\\bto\\b`, "i"), build: (name, pkg) => ({
    headline: `${name} could send sign-in credentials to a server it shouldn't trust.`, short: "send sign-in credentials to the wrong server", icon: ic(KeyRound),
    steps: [{ icon: ic(Plug), text: "If a connected tool or server names a server for signing in…" },
      { icon: ic(Send), text: `…code in ${pkg} could send sign-in credentials there.` },
      { icon: ic(KeyRound), text: "Whoever runs that server could get them.", tone: "harm" }] }) },
  { test: new RegExp(`\\b(?:leak\\w*|expos\\w*|disclos\\w*|reveal\\w*)\\b.{0,60}${SECRET}|${SECRET}.{0,60}\\b(?:leak\\w*|expos\\w*|disclos\\w*|reveal\\w*)\\b`, "i"), build: (name, pkg) => ({
    headline: `${name} could reveal passwords or other secrets.`, short: "reveal passwords or other secrets", icon: ic(KeyRound),
    steps: [{ icon: ic(FileWarning), text: "In the situation the published flaw describes…" },
      { icon: ic(KeyRound), text: `…${pkg} could reveal passwords, keys or other secrets.` },
      { icon: ic(User), text: "Someone who sees them could sign in as that person or service.", tone: "harm" }] }) },
  { test: /compromised.{0,40}\b(?:CAs?|certificates?)\b|\b(?:CAs?|certificates?)\b.{0,40}compromised/i, build: (name) => ({
    headline: `Apps using ${name} could mistake a fake website for the real one.`, short: "let apps trust a fake website", icon: ic(Globe),
    steps: [{ icon: ic(KeyRound), text: "If someone misuses the compromised signing keys to make a fake website ID…" },
      { icon: ic(ListChecks), text: `…${name}'s trust list could still accept it.` },
      { icon: ic(Globe), text: "Apps could treat the fake site as genuine.", tone: "harm" }] }) },
  { test: /remote code execution|\bRCE\b|arbitrary code|command injection/i, build: (name, pkg) => ({
    headline: `Someone could run their own code through ${name}.`, short: "let someone run their own code", icon: ic(Terminal),
    steps: [{ icon: ic(FileWarning), text: "If someone supplies specially made input…" },
      { icon: ic(Code), text: `…${pkg} could run it as code.` },
      { icon: ic(Terminal), text: "They could act on the computer with that program's access.", tone: "harm" }] }) },
  { test: /buffer overflow|out[- ]of[- ]bounds write|use[- ]after[- ]free|memory corruption/i, build: (name, pkg) => ({
    headline: `A specially made file could crash an app that uses ${name}.`, short: "crash an app that uses it", icon: ic(TriangleAlert),
    steps: [{ icon: ic(ImageIcon), text: "If an app is made to process a specially made file…" },
      { icon: ic(FileWarning), text: `…${pkg} could write data outside its allotted memory.` },
      { icon: ic(TriangleAlert), text: "The app could crash. Flaws like this sometimes let attackers run code.", tone: "harm" }] }) },
  { test: /\bDoS\b|denial[- ]of[- ]service|uncontrolled (?:resource|memory|recursion|allocation|consumption)|(?:unlimited|unbounded) (?:input|recursion|memory|allocation|size|length|loop)|resource exhaustion|large memory|infinite loop|ReDoS/i, build: (name, pkg) => ({
    headline: `A bad file or input could make ${name} stop responding or fail.`, short: "stop responding or fail", icon: ic(PauseCircle),
    steps: [{ icon: ic(FileWarning), text: "If someone supplies a specially made file or input…" },
      { icon: ic(Package), text: `…${pkg} might not handle it safely.` },
      { icon: ic(PauseCircle), text: `${name} could stop responding or fail.`, tone: "harm" }] }) },
  { test: /path traversal|directory traversal/i, build: (name, pkg) => ({
    headline: `A specially made file name could reach files outside the folder ${name} should use.`, short: "reach files it shouldn't", icon: ic(FolderX),
    steps: [{ icon: ic(FileWarning), text: "If someone supplies a specially made file or path…" },
      { icon: ic(Route), text: `…${pkg} could follow it outside the intended folder.` },
      { icon: ic(FolderX), text: "Files there could be read or overwritten.", tone: "harm" }] }) },
  { test: /request smuggling|\bSSRF\b|server[- ]side request forgery/i, build: (name, pkg) => ({
    headline: `Web requests through ${name} could be misrouted or slip past checks.`, short: "misroute web requests", icon: ic(Route),
    steps: [{ icon: ic(Send), text: "If someone sends a specially made web request…" },
      { icon: ic(Route), text: `…${pkg} could read it differently than other systems do.` },
      { icon: ic(ShieldAlert), text: "The request could reach the wrong place or bypass a check.", tone: "harm" }] }) },
];

const capabilities: Record<string, { verb: string; short: string; harm: string; icon: typeof Package }> = {
  "computer-control": { verb: "click, type and open apps", short: "operate apps as the person", harm: "It could send messages, change settings or delete things, by mistake or if misused.", icon: MousePointer2 },
  "command-execution": { verb: "run commands", short: "run commands", harm: "It could install software, change files or delete data, by mistake or if misused.", icon: Terminal },
  "email-access": { verb: "work with email", short: "work with email", harm: "Depending on what the plugin allows, it could read, search or send messages as the person.", icon: Mail },
  payments: { verb: "work with payments", short: "work with payments", harm: "Depending on what the plugin allows, money could be sent or refunded without anyone intending it.", icon: CreditCard },
  "file-write": { verb: "change or delete files", short: "change or delete files", harm: "Files could be changed or lost, by mistake or if misused.", icon: FolderX },
};

export function riskStory(item: RiskComponent): Story {
  const name = displayText(item.bundled_by || item.name);
  if (item.catalog_only) return { headline: "Not installed on any computer.", short: "not installed", steps: [], icon: ic(Check),
    note: "It appears only in a downloaded marketplace list.", todo: "Nothing to do unless someone installs it." };

  if (item.risk.kind === "Vulnerability") {
    const top = topFinding(item);
    if (!top) return item.risk.level === "none"
      ? { headline: "No published flaws in the version found.", short: "no known flaws", steps: [], icon: ic(Check), note: "", todo: "No action needed." }
      : { headline: "The flaw check didn't finish, so the risk is unknown.", short: "check incomplete", steps: [], icon: ic(HelpCircle),
        note: "", todo: `Re-scan ${where(item)} to complete the check.` };
    const pkg = displayText(top.package);
    const match = patterns.find((p) => p.test.test(top.summary ?? ""));
    const story = match ? match.build(name, item.bundled_by ? pkg : name) : {
      headline: `${name} has a published flaw that attackers could use.`, short: "be attacked through a published flaw", icon: ic(ShieldAlert),
      steps: [{ icon: ic(FileWarning), text: "A security flaw in this version was made public…" },
        { icon: ic(Package), text: `…and that version of ${pkg} is still installed.` },
        { icon: ic(ShieldAlert), text: "Attackers who know the flaw could try to use it.", tone: "harm" as const }],
    };
    const fixSets = [...new Set(item.risk.findings.map((f) => [...(f.fixed_versions ?? [])].sort().join(" or ")))];
    const advisories = new Set(item.risk.findings.map((f) => f.id)).size;
    // "Fixes all" only when every flaw reports a fix; otherwise say how many have none.
    const unfixed = new Set(item.risk.findings.filter((f) => !f.fixed_versions?.length).map((f) => f.id)).size;
    const todo = item.bundled_by
      ? `Update ${name} on ${where(item)}.`
      : fixSets.length === 1 && fixSets[0] ? `Update ${name} to ${fixSets[0]} on ${where(item)}.`
        : fixSets.every(Boolean) ? `Update ${name} to a version that fixes all ${advisories} published flaws (see details).`
          : unfixed < advisories ? `Update ${name} where a fix is listed (see details). No fixed version is reported for ${unfixed} of ${advisories} published flaws, so ask your security team about those.`
            : "Ask your security team which update fixes this. Fixed version not reported.";
    // Bundled code may never run the affected path; say so when it matters.
    const caveat = item.bundled_by && match === patterns[0]
      ? `Depends on ${name} using that sign-in code in ${pkg}, which we can't confirm.` : undefined;
    return { ...story, note: PUBLISHED, todo, caveat };
  }

  const count = where(item);
  const rule = item.risk.evidence.map((e) => e.rule).find((r) => Object.hasOwn(capabilities, r));
  if (rule) {
    const c = capabilities[rule];
    return { headline: `This plugin could let an AI agent ${c.verb} on ${count} as if it were the person.`, short: c.short, icon: ic(c.icon),
      steps: [{ icon: ic(MessageSquare), text: "If someone gives the AI agent a task…" },
        { icon: ic(c.icon), text: `…the plugin, by its own description, lets it ${c.verb} as that person.` },
        { icon: ic(Monitor), text: c.harm, tone: "harm" }],
      note: DESCRIBED, todo: "Confirm who needs it. Remove it where it isn't needed." };
  }
  if (item.type === "mcp") {
    const agent = agentsFor(item).join(", ") || "an AI agent";
    return { headline: `${agent === "an AI agent" ? "An AI agent" : `${agent}'s AI`} could read or change data in a service we can't identify.`,
      short: "read or change data in an unknown service", icon: ic(Plug),
      steps: [{ icon: ic(User), text: `Someone added a connector named “${displayText(item.name)}” to ${agent}.` },
        { icon: ic(HelpCircle), text: "It is set up to reach a program or online service. We can't see which.", tone: "unknown" },
        { icon: ic(Database), text: "The AI could read or change data there, as far as the connector allows.", tone: "harm" }],
      note: "The name was typed by whoever set it up and does not prove which service it reaches.",
      todo: "Ask who added it and what it connects to. Keep or remove it." };
  }
  return { headline: "We can't tell what this plugin lets an AI agent do.", short: "do things we can't tell", steps: [], icon: ic(HelpCircle), level: "unknown",
    note: "Its description doesn't mention abilities such as controlling the computer, running commands, email, payments or changing files. That is not a guarantee.",
    todo: "Check where it came from and whether your team expects it." };
}

const toneClass = {
  critical: "bg-severity-critical/12 text-severity-critical-text", high: "bg-severity-high/12 text-severity-high-text",
  medium: "bg-severity-medium/12 text-severity-medium-text", low: "bg-severity-low/12 text-severity-low-text",
  none: "bg-status-ok/12 text-status-ok", unknown: "border border-dashed border-muted-foreground text-foreground",
} satisfies Record<Level, string>;

export function SeverityPill({ level, label }: { level: Level; label?: string }) {
  return <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-semibold ${toneClass[level]}`}>
    {level === "unknown" ? <HelpCircle className="size-3.5" aria-hidden /> : <span className="size-2 rounded-full bg-current" aria-hidden />}
    {label ?? severityLabel[level]}
  </span>;
}

export function StorySteps({ steps, level }: { steps: Step[]; level: Level }) {
  if (!steps.length) return null;
  const harm = level === "critical" ? "bg-severity-critical/12 border-transparent" : level === "high" ? "bg-severity-high/12 border-transparent" : "bg-muted border-transparent";
  return <ol className="grid gap-2 sm:grid-cols-[1fr_auto_1fr_auto_1fr] sm:items-stretch" aria-label="How the risk could happen">
    {steps.map((step, i) => <li key={i} className="contents">
      <div className={`rounded-lg border p-3 ${step.tone === "harm" ? harm : step.tone === "unknown" ? "border-dashed bg-muted/40" : "bg-card"}`}>
        <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-muted-foreground">
          <span className="grid size-8 place-items-center rounded-md bg-muted text-foreground">{step.icon}</span>{i === 2 ? "Result" : `Step ${i + 1}`}
        </div>
        <p className="text-sm font-medium">{step.text}</p>
      </div>
      {i < steps.length - 1 && <ArrowRight className="hidden size-4 self-center text-muted-foreground sm:block" aria-hidden />}
    </li>)}
  </ol>;
}

export function TodoStrip({ text }: { text: string }) {
  return <p className="flex items-center gap-2 rounded-lg bg-status-ok/12 px-3 py-2.5 text-sm font-medium">
    <RefreshCw className="size-4 shrink-0 text-status-ok" aria-hidden /><span><b className="text-status-ok">To do:</b> {text}</span>
  </p>;
}

/** The first screen: name, severity, the risk sentence, the steps and the next step. */
export function RiskGlance({ item, level: rated }: { item: RiskComponent; level: Level }) {
  const story = riskStory(item);
  const level = story.level ?? rated;
  return <section aria-label="Risk summary" className="space-y-3">
    <div className="flex flex-wrap items-center gap-2">
      <SeverityPill level={item.catalog_only ? "none" : level} />
      {!item.catalog_only && <span className="text-xs text-muted-foreground">Found on {item.computer_count === null ? "reported computers" : plural(item.computer_count, "computer")}</span>}
    </div>
    <p className="text-base font-semibold leading-snug">{story.headline}</p>
    <StorySteps steps={story.steps} level={level} />
    {(story.caveat || story.note) && <p className="text-xs text-muted-foreground">
      {story.caveat && <b className="text-foreground">{story.caveat} </b>}{story.note}</p>}
    <TodoStrip text={story.todo} />
  </section>;
}

/** "npm CLI could stop responding or fail; codeburn could …" — each outcome names its component. */
function attribute(total: number, risks: { name: string; short: string }[], verb: string) {
  const shown = risks.slice(0, 3).map(({ name, short }) => `${name} ${verb}${short}`);
  const more = total - shown.length;
  return `${shown.join("; ")}${more > 0 ? `; and ${more} more` : ""}.`;
}

export const typeStories: Record<Kind, { title: string; plain: string; headline: (n: number, risks: { name: string; short: string }[]) => string; steps: Step[]; what: string; todo: string }> = {
  mcp: { title: "MCP servers", plain: "AI connectors",
    headline: () => "MCP servers could let AI agents read or change data in other apps and services.",
    steps: [{ icon: ic(User), text: "If someone connects an AI agent to another app or service…" },
      { icon: ic(Plug), text: "…the connector gives the AI tools there." },
      { icon: ic(Database), text: "The AI could read or change data there, as far as the connector allows.", tone: "harm" }],
    what: "OpenAIDR sees only that a connector is configured and in which agent. It doesn't collect a connector's command, address, sign-in details or tools, so it can't say which service a connector reaches. Not rated doesn't mean safe.",
    todo: "For each connector, ask the owner what it reaches. Keep the expected ones and remove the rest." },
  plugin: { title: "Agent plugins", plain: "add-ons for AI agents",
    headline: (n, r) => n ? `${plural(n, "plugin")} at high risk: ${attribute(n, r, "could let AI agents ")}` : "Agent plugins could let AI agents do more on your computers.",
    steps: [{ icon: ic(Package), text: "If someone installs a plugin in an AI agent…" },
      { icon: ic(MousePointer2), text: "…its description may offer abilities such as controlling apps or running commands." },
      { icon: ic(Monitor), text: "Where the agent's settings allow it, the AI could act as the person, by mistake or if misused.", tone: "harm" }],
    what: "Ratings come from each plugin's own description. Actual access depends on each agent's settings and permissions, which aren't verified.",
    todo: "Check the plugins above and remove the ones nobody needs." },
  npm: { title: "npm packages", plain: "ready-made JavaScript code",
    headline: (n, r) => n ? `${plural(n, "component has", "components have")} high-risk published flaws: ${attribute(n, r, "could ")}` : "No high-risk npm packages found right now.",
    steps: [], what: "npm packages are ready-made pieces of JavaScript code that tools and AI agents are built from. The risk is a published security flaw in the exact version installed, and each flaw does something different.",
    todo: "Open each package above and update it, then re-scan." },
  python: { title: "Python packages", plain: "ready-made Python code",
    headline: (n, r) => n ? `${plural(n, "component has", "components have")} high-risk published flaws: ${attribute(n, r, "could ")}` : "No high-risk Python packages found right now.",
    steps: [], what: "Python packages are ready-made pieces of Python code that apps and AI agents use. The risk is a published security flaw in the exact version installed, and each flaw does something different.",
    todo: "Open each package above and update it, then re-scan." },
};
