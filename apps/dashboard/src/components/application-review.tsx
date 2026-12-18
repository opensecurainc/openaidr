"use client";

import { SECURITY_CASES_PATH } from "@/lib/navigation";
import { useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import {
  ArrowDown,
  ArrowRight,
  ChevronRight,
  Clock,
  Cloud,
  ExternalLink,
  FileText,
  HelpCircle,
  ListChecks,
  Monitor,
  Terminal,
} from "lucide-react";
import { validSettings as validHookSettings, type HookSettings } from "@/components/hook-policy";
import { AiAppsTable, decisionLabels, decisionTones, riskLevels, riskName, scoreLevel, type RiskLevel } from "@/components/ai-apps-table";
import { useDashboard } from "@/components/dashboard-context";
import { EndpointAlerts } from "@/components/endpoint-alerts";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  PageNotice,
  PageSection,
  TableLayout,
} from "@/components/page-layout";
import { useTimeZone } from "@/components/time-zone-context";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Status } from "@/components/ui/status";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api, APIError, relative } from "@/lib/api";
import { displayText } from "@/lib/display";
import { ResourceCacheContext } from "@/lib/resource-cache";
import { canAccessPage, hasRole } from "@/lib/roles";
import { useResource } from "@/lib/use-resource";

const endpoint = "inventory/application-review";
const statuses = {
  approved: "Approved",
  unapproved: "Unapproved",
  monitoring: "Monitoring",
} as const;
const tones = {
  approved: "ok",
  unapproved: "critical",
  monitoring: "info",
} as const;
const categories = {
  coding_agent: "Coding agent",
  chat_assistant: "Chat assistant",
  local_model_runtime: "Local model runtime",
  other_ai: "Other AI tool",
  ordinary: "Not AI-focused",
} as const;
const classificationLabels = {
  pending: "Awaiting classification",
  unknown: "Classification inconclusive",
  unavailable: "Classification unavailable",
  stale: "Classification refresh delayed",
  complete: "Classified",
} as const;
const softwareTypes = {
  application: "Application",
  command_line_tool: "Command-line tool",
  library: "Library",
  helper: "Supporting helper",
  system_component: "System component",
  package: "Package · role unconfirmed",
} as const;
type ApprovalStatus = keyof typeof statuses;
type ApplicationView = "report" | "devices" | "users";
type UserCount = { user: string; device_count: number };
const capabilityLabels = {
  code_execution: "Code execution",
  file_access: "File access",
  external_transmission: "External data transmission",
  autonomy: "Autonomy",
} as const;
type CapabilityEvidence = {
  level: number | null;
  reason: string;
  sources: string[];
};
type Assessment = Record<keyof typeof capabilityLabels, CapabilityEvidence> & {
  capability_score: number | null;
  confidence: "high" | "medium" | "low";
  summary: string;
  controls: { reason: string; sources: string[] };
  report?: {
    purpose: { reason: string; sources: string[] };
    harms: { damage: string; likelihood: string; sources: string[] }[];
  };
  reputation?: { reason: string; sources: string[] };
  risk?: { score: number | null; provisional_score?: number | null; reason: string; sources: string[] };
};
const researchLabels = {
  queued: "Research queued",
  researching: "Researching",
  retry_pending: "Retry pending",
  complete: "Research complete",
} as const;
type Application = {
  id: string;
  name: string;
  display_name?: string;
  reported_names?: string[];
  device_names?: string[];
  approval_scope?: string;
  approval_conflict?: boolean;
  software_type?: keyof typeof softwareTypes;
  is_builtin?: boolean;
  review_required?: boolean;
  review_reason?: string;
  device_count: number;
  users: UserCount[];
  needs_attention: boolean;
  category: keyof typeof categories | null;
  classification_status: keyof typeof classificationLabels;
  reason: string;
  sources: string[];
  checked_at: string | null;
  assessment?: Assessment | null;
  research_status?: keyof typeof researchLabels;
  assessment_status?:
    | "pending"
    | "unavailable"
    | "needs_identification"
    | "complete"
    | "stale";
  approval_status: ApprovalStatus;
  approval_updated_at: string | null;
  risk_override?: RiskOverride | null;
};
type RiskOverride = { level: RiskLevel; reason: string; updated_at: string };
type Inventory = {
  items: Application[];
  device_count: number;
  users: UserCount[];
  classifier_configured: boolean;
  generated_at: string;
  approval_preconditions_supported?: boolean;
  risk_override_supported?: boolean;
};
type Device = {
  id: string;
  name: string;
  os: string;
  user: string;
  versions: string[];
  last_seen_at: string;
  installations?: Installation[];
};
type Installation = Record<
  | "name"
  | "identifier"
  | "publisher"
  | "version"
  | "source"
  | "ecosystem"
  | "kind"
  | "path"
  | "scope"
  | "root"
  | "environment",
  string
>;
type Devices = { id: string; name: string; items: Device[] };
type Approval = { id: string; approved: boolean | null; approval_updated_at: string };
const count = (value: number) => value.toLocaleString();
const timestamp = (value: unknown) =>
  typeof value === "string" && Number.isFinite(Date.parse(value));
const natural = (value: unknown) =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
function sourceUrl(value: unknown): value is string {
  if (typeof value !== "string") return false;
  try {
    const url = new URL(value);
    return (
      ["https:", "http:"].includes(url.protocol) &&
      !url.username &&
      !url.password
    );
  } catch {
    return false;
  }
}
function validUsers(users: UserCount[], devices: number): boolean {
  return (
    Array.isArray(users) &&
    users.every(
      (entry) =>
        entry &&
        typeof entry.user === "string" &&
        natural(entry.device_count) &&
        entry.device_count > 0,
    ) &&
    new Set(users.map((entry) => entry.user)).size === users.length &&
    users.reduce((total, entry) => total + entry.device_count, 0) === devices
  );
}
const userCount = (app: Application) =>
  app.users.filter((entry) => entry.user !== "").length;
const appName = (app: Application) => displayText(app.display_name || app.name);
const requiresReview = (app: Application) =>
  app.needs_attention &&
  (app.approval_status !== "monitoring" || (app.review_required ?? true));
const softwareType = (app: Application) =>
  app.approval_conflict
    ? "Review previous approvals"
    : app.approval_scope
      ? "Product"
      : app.is_builtin
        ? "Built-in app"
        : app.software_type
          ? softwareTypes[app.software_type]
          : "";
function isRiskCandidate(app: Application) {
  return (
    app.needs_attention &&
    app.category !== "ordinary" &&
    (!app.software_type ||
      ["application", "command_line_tool"].includes(app.software_type))
  );
}
function isAiApplication(app: Application) {
  return app.category !== null && isRiskCandidate(app);
}
function applicationRisk(app: Application): number | null {
  return isRiskCandidate(app)
    ? (app.assessment?.risk?.score ?? app.assessment?.risk?.provisional_score ?? null)
    : null;
}
// An organization-set level replaces the generated level unless the viewer
// chooses to see generated levels. The generated score is always kept.
function riskView(app: Application, showGenerated: boolean) {
  const riskScore = applicationRisk(app);
  const override = isRiskCandidate(app) && !showGenerated ? app.risk_override ?? null : null;
  return { riskScore, riskLevel: override ? override.level : scoreLevel(riskScore), riskOverride: override };
}
function validOverride(value: unknown): value is RiskOverride {
  const override = value as RiskOverride | null;
  return Boolean(override && typeof override === "object" && riskLevels.includes(override.level) &&
    typeof override.reason === "string" && timestamp(override.updated_at));
}
type SimilarApplication = {
  app: Application;
  dimensions: (keyof typeof capabilityLabels)[];
  basis: "elevated_capabilities" | "close_profile";
};
function similarUnapproved(
  app: Application,
  unapproved: Application[],
): SimilarApplication[] {
  if (
    !requiresReview(app) ||
    !isAiApplication(app) ||
    app.approval_status === "unapproved" ||
    !app.category ||
    app.category === "ordinary" ||
    !app.assessment ||
    app.assessment.confidence === "low"
  )
    return [];
  return unapproved
    .flatMap<SimilarApplication>((other) => {
      if (
        other.id === app.id ||
        !isAiApplication(other) ||
        !other.category ||
        other.category === "ordinary" ||
        !other.assessment ||
        other.assessment.confidence === "low"
      )
        return [];
      const dimensions = (
        Object.keys(capabilityLabels) as (keyof typeof capabilityLabels)[]
      ).filter(
        (key) =>
          (app.assessment![key].level ?? -1) >= 2 &&
          (other.assessment![key].level ?? -1) >= 2,
      );
      if (
        dimensions.length >= 2 &&
        dimensions.some((key) => key === "code_execution" || key === "autonomy")
      )
        return [{ app: other, dimensions, basis: "elevated_capabilities" }];
      const supported = (
        Object.keys(capabilityLabels) as (keyof typeof capabilityLabels)[]
      ).filter(
        (key) =>
          app.assessment![key].level !== null &&
          other.assessment![key].level !== null,
      );
      const distance = supported.reduce(
        (sum, key) =>
          sum +
          Math.abs(app.assessment![key].level! - other.assessment![key].level!),
        0,
      );
      // Closely matched runtime profiles can matter even without host execution.
      return app.category === other.category &&
        supported.length >= 3 &&
        distance <= 1
        ? [{ app: other, dimensions: supported, basis: "close_profile" }]
        : [];
    })
    .sort(
      (a, b) =>
        b.dimensions.length - a.dimensions.length ||
        appName(a.app).localeCompare(appName(b.app)) ||
        a.app.id.localeCompare(b.app.id),
    );
}
const riskLabel = (score: number) =>
  score >= 50
      ? "High"
      : score >= 25
        ? "Moderate"
        : "Low";

function validAssessment(value: Assessment | null | undefined): boolean {
  if (value == null) return true;
  const evidence = (fact: Assessment["controls"]) =>
    fact &&
    typeof fact.reason === "string" &&
    fact.reason.trim().length > 0 &&
    Array.isArray(fact.sources) &&
    fact.sources.every(sourceUrl);
  if (!(
    typeof value.summary === "string" &&
    ["high", "medium", "low"].includes(value.confidence) &&
    evidence(value.controls) &&
    (value.report === undefined ||
      (value.report !== null &&
        evidence(value.report.purpose) &&
        value.report.purpose.reason.length <= 240 &&
        value.report.purpose.sources.length <= 5 &&
        Array.isArray(value.report.harms) &&
        value.report.harms.length <= 3 &&
        value.report.harms.every((harm) =>
          harm &&
          typeof harm.damage === "string" &&
          harm.damage.trim().length > 0 && harm.damage.length <= 180 &&
          typeof harm.likelihood === "string" &&
          harm.likelihood.trim().length > 0 && harm.likelihood.length <= 240 &&
          Array.isArray(harm.sources) &&
          harm.sources.length > 0 && harm.sources.length <= 5 &&
          harm.sources.every(sourceUrl)))) &&
    (value.reputation === undefined || evidence(value.reputation)) &&
    (value.risk === undefined ||
      (evidence(value.risk) &&
        (value.risk.score === null ||
          (natural(value.risk.score) &&
            value.risk.score <= 100 &&
            value.risk.sources.length > 0 &&
            value.confidence !== "low")) &&
        (value.risk.provisional_score == null ||
          (natural(value.risk.provisional_score) &&
            value.risk.provisional_score <= 100 &&
            value.risk.score === null))))
  ))
    return false;
  const dimensions = Object.keys(
    capabilityLabels,
  ) as (keyof typeof capabilityLabels)[];
  if (
    !dimensions.every(
      (key) =>
        evidence(value[key]) &&
        (value[key].level === null ||
          (natural(value[key].level) &&
            value[key].level! <= 3 &&
            value[key].sources.length > 0)),
    )
  )
    return false;
  if (
    (value.risk?.score != null ||
      (value.risk?.provisional_score != null && value.confidence !== "low")) &&
    !dimensions.some((key) => value[key].level !== null)
  )
    return false;
  return (
    value.capability_score === null ||
    (natural(value.capability_score) &&
      value.capability_score <= 100 &&
      value.confidence !== "low" &&
      dimensions.every((key) => value[key].level !== null) &&
      value.capability_score ===
        Math.round(
          (dimensions.reduce((sum, key) => sum + value[key].level!, 0) * 100) /
            12,
        ))
  );
}

function validInventory(data: Inventory | null): data is Inventory {
  return Boolean(
    data &&
      natural(data.device_count) &&
      validUsers(data.users, data.device_count) &&
      timestamp(data.generated_at) &&
      typeof data.classifier_configured === "boolean" &&
      (data.approval_preconditions_supported === undefined || typeof data.approval_preconditions_supported === "boolean") &&
      (data.risk_override_supported === undefined || typeof data.risk_override_supported === "boolean") &&
      Array.isArray(data.items) &&
      data.items.every(
        (app) =>
          app &&
          typeof app.id === "string" &&
          app.id &&
          typeof app.name === "string" &&
          (app.display_name === undefined ||
            typeof app.display_name === "string") &&
          (app.reported_names === undefined ||
            (Array.isArray(app.reported_names) &&
              app.reported_names.every((name) => typeof name === "string"))) &&
          (app.device_names === undefined || (Array.isArray(app.device_names) && app.device_names.every(name => typeof name === "string"))) &&
          (app.approval_scope === undefined ||
            typeof app.approval_scope === "string") &&
          (app.approval_conflict === undefined ||
            typeof app.approval_conflict === "boolean") &&
          (app.software_type === undefined ||
            Object.hasOwn(softwareTypes, app.software_type)) &&
          (app.is_builtin === undefined ||
            typeof app.is_builtin === "boolean") &&
          (app.review_required === undefined ||
            typeof app.review_required === "boolean") &&
          (app.review_reason === undefined ||
            typeof app.review_reason === "string") &&
          natural(app.device_count) &&
          validUsers(app.users, app.device_count) &&
          app.device_count <= data.device_count &&
          typeof app.needs_attention === "boolean" &&
          (app.category === null || Object.hasOwn(categories, app.category)) &&
          Object.hasOwn(classificationLabels, app.classification_status) &&
          Object.hasOwn(statuses, app.approval_status) &&
          typeof app.reason === "string" &&
          validAssessment(app.assessment) &&
          (app.research_status === undefined ||
            (typeof app.research_status === "string" &&
              Object.hasOwn(researchLabels, app.research_status))) &&
          (app.assessment_status === undefined ||
            [
              "pending",
              "unavailable",
              "needs_identification",
              "complete",
              "stale",
            ].includes(app.assessment_status)) &&
          (app.assessment?.risk?.score == null ||
            (app.needs_attention && app.category !== null && app.category !== "ordinary"
              && app.checked_at !== null && (app.software_type === undefined
                || ["application", "command_line_tool"].includes(app.software_type)))) &&
          (app.assessment?.risk?.provisional_score == null ||
            (isRiskCandidate(app) && app.checked_at !== null &&
              (app.assessment.confidence === "low" || app.category !== null))) &&
          (app.assessment?.capability_score == null ||
            (app.category !== null &&
              app.checked_at !== null &&
              ["complete", "stale"].includes(app.assessment_status ?? ""))) &&
          Array.isArray(app.sources) &&
          app.sources.every(sourceUrl) &&
          (app.checked_at === null || timestamp(app.checked_at)) &&
          (app.approval_updated_at === null ||
            timestamp(app.approval_updated_at)) &&
          (app.risk_override == null || validOverride(app.risk_override)),
      ) &&
      new Set(data.items.map((app) => app.id)).size === data.items.length,
  );
}
function validDevices(data: Devices): boolean {
  return Boolean(
    data &&
      typeof data.id === "string" &&
      typeof data.name === "string" &&
      Array.isArray(data.items) &&
      data.items.every(
        (device) =>
          device &&
          typeof device.id === "string" &&
          typeof device.name === "string" &&
          typeof device.os === "string" &&
          typeof device.user === "string" &&
          Array.isArray(device.versions) &&
          device.versions.every((version) => typeof version === "string") &&
          (device.installations === undefined ||
            (Array.isArray(device.installations) &&
              device.installations.every(
                (entry) =>
                  entry &&
                  [
                    "name",
                    "identifier",
                    "publisher",
                    "version",
                    "source",
                    "ecosystem",
                    "kind",
                    "path",
                    "scope",
                    "root",
                    "environment",
                  ].every(
                    (key) =>
                      typeof entry[key as keyof Installation] === "string",
                  ),
              ))) &&
          timestamp(device.last_seen_at),
      ) &&
      new Set(data.items.map((device) => device.id)).size === data.items.length,
  );
}
function category(app: Application) {
  return app.category
    ? categories[app.category]
    : classificationLabels[app.classification_status];
}
function unscoredLabel(app: Application) {
  if (!app.needs_attention || app.category === "ordinary")
    return "Outside AI review";
  if (["library", "helper", "system_component", "package"].includes(app.software_type ?? ""))
    return "Supporting software";
  if (app.research_status && app.research_status !== "complete")
    return researchLabels[app.research_status];
  if (app.category === null) return "Needs identification";
  return app.assessment?.risk
    ? "Insufficient evidence"
    : "Awaiting risk assessment";
}
type RankedApplication = Application & ReturnType<typeof riskView> & { similar: SimilarApplication[] };

export function ApplicationReview() {
  const inventory = useResource<Inventory>(endpoint, 30_000, false, {
    validate: validInventory,
  });
  const cache = useContext(ResourceCacheContext);
  const router = useRouter();
  const { user } = useDashboard();
  const canEdit =
    hasRole(user, "it_admin") || hasRole(user, "security_analyst");
  const hookSettings = useResource<HookSettings>(hasRole(user, "security_analyst") ? "response/hook-settings" : null, 30_000, false, { validate: validHookSettings });
  const { chartTimestamp, timeZone } = useTimeZone();
  const [previous, setPrevious] = useState<{
    data: Inventory;
    generation: number;
  } | null>(null);
  const compatible = validInventory(inventory.data);
  useEffect(() => {
    if (validInventory(inventory.data))
      setPrevious({ data: inventory.data, generation: cache?.generation ?? 0 });
  }, [inventory.data, cache]);
  const data = compatible
    ? inventory.data
    : inventory.data === null && !inventory.error
      ? null
      : previous?.generation === (cache?.generation ?? 0)
        ? previous.data
        : null;
  const loadError =
    inventory.error ||
    (inventory.data && !compatible
      ? "The application inventory response is incompatible. Refresh after the server is updated."
      : "");
  const [query, setQuery] = useState("");
  const [userFilter, setUserFilter] = useState<string | null>(null);
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [softwareFilter, setSoftwareFilter] = useState("all");
  const [page, setPage] = useState(0);
  const pageSize = 10;
  const softwareTrigger = useRef<HTMLButtonElement>(null);
  const [softwareOpen, setSoftwareOpen] = useState(false);
  const [undoEntries, setUndoEntries] = useState<{ app: Application; revision: string }[]>([]);
  function resetLists() {
    setPage(0);
  }
  const [selected, setSelected] = useState<string | null>(null);
  const [detailView, setDetailView] = useState<ApplicationView>("report");
  const [saving, setSaving] = useState("");
  const pending = useRef(false);
  const [saveError, setSaveError] = useState("");
  const [riskError, setRiskError] = useState("");
  const [showGenerated, setShowGenerated] = useState(false);
  const [announcement, setAnnouncement] = useState("");
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => { setUndoEntries([]); setAnnouncement(""); setSoftwareOpen(false); }, [cache, cache?.generation]);
  const detailTrigger = useRef<HTMLElement | null>(null);
  const detailId = useRef("");
  // AI app decisions are organization-wide; only the software explorer and the
  // drawer it opens follow the user filter.
  const detailScoped = useRef(false);
  function openDetails(
    app: Application,
    trigger: HTMLElement,
    view: ApplicationView = "report",
    scoped = false,
  ) {
    detailTrigger.current = trigger;
    detailId.current = app.id;
    detailScoped.current = scoped;
    setRiskError("");
    setDetailView(view);
    setSelected(app.id);
  }
  const unapprovedApps = (data?.items ?? []).filter((app) => app.approval_status === "unapproved" && requiresReview(app));
  const allApps: RankedApplication[] = (data?.items ?? [])
    .map((app) => ({ ...app, display_name: appName(app), review_required: requiresReview(app), ...riskView(app, showGenerated), similar: similarUnapproved(app, unapprovedApps) }))
    .sort(
      (a, b) =>
        appName(a).localeCompare(appName(b)) || a.id.localeCompare(b.id),
    );
  const apps = allApps
    .map((app) => {
      if (userFilter === null) return app;
      const users = app.users.filter((entry) => entry.user === userFilter);
      return { ...app, users, device_count: users[0]?.device_count ?? 0 };
    })
    .filter((app) => app.device_count > 0);
  const matches = (app: Application) =>
    [app.name, appName(app), ...(app.reported_names ?? [])].some((name) =>
      name.toLowerCase().includes(query.trim().toLowerCase()),
    ) &&
    (categoryFilter === "all" ||
      (app.category ?? "unclassified") === categoryFilter);
  const ranked = apps
    .filter(matches)
    .filter(
      (app) =>
        softwareFilter === "all" ||
        (softwareFilter === "unchecked" && app.category === null && app.checked_at === null) ||
        softwareFilter ===
          (app.category === null
            ? "unclassified"
            : app.category === "ordinary"
              ? "ordinary"
              : "ai"),
    )
    .sort(
      (a, b) =>
        userCount(b) - userCount(a) ||
        appName(a).localeCompare(appName(b)) ||
        a.id.localeCompare(b.id),
    );
  const unchecked = allApps.filter(app => app.category === null && app.checked_at === null).length;
  const selectedApp = (detailScoped.current ? apps : allApps).find(
    (app) => app.id === selected,
  );
  const currentPage = Math.min(
    page,
    Math.max(0, Math.ceil(ranked.length / pageSize) - 1),
  );
  const pageStart = currentPage * pageSize;

  async function save(app: Application, approved: boolean | null, recordUndo = true, expected = app.approval_updated_at) {
    if (pending.current || loadError || !canEdit) return;
    pending.current = true;
    setSaving(app.id);
    setSaveError("");
    if (recordUndo) setUndoEntries([]);
    setAnnouncement(`Saving decision for ${appName(app)}.`);
    const generation = cache?.generation;
    try {
      const result = await api<Approval>(
        `${endpoint}/${encodeURIComponent(app.id)}/approval`,
        { method: "PUT", body: JSON.stringify({ approved, ...(data?.approval_preconditions_supported ? { expected_updated_at: expected } : {}) }) },
      );
      if (cache?.generation !== generation) return;
      if (
        !result ||
        result.id !== app.id ||
        result.approved !== approved ||
        !timestamp(result.approval_updated_at)
      )
        throw new Error(
          "The approval response is incompatible. Refresh to confirm the saved choice.",
        );
      const fraction = (value: string) =>
        (value.match(/\.(\d+)/)?.[1] ?? "").padEnd(9, "0").slice(0, 9);
      inventory.setData((previous) =>
        validInventory(previous)
          ? {
              ...previous,
              items: previous.items.map((row) => {
                if (row.id !== result.id) return row;
                if (row.approval_updated_at) {
                  const difference =
                    Date.parse(row.approval_updated_at) -
                    Date.parse(result.approval_updated_at);
                  if (
                    difference > 0 ||
                    (difference === 0 &&
                      fraction(row.approval_updated_at) >
                        fraction(result.approval_updated_at))
                  )
                    return row;
                }
                return {
                  ...row,
                  approval_status: result.approved === null ? "monitoring" : result.approved ? "approved" : "unapproved",
                  approval_updated_at: result.approval_updated_at,
                  approval_conflict: false,
                  review_required: row.needs_attention,
                  review_reason: !row.needs_attention
                    ? "The available evidence identifies ordinary software."
                    : result.approved === null
                      ? "This software is monitored by the organization."
                      : "An organization approval decision is recorded for this software.",
                };
              }),
            }
          : previous,
      );
      setAnnouncement(
        `Decision recorded: ${appName(app)} ${approved === null ? "needs a decision again" : approved ? "marked approved" : "marked not approved"}. No app settings were changed.`,
      );
      if (recordUndo && data?.approval_preconditions_supported && !app.approval_conflict)
        setUndoEntries([{ app, revision: result.approval_updated_at }]);
      return result;
    } catch (cause) {
      if (cache?.generation !== generation) return;
      if (cause instanceof APIError && [401, 403].includes(cause.status)) {
        cache?.clear();
        setPrevious(null);
        setSelected(null);
        router.replace("/login");
        return;
      }
      setSaveError(
        `Could not confirm approval for ${appName(app)}. ${displayText(cause instanceof Error ? cause.message : "Please try again.")}`,
      );
      setAnnouncement("");
      if (cause instanceof APIError && cause.status === 409) {
        setUndoEntries(current => current.filter(entry => entry.app.id !== app.id));
        void inventory.reload();
      }
    } finally {
      pending.current = false;
      setSaving("");
    }
  }
  async function saveMany(batch: Application[], approved: boolean) {
    const generation = cache?.generation;
    const saved: typeof undoEntries = [];
    let confirmed = 0;
    setUndoEntries([]);
    for (const app of batch) {
      if (cache?.generation !== generation) return;
      const latest = (cache?.peek(endpoint)?.data as Inventory | undefined)?.items.find(row => row.id === app.id) ?? app;
      const risk = riskView(latest, showGenerated);
      if (latest.approval_status !== "monitoring" || !requiresReview(latest) || latest.approval_conflict ||
          !(risk.riskLevel === "moderate" || risk.riskLevel === "low") ||
          !(risk.riskOverride || latest.assessment?.risk?.score != null) || !isAiApplication(latest)) {
        setSaveError("An app changed during selection. Review it individually before deciding.");
        break;
      }
      const result = await save(latest, approved, false);
      if (!result) break; // Stop on failure; retain Undo only for confirmed writes.
      confirmed++;
      if (data?.approval_preconditions_supported) saved.push({ app, revision: result.approval_updated_at });
    }
    if (cache?.generation !== generation) return;
    setUndoEntries(saved);
    setAnnouncement(`${confirmed} of ${batch.length} decisions confirmed. No app settings were changed.`);
  }
  async function saveRisk(app: Application, level: RiskLevel | null, reason: string) {
    if (pending.current || loadError || !canEdit) return;
    pending.current = true;
    setSaving(app.id);
    setRiskError("");
    setUndoEntries([]);
    setAnnouncement(`Saving risk level for ${appName(app)}.`);
    const generation = cache?.generation;
    try {
      const result = await api<{ id: string; risk_override: RiskOverride | null }>(
        `${endpoint}/${encodeURIComponent(app.id)}/risk`,
        { method: "PUT", body: JSON.stringify(level === null ? { level } : { level, reason: reason.trim() }) },
      );
      if (cache?.generation !== generation) return;
      if (!result || result.id !== app.id ||
          (level === null ? result.risk_override !== null : !validOverride(result.risk_override) || result.risk_override.level !== level))
        throw new Error("The risk level response is incompatible. Refresh to confirm the saved level.");
      inventory.setData((previous) =>
        validInventory(previous)
          ? { ...previous, items: previous.items.map((row) => row.id === result.id ? { ...row, risk_override: result.risk_override } : row) }
          : previous,
      );
      setAnnouncement(level === null
        ? `${appName(app)} shows its generated risk level again.`
        : `Risk level set: ${appName(app)} is ${riskName(level).toLowerCase()} for your organization. The generated score is kept.`);
    } catch (cause) {
      if (cache?.generation !== generation) return;
      if (cause instanceof APIError && [401, 403].includes(cause.status)) {
        cache?.clear();
        setPrevious(null);
        setSelected(null);
        router.replace("/login");
        return;
      }
      setRiskError(`Could not confirm the risk level for ${appName(app)}. ${displayText(cause instanceof Error ? cause.message : "Please try again.")}`);
      setAnnouncement("");
    } finally {
      pending.current = false;
      setSaving("");
    }
  }
  async function undo(appId?: string) {
    const generation = cache?.generation;
    const entries = undoEntries.filter(entry => !appId || entry.app.id === appId);
    for (const entry of entries) {
      const result = await save(entry.app, entry.app.approval_status === "monitoring" ? null : entry.app.approval_status === "approved", false, entry.revision);
      if (cache?.generation !== generation) return;
      if (!result) return;
      setUndoEntries(current => current.filter(item => item.app.id !== entry.app.id));
    }
    setAnnouncement("Decision undone. No app settings were changed.");
  }
  return (
    <div ref={root} className="space-y-4">
      {loadError && (
        <ErrorState
          title={
            data
              ? "Application inventory may be out of date"
              : "Unable to load applications"
          }
          message={displayText(loadError)}
          onRetry={() => void inventory.reload()}
        />
      )}
      {saveError && (
        <ErrorState title="Approval was not confirmed" message={saveError} />
      )}
      {data && !data.classifier_configured && (
        <PageNotice title="Automatic classification is unavailable">
          <p>
            Configure the Intelligence API connection in Settings and enable
            application classification on the server. All reported software
            remains visible in the inventory.
          </p>
        </PageNotice>
      )}
      {data?.items.some((app) => app.review_required === undefined) && (
        <PageNotice title="Software context is unavailable">
          <p>
            This inventory does not yet distinguish apps from built-in software
            and supporting packages. Review the reported details before taking
            action.
          </p>
        </PageNotice>
      )}
      {!data && inventory.loading && <LoadingState label="Loading applications…" />}
      {data && <>
        <AiAppsTable apps={allApps.filter(isAiApplication)} overrides={allApps.filter(app => isAiApplication(app) && app.risk_override).length} showGenerated={showGenerated} onShowGenerated={setShowGenerated} canEdit={canEdit} disabled={Boolean(saving || loadError)} recordOnly={hasRole(user, "security_analyst") && !hookSettings.loading && hookSettings.updated !== null && !hookSettings.error && validHookSettings(hookSettings.data) && hookSettings.data.mode === "shadow"} onOpen={openDetails} onDecide={saveMany} />
        <div className="flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
          <span>{count(unchecked)} software {unchecked === 1 ? "item" : "items"} not yet checked ·</span>
          <Button ref={softwareTrigger} variant="link" size="xs" onClick={() => { setSoftwareOpen(true); setSoftwareFilter("unchecked"); setPage(0); setQuery(""); setCategoryFilter("all"); setUserFilter(null); }}>View</Button>
          <span>· Updated <time dateTime={data.generated_at} title={chartTimestamp(data.generated_at)}>{new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeZone }).format(new Date(data.generated_at))}</time></span>
          <Button variant="link" size="xs" disabled={inventory.loading} onClick={() => void inventory.reload()}>Refresh</Button>
        </div>
        {announcement && <div role="status" className="flex flex-wrap items-center gap-2 rounded-md border bg-card p-3 text-sm">
          <span>{announcement}</span>{undoEntries.length > 0 && <Button variant="link" disabled={Boolean(saving || loadError)} onClick={() => void undo()}>Undo</Button>}
        </div>}
      </>}
      <Dialog open={softwareOpen} onOpenChange={setSoftwareOpen}>
        <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-4xl" onCloseAutoFocus={event => { event.preventDefault(); softwareTrigger.current?.focus(); }}>
          <DialogTitle>Installed software</DialogTitle>
          <DialogDescription>Software awaiting identification, supporting packages, and known apps. Unchecked items have no completed classification.</DialogDescription>
      {data && (
        <PageSection
          title="All installed software"
          titleAction={
            <span className="number text-xs text-muted-foreground">
              {count(apps.length)}
            </span>
          }
        >
          <div
            className="mb-4 flex min-w-0 flex-wrap items-center gap-2"
            role="group"
            aria-label="Software filters"
          >
            <Input
              type="search"
              size="responsive"
              aria-label="Find an application"
              placeholder="Find an app or package"
              className="w-full sm:w-60"
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                resetLists();
              }}
            />
            <Select
              value={userFilter === null ? "all" : `user:${userFilter}`}
              onValueChange={(value) => {
                setUserFilter(value === "all" ? null : value.slice(5));
                setSelected(null);
                resetLists();
              }}
            >
              <SelectTrigger
                size="responsive"
                aria-label="Endpoint user"
                className="w-full sm:w-44"
                title={
                  userFilter === null
                    ? "All users"
                    : userFilter || "Unattributed"
                }
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All users</SelectItem>
                {data.users.map((entry) => (
                  <SelectItem key={entry.user} value={`user:${entry.user}`}>
                    {entry.user || "Unattributed"}
                  </SelectItem>
                ))}
                {userFilter !== null &&
                  !data.users.some((entry) => entry.user === userFilter) && (
                    <SelectItem value={`user:${userFilter}`}>
                      {userFilter || "Unattributed"}
                    </SelectItem>
                  )}
              </SelectContent>
            </Select>
            <Select
              value={categoryFilter}
              onValueChange={(value) => {
                setCategoryFilter(value);
                resetLists();
              }}
            >
              <SelectTrigger
                size="responsive"
                aria-label="Application category"
                className="w-full sm:w-44"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All categories</SelectItem>
                {Object.entries(categories).map(([value, label]) => (
                  <SelectItem key={value} value={value}>
                    {label}
                  </SelectItem>
                ))}
                <SelectItem value="unclassified">Unknown</SelectItem>
              </SelectContent>
            </Select>
            {(query || userFilter !== null || categoryFilter !== "all") && (
              <Button
                variant="ghost"
                size="responsive"
                onClick={() => {
                  setQuery("");
                  setUserFilter(null);
                  setCategoryFilter("all");
                  resetLists();
                }}
              >
                Clear filters
              </Button>
            )}
            <div
              role="group"
              aria-label="AI classification filter"
              className="flex flex-wrap gap-2 sm:ml-auto"
            >
              {[
                ["all", "All software"],
                ["unchecked", "Not yet checked"],
                ["ai", "AI software"],
                ["ordinary", "Not AI-focused"],
                ["unclassified", "Unknown"],
              ].map(([value, label]) => (
                <Button
                  key={value}
                  variant={softwareFilter === value ? "secondary" : "ghost"}
                  size="responsive"
                  aria-pressed={softwareFilter === value}
                  onClick={() => {
                    setSoftwareFilter(value);
                    setPage(0);
                  }}
                >
                  {label}
                </Button>
              ))}
            </div>
          </div>
          <TableLayout
            footer={`Ranked by distinct reported usernames. Installations do not establish usage.`}
          >
            <Table
              className="min-w-[680px]"
              aria-label="All installed software"
            >
              <TableHeader>
                <TableRow>
                  <TableHead>Software</TableHead>
                  <TableHead>AI classification</TableHead>
                  <TableHead>Approval status</TableHead>
                  <TableHead className="text-right" aria-sort="descending">
                    <span className="inline-flex items-center gap-1">
                      Users{" "}
                      <ArrowDown className="size-3.5" aria-hidden="true" />
                    </span>
                  </TableHead>
                  <TableHead className="text-right">Devices</TableHead>
                  <TableHead>Report</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {ranked.slice(pageStart, pageStart + pageSize).map((app) => (
                  <TableRow key={app.id}>
                    <TableCell className="max-w-80 whitespace-normal">
                      <button
                        data-open-app={app.id}
                        onClick={(event) =>
                          openDetails(app, event.currentTarget, "report", true)
                        }
                        className="text-left font-medium wrap-anywhere text-primary hover:underline focus-visible:outline-2 focus-visible:outline-ring"
                      >
                        {appName(app)}
                      </button>
                      {softwareType(app) && (
                        <span className="ml-1.5 text-xs text-muted-foreground">
                          {softwareType(app)}
                        </span>
                      )}
                    </TableCell>
                    <TableCell>
                      {category(app)}
                      {(app.classification_status === "stale" || app.research_status === "retry_pending") && (
                        <p className="text-xs text-muted-foreground">
                          Refresh delayed
                        </p>
                      )}
                    </TableCell>
                    <TableCell>
                      {requiresReview(app) ? (
                        <Status tone={tones[app.approval_status]}>
                          {statuses[app.approval_status]}
                        </Status>
                      ) : (
                        <span className="text-muted-foreground">
                          Outside approval review
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="number text-right">
                      <button
                        onClick={(event) => openDetails(app, event.currentTarget, "users", true)}
                        aria-label={`Show ${count(userCount(app))} users for ${appName(app)}`}
                        className="font-medium text-primary hover:underline focus-visible:outline-2 focus-visible:outline-ring"
                      >
                        {count(userCount(app))}
                      </button>
                    </TableCell>
                    <TableCell className="number text-right">
                      <button
                        data-open-devices={app.id}
                        onClick={(event) =>
                          openDetails(app, event.currentTarget, "devices", true)
                        }
                        aria-label={`Show ${count(app.device_count)} devices for ${appName(app)}`}
                        className="font-medium text-primary hover:underline focus-visible:outline-2 focus-visible:outline-ring"
                      >
                        {count(app.device_count)}
                      </button>
                    </TableCell>
                    <TableCell>
                      <button
                        onClick={(event) => openDetails(app, event.currentTarget, "report", true)}
                        aria-label={`View report for ${appName(app)}`}
                        className="font-medium text-primary hover:underline focus-visible:outline-2 focus-visible:outline-ring"
                      >
                        View
                      </button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableLayout>
          {!ranked.length && (
            <EmptyState
              title={
                userFilter !== null && !apps.length
                  ? "No applications for this user"
                  : "No matching installed apps"
              }
              description={
                userFilter !== null && !apps.length
                  ? "Select another user or refresh the inventory."
                  : "Try another application name, category, or user."
              }
            />
          )}
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-muted-foreground">
              {ranked.length
                ? `${count(pageStart + 1)}–${count(Math.min(pageStart + pageSize, ranked.length))}`
                : "0"}{" "}
              of {count(ranked.length)} applications
            </p>
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="responsive"
                aria-label="Previous software page"
                disabled={currentPage === 0}
                onClick={() => setPage(currentPage - 1)}
              >
                Previous
              </Button>
              <Button
                variant="outline"
                size="responsive"
                aria-label="Next software page"
                disabled={pageStart + pageSize >= ranked.length}
                onClick={() => setPage(currentPage + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        </PageSection>
      )}
        </DialogContent>
      </Dialog>
      <Dialog
        open={Boolean(selectedApp)}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
      >
        <DialogContent
          variant="drawer"
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            if (detailTrigger.current?.isConnected)
              detailTrigger.current.focus();
            else {
              const controls =
                root.current?.querySelectorAll<HTMLButtonElement>(
                  "[data-open-app]",
                );
              const match = Array.from(controls ?? []).find(
                (control) => control.dataset.openApp === detailId.current,
              );
              (
                match ??
                root.current?.querySelector<HTMLInputElement>(
                  "input[type=search]",
                )
              )?.focus();
            }
          }}
        >
          {selectedApp && (
            <>
              <div className="shrink-0 border-b px-4 py-3 pr-12">
                <DialogTitle className="wrap-anywhere">
                  {appName(selectedApp)}
                </DialogTitle>
                <DialogDescription>
                  {[softwareType(selectedApp), category(selectedApp)]
                    .filter(Boolean)
                    .join(" · ")}
                </DialogDescription>
                <AppSummary app={selectedApp} />
              </div>
              <div className="min-h-0 flex-1 overflow-y-auto">
                {detailView === "devices" ? (
                  <DeviceList
                    key={selectedApp.id}
                    app={selectedApp}
                    userFilter={detailScoped.current ? userFilter : null}
                  />
                ) : detailView === "users" ? (
                  <UserList app={selectedApp} />
                ) : (
                  <>
                    {selectedApp.approval_conflict && (
                      <p className="px-4 pt-4 text-sm">
                        Previous installations had different approval decisions.
                        This product stays Unapproved until you choose one decision
                        for all its installations.
                      </p>
                    )}
                    <PossibleHarms app={selectedApp} />
                    <Evidence app={selectedApp} />
                    {isAiApplication(selectedApp) && (selectedApp.risk_override || (canEdit && data?.risk_override_supported)) && (
                      <OrganizationRisk
                        key={`${selectedApp.id}:${selectedApp.risk_override?.updated_at ?? ""}`}
                        app={selectedApp}
                        editable={canEdit && Boolean(data?.risk_override_supported)}
                        disabled={Boolean(saving || loadError)}
                        error={riskError}
                        onSave={(level, reason) => saveRisk(selectedApp, level, reason)}
                      />
                    )}
                    {(canAccessPage(user, SECURITY_CASES_PATH) || (selectedApp.riskLevel === "high" && canAccessPage(user, "/guardrail/configuration"))) && (
                      <nav aria-label="Related links" className="flex flex-wrap gap-x-4 gap-y-1 border-t px-4 py-3 text-sm">
                        <span className="text-muted-foreground">Related:</span>
                        {canAccessPage(user, SECURITY_CASES_PATH) && <a className="text-primary hover:underline" href={SECURITY_CASES_PATH}>View security cases</a>}
                        {selectedApp.riskLevel === "high" && canAccessPage(user, "/guardrail/configuration") && <a className="text-primary hover:underline" href="/guardrail/configuration">Open Guardrail settings</a>}
                      </nav>
                    )}
                    {saveError && (
                      <div className="px-4 pb-4">
                        <ErrorState
                          title="Approval was not confirmed"
                          message={saveError}
                        />
                      </div>
                    )}
                    <SoftwareContext app={selectedApp} />
                    <DeviceList
                      key={selectedApp.id}
                      app={selectedApp}
                      userFilter={detailScoped.current ? userFilter : null}
                    />
                    <div className="border-t p-4">
                      <PageNotice title="Why this classification?" collapsible>
                        <p>
                          {selectedApp.reason ||
                            classificationLabels[selectedApp.classification_status]}
                        </p>
                        {selectedApp.checked_at && (
                          <p className="text-xs text-muted-foreground">
                            Checked {chartTimestamp(selectedApp.checked_at)}
                            {selectedApp.classification_status === "stale"
                              ? " · Refresh delayed"
                              : ""}
                          </p>
                        )}
                        {selectedApp.sources.length > 0 && (
                          <ul className="space-y-1">
                            {selectedApp.sources.map((source, index) => (
                              <li key={source}>
                                <a
                                  href={source}
                                  title={source}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-1 text-primary hover:underline"
                                >
                                  Source {index + 1}
                                  <ExternalLink
                                    aria-hidden="true"
                                    className="size-3.5"
                                  />
                                </a>
                              </li>
                            ))}
                          </ul>
                        )}
                      </PageNotice>
                    </div>
                  </>
                )}
              </div>
              <div className="shrink-0 border-t bg-muted/50">
                    <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-4">
                      {requiresReview(selectedApp) ? (
                        <Status tone={decisionTones[selectedApp.approval_status]}>
                          {decisionLabels[selectedApp.approval_status]}
                        </Status>
                      ) : (
                        <span className="text-xs text-muted-foreground">
                          Outside approval review
                        </span>
                      )}
                      {selectedApp.needs_attention && canEdit && (
                        <div className="flex flex-wrap gap-2">
                          <Button
                            size="responsive"
                            disabled={
                              Boolean(saving || loadError) ||
                              (selectedApp.approval_status === "approved" &&
                                !selectedApp.approval_conflict)
                            }
                            onClick={() => void save(selectedApp, true)}
                          >
                            Mark approved
                          </Button>
                          <Button
                            variant="outline"
                            size="responsive"
                            disabled={
                              Boolean(saving || loadError) ||
                              (selectedApp.approval_status === "unapproved" &&
                                !selectedApp.approval_conflict)
                            }
                            onClick={() => void save(selectedApp, false)}
                          >
                            Mark not approved
                          </Button>
                          <Button
                            variant="outline"
                            size="responsive"
                            disabled={
                              Boolean(saving || loadError) ||
                              (selectedApp.approval_status === "monitoring" &&
                                !selectedApp.approval_conflict)
                            }
                            onClick={() => void save(selectedApp, null)}
                          >
                            Clear decision
                          </Button>
                        </div>
                      )}
                    </div>
                    <p className="px-4 pb-4 text-xs text-muted-foreground">
                      {selectedApp.approval_scope && (
                        <>{selectedApp.approval_scope} </>
                      )}
                      Records your decision; changes no app settings.
                    </p>
                {saveError && <p role="alert" className="px-4 pb-3 text-sm text-status-critical">{saveError}</p>}
                {undoEntries.some(entry => entry.app.id === selectedApp.id) && <div className="px-4 pb-3"><Button variant="link" className="h-auto whitespace-normal text-left" disabled={Boolean(saving || loadError)} onClick={() => void undo(selectedApp.id)}>Undo decision for {appName(selectedApp)}</Button></div>}
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}

function OrganizationRisk({ app, editable, disabled, error, onSave }: {
  app: RankedApplication;
  editable: boolean;
  disabled: boolean;
  error: string;
  onSave: (level: RiskLevel | null, reason: string) => Promise<void>;
}) {
  const { chartTimestamp } = useTimeZone();
  const current = app.risk_override ?? null;
  // Remounted after each confirmed save, so the form starts from the saved level.
  const [level, setLevel] = useState<RiskLevel | "">(current?.level ?? "");
  const [reason, setReason] = useState(current?.reason ?? "");
  const changed = level !== (current?.level ?? "") || (level !== "" && reason.trim() !== current?.reason);
  return (
    <section className="space-y-2 border-t p-4 text-sm wrap-anywhere" aria-labelledby="organization-risk-title">
      <h3 id="organization-risk-title" className="font-semibold">Your organization&apos;s risk level</h3>
      {current ? (
        <>
          <p><span className="font-medium">{riskName(current.level)}</span>{" "}
            <span className="text-muted-foreground">· Set {chartTimestamp(current.updated_at)}</span></p>
          {current.reason && <p>{current.reason}</p>}
          <p className="text-xs text-muted-foreground">Shown instead of the generated level. The generated score stays recorded in this report.</p>
        </>
      ) : (
        <p className="text-muted-foreground">Not set. The generated level is shown.</p>
      )}
      {editable && (
        <form className="flex flex-wrap items-center gap-2" onSubmit={(event) => {
          event.preventDefault();
          void onSave(level || null, level ? reason : "");
        }}>
          <NativeSelect aria-label="Organization risk level" value={level} disabled={disabled}
            onChange={(event) => setLevel(event.target.value as RiskLevel | "")}>
            <option value="">Use generated level</option>
            {riskLevels.map((value) => <option key={value} value={value}>{riskName(value)}</option>)}
          </NativeSelect>
          {level && (
            <Input aria-label="Reason for this risk level (optional)" placeholder="Reason (optional)" maxLength={500}
              className="w-full sm:w-64" value={reason} disabled={disabled} onChange={(event) => setReason(event.target.value)} />
          )}
          <Button type="submit" size="responsive" disabled={disabled || !changed}>Save risk level</Button>
        </form>
      )}
      {error && <p role="alert" className="text-status-critical">{error}</p>}
    </section>
  );
}

type CapabilityKey = keyof typeof capabilityLabels;
const capabilityKeys = Object.keys(capabilityLabels) as CapabilityKey[];
// Fixed first-glance wording, chosen only from the category and each capability's
// documented 0-3 level, so it is the same for every app at that level. Level 1 code
// execution and autonomy are bounded and add no row; unknown levels are grouped.
const harmRows: Record<CapabilityKey, Partial<Record<number, [string, string]>>> = {
  code_execution: { 3: ["Runs commands", "Could change or delete files"], 2: ["Runs limited code", "Could run unwanted code"] },
  file_access: {
    3: ["Accesses many files", "Could expose files beyond the project"],
    2: ["Accesses project files", "Could expose project files"],
    1: ["Opens files you pick", "Could expose files you share"],
  },
  external_transmission: {
    3: ["Sends data in background", "Could send sensitive data elsewhere"],
    2: ["Sends project data", "Could send project data elsewhere"],
    1: ["Sends what you share", "Could send shared content elsewhere"],
  },
  autonomy: { 3: ["Runs unattended", "Could act with no one watching"], 2: ["Multi-step tasks", "Could err between checkpoints"] },
};
const checkTopics: Record<CapabilityKey, Partial<Record<number, [string, string]>>> = {
  code_execution: { 3: ["Command approvals", "How commands are approved before they run"], 2: ["Code permissions", "What code it is allowed to run"] },
  file_access: {
    3: ["File access scope", "Which folders and files it can reach"],
    2: ["File access scope", "Which folders and files it can reach"],
    1: ["File sharing", "Which files people share with it"],
  },
  external_transmission: {
    3: ["Where data is sent", "Which services receive data"],
    2: ["Where data is sent", "Which services receive data"],
    1: ["Where data is sent", "Which services receive shared content"],
  },
  autonomy: { 3: ["Unattended runs", "Whether scheduled or unattended tasks are set up"], 2: ["Review checkpoints", "Who reviews each step before it continues"] },
};
const headlineVerbs: Partial<Record<CapabilityKey, Partial<Record<number, string>>>> = {
  code_execution: { 3: "run commands", 2: "run code" },
  file_access: { 3: "access files", 2: "access files" },
  autonomy: { 3: "work unattended" },
};
const categoryNoun: Partial<Record<keyof typeof categories, string>> = {
  coding_agent: "AI coding agent", chat_assistant: "AI chat assistant", other_ai: "AI tool",
};
const unknownNames: Record<CapabilityKey, string> = {
  code_execution: "commands", file_access: "files", external_transmission: "sending data", autonomy: "acting alone",
};
const capabilityIcons = { code_execution: Terminal, file_access: FileText, external_transmission: Cloud, autonomy: Clock };
const levelAnswer = (level: number | null) =>
  level === null ? "Unknown" : level === 0 ? "No" : level === 1 ? "Limited" : "Yes";

function headline(app: Application) {
  if (app.category === "local_model_runtime") return "Runs AI models on the computer";
  const noun = app.category ? categoryNoun[app.category] : undefined;
  if (!noun) return null;
  const assessment = app.assessment;
  const verbs = assessment ? [...new Set((["code_execution", "file_access", "autonomy"] as CapabilityKey[])
    .map(key => assessment[key].level === null ? undefined : headlineVerbs[key]?.[assessment[key].level!])
    .filter((verb): verb is string => Boolean(verb)))].slice(0, 2) : [];
  return noun + (verbs.length ? ` that can ${verbs.join(" and ")}` : "");
}

function harmsFor(app: Application) {
  const assessment = app.assessment;
  if (!assessment) return [];
  return capabilityKeys.flatMap(key => {
    const level = assessment[key].level;
    const row = level === null ? undefined : harmRows[key][level];
    return row ? [{ key, level: level!, ability: row[0], consequence: row[1] }] : [];
  });
}

// One check topic per listed harm, without repeats (file access levels share a topic).
function checksFor(harms: ReturnType<typeof harmsFor>) {
  const topics = new Map<string, string>();
  for (const harm of harms) {
    const topic = checkTopics[harm.key][harm.level];
    if (topic) topics.set(topic[0], topic[1]);
  }
  return [...topics];
}

function SourceLinks({ urls, label = "Source" }: { urls: string[]; label?: string }) {
  if (!urls.length) return null;
  return (
    <ul className="flex flex-wrap gap-x-3 gap-y-1">
      {urls.map((url, index) => (
        <li key={url}>
          <a href={url} title={url} target="_blank" rel="noopener noreferrer" className="text-primary hover:underline">
            {label} {index + 1}
            <span className="sr-only">: {url}</span>
          </a>
        </li>
      ))}
    </ul>
  );
}

// A link-style disclosure; the stored text inside is shown in full, never rewritten.
function More({ label, children }: { label: string; children: ReactNode }) {
  return (
    <details className="group">
      <summary className="inline-flex min-h-8 cursor-pointer list-none items-center gap-1 rounded-sm text-sm font-medium text-primary outline-none hover:underline focus-visible:ring-[3px] focus-visible:ring-ring [&::-webkit-details-marker]:hidden">
        <ChevronRight aria-hidden="true" className="size-3.5 shrink-0 group-open:rotate-90" />
        {label}
      </summary>
      <div className="mt-1 space-y-2 rounded-md bg-muted/60 px-3 py-2.5 text-sm text-muted-foreground">{children}</div>
    </details>
  );
}

// First glance: what the app is, how risky it is estimated to be, and its reach.
function AppSummary({ app }: { app: RankedApplication }) {
  const report = app.assessment?.report;
  const title = headline(app);
  const estimated = app.riskLevel !== null && !app.riskOverride;
  const tone = app.riskLevel === null ? "outline" : app.riskLevel === "moderate" ? "medium" : app.riskLevel;
  return (
    <div className="mt-2 space-y-1.5">
      <p className={title ? "text-base leading-snug font-semibold" : "text-sm"}>
        {title ?? (report?.purpose.reason || app.reason || "The product's purpose has not been established yet.")}
      </p>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
        <Badge wrap variant={tone} title={estimated ? "Estimated from public product documentation, not measured on these computers. The score is not a probability." : undefined}>
          {estimated ? `Estimated ${riskName(app.riskLevel).toLowerCase()}` : riskName(app.riskLevel)}
        </Badge>
        {app.riskOverride ? <span>Set by your organization</span>
          : app.assessment?.risk?.provisional_score != null && <span>Provisional rating</span>}
        <span className="inline-flex items-center gap-1" title="Installed does not mean used. How it is used and set up on these computers is unknown.">
          <Monitor aria-hidden="true" className="size-3.5" />
          Installed: {count(app.device_count)} · settings not checked
        </span>
      </div>
    </div>
  );
}

function PossibleHarms({ app }: { app: RankedApplication }) {
  const assessment = app.assessment;
  const harms = harmsFor(app);
  const unknown = assessment ? capabilityKeys.filter(key => assessment[key].level === null) : [];
  const stored = assessment?.report?.harms ?? [];
  const checks = checksFor(harms);
  const tint = app.riskLevel === "high" ? "bg-severity-high/12 text-severity-high-text"
    : app.riskLevel === "moderate" ? "bg-severity-medium/12 text-severity-medium-text" : "bg-muted text-foreground";
  return (
    <section aria-label="Possible harms" className="space-y-2.5 px-4 py-4 wrap-anywhere">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold">Possible harms</h3>
        <span className="rounded-full border px-2 py-0.5 text-xs text-muted-foreground" title="Potential harms based on documented abilities. They are not observed incidents.">
          from docs, not incidents
        </span>
      </div>
      {!assessment ? (
        <p className="text-sm text-muted-foreground">Not assessed in this report yet.</p>
      ) : harms.length > 0 ? (
        <ul aria-label="Possible harms" className="divide-y overflow-hidden rounded-md border">
          {harms.map(harm => {
            const Icon = capabilityIcons[harm.key];
            return (
              <li key={harm.key}>
                <details className="group">
                  <summary className="grid cursor-pointer list-none grid-cols-[minmax(7rem,38%)_1fr_auto] outline-none focus-visible:ring-[3px] focus-visible:ring-ring [&::-webkit-details-marker]:hidden">
                    <span className="flex items-center gap-2 bg-secondary px-3 py-2.5 text-sm font-semibold text-primary">
                      <Icon aria-hidden="true" className="hidden size-4 shrink-0 sm:block" />
                      {harm.ability}
                    </span>
                    <span className={`flex items-center gap-2 px-3 py-2.5 text-sm font-semibold ${tint}`}>
                      <ArrowRight aria-hidden="true" className="size-3.5 shrink-0 opacity-70" />
                      {harm.consequence}
                    </span>
                    <span className={`flex items-center pr-2 ${tint}`}>
                      <ChevronRight aria-hidden="true" className="size-4 shrink-0 opacity-70 group-open:rotate-90" />
                    </span>
                  </summary>
                  <div className="space-y-1 border-t bg-card px-3 py-2.5 text-sm text-muted-foreground">
                    <p>{assessment[harm.key].reason}</p>
                    <SourceLinks urls={assessment[harm.key].sources} />
                  </div>
                </details>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="text-sm text-muted-foreground">No documented ability adds a listed harm.</p>
      )}
      {unknown.length > 0 && (
        <p className="flex items-center gap-2 rounded-md border px-3 py-2 text-sm" title="Research could not confirm these abilities either way. Unknown does not mean safe.">
          <HelpCircle aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
          <span><span className="font-semibold">Not confirmed from docs:</span> {unknown.map(key => unknownNames[key]).join(", ")}</span>
        </p>
      )}
      {stored.length > 0 && (
        <More label={`Researched scenarios (${stored.length})`}>
          <ol aria-label="Researched scenarios" className="list-decimal space-y-2 pl-4">
            {stored.map((harm, index) => (
              <li key={index} className="space-y-0.5">
                <p className="text-foreground">{harm.damage}</p>
                <p><span className="font-medium text-foreground">When: </span>{harm.likelihood}</p>
                <SourceLinks urls={harm.sources} />
              </li>
            ))}
          </ol>
        </More>
      )}
      {checks.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-sm" aria-label="Check on these computers">
          <span className="inline-flex items-center gap-1 font-semibold text-primary" title="Settings on these computers have not been checked. Available safeguards are not necessarily turned on.">
            <ListChecks aria-hidden="true" className="size-4" />
            Check:
          </span>
          {checks.map(([label, detail]) => (
            <span key={label} title={detail} className="rounded-md border bg-card px-2 py-0.5 text-xs">{label}</span>
          ))}
        </div>
      )}
    </section>
  );
}

// Everything behind the first glance: full purpose, abilities, safeguards, the
// rating and its reasons, and reach. Stored text is shown in full.
function Evidence({ app }: { app: RankedApplication }) {
  const { chartTimestamp } = useTimeZone();
  const assessment = app.assessment;
  const report = assessment?.report;
  const checks = checksFor(harmsFor(app));
  const limitations = [
    assessment?.risk?.provisional_score != null && `Provisional estimate.${app.category === null ? " Product identity is unresolved." : ""}${assessment.risk.sources.length === 0 ? " No public sources were cited for this estimate." : ""}`,
    app.assessment_status === "unavailable" && "Research is temporarily unavailable.",
    (app.assessment_status === "stale" || app.research_status === "retry_pending") && "Research refresh is delayed.",
  ].filter((value): value is string => Boolean(value));
  const heading = "text-sm font-semibold text-foreground";
  return (
    <details className="group border-t">
      <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between px-4 py-2.5 text-sm font-semibold text-primary outline-none hover:bg-muted/50 focus-visible:ring-[3px] focus-visible:ring-ring [&::-webkit-details-marker]:hidden">
        Evidence
        <ChevronRight aria-hidden="true" className="size-4 group-open:rotate-90" />
      </summary>
      <div className="space-y-4 px-4 pb-4 text-sm text-muted-foreground wrap-anywhere">
        {checks.length > 0 && (
          <section className="space-y-1">
            <h3 className={heading}>What to check on these computers</h3>
            <ul className="list-disc space-y-0.5 pl-5">{checks.map(([label, detail]) => <li key={label}>{detail}</li>)}</ul>
            <p className="text-xs">Settings on these computers have not been checked.</p>
          </section>
        )}
        <section className="space-y-1">
          <h3 className={heading}>What it does</h3>
          <p className="text-foreground">{report?.purpose.reason || app.reason || "The product's purpose has not been established yet."}</p>
          {report && <SourceLinks urls={report.purpose.sources} />}
        </section>
        {assessment ? (
          <>
            <section className="space-y-2">
              <h3 className={heading}>Documented abilities</h3>
              <ul className="space-y-2">
                {capabilityKeys.map(key => (
                  <li key={key} className="space-y-0.5">
                    <p className="font-medium text-foreground">{capabilityLabels[key]} · {levelAnswer(assessment[key].level)}</p>
                    <p>{assessment[key].reason}</p>
                    <SourceLinks urls={assessment[key].sources} />
                  </li>
                ))}
              </ul>
              <p className="text-xs">From product documentation, not checked on these computers. Unknown means not confirmed, not safe.</p>
            </section>
            <section className="space-y-1">
              <h3 className={heading}>Safeguards{assessment.controls.sources.length === 0 && <span className="font-normal text-muted-foreground"> · Unverified</span>}</h3>
              <p className="text-foreground">{assessment.controls.reason}</p>
              <SourceLinks urls={assessment.controls.sources} />
              <p className="text-xs">Available safeguards are not necessarily turned on.</p>
            </section>
          </>
        ) : (
          <p>A sourced capability assessment is not available yet.</p>
        )}
        <section className="space-y-1">
          <h3 className={heading}>Why this rating</h3>
          <p className="font-medium text-foreground">
            {app.riskScore === null
              ? unscoredLabel(app)
              : `${app.risk_override && isRiskCandidate(app) ? "Generated risk score" : "Risk score"} ${app.riskScore}/100 · ${riskLabel(app.riskScore)} risk`}
          </p>
          {app.riskScore === null && <p>No applicable risk estimate is available yet.</p>}
          {limitations.map(text => <p key={text}>{text}</p>)}
          {assessment && (
            <>
              <p className="text-xs">
                {assessment.risk?.provisional_score != null
                  ? `Risk confidence: low · Capability confidence: ${assessment.confidence}`
                  : `Research confidence: ${assessment.confidence}`}
                {app.checked_at ? ` · Checked ${chartTimestamp(app.checked_at)}` : ""}
              </p>
              {assessment.risk && <><p className="text-foreground">{assessment.risk.reason}</p><SourceLinks urls={assessment.risk.sources} label="Risk source" /></>}
              <p>{assessment.summary}</p>
              {assessment.reputation && (
                <div className="space-y-0.5">
                  <p className="font-medium text-foreground">Security history and community reputation</p>
                  <p>{assessment.reputation.reason}</p>
                  <SourceLinks urls={assessment.reputation.sources} />
                </div>
              )}
            </>
          )}
          <p className="text-xs">The score compares product risk; it is not a probability of harm. Harms are possible, not observed incidents.</p>
        </section>
        <section className="space-y-1">
          <h3 className={heading}>Where it is installed</h3>
          <p className="text-foreground">
            {count(app.device_count)} {app.device_count === 1 ? "computer" : "computers"} · {count(userCount(app))} reported {userCount(app) === 1 ? "user" : "users"}
          </p>
          <p className="text-xs">Installed does not mean used. Activity is not available in this report. Installed devices are listed below.</p>
        </section>
        {app.similar.length > 0 && (
          <section className="space-y-1" aria-label="Similar to unapproved apps">
            <h3 className={heading}>Similar to unapproved apps ({app.similar.length})</h3>
            <p>Shared documented capabilities. Your approval decision remains separate.</p>
            <ul className="space-y-2">
              {app.similar.map(({ app: other, dimensions, basis }) => (
                <li key={other.id}>
                  <p className="font-medium text-foreground">{appName(other)}</p>
                  <p className="text-foreground">{dimensions.map(key => capabilityLabels[key]).join(" · ")}</p>
                  <p className="text-xs">
                    {basis === "elevated_capabilities"
                      ? "Both apps have supported levels of 2 or 3 in these areas."
                      : `Same category: ${category(other)}. These ${dimensions.length} supported dimensions differ by at most one level in total.`}
                  </p>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </details>
  );
}

function SoftwareContext({ app }: { app: Application }) {
  const guidance = app.is_builtin
    ? "Reported in the operating system's built-in app location. Check the operating system's available controls before changing this software."
    : app.software_type === "library" ||
        app.software_type === "helper" ||
        app.software_type === "package" ||
        app.software_type === "system_component"
      ? "This component may not appear in Applications or the installed-app list. Use its reported name and location below. Confirm which app or project uses it before removal; the owning app is not confirmed."
      : app.software_type === "command_line_tool"
        ? "Command-line tools are usually managed through a terminal or package manager. Use the reported name, location, and package environment below to find the installation."
        : "Use the reported name and installation location on each device to find this software.";
  return (
    <section
      aria-label="Software context"
      className="space-y-2 border-t px-4 py-3"
    >
      <PageNotice title="Installation guidance" collapsible>
        {appName(app) !== app.name && (
          <div>
            <p className="text-xs text-muted-foreground">Reported name</p>
            <p className="font-mono text-sm font-normal wrap-anywhere">
              {app.name}
            </p>
          </div>
        )}
        {app.review_reason && (
          <p className="text-xs text-muted-foreground">
            {app.needs_attention && app.approval_status !== "monitoring"
              ? "An organization approval decision is recorded for this software."
              : app.review_reason}
          </p>
        )}
        <p className="text-sm">{guidance}</p>
      </PageNotice>
    </section>
  );
}

function UserList({ app }: { app: Application }) {
  const users = app.users.filter((entry) => entry.user !== "");
  const unattributed = app.users.find((entry) => entry.user === "")?.device_count ?? 0;
  return (
    <section aria-label="Application users">
      <div className="border-t px-4 py-3">
        <h3 className="text-sm font-semibold">Reported users ({count(users.length)})</h3>
        <p className="mt-1 text-xs text-muted-foreground">
          Latest signed-in endpoint usernames on devices with {appName(app)} installed.
          These are reported identities, not verified people or application usage.
        </p>
        {unattributed > 0 && (
          <p className="mt-2 text-xs text-muted-foreground">
            {count(unattributed)} {unattributed === 1 ? "device has" : "devices have"} no reported username and {unattributed === 1 ? "is" : "are"} excluded from the user count.
          </p>
        )}
      </div>
      {users.length ? (
        <ul aria-label="Reported users" className="divide-y border-t">
          {users.map((entry) => (
            <li key={entry.user} className="flex min-w-0 items-start justify-between gap-4 px-4 py-3">
              <span className="min-w-0 text-sm font-medium wrap-anywhere">{entry.user}</span>
              <span className="number shrink-0 text-sm text-muted-foreground">
                {count(entry.device_count)} {entry.device_count === 1 ? "device" : "devices"}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <EmptyState
          title="No reported users"
          description="Devices in this view have not reported a signed-in username."
        />
      )}
    </section>
  );
}

function DeviceList({
  app,
  userFilter,
}: {
  app: Application;
  userFilter: string | null;
}) {
  const result = useResource<Devices>(
    `${endpoint}/${encodeURIComponent(app.id)}/devices`,
    0,
    false,
    { validate: validDevices },
  );
  const { chartTimestamp } = useTimeZone();
  const compatible =
    result.data && validDevices(result.data) && result.data.id === app.id;
  const error =
    result.error ||
    (result.data && !compatible
      ? "The device response is incompatible. Refresh to try again."
      : "");
  const devices = compatible
    ? result.data!.items.filter(
        (device) => userFilter === null || device.user === userFilter,
      )
    : [];
  return (
    <section aria-label="Application devices">
      <div className="border-t px-4 py-3">
        <h3 className="text-sm font-semibold">
          Installed devices
          {compatible ? ` (${count(devices.length)})` : ""}
        </h3>
        <p className="mt-1 text-xs text-muted-foreground">
          Devices with a reported installation of {appName(app)}.
          {userFilter !== null && <> User: {userFilter || "Unattributed"}.</>}
        </p>
        <div className="mt-3"><EndpointAlerts applicationId={app.id} name={appName(app)} recipients={devices}
          scopeNote={userFilter !== null ? "Only devices in the selected user filter are available." : undefined} /></div>
      </div>
      {error && (
        <div className="px-4 pb-4">
          <ErrorState
            title="Unable to load devices"
            message={displayText(error)}
            onRetry={() => void result.reload()}
          />
        </div>
      )}
      {result.loading && !result.data && (
        <LoadingState label="Loading devices…" />
      )}
      {compatible &&
        (devices.length ? (
          <ul aria-label="Installed devices" className="divide-y border-t">
            {devices.map((device, deviceIndex) => (
              <li
                key={device.id}
                className="flex min-w-0 flex-wrap items-start justify-between gap-2 px-4 py-3"
              >
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium wrap-anywhere">
                    {device.name || (
                      <span className="font-mono text-sm font-normal">
                        {device.id}
                      </span>
                    )}
                  </p>
                  <p className="text-xs text-muted-foreground wrap-anywhere">
                    {device.user || "Unattributed"} ·{" "}
                    {device.os || "Platform not reported"}
                  </p>
                </div>
                <time
                  className="text-xs text-muted-foreground"
                  title={chartTimestamp(device.last_seen_at)}
                >
                  Reported {relative(device.last_seen_at)}
                </time>
                {device.installations?.length ? (
                  <details
                    className="min-w-0 basis-full"
                    open={deviceIndex === 0}
                  >
                    <summary className="cursor-pointer py-1 text-xs font-medium focus-visible:outline-2 focus-visible:outline-ring">
                      Installation details ({count(device.installations.length)}
                      )
                    </summary>
                    <div className="divide-y">
                      {device.installations.map((entry, index) => (
                        <dl key={index} className="space-y-2 py-2">
                          {[
                            ["Reported name", entry.name],
                            [
                              "Identifier",
                              entry.identifier !== entry.name
                                ? entry.identifier
                                : "",
                            ],
                            ["Version", entry.version],
                            ["Location", entry.path || "Not reported"],
                            ["Package root", entry.root],
                            [
                              "Environment",
                              entry.environment !== entry.root
                                ? entry.environment
                                : "",
                            ],
                            ["Package ecosystem", entry.ecosystem],
                            ["Source", entry.source],
                          ]
                            .filter(([, value]) => value)
                            .map(([label, value]) => (
                              <div key={label}>
                                <dt className="text-xs text-muted-foreground">
                                  {label}
                                </dt>
                                <dd className="font-mono text-sm font-normal wrap-anywhere">
                                  {value}
                                </dd>
                              </div>
                            ))}
                        </dl>
                      ))}
                    </div>
                  </details>
                ) : (
                  <p className="basis-full text-xs text-muted-foreground">
                    Installation location not reported.
                  </p>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState
            title="No current installations"
            description="No devices in this view currently report this application. Refresh the inventory."
          />
        ))}
    </section>
  );
}
