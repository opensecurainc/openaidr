"use client";

import { useTimeZone } from "@/components/time-zone-context";
import { Status } from "@/components/ui/status";
import type { DetectionEligibility } from "@/lib/session";

const labels: Record<string, string> = {
  disabled: "Detection off", eligible: "Eligible, waiting", waiting: "Waiting",
  selected: "Selected", reviewed: "Reviewed", not_selected: "Not selected",
  excluded: "Not eligible", unavailable: "Unavailable",
};
const reasons: Record<string, string> = {
  tenant_disabled: "Session investigations are disabled for this tenant.",
  scheduling_disabled: "This session passed selection, but server scheduling is disabled.",
  worker_unavailable: "This session passed selection, but no ready worker is available for the configured model.",
  evaluation_pending: "Waiting for an up-to-date selection evaluation.",
  evaluation_failed: "The last selection evaluation failed. Eligibility is not established.",
  sensor_unavailable: "The session's sensor is disabled or deleted.",
  legacy_session: "This managed session uses legacy assessment and is outside this investigation pipeline.",
  owner_unavailable: "This managed session needs a verified, active tenant owner.",
  queued: "Queued for investigation, subject to worker capacity and configured budgets.",
  credit_limited: "This investigation is queued until enough credits are available.",
  running: "An investigation is running for the selected snapshot.",
  completed: "An investigation completed. Its report applies to the reviewed snapshot.",
  inconclusive: "The investigation was inconclusive. This does not clear the session.",
  reviewed_evidence: "This evidence was already reviewed with the current detector configuration.",
  outside_history_window: "The session's last activity is outside the configured recent-history window.",
  pending_signals: "Waiting for risk summaries from other sessions before ranking candidates.",
  pending_assessments: "Waiting for pending action assessments.",
  session_active: "Waiting for session end or idle time, delivery grace, and pending evidence.",
  coverage_incomplete: "Waiting for evidence coverage or the configured gap policy.",
  outside_selection_budget: "Not selected by the current risk criteria and investigation budget. This does not establish low risk.",
  threshold_not_exceeded: "The stored risk total does not exceed the configured legacy threshold.",
  imported_history: "This session was imported from agent history recorded before live capture. Imported sessions do not start automatic investigations.",
};

export function EligibilityDecision({ value }: { value?: DetectionEligibility }) {
  const { dateTime } = useTimeZone();
  if (!value) return <p className="text-sm text-muted-foreground">Detection eligibility is not reported by this backend.</p>;
  return <div className="min-w-0 space-y-1 text-sm">
    <Status tone={value.status === "eligible" || value.status === "selected" ? "info" : value.status === "disabled" || value.status === "unavailable" ? "warning" : "neutral"}>{labels[value.status] ?? "Unknown"}</Status>
    <p className="max-w-xl whitespace-normal break-words">{reasons[value.reason] ?? "No recognized selection explanation is available."}</p>
    <p className="text-xs text-muted-foreground">{value.evaluated_at ? `Last evaluated ${dateTime(value.evaluated_at)}` : "No stored selection evaluation"}</p>
  </div>;
}
