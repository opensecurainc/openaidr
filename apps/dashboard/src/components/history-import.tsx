"use client";

import { useId, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { useTimeZone } from "@/components/time-zone-context";
import { EmptyState, ErrorState, LoadingState, PageNotice, PageSection, TableLayout } from "@/components/page-layout";
import { SegmentedControl } from "@/components/telemetry-retention";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Status, type StatusTone } from "@/components/ui/status";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, productLabel, relative } from "@/lib/api";
import { creditAmount, creditLimit } from "@/lib/credits";
import { hasRole } from "@/lib/roles";
import { useResource } from "@/lib/use-resource";

type Setting = {
  enabled: boolean;
  lookback_days: number;
  paused: boolean;
  version: number;
  updated_at: string | null;
  max_lookback_days: number;
  deployment_paused: boolean;
};
// Sensors that import in rounds also report the rounds started and when the next one starts.
type Scope = {
  home: string; product: string; files: number; files_total: number; events: number; limited: boolean;
  round?: number; next_round_at?: string | null;
};
type SensorProgress = {
  sensor_id: string;
  hostname: string | null;
  username: string | null;
  os: string | null;
  version: string | null;
  last_heartbeat_at: string | null;
  state: string;
  error: string;
  queued_bytes: number;
  scopes: Scope[];
  reported_at: string | null;
  lease: { home: string; expires_at: string } | null;
};
type Progress = {
  sensors: SensorProgress[];
  truncated: boolean;
  totals: { sensors: number; states: Record<string, number>; files: number; files_total: number; events: number };
};
type Mode = "off" | "on" | "paused";

const modes: { value: Mode; label: string }[] = [
  { value: "off", label: "Off" },
  { value: "on", label: "On" },
  { value: "paused", label: "Paused" },
];
// The order the backend lists sensors in, and the labels the dashboard shows.
// "complete" means the sensor read every visible record, not complete coverage.
const states: Record<string, { label: string; tone: StatusTone }> = {
  failed: { label: "Failed", tone: "critical" },
  running: { label: "Importing", tone: "info" },
  paused: { label: "Paused", tone: "warning" },
  waiting: { label: "Waiting", tone: "neutral" },
  pending: { label: "Pending", tone: "neutral" },
  complete: { label: "Finished", tone: "ok" },
  disabled: { label: "Off", tone: "neutral" },
  unreported: { label: "Not reported", tone: "neutral" },
};
const count = new Intl.NumberFormat("en-US");

// A round can fall due while the device is off; it starts soon after the sensor runs again.
function untilRound(value: string) {
  const seconds = Math.floor((new Date(value).getTime() - Date.now()) / 1000);
  if (!(seconds >= 60)) return "due now";
  return seconds < 3600 ? `in ${Math.floor(seconds / 60)}m` : `in ${Math.floor(seconds / 3600)}h`;
}
// The earliest scheduled round of a sensor's scopes; the backend sends UTC times.
function nextRound(scopes: Scope[]) {
  return scopes.flatMap((scope) => (scope.next_round_at ? [scope.next_round_at] : [])).sort()[0] ?? null;
}

function modeOf(setting: Setting): Mode {
  return !setting.enabled ? "off" : setting.paused ? "paused" : "on";
}
function validSetting(value: Setting) {
  return Boolean(value && typeof value.enabled === "boolean" && typeof value.paused === "boolean"
    && Number.isInteger(value.lookback_days) && Number.isInteger(value.version)
    && Number.isInteger(value.max_lookback_days) && typeof value.deployment_paused === "boolean");
}
const isCount = (value: unknown) => Number.isInteger(value) && (value as number) >= 0;
const isText = (value: unknown) => typeof value === "string";
const isOptionalText = (value: unknown) => value === null || typeof value === "string";
function validScope(scope: Scope) {
  return Boolean(scope && isText(scope.home) && isText(scope.product) && isCount(scope.files)
    && isCount(scope.files_total) && isCount(scope.events) && typeof scope.limited === "boolean"
    && (scope.round === undefined || (Number.isInteger(scope.round) && scope.round >= 1))
    && (scope.next_round_at === undefined || isOptionalText(scope.next_round_at)));
}
function validSensor(sensor: SensorProgress) {
  return Boolean(sensor && isText(sensor.sensor_id) && isText(sensor.state) && isText(sensor.error)
    && isCount(sensor.queued_bytes) && Array.isArray(sensor.scopes) && sensor.scopes.every(validScope)
    && [sensor.hostname, sensor.username, sensor.os, sensor.version, sensor.reported_at].every(isOptionalText)
    && (sensor.lease === null || (sensor.lease && isText(sensor.lease.home) && isText(sensor.lease.expires_at))));
}
function validProgress(value: Progress) {
  const totals = value?.totals;
  return Boolean(value && Array.isArray(value.sensors) && value.sensors.every(validSensor)
    && typeof value.truncated === "boolean" && totals && isCount(totals.sensors)
    && totals.states && typeof totals.states === "object" && Object.values(totals.states).every(isCount)
    && isCount(totals.files) && isCount(totals.files_total) && isCount(totals.events));
}
function bytes(value: number) {
  const units = ["B", "KiB", "MiB", "GiB"];
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(unit ? 1 : 0)} ${units[unit]}`;
}
function sum(scopes: Scope[], name: "files" | "files_total" | "events") {
  return scopes.reduce((total, scope) => total + scope[name], 0);
}

function SettingForm({ setting, saved, reload }: {
  setting: Setting;
  saved: (value: Setting, notice: string) => void;
  reload: () => void;
}) {
  const hint = useId();
  const field = useId();
  const current = modeOf(setting);
  const [mode, setMode] = useState<Mode>(current);
  // Retention may have shortened since the lookback was saved; the backend
  // only accepts a lookback within it.
  const [lookback, setLookback] = useState(String(Math.min(setting.lookback_days, setting.max_lookback_days)));
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const days = /^\d+$/.test(lookback.trim()) ? Number(lookback.trim()) : Number.NaN;
  const validDays = Number.isInteger(days) && days >= 1 && days <= setting.max_lookback_days;
  const changed = mode !== current || days !== setting.lookback_days;
  // Saving that allows history not yet allowed is confirmed first.
  const widens = mode !== "off" && (!setting.enabled || days > setting.lookback_days);

  async function save() {
    setBusy(true);
    setError("");
    try {
      const result = await api<Setting>("settings/history-import", {
        method: "PUT",
        body: JSON.stringify({ enabled: mode !== "off", lookback_days: days, paused: mode === "paused", version: setting.version }),
      });
      if (!validSetting(result)) throw new Error("The server did not confirm the history import setting.");
      setConfirm(false);
      saved(result, mode === "off" ? "History import turned off." : mode === "paused" ? "History import paused." : "History import saved.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to save history import.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-x-8 gap-y-4">
        <SegmentedControl label="History import" choices={modes} value={mode}
          onChange={(value) => { setMode(value as Mode); setError(""); }} disabled={busy} />
        <div className="space-y-2">
          <label htmlFor={field} className="block text-sm font-medium">Lookback</label>
          <span className="flex items-center gap-2 text-sm">
            <Input id={field} className="w-24" type="number" inputMode="numeric" min={1} max={setting.max_lookback_days} step={1}
              value={lookback} disabled={busy} aria-describedby={hint} aria-invalid={!validDays}
              onChange={(event) => { setLookback(event.target.value); setError(""); }} />
            days
          </span>
        </div>
      </div>
      <p id={hint} className="text-sm text-muted-foreground">
        From 1 to {setting.max_lookback_days} days, the telemetry retention period.
        {setting.lookback_days > setting.max_lookback_days
          && ` Retention now limits the saved ${setting.lookback_days}-day lookback to ${setting.max_lookback_days} days.`}
        {" "}A changed lookback applies to sessions not yet imported.
      </p>
      <Button disabled={busy || !changed || !validDays} onClick={() => (widens ? setConfirm(true) : void save())}>
        {busy && !confirm ? "Saving…" : "Save history import"}
      </Button>
      {error && !confirm && <ErrorState title="Unable to save history import" message={error} onRetry={reload} />}
      <Dialog open={confirm} onOpenChange={(open) => { if (!busy) setConfirm(open); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Upload agent history?</DialogTitle>
            <DialogDescription>
              Sensors will upload prompts, commands, and tool output that agents recorded in the last {days} days
              before OpenAIDR captured them, including activity from before users were informed.
              {mode === "paused" && " Uploads start when you turn the import on."}
              {" "}Sensors report home folder paths and progress. Findings from this history are historical and do not send alerts.
            </DialogDescription>
          </DialogHeader>
          {error && <ErrorState title="Unable to save history import" message={error} />}
          <DialogFooter>
            <Button variant="outline" disabled={busy} onClick={() => setConfirm(false)}>Cancel</Button>
            <Button disabled={busy} onClick={() => void save()}>{busy ? "Saving…" : "Allow history upload"}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function settingStatus(setting: Setting) {
  if (!setting.enabled) return "History import is off. Downtime recovery has its own setting.";
  if (setting.paused) return "History import is paused. Sensors keep their progress and resume when it is turned on.";
  return `Sensors import agent history from the last ${Math.min(setting.lookback_days, setting.max_lookback_days)} days.`;
}

function HistoryImportSetting() {
  const { dateTime } = useTimeZone();
  const resource = useResource<Setting>("settings/history-import", 0, false, { validate: validSetting });
  const [notice, setNotice] = useState("");
  // useResource passes invalid responses through; show them as an error.
  const setting = resource.data && validSetting(resource.data) ? resource.data : null;
  const invalid = resource.data !== null && !setting && !resource.error;
  return (
    <PageSection title="Agent history import"
      description="Upload agent activity recorded before OpenAIDR captured it, so detection covers it."
      action={<Button variant="outline" size="sm" disabled={resource.loading}
        onClick={() => { setNotice(""); void resource.reload(); }}>Refresh</Button>}>
      {resource.error && <ErrorState message={resource.error} onRetry={resource.reload} />}
      {invalid && <ErrorState message="The server returned an invalid history import setting." onRetry={resource.reload} />}
      {!setting && !invalid && !resource.error && <LoadingState label="Loading history import" />}
      {setting && (
        <div className="space-y-4">
          <div className="space-y-1 text-sm">
            <p role="status">{notice || settingStatus(setting)}</p>
            {setting.updated_at && <p className="text-muted-foreground">Last changed {dateTime(setting.updated_at)}</p>}
          </div>
          {setting.deployment_paused && setting.enabled && (
            <PageNotice title="Paused for this deployment">
              The service operator has paused history import. Your setting is kept, and imports resume when the pause ends.
            </PageNotice>
          )}
          <SettingForm key={setting.version} setting={setting} reload={() => { setNotice(""); void resource.reload(); }}
            saved={(value, message) => { resource.setData(value); setNotice(message); }} />
          <PageNotice title="What history import uploads" collapsible>
            <p>
              Sensors upload activity from Claude Code, Codex, Gemini CLI, Kiro, Cowork, and WorkBuddy transcripts
              within the lookback before live capture began. Sensors also report home folder paths. Capture settings and secret
              redaction apply as they do to live activity.
            </p>
            <p>
              Imported activity is marked historical. Detection rules evaluate it, but its findings do not send alerts
              or start investigations automatically. Guardrail scores it only while history scoring is on.
            </p>
            <p>
              Imports are rate limited, and each round imports at most 100,000 events per agent and home folder on a
              device. Sensors that import in rounds continue 12 to 24 hours later until the lookback is imported; older
              sensors stop at the limit. Deleted or unreadable records are not imported, so a finished import is not
              complete coverage.
            </p>
            <p>Turning the import off stops uploads and keeps stored events. Turning it on again resumes where it stopped.</p>
          </PageNotice>
        </div>
      )}
    </PageSection>
  );
}

function ScopesDialog({ sensor, onClose }: { sensor: SensorProgress | null; onClose: () => void }) {
  const { dateTime } = useTimeZone();
  return (
    <Dialog open={sensor !== null} onOpenChange={(open) => { if (!open) onClose(); }}>
      {sensor && (
        <DialogContent className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>{sensor.hostname || "Unnamed device"}</DialogTitle>
            <DialogDescription>
              {sensor.lease
                ? <>Importing <span className="font-mono text-sm font-normal break-all text-foreground">{sensor.lease.home}</span> until {dateTime(sensor.lease.expires_at)}.</>
                : "Not importing a home folder now."}
            </DialogDescription>
          </DialogHeader>
          {sensor.error && <ErrorState title="Import failed" message={sensor.error} />}
          {sensor.scopes.length ? (
            <TableLayout label="Imported agents by home folder">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Home folder</TableHead>
                    <TableHead>Agent</TableHead>
                    <TableHead className="text-right">Files</TableHead>
                    <TableHead className="text-right">Events</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sensor.scopes.map((scope) => (
                    <TableRow key={`${scope.home}\n${scope.product}`}>
                      <TableCell className="font-mono text-sm font-normal break-all whitespace-normal">{scope.home}</TableCell>
                      <TableCell>
                        <span className="flex flex-wrap items-center gap-2">
                          {productLabel(scope.product)}
                          {scope.next_round_at
                            ? <Badge variant="info" title={dateTime(scope.next_round_at)}>
                              Round {scope.round ?? 1} done · next {untilRound(scope.next_round_at)}
                            </Badge>
                            : scope.limited && <Badge variant="warning">Limit reached</Badge>}
                        </span>
                      </TableCell>
                      <TableCell className="number text-right">{count.format(scope.files)} of {count.format(scope.files_total)}</TableCell>
                      <TableCell className="number text-right">{count.format(scope.events)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableLayout>
          ) : <p className="text-sm text-muted-foreground">This sensor has not reported progress for any home folder.</p>}
        </DialogContent>
      )}
    </Dialog>
  );
}

function ProgressSummary({ totals }: { totals: Progress["totals"] }) {
  return (
    <div className="space-y-2 text-sm">
      <p>
        {count.format(totals.files)} of {count.format(totals.files_total)} files and {count.format(totals.events)} events
        imported across {count.format(totals.sensors)} {totals.sensors === 1 ? "sensor" : "sensors"}.
      </p>
      <ul aria-label="Sensors by state" className="flex flex-wrap gap-x-4 gap-y-1">
        {Object.entries(states).filter(([state]) => totals.states[state]).map(([state, { label, tone }]) => (
          <li key={state}><Status tone={tone}>{label} {count.format(totals.states[state])}</Status></li>
        ))}
      </ul>
    </div>
  );
}

function HistoryImportProgress() {
  const { dateTime } = useTimeZone();
  const resource = useResource<Progress>("settings/history-import/progress", 30000, true, { validate: validProgress });
  const [selected, setSelected] = useState<SensorProgress | null>(null);
  const data = resource.data && validProgress(resource.data) ? resource.data : null;
  const invalid = resource.data !== null && !data && !resource.error;
  return (
    <PageSection title="History import progress" description="Each sensor's latest reported import progress."
      action={<Button variant="outline" size="sm" disabled={resource.loading} onClick={() => void resource.reload()}>Refresh</Button>}>
      {resource.error && <ErrorState message={resource.error} onRetry={resource.reload} />}
      {invalid && <ErrorState message="The server returned invalid history import progress." onRetry={resource.reload} />}
      {!data && !invalid && !resource.error && <LoadingState label="Loading history import progress" />}
      {data && (data.sensors.length ? (
        <div className="space-y-4">
          <ProgressSummary totals={data.totals} />
          {data.truncated && (
            <PageNotice title={`Showing ${count.format(data.sensors.length)} of ${count.format(data.totals.sensors)} sensors`}>
              Failed and importing sensors are listed first. The totals cover every sensor.
            </PageNotice>
          )}
          <PageNotice title="What the states mean" collapsible>
            <p>Waiting: another sensor on the device is importing the same home folder, or the tenant&apos;s concurrent import limit is reached.</p>
            <p>Pending: the sensor will start after its start delay. Paused: the import is paused, or the sensor waits for its upload queue to drain.</p>
            <p>Finished: the sensor read every visible record within the lookback. Limit reached: the import stopped at its event limit and recorded the gap.</p>
            <p>Next round: a round reached the limit, and the sensor imports the rest in another round 12 to 24 hours later, or soon after the device is back on if it was off when the round fell due.</p>
            <p>Not reported: the sensor lists its home folders, but its app version does not report import progress.</p>
          </PageNotice>
          <TableLayout capped label="Sensor import progress">
            <Table>
              <TableHeader className="sticky top-0 z-10 bg-muted">
                <TableRow>
                  <TableHead>Device</TableHead>
                  <TableHead>State</TableHead>
                  <TableHead className="text-right">Files</TableHead>
                  <TableHead className="text-right">Events</TableHead>
                  <TableHead className="text-right">Queued</TableHead>
                  <TableHead>Last report</TableHead>
                  <TableHead><span className="sr-only">Actions</span></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.sensors.map((sensor) => {
                  const state = states[sensor.state] ?? { label: sensor.state, tone: "neutral" as const };
                  const unreported = sensor.state === "unreported";
                  const next = nextRound(sensor.scopes);
                  return (
                    <TableRow key={sensor.sensor_id}>
                      <TableCell className="min-w-48 whitespace-normal">
                        <p className="font-medium break-words">{sensor.hostname || "Unnamed device"}</p>
                        <p className="text-xs text-muted-foreground break-words">
                          {[sensor.username, sensor.os, sensor.version].filter(Boolean).join(" · ") || "No details reported"}
                        </p>
                      </TableCell>
                      <TableCell className="min-w-40 max-w-80 whitespace-normal">
                        <span className="flex flex-wrap items-center gap-2">
                          <Status tone={state.tone}>{state.label}</Status>
                          {next && <Badge variant="info" title={dateTime(next)}>Next round {untilRound(next)}</Badge>}
                          {sensor.scopes.some((scope) => scope.limited && !scope.next_round_at)
                            && <Badge variant="warning">Limit reached</Badge>}
                        </span>
                        {sensor.error && <p className="mt-1 line-clamp-2 text-xs break-words text-muted-foreground" title={sensor.error}>{sensor.error}</p>}
                      </TableCell>
                      <TableCell className="number text-right">
                        {unreported ? "Not reported" : `${count.format(sum(sensor.scopes, "files"))} of ${count.format(sum(sensor.scopes, "files_total"))}`}
                      </TableCell>
                      <TableCell className="number text-right">{unreported ? "Not reported" : count.format(sum(sensor.scopes, "events"))}</TableCell>
                      <TableCell className="number text-right">{unreported ? "Not reported" : bytes(sensor.queued_bytes)}</TableCell>
                      <TableCell>
                        {sensor.reported_at
                          ? <time dateTime={sensor.reported_at} title={dateTime(sensor.reported_at)}>{relative(sensor.reported_at)}</time>
                          : "Not reported"}
                      </TableCell>
                      <TableCell className="text-right">
                        {!unreported && (
                          <Button variant="ghost" size="xs" aria-label={`Details for ${sensor.hostname || "unnamed device"}`}
                            onClick={() => setSelected(sensor)}>Details</Button>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </TableLayout>
        </div>
      ) : (
        <EmptyState title="No sensors report agent history"
          description="Sensors that support history import appear here after their next heartbeat." />
      ))}
      <ScopesDialog sensor={selected} onClose={() => setSelected(null)} />
    </PageSection>
  );
}

type Scoring = { enabled: boolean; weekly_credits: string; version: number; updated_at: string | null; spent_credits: string; receipt_pending?: boolean };

const scoringModes = [{ value: "off", label: "Off" }, { value: "on", label: "On" }];
function validScoring(value: Scoring) {
  return Boolean(value && typeof value.enabled === "boolean" && creditLimit(value.weekly_credits) !== null
    && creditLimit(value.spent_credits) !== null && Number.isInteger(value.version)
    && (value.updated_at === null || typeof value.updated_at === "string"));
}

function ScoringForm({ setting, saved, reload }: {
  setting: Scoring;
  saved: (value: Scoring, notice: string) => void;
  reload: () => void;
}) {
  const hint = useId();
  const field = useId();
  const [on, setOn] = useState(setting.enabled);
  const [cap, setCap] = useState(setting.weekly_credits === "0" ? "" : setting.weekly_credits);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const value = cap.trim() || "0";
  const limit = creditLimit(value);
  const current = creditLimit(setting.weekly_credits);
  const validCap = limit !== null && (!on || limit > BigInt(0));
  const changed = on !== setting.enabled || limit !== current;
  // Starting scoring or raising its cap allows more spending, so it is confirmed first.
  const widens = on && limit !== null && current !== null && (!setting.enabled || limit > current);

  async function save() {
    setBusy(true);
    setError("");
    try {
      const result = await api<Scoring>("settings/history-scoring", {
        method: "PUT",
        body: JSON.stringify({ enabled: on, weekly_credits: value, version: setting.version }),
      });
      if (!validScoring(result)) throw new Error("The server did not confirm the history scoring setting.");
      setConfirm(false);
      saved(result, on ? "History scoring saved." : "History scoring turned off.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to save history scoring.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-x-8 gap-y-4">
        <SegmentedControl label="History scoring" choices={scoringModes} value={on ? "on" : "off"}
          onChange={(next) => { setOn(next === "on"); setError(""); }} disabled={busy} />
        <div className="space-y-2">
          <label htmlFor={field} className="block text-sm font-medium">Weekly credit cap</label>
          <span className="flex items-center gap-2 text-sm">
            <Input id={field} className="w-36" inputMode="decimal" placeholder="0" value={cap} disabled={busy}
              aria-describedby={hint} aria-invalid={!validCap}
              onChange={(event) => { setCap(event.target.value); setError(""); }} />
            credits
          </span>
        </div>
      </div>
      <p id={hint} className="text-sm text-muted-foreground">
        The most history scoring can spend in any seven days, separate from investigation budgets. Required to turn
        scoring on. Use up to six decimal places.
      </p>
      <Button disabled={busy || !changed || !validCap} onClick={() => (widens ? setConfirm(true) : void save())}>
        {busy && !confirm ? "Saving…" : "Save history scoring"}
      </Button>
      {error && !confirm && <ErrorState title="Unable to save history scoring" message={error} onRetry={reload} />}
      <Dialog open={confirm} onOpenChange={(open) => { if (!busy) setConfirm(open); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Spend credits on history scoring?</DialogTitle>
            <DialogDescription>
              Guardrail will assess imported agent actions and charge up to {creditAmount(value)} credits in any seven
              days. Scoring stops at the cap, when credits run out, and when you turn it off. Findings from it are
              marked historical and do not send alerts.
            </DialogDescription>
          </DialogHeader>
          {error && <ErrorState title="Unable to save history scoring" message={error} />}
          <DialogFooter>
            <Button variant="outline" disabled={busy} onClick={() => setConfirm(false)}>Cancel</Button>
            <Button disabled={busy} onClick={() => void save()}>{busy ? "Saving…" : "Allow history scoring"}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function HistoryScoring() {
  const { dateTime } = useTimeZone();
  const resource = useResource<Scoring>("settings/history-scoring", 60000, true, { validate: validScoring });
  const [notice, setNotice] = useState("");
  const setting = resource.data && validScoring(resource.data) ? resource.data : null;
  const invalid = resource.data !== null && !setting && !resource.error;
  return (
    <PageSection title="Guardrail scoring of history"
      description="Assess imported agent actions with Guardrail, as live checks assess current activity."
      action={<Button variant="outline" size="sm" disabled={resource.loading}
        onClick={() => { setNotice(""); void resource.reload(); }}>Refresh</Button>}>
      {resource.error && <ErrorState message={resource.error} onRetry={resource.reload} />}
      {invalid && <ErrorState message="The server returned an invalid history scoring setting." onRetry={resource.reload} />}
      {!setting && !invalid && !resource.error && <LoadingState label="Loading history scoring" />}
      {setting && (
        <div className="space-y-4">
          <div className="space-y-1 text-sm">
            <p role="status">{notice || (setting.enabled
              ? `Guardrail scores imported actions, up to ${creditAmount(setting.weekly_credits)} credits in any seven days.`
              : "History scoring is off. Existing scores are kept.")}</p>
            <p>Spent or held in the last seven days: {creditAmount(setting.spent_credits)} credits</p>
            {setting.receipt_pending && (
              <p>Unconfirmed requests hold up to their credit limit for seven days. Scoring can continue within the remaining budget.</p>
            )}
            {setting.updated_at && <p className="text-muted-foreground">Last changed {dateTime(setting.updated_at)}</p>}
          </div>
          <ScoringForm key={setting.version} setting={setting} reload={() => { setNotice(""); void resource.reload(); }}
            saved={(next, message) => { resource.setData(next); setNotice(message); }} />
          <PageNotice title="How history scoring works" collapsible>
            <p>
              Sessions with historical findings are scored first, then the most recent. Each action is scored once, with
              the session&apos;s earlier activity and your company policy as context.
            </p>
            <p>
              Scores raise the risk of imported sessions and of the same user&apos;s later live sessions. Imported sessions
              still do not start investigations automatically.
            </p>
            <p>Turning scoring off stops further charges and keeps the scores already stored.</p>
          </PageNotice>
        </div>
      )}
    </PageSection>
  );
}

type Recovery = { enabled: boolean; version: number; updated_at: string | null };

const recoveryModes = [{ value: "off", label: "Off" }, { value: "on", label: "On" }];
function validRecovery(value: Recovery) {
  return Boolean(value && typeof value.enabled === "boolean" && Number.isInteger(value.version)
    && (value.updated_at === null || typeof value.updated_at === "string"));
}

function DowntimeRecovery() {
  const { dateTime } = useTimeZone();
  const resource = useResource<Recovery>("settings/downtime-recovery", 60000, true, { validate: validRecovery });
  const setting = resource.data && validRecovery(resource.data) ? resource.data : null;
  const invalid = resource.data !== null && !setting && !resource.error;
  const [choice, setChoice] = useState<boolean | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const on = choice ?? setting?.enabled ?? false;

  async function save() {
    if (!setting) return;
    setBusy(true);
    setError("");
    try {
      const result = await api<Recovery>("settings/downtime-recovery", {
        method: "PUT", body: JSON.stringify({ enabled: on, version: setting.version }),
      });
      if (!validRecovery(result)) throw new Error("The server did not confirm the downtime recovery setting.");
      resource.setData(result);
      setChoice(null);
      setNotice(on ? "Downtime recovery turned on." : "Downtime recovery turned off.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to save downtime recovery.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <PageSection title="Activity while the sensor was stopped"
      description="Off by default. When enabled, sensors can upload up to seven days of missed transcript activity after a restart."
      action={<Button variant="outline" size="sm" disabled={resource.loading}
        onClick={() => { setNotice(""); setChoice(null); void resource.reload(); }}>Refresh</Button>}>
      {resource.error && <ErrorState message={resource.error} onRetry={resource.reload} />}
      {invalid && <ErrorState message="The server returned an invalid downtime recovery setting." onRetry={resource.reload} />}
      {!setting && !invalid && !resource.error && <LoadingState label="Loading downtime recovery" />}
      {setting && (
        <div className="space-y-4">
          <div className="space-y-1 text-sm">
            <p role="status">{notice || (setting.enabled
              ? "After a restart, sensors upload the Claude Code, Codex, and WorkBuddy activity they missed while stopped."
              : "Downtime recovery is off. Activity while a sensor is stopped is not recovered.")}</p>
            {setting.updated_at && <p className="text-muted-foreground">Last changed {dateTime(setting.updated_at)}</p>}
          </div>
          <SegmentedControl label="Downtime recovery" choices={recoveryModes} value={on ? "on" : "off"}
            onChange={(next) => { setChoice(next === "on"); setError(""); setNotice(""); }} disabled={busy} />
          <Button disabled={busy || on === setting.enabled} onClick={() => void save()}>
            {busy ? "Saving…" : "Save downtime recovery"}
          </Button>
          {error && <ErrorState title="Unable to save downtime recovery" message={error} onRetry={resource.reload} />}
          <PageNotice title="How downtime recovery works" collapsible>
            <p>
              When enabled, a sensor reads supported transcripts for the period it missed,
              up to the last seven days, and uploads that activity under the same capture controls as live capture.
              An enabled run before the gap and current permission after restart are both required.
            </p>
            <p>
              Recovered activity is marked Recovered on Evidence session timelines; the live Activity feed shows
              live capture only. Recovered findings send alerts unless they arrive more than a day late.
              Later findings are historical.
            </p>
            <p>Devices lists reported gaps, even when the sensor found no missed activity.</p>
          </PageNotice>
        </div>
      )}
    </PageSection>
  );
}

/** The tenant's history import and downtime recovery settings, history scoring, and each sensor's progress. IT Admin only. */
export function HistoryImport() {
  const { user } = useDashboard();
  if (!user || !hasRole(user, "it_admin")) return null;
  return (
    <>
      <HistoryImportSetting />
      <DowntimeRecovery />
      <HistoryScoring />
      <HistoryImportProgress />
    </>
  );
}
