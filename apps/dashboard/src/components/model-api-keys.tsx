"use client";

import { hasRole } from "@/lib/roles";

import { ChevronDown } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { ErrorState, LoadingState, PageSection } from "@/components/page-layout";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Status } from "@/components/ui/status";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { APIError, api, apiResponse, dateTime } from "@/lib/api";
import { displayText } from "@/lib/display";
import { useResource } from "@/lib/use-resource";

type Routing = { mode: "intelligence"; origin: string; credential_configured: boolean;
  trust: "private_ca" | "system"; capability_status: "unverified" | "unavailable";
  version?: number; tenant_id?: string; credential_management?: boolean; deployment_key?: boolean;
  environments?: { origin: string; label: string; credential_configured?: boolean; saved_key?: boolean }[] };
type Keys = { routing: Routing; verification?: CapabilityCheck };
const capabilityLabels = {
  url_reputation: "URL reputation", package_vulnerabilities: "Package vulnerabilities", guardrail: "Guardrail",
  application_research: "Application research", assistant: "OpenAIDR Assistant",
  overview_summaries: "Overview summaries", session_summaries: "Session summaries", skill_assessment: "Skill assessment",
  investigations: "Investigations",
};
const capabilityStates = { configured: "Configured", provider_unconfigured: "Provider not configured", runtime_unavailable: "Runtime unavailable" };
type CapabilityCheck = { origin: string; build: string; checked_at: string; example_concurrency?: number;
  capabilities: Record<keyof typeof capabilityLabels, keyof typeof capabilityStates> };
type Capability = keyof typeof capabilityLabels;
type ExampleResult = { type: "result"; status: "passed" | "failed" | "timed_out"; elapsed_ms: number; detail: string; sources?: string[] };
type ExampleEvent = { type: "started"; example: string } | { type: "progress"; detail: string } | ExampleResult;
type Example = { input?: string; progress?: string; result?: ExampleResult };
const capabilities = Object.keys(capabilityLabels) as Capability[];
const exampleStates = {
  passed: { label: "Passed", tone: "ok" },
  failed: { label: "Failed", tone: "destructive" },
  timed_out: { label: "Timed out", tone: "warning" },
} as const;

async function runExample(body: string, signal: AbortSignal, update: (event: ExampleEvent) => void) {
  const response = await apiResponse("settings/intelligence/example", {
    method: "POST", body, signal, headers: { Accept: "text/event-stream" },
  });
  const incomplete = "The service did not return an example result.";
  if (!response.body || !response.headers.get("Content-Type")?.includes("text/event-stream")) throw new Error(incomplete);
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) throw new Error(incomplete);
      buffer += decoder.decode(value, { stream: true });
      if (buffer.length > 48_000) throw new Error(incomplete);
      let boundary;
      while ((boundary = buffer.indexOf("\n\n")) >= 0) {
        const frame = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary + 2);
        if (!frame.startsWith("data: ")) continue;
        let event;
        try { event = JSON.parse(frame.slice(6)); } catch { throw new Error(incomplete); }
        if (!event || !(
          (event.type === "started" && typeof event.example === "string")
          || (event.type === "progress" && typeof event.detail === "string")
          || (event.type === "result" && Object.hasOwn(exampleStates, event.status)
            && Number.isFinite(event.elapsed_ms) && event.elapsed_ms >= 0 && typeof event.detail === "string"
            && (event.sources === undefined || (Array.isArray(event.sources) && event.sources.length <= 3
              && event.sources.every((source: unknown) => typeof source === "string"))))
        )) throw new Error(incomplete);
        update(event);
        if (event.type === "result") return;
      }
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

function CompletedExample({ capability, input, result, retry }: {
  capability: Capability; input?: string; result: ExampleResult; retry?: () => void;
}) {
  const state = exampleStates[result.status];
  const [preview, ...lines] = result.detail.split("\n");
  const sources = (result.sources ?? []).flatMap((source) => {
    const url = URL.parse(source);
    return url && ["http:", "https:"].includes(url.protocol) && !url.username && !url.password ? [url] : [];
  });
  const expandable = input || lines.length || sources.length || preview.length > 50 || retry;
  if (!expandable) return <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
    <Badge variant={state.tone}>{state.label}</Badge>
    <span className="min-w-0 wrap-anywhere">{preview}</span>
  </div>;
  return <details className="group min-w-0">
    <summary className="flex min-w-0 cursor-pointer list-none flex-wrap items-center gap-x-2 gap-y-1 focus-visible:outline-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
      <Badge variant={state.tone}>{state.label}</Badge>
      <span className="order-3 min-w-0 basis-full truncate group-open:whitespace-normal group-open:wrap-anywhere @[44rem]:order-none @[44rem]:flex-1 @[44rem]:basis-auto">
        {capability === "application_research" || capability === "investigations" ? <strong>{preview}</strong> : preview}
      </span>
      <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-primary">
        Details<span className="sr-only"> for {capabilityLabels[capability]}</span><ChevronDown className="size-3 group-open:rotate-180" aria-hidden="true" />
      </span>
    </summary>
    <div className="mt-2 space-y-1 wrap-anywhere whitespace-pre-wrap text-sm">
      {input && capability !== "investigations" && <p className="text-muted-foreground">{input}</p>}
      {lines.length > 0 && <p>{lines.join("\n")}</p>}
      {retry && <Button type="button" size="sm" variant="outline" onClick={retry}>
        Retry research
      </Button>}
      {input && capability === "investigations" && <details>
        <summary className="cursor-pointer text-xs font-medium text-primary">Sample input</summary>
        <p className="mt-1 text-muted-foreground">{input}</p>
      </details>}
      {sources.length > 0 && <div>
        <p className="font-medium">Sources</p>
        <ul className="flex flex-wrap gap-x-4 gap-y-1">{sources.map((url) => <li key={url.href}>
          <a className="text-primary underline" href={url.href} target="_blank" rel="noopener noreferrer">
            {url.hostname}{url.pathname === "/" ? "" : " · " + (url.pathname.split("/").filter(Boolean).at(-1) ?? "").replace(/[-_]/g, " ")}
          </a>
        </li>)}</ul>
      </div>}
    </div>
  </details>;
}

function ServiceCapabilities({ origin, version, trust, environment, disabled, verification }: {
  origin: string; version?: number; trust: Routing["trust"]; environment?: string; disabled: boolean; verification?: CapabilityCheck;
}) {
  const [result, setResult] = useState<CapabilityCheck | null>(verification?.origin === origin ? verification : null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState("");
  const [batchError, setBatchError] = useState("");
  const [running, setRunning] = useState(false);
  const [examples, setExamples] = useState<Partial<Record<Capability, Example>>>({});
  const request = useRef<AbortController | null>(null);
  const configured = capabilities.filter((name) => result?.capabilities[name] === "configured");
  const completed = configured.filter((name) => examples[name]?.result).length;
  useEffect(() => () => {
    request.current?.abort();
    request.current = null;
  }, []);

  async function runExamples(retryCapability?: Capability) {
    const selected = retryCapability ? configured.filter((name) => name === retryCapability) : configured;
    if (request.current || checking || disabled || !selected.length) return;
    const controller = new AbortController();
    const { signal } = controller;
    request.current = controller;
    setExamples((previous) => retryCapability ? { ...previous, [retryCapability]: {} } : {});
    setBatchError("");
    setRunning(true);
    const queue = selected.values();
    async function worker() {
      for (const capability of queue) {
        if (signal.aborted) return;
        const started = performance.now();
        function update(fields: Example) {
          if (!signal.aborted) {
            setExamples((previous) => ({ ...previous, [capability]: { ...previous[capability], ...fields } }));
          }
        }
        update({ progress: "Running..." });
        try {
          await runExample(JSON.stringify({ capability, origin, version: version ?? null }), signal, (event) => {
            if (event.type === "started") update({ input: event.example });
            else if (event.type === "progress") update({ progress: event.detail });
            else update({ result: event });
          });
        } catch (cause) {
          if (signal.aborted) return;
          const detail = cause instanceof Error ? cause.message : "Unable to run the example.";
          update({ result: { type: "result", status: "failed", elapsed_ms: performance.now() - started, detail } });
          if (cause instanceof APIError && [401, 403, 409].includes(cause.status)) {
            setBatchError(detail);
            controller.abort();
            return;
          }
        }
      }
    }
    try {
      const slots = Math.min(selected.length, Math.max(1, result?.example_concurrency || 1));
      await Promise.all(Array.from({ length: slots }, worker));
    } finally {
      if (request.current === controller) {
        request.current = null;
        setRunning(false);
      }
    }
  }

  async function check() {
    setChecking(true);
    setResult(null);
    setError("");
    setBatchError("");
    try {
      const checked = await api<CapabilityCheck>("settings/intelligence/check", { method: "POST", body: "{}" });
      if (checked.origin !== origin) throw new Error("The service connection changed. Reload Settings before checking again.");
      setResult(checked);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to check the selected service.");
    } finally {
      setChecking(false);
    }
  }
  return <div className="space-y-3">
    <div className="flex flex-wrap items-start justify-between gap-x-5 gap-y-3">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <p className="break-all font-mono text-sm" aria-label="Intelligence service origin">{origin}</p>
          {result && <Status tone="ok" role="status" className="text-status-ok">
            Service authenticated{environment ? ` for ${displayText(environment)}` : ""}
          </Status>}
        </div>
        <p className="text-xs text-muted-foreground">
          {result && <>Service build {displayText(result.build)} · Checked {dateTime(result.checked_at)} · </>}
          {trust === "private_ca" ? "Private certificate authority." : "System certificate authorities."}
        </p>
      </div>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm" disabled={checking || disabled || running}
          onClick={() => void check()}>{checking ? "Checking connection..." : "Check connection"}</Button>
        <Button type="button" size="sm" disabled={checking || disabled || running || !configured.length}
          onClick={() => void runExamples()}>{running ? `${completed} of ${configured.length} complete` : "Run all examples"}</Button>
      </div>
    </div>
    {error && <ErrorState title={`Unable to check ${environment ? displayText(environment) : "service"}`} message={error} />}
    {batchError && <ErrorState title="Example run stopped" message={batchError} />}
    {result ? <>
      <p className="text-sm text-muted-foreground">Examples use sample data and may consume credits.</p>
      <div className="@container rounded-md border">
        <Table aria-label="Intelligence capability examples" className="table-fixed">
          <TableHeader>
            <TableRow>
              <TableHead scope="col" className="w-[27%] px-2 @[44rem]:w-[22%] @[44rem]:px-3">Capability</TableHead>
              <TableHead scope="col" className="w-[24%] px-2 wrap-anywhere whitespace-normal @[44rem]:w-[15%] @[44rem]:px-3">Configuration</TableHead>
              <TableHead scope="col" className="px-2 @[44rem]:px-3">Result</TableHead>
              <TableHead scope="col" className="w-14 px-2 text-right @[44rem]:w-18 @[44rem]:px-3">Time</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {capabilities.map((name) => {
              const label = capabilityLabels[name];
              const state = result.capabilities[name];
              const tested = examples[name];
              return <TableRow key={name}>
                <th scope="row" className="px-2 py-2 text-left align-top font-medium wrap-anywhere @[44rem]:px-3">{label}</th>
                <TableCell className="px-2 align-top wrap-anywhere whitespace-normal text-muted-foreground @[44rem]:px-3">{capabilityStates[state]}</TableCell>
                <TableCell className="px-2 align-top whitespace-normal @[44rem]:px-3">
                  {tested?.result
                    ? <CompletedExample capability={name} input={tested.input} result={tested.result}
                        retry={name === "application_research"
                          && state === "configured" && tested.result.status !== "passed"
                          && !batchError && !running && !checking && !disabled ? () => void runExamples(name) : undefined} />
                    : running && tested
                      ? <Status role="status" tone="info" pulse className="whitespace-normal">{tested?.progress || "Running..."}</Status>
                      : <span className="text-muted-foreground">{state !== "configured" ? "Unavailable" : running ? "Queued" : tested ? "Stopped waiting" : "Not run"}</span>}
                </TableCell>
                <TableCell className="px-2 text-right align-top text-xs tabular-nums text-muted-foreground @[44rem]:px-3">
                  {tested?.result && `${(tested.result.elapsed_ms / 1000).toFixed(1)} s`}
                </TableCell>
              </TableRow>;
            })}
          </TableBody>
        </Table>
      </div>
    </> : !checking && !error && <p role="status" className="text-sm text-muted-foreground">Capability availability has not been verified.</p>}
    <p className="text-sm text-muted-foreground">This check verifies service configuration and installed runtimes without model requests. Provider access, quota and investigation worker liveness are not tested. Configured capabilities do not guarantee that requests can complete.</p>
  </div>;
}

export function ModelApiKeys() {
  const { user } = useDashboard();
  const permitted = hasRole(user, "it_admin");
  const resource = useResource<Keys>(permitted ? "settings/model-keys" : null);
  const routing = resource.data?.routing;
  const environment = routing?.environments?.find((item) => item.origin === routing.origin)?.label;
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<{ title: string; message: string } | null>(null);
  const [notice, setNotice] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const [key, setKey] = useState("");

  async function select(origin: string) {
    if (!routing || saving || origin === routing.origin) return;
    setSaving(true); setError(null); setNotice("");
    try {
      const result = await api<Keys>("settings/intelligence", { method: "PUT",
        body: JSON.stringify({ origin, version: routing.version }) });
      if (result.routing?.origin !== origin || !result.routing.credential_configured)
        throw new Error("The server did not confirm the service selection. Reload Settings.");
      resource.setData(result);
      setEditing(null); setKey("");
      setNotice(`${displayText(routing.environments?.find((item) => item.origin === origin)?.label || "Service")} is active. New requests use this environment.`);
    } catch (cause) {
      setError({ title: `Unable to switch to ${displayText(routing.environments?.find((item) => item.origin === origin)?.label || origin)}`,
        message: cause instanceof Error ? cause.message : "Unable to switch the service." });
      await resource.reload();
    } finally { setSaving(false); }
  }

  async function saveKey(origin: string) {
    if (!routing || saving || !key.trim()) return;
    setSaving(true); setError(null); setNotice("");
    const apiKey = key.trim();
    try {
      const result = await api<Keys>("settings/intelligence/key", { method: "PUT",
        body: JSON.stringify({ origin, api_key: apiKey, version: routing.version, activate: true }) });
      if (result.routing?.origin !== origin || !result.routing.credential_configured)
        throw new Error("The server did not confirm the connection. Reload Settings before trying again.");
      resource.setData(result);
      setKey(""); setEditing(null);
      setNotice(`${displayText(routing.environments?.find((item) => item.origin === origin)?.label || "Service")} is active. New requests use this environment.`);
    } catch (cause) {
      setError({ title: `Unable to connect to ${displayText(routing.environments?.find((item) => item.origin === origin)?.label || origin)}`,
        message: cause instanceof Error ? cause.message : "Unable to save the service key." });
      await resource.reload();
    } finally { setSaving(false); }
  }

  if (!permitted) return null;
  return <PageSection title="Intelligence service">
    {resource.error && <ErrorState message={resource.error} onRetry={resource.reload} />}
    {routing ? <div className="space-y-3">
        {!!routing.environments?.length && <div className="space-y-2">
          <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,26rem),1fr))] items-start gap-2">
            {routing.environments.map((item) => {
              const active = routing.origin === item.origin;
              const label = displayText(item.label);
              const busy = saving || resource.loading || !!resource.error;
              return <div key={item.origin} role="group" aria-label={`${label} environment`} className="space-y-3 rounded-md border p-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div><p className="font-medium">{label}</p><p className="text-sm text-muted-foreground">
                    {item.credential_configured ? active ? "Active" : "Available" : "Not connected"}
                  </p></div>
                  <div className="flex flex-wrap gap-2">
                    {!active && item.credential_configured && <Button type="button" disabled={busy}
                      onClick={() => void select(item.origin)}>Use {label}</Button>}
                    {routing.credential_management && editing !== item.origin && <Button type="button" variant={item.credential_configured ? "outline" : "default"}
                      disabled={busy}
                      onClick={() => { setEditing(item.origin); setKey(""); setError(null); setNotice(""); }}>
                      {item.credential_configured ? `Replace ${label} key` : `Connect ${label}`}
                    </Button>}
                  </div>
                </div>
                {editing === item.origin && <form className="space-y-3 border-t pt-3" onSubmit={(event) => { event.preventDefault(); void saveKey(item.origin); }}>
                  <p className="text-sm">Use an existing {label} key or create one for this workspace.</p>
                  <a className="block text-sm underline" href={`${item.origin}/admin/?tenant_id=${encodeURIComponent(routing.tenant_id || "")}`}
                    target="_blank" rel="noreferrer">Create {label} key (opens in a new tab)</a>
                  <p className="break-all text-sm text-muted-foreground">Tenant ID: <span className="font-mono">{routing.tenant_id}</span></p>
                  <label className="block text-sm" htmlFor={`key-${item.label}`}>{label} API key</label>
                  <Input id={`key-${item.label}`} type="password" autoComplete="off" spellCheck={false} autoFocus
                    value={key} disabled={saving} onChange={(event) => { setKey(event.target.value); setError(null); }} placeholder="Paste the complete key" />
                  <p className="text-sm text-muted-foreground">{active && item.credential_configured ? `The verified key will replace the current ${label} key.` : `After verification, new workspace requests will use ${label}.`} Active requests finish on their original service.</p>
                  <div className="flex flex-wrap gap-2">
                    <Button type="submit" disabled={busy || !key.trim()}>{saving ? "Verifying connection..." : active && item.credential_configured ? "Verify and update key" : `Verify and use ${label}`}</Button>
                    <Button type="button" variant="outline" disabled={saving}
                      onClick={() => { setEditing(null); setKey(""); setError(null); }}>Cancel</Button>
                  </div>
                </form>}
              </div>;
            })}
          </div>
          {routing.credential_management === false && <p className="text-sm text-muted-foreground">Ask a deployment administrator to enable encrypted key storage before saving environment keys.</p>}
          {saving && <p role="status" className="text-sm">Verifying service...</p>}
        </div>}
        {error && <ErrorState title={error.title} message={error.message} />}
        {notice && <p role="status" className="text-sm">{notice}</p>}
        {routing.credential_configured
          ? <ServiceCapabilities key={`${routing.origin}:${routing.version}`} origin={routing.origin} version={routing.version}
              trust={routing.trust} environment={environment} disabled={saving} verification={resource.data?.verification} />
          : <>
            {routing.origin && <p className="break-all font-mono text-sm" aria-label="Intelligence service origin">{routing.origin}</p>}
            <ErrorState title={routing.credential_management ? "Intelligence service not connected" : undefined}
              message={routing.credential_management ? "Save a key for the selected environment to use the Intelligence service." : "The Intelligence service is unavailable for this workspace. Ask an administrator to configure its connection."} />
          </>}
      <p className="text-sm text-muted-foreground">{routing.environments?.length
        ? `Each key is encrypted on the server and used only for its environment. Saved keys are never displayed.${routing.deployment_key === false ? "" : " The deployment key remains available for its original endpoint."}`
        : "An administrator manages this connection in deployment configuration."} The service manages provider credentials.</p>
    </div> : !resource.error && <LoadingState label="Loading Intelligence service" />}
  </PageSection>;
}
