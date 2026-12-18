"use client";

import { useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ErrorState, PageNotice } from "@/components/page-layout";
import type { RiskCase } from "@/components/risk-cases";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { api, APIError } from "@/lib/api";
import { isUuid } from "@/lib/session";

type Result = { case: Omit<RiskCase, "brief">; created: boolean; report_id: string };

export function CaseMissedDialog({ reported }: { reported: (row: RiskCase, created: boolean, trigger: HTMLElement) => void }) {
  const [header, setHeader] = useState<HTMLElement | null>(null);
  const [support, setSupport] = useState<"checking" | "supported" | "unavailable">("checking");
  const [supportError, setSupportError] = useState("");
  const [check, setCheck] = useState(0);
  const [open, setOpen] = useState(false);
  const [session, setSession] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const pending = useRef<Result | null>(null);
  const prefill = useRef("");
  const prefix = useId();
  const length = Array.from(description).length;

  useEffect(() => {
    setHeader(document.getElementById("security-case-actions"));
    const value = new URL(window.location.href).searchParams.get("report_session");
    if (isUuid(value)) { prefill.current = value; setSession(value); }
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    setSupport("checking"); setSupportError("");
    // The backend confirms support with a read, so checking never sends a failing request.
    // Older backends treat "missed" as a case ID (400) or have no such route (404, 405).
    void api<{ available?: unknown }>("risk-cases/missed", { signal: controller.signal }).then((result) => {
      if (controller.signal.aborted) return;
      if (result?.available === true) {
        setSupport("supported");
        if (prefill.current) { setOpen(true); prefill.current = ""; }
      } else {
        setSupport("unavailable"); setSupportError("The server did not confirm reporting support.");
      }
    }).catch((cause) => {
      if (controller.signal.aborted) return;
      setSupport("unavailable");
      setSupportError(cause instanceof APIError && [400, 404, 405].includes(cause.status)
        ? "This backend does not support missed-incident reports. Deploy the missed-incident API (B5), then check again."
        : cause instanceof Error ? cause.message : "Unable to check reporting support.");
    });
    return () => controller.abort();
  }, [check]);

  function changeOpen(value: boolean) {
    if (saving) return;
    setOpen(value);
    if (!value) { setSession(""); setDescription(""); setError(""); }
  }
  async function save() {
    if (saving) return;
    if (!isUuid(session.trim())) { setError("Enter the server session UUID from Evidence Search or session details."); return; }
    if (!description.trim() || length > 2000 || /[\u0000\uD800-\uDFFF]/u.test(description)) {
      setError("Describe what was missed in 1 to 2,000 Unicode characters, without null characters."); return;
    }
    setSaving(true); setError("");
    try {
      const result = await api<Result>("risk-cases/missed", { method: "POST", body: JSON.stringify({ session_id: session.trim(), description }) });
      if (!result?.case?.id || typeof result.created !== "boolean" || typeof result.report_id !== "string") {
        throw new Error("The server did not confirm the report. Keep this draft and check the queue before trying again.");
      }
      pending.current = result;
      setOpen(false); setSession(""); setDescription("");
    } catch (cause) {
      setError(cause instanceof APIError && cause.status === 404
        ? "Session not found in this organization. Check the server session UUID. Your draft is kept."
        : cause instanceof APIError && [401, 403].includes(cause.status)
          ? "Permission denied. Sign in with the Security Analyst role to report a missed incident. Your draft is kept."
          : cause instanceof Error ? cause.message : "Unable to confirm the report. Your draft is kept.");
    } finally { setSaving(false); }
  }

  return <>
    {support === "unavailable" && <div id={`${prefix}-support`}><PageNotice title="Missed-incident reporting unavailable">
      {supportError} <Button variant="ghost" size="sm" onClick={() => setCheck((value) => value + 1)}>Check reporting support</Button>
    </PageNotice></div>}
    <Dialog open={open} onOpenChange={changeOpen}>
      {header && createPortal(<DialogTrigger asChild><Button ref={trigger} variant="outline" disabled={support !== "supported"}
        aria-describedby={support !== "supported" ? `${prefix}-support` : undefined}>Report a missed incident</Button></DialogTrigger>, header)}
      {support === "checking" && <p id={`${prefix}-support`} role="status" className="text-xs text-muted-foreground">Checking missed-incident reporting support…</p>}
      <DialogContent showCloseButton={false} className="flex max-h-[calc(100dvh-2rem)] flex-col overflow-hidden p-0"
        onEscapeKeyDown={(event) => { if (saving) event.preventDefault(); }}
        onInteractOutside={(event) => { if (saving) event.preventDefault(); }}
        onCloseAutoFocus={(event) => {
          event.preventDefault();
          const result = pending.current; pending.current = null;
          const url = new URL(window.location.href); url.searchParams.delete("report_session");
          window.history.replaceState(window.history.state, "", url);
          if (result && trigger.current) reported(result.case, result.created, trigger.current);
          else trigger.current?.focus();
        }}>
        <div className="shrink-0 space-y-2 border-b px-5 py-4">
          <DialogTitle>Report a missed incident</DialogTitle>
          <DialogDescription>Identify the session and describe what detection missed. This records an analyst report; it does not start an investigation or change enforcement.</DialogDescription>
        </div>
        <form className="flex min-h-0 flex-col" onSubmit={(event) => { event.preventDefault(); void save(); }}>
          <div className="min-h-0 space-y-4 overflow-y-auto px-5 py-4" data-testid="missed-report-scroll">
            <div className="space-y-2">
              <Label htmlFor={`${prefix}-session`}>Session ID</Label>
              <Input id={`${prefix}-session`} value={session} onChange={(event) => setSession(event.target.value)} disabled={saving}
                aria-describedby={`${prefix}-session-help`} autoComplete="off" />
              <p id={`${prefix}-session-help`} className="text-xs text-muted-foreground">Use the server session UUID, not the agent's native session ID. Evidence Search can prefill it.</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor={`${prefix}-description`}>What was missed?</Label>
              <Textarea id={`${prefix}-description`} value={description} onChange={(event) => setDescription(event.target.value)} disabled={saving}
                rows={5} aria-describedby={`${prefix}-count`} aria-invalid={length > 2000} />
              <p id={`${prefix}-count`} className="text-xs text-muted-foreground" aria-live="polite">{length.toLocaleString()} / 2,000 characters</p>
            </div>
            {error && <ErrorState title="Report was not confirmed" message={error} />}
          </div>
          <div className="flex shrink-0 justify-end gap-2 border-t px-5 py-3">
            <Button type="button" variant="outline" disabled={saving} onClick={() => changeOpen(false)}>Cancel</Button>
            <Button type="submit" disabled={saving}>{saving ? "Saving…" : "Save report"}</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  </>;
}
