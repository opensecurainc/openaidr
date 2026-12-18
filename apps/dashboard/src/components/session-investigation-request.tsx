"use client";

import Link from "next/link";
import { useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { ErrorState } from "@/components/page-layout";
import { useTimeZone } from "@/components/time-zone-context";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { api } from "@/lib/api";
import { hasRole } from "@/lib/roles";
import { sessionHref, type AnalystRequest } from "@/lib/session";

function validRequest(value: AnalystRequest) {
  return Boolean(value && (value.requested_at === null || typeof value.requested_at === "string")
    && (value.job_id === null || typeof value.job_id === "string"));
}

/**
 * Lets a Security Analyst ask for an investigation of an ordinary session that
 * risk-based selection did not choose, such as one imported from agent history.
 */
export function SessionInvestigationRequest({ sessionId, request, historyOnly, onRequested }: {
  sessionId: string;
  request: AnalystRequest | null;
  historyOnly: boolean;
  onRequested: () => Promise<void>;
}) {
  const { user } = useDashboard();
  const { dateTime } = useTimeZone();
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<AnalystRequest | null>(null);
  if (!hasRole(user, "security_analyst")) return null;
  // The refreshed session summary is authoritative; it later reports the queued job.
  // The POST result covers an existing job for this evidence, which stores no request.
  const current = request ?? result;
  // A request without a job is waiting for the session to settle; repeating it changes nothing.
  const pending = Boolean(current?.requested_at && !current.job_id);

  async function submit() {
    setBusy(true);
    setError("");
    try {
      const value = await api<AnalystRequest>(`sessions/${sessionId}/investigation-request`, { method: "POST", body: "{}" });
      if (!validRequest(value)) throw new Error("The server did not confirm the investigation request.");
      setResult(value.requested_at === null ? value : null);
      setConfirm(false);
      await onRequested();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to request an investigation.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      {current && (
        <p role="status" className="text-sm">
          {current.requested_at ? `Investigation requested ${dateTime(current.requested_at)}.` : "This evidence already has an investigation."}
          {current.job_id
            ? <> <Link className="font-medium underline-offset-4 hover:underline" href={sessionHref(sessionId, { investigation: current.job_id }, "investigation")}>View requested investigation</Link></>
            : " It is queued after the session settles."}
        </p>
      )}
      <Button variant="outline" disabled={busy || pending} onClick={() => { setError(""); setConfirm(true); }}>
        {pending ? "Investigation requested" : "Request investigation"}
      </Button>
      {error && !confirm && <ErrorState title="Unable to request an investigation" message={error} />}
      <Dialog open={confirm} onOpenChange={(open) => { if (!busy) setConfirm(open); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Request an investigation?</DialogTitle>
            <DialogDescription>
              OpenAIDR investigates this session&apos;s evidence even though risk-based selection did not choose it
              {historyOnly ? ", because it was imported from agent history" : ""}. The investigation uses your
              investigation credits and limits, and starts after the session settles.
            </DialogDescription>
          </DialogHeader>
          {error && <ErrorState title="Unable to request an investigation" message={error} />}
          <DialogFooter>
            <Button variant="outline" disabled={busy} onClick={() => setConfirm(false)}>Cancel</Button>
            <Button disabled={busy} onClick={() => void submit()}>{busy ? "Requesting…" : "Request investigation"}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
