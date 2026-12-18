"use client";

import { useContext, useId, useRef, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { ErrorState, LoadingState } from "@/components/page-layout";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { api, APIError } from "@/lib/api";
import { isUuid } from "@/lib/session";
import { hasRole } from "@/lib/roles";
import { ResourceCacheContext } from "@/lib/resource-cache";

type Kind = "findings" | "investigations";
type Plan = { kind: Kind; ids: string[]; findings: string[]; investigations: string[]; cases: string[]; snapshots: string[] };
type Preview = { plan: Plan; sha256: string };
type Request = { kind: Kind; ids: string[]; sha256: string; request_id: string };
const count = (items: string[], singular: string, plural = `${singular}s`) => `${items.length} ${items.length === 1 ? singular : plural}`;

/** The server computes the complete deletion scope, including reused results. */
export function DataDeletion({ kind, id, disabled = false, onDeleted }: {
  kind: Kind; id: string; disabled?: boolean; onDeleted: (plan: Plan) => void;
}) {
  const { user } = useDashboard();
  const cache = useContext(ResourceCacheContext);
  const inputId = useId();
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [receipt, setReceipt] = useState<string | null>(null);
  const request = useRef<Request | null>(null);
  const working = useRef(false);
  const label = kind === "findings" ? "finding" : "investigation results";
  const permitted = hasRole(user, "it_admin");

  async function review() {
    if (working.current || !permitted) return;
    setOpen(true);
    // An ambiguous response must retry the same committed scope and request ID.
    if (request.current) return;
    working.current = true;
    setBusy(true); setError(""); setPreview(null); setConfirmation("");
    try {
      const result = await api<Preview>("data-deletions/preview", {
        method: "POST", body: JSON.stringify({ kind, ids: [id] }),
      });
      const plan = result?.plan;
      if (plan?.kind !== kind || !Array.isArray(plan.ids) || plan.ids.length !== 1 || plan.ids[0] !== id
          || ![plan.findings, plan.investigations, plan.cases, plan.snapshots].every(ids => Array.isArray(ids) && ids.every(isUuid))
          || !plan[kind].includes(id) || typeof result.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(result.sha256)) {
        throw new Error("The server did not confirm the deletion scope. Refresh the preview.");
      }
      setPreview(result);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to preview deletion.");
    } finally { working.current = false; setBusy(false); }
  }

  async function remove() {
    if (working.current || !permitted || !preview || confirmation !== "DELETE") return;
    working.current = true;
    setBusy(true); setError("");
    try {
      if (!request.current && !crypto.randomUUID) throw new Error("Open the dashboard over HTTPS to confirm deletion.");
      request.current ??= { kind, ids: [id], sha256: preview.sha256, request_id: crypto.randomUUID() };
      const result = await api<{ request_id: string; status: string }>("data-deletions", {
        method: "POST", body: JSON.stringify(request.current),
      });
      if (result.status !== "primary_deleted" || result.request_id !== request.current.request_id) {
        throw new Error("Deletion could not be confirmed. Retry this request to check its outcome.");
      }
      setReceipt(result.request_id);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Deletion could not be confirmed. Retry this request.");
      if (cause instanceof APIError && cause.status === 409) {
        request.current = null; setPreview(null); setConfirmation("");
      }
    } finally { working.current = false; setBusy(false); }
  }

  function close() {
    if (working.current) return;
    setOpen(false);
    if (receipt && preview) { cache?.clear(); onDeleted(preview.plan); }
  }

  if (!permitted) return null;
  return <>
    <Button variant="destructive" disabled={disabled || busy} onClick={() => void review()}>Delete {label}</Button>
    <Dialog open={open} onOpenChange={(value) => { if (!value) close(); }}>
      <DialogContent className="max-h-[85dvh] overflow-y-auto" showCloseButton={!busy}>
        <DialogHeader>
          <DialogTitle>{receipt ? "Deletion recorded" : `Delete ${label}?`}</DialogTitle>
          <DialogDescription>{receipt
            ? "The selected records and the related data listed below were deleted from the active backend."
            : "Review the complete scope before permanently deleting records. This cannot be undone."}</DialogDescription>
        </DialogHeader>
        {busy && !preview && <LoadingState label="Checking related records…" />}
        {preview && <div className="space-y-3 text-sm">
          <ul className="list-disc space-y-1 pl-5" aria-label="Deletion scope">
            <li>{count(preview.plan.findings, "finding")}, including notes and response history</li>
            <li>{count(preview.plan.investigations, "investigation")} and all their attempts and results</li>
            <li>{count(preview.plan.cases, "security case")}, including reviews and notes</li>
            <li>{count(preview.plan.snapshots, "saved raw evidence copy", "saved raw evidence copies")}</li>
          </ul>
          <p>Related investigations that reuse these results are included. Cached summaries and queued notifications will be cleared.</p>
          <p className="text-muted-foreground">Backup expiry and copies already sent to external services are tracked separately. This action does not confirm their deletion.</p>
          <details>
            <summary className="cursor-pointer py-2 font-medium">View affected record IDs</summary>
            <dl className="max-h-48 space-y-2 overflow-y-auto text-xs">
              {([['Findings', preview.plan.findings], ['Investigations', preview.plan.investigations],
                ['Security cases', preview.plan.cases], ['Raw evidence', preview.plan.snapshots]] as const).map(([name, ids]) => ids.length > 0 && <div key={name}>
                  <dt className="font-medium">{name}</dt><dd className="whitespace-pre-wrap break-all font-mono">{ids.join("\n")}</dd>
                </div>)}
            </dl>
          </details>
          {!receipt && <div className="space-y-2">
            <label htmlFor={inputId} className="font-medium">Type DELETE to confirm</label>
            <Input id={inputId} value={confirmation} autoComplete="off" disabled={busy} onChange={(event) => setConfirmation(event.target.value)} />
          </div>}
        </div>}
        {error && <ErrorState message={error} />}
        {receipt && <p className="break-all text-xs text-muted-foreground">Request: {receipt}</p>}
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={close}>{receipt ? "Done" : "Cancel"}</Button>
          {!receipt && (preview
            ? <Button variant="destructive" disabled={busy || confirmation !== "DELETE"} onClick={() => void remove()}>{busy ? "Deleting…" : request.current ? "Retry deletion" : "Permanently delete"}</Button>
            : <Button disabled={busy} onClick={() => void review()}>Refresh preview</Button>)}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}
