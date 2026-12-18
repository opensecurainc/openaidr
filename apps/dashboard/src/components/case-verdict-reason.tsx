"use client";

import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";

export type FalsePositiveFeedback = { fp_reason: "expected_test" | "benign" | "detection_error"; note: string };
export const falsePositiveReasons = { expected_test: "It was an expected test", benign: "It happened, but it was allowed", detection_error: "The evidence does not show this behavior" };

export function CaseVerdictReason({ busy, save, cancel }: { busy: boolean; save: (feedback: FalsePositiveFeedback) => void; cancel: () => void }) {
  const [reason, setReason] = useState<FalsePositiveFeedback["fp_reason"] | "">("");
  const [note, setNote] = useState("");
  const first = useRef<HTMLSelectElement>(null);
  useEffect(() => { first.current?.focus(); }, []);
  return <form aria-label="False-positive reason" className="space-y-3 rounded-lg border bg-card p-4 text-sm"
    onSubmit={(event) => { event.preventDefault(); if (reason && note.trim()) save({ fp_reason: reason, note }); }}>
    <h3 className="font-semibold">Why is this not an incident?</h3>
    <label className="grid gap-1">Reason<NativeSelect ref={first} required variant="form" value={reason} disabled={busy}
      onChange={(event) => setReason(event.target.value as typeof reason)}>
      <option value="" disabled>Select a reason</option>{Object.entries(falsePositiveReasons).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
    </NativeSelect></label>
    {reason === "expected_test" && <p className="text-xs text-muted-foreground">This records a reason only. Confirm an exercise run and its scope through Review routing before closing the case.</p>}
    <label className="grid gap-1">Note<Textarea required maxLength={2000} value={note} disabled={busy} onChange={(event) => setNote(event.target.value)} /></label>
    <p className="text-xs text-muted-foreground">Saved as an analyst verdict only after the server confirms it.</p>
    <div className="flex flex-wrap justify-end gap-2"><Button type="button" variant="ghost" size="responsive" disabled={busy} onClick={cancel}>Cancel</Button>
      <Button size="responsive" disabled={busy || !reason || !note.trim()}>{busy ? "Saving…" : "Save and close case"}</Button></div>
  </form>;
}
