import { Suspense } from "react";
import { LoadingState } from "@/components/page-layout";
import { SecurityCasePage } from "@/components/security-case-page";

async function Content({ params }: { params: Promise<{ id: string }> }) {
  const { id: raw } = await params;
  let id = raw;
  try { id = decodeURIComponent(raw); } catch { /* keep the route segment as received */ }
  return <SecurityCasePage key={id} id={id} />;
}

export default function CasePage(props: { params: Promise<{ id: string }> }) {
  return <Suspense fallback={<LoadingState label="Loading case…" />}><Content {...props} /></Suspense>;
}
