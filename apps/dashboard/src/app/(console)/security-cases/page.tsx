import { Suspense } from "react";
import { LoadingState } from "@/components/page-layout";
import { RiskCasesPage } from "@/components/risk-cases";

export default function SecurityCasesPage() {
  return <Suspense fallback={<LoadingState label="Loading security cases…" />}><RiskCasesPage /></Suspense>;
}
