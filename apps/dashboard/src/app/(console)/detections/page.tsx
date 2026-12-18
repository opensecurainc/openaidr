import { redirect } from "next/navigation";

// The Detection Queue was merged into Security Cases; keep old links working.
export default function DetectionQueueRedirect() {
  redirect("/security-alerts");
}
