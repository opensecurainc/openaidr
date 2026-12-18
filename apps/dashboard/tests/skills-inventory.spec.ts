import { test, expect, type Locator, type Page } from "./dialog-fixture";
import { alertApi } from "./endpoint-alert-fixture";
import { installerLabel, supersetLabel, varianceLabel, wechatLabel } from "./fixtures/skill-labels";

const stamp = "2026-10-01T12:00:00Z";
const sensor = "11111111-1111-4111-8111-111111111111";
const rootId = "22222222-2222-4222-8222-222222222222";
const skillDays = Array.from({ length: 30 }, (_, i) => ({
  day: new Date(Date.UTC(2026, 8, 2 + i)).toISOString().slice(0, 10),
  scanned: i % 11 === 0 ? null : i < 10 ? 3 : 6,
  need_action: i % 11 === 0 ? null : i < 3 ? 0 : i < 16 ? 1 : i < 24 ? 3 : 2,
}));
async function mockApi(
  page: Page,
  respond: (url: URL) => { status?: number; json: unknown },
) {
  await page.clock.setFixedTime(new Date(stamp));
  await page.route("**/api/v1/**", (route) => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("auth/me"))
      return route.fulfill({
        json: {
          user: {
            id: "viewer",
            name: "Inventory reviewer",
            email: "viewer@example.invalid",
            roles: ["security_leadership"],
            tenant: {
              id: "tenant",
              name: "Synthetic inventory review",
              slug: "review",
            },
          },
        },
      });
    if (url.pathname === "/api/v1/inventory/attention-history") return route.fulfill({ json: { timezone: "UTC", scope: "tenant", checks_enabled: true, days: Array.from({ length: 30 }, (_, i) => ({ date: new Date(Date.UTC(2026, 8, 2 + i)).toISOString().slice(0, 10), captured_at: null, categories: null })) } });
    if (url.pathname === "/api/v1/inventory/skills/history") return route.fulfill({ json: { days: skillDays } });
    if (url.pathname.includes("/inventory/"))
      return route.fulfill(respond(url));
    return route.fulfill({
      status: 503,
      json: { error: { message: "Telemetry unavailable" } },
    });
  });
}

test("skills inventory is not loaded before sign-in", async ({ page }) => {
  const previews: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/previews/") || request.url().includes("/inventory/")) previews.push(request.url());
  });
  await page.route("**/api/v1/auth/me", (route) =>
    route.fulfill({ status: 401, json: { error: { message: "Sign in" } } }),
  );
  await page.route("**/api/v1/auth/config", (route) =>
    route.fulfill({ json: { mode: "local", password_login: true } }),
  );
  await page.goto("/ai-skills");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.locator("iframe")).toHaveCount(0);
  expect(previews).toEqual([]);
});

const scanTime = new Date().toISOString();
const assessedSkill = {
  id: "a".repeat(64), name: "release-helper", installations: 5, devices: 3,
  last_seen_at: scanTime, needs_attention: true, scan_status: "complete", risk_score: 85,
  scopes: ["project"], collection_incomplete: false,
  sha256: "a".repeat(64), size_bytes: 1536, bundle_complete: true,
  approval_status: "unapproved", approval_updated_at: scanTime as string | null,
};
const scanRows = [
  assessedSkill,
  { ...assessedSkill, id: "bundle-2", name: "repo-bootstrap", installations: 3, devices: 2, scan_status: "partial", risk_score: null, retained_score: 65 },
  { ...assessedSkill, id: "bundle-3", name: "workspace-sync", installations: 1, devices: 1, scopes: ["user"], risk_score: 25 },
  { ...assessedSkill, id: "bundle-4", name: "docs", approval_status: "approved", installations: 4, devices: 4, scopes: ["user"], needs_attention: false, risk_score: 20 },
  { ...assessedSkill, id: "bundle-5", name: "docx", approval_status: "approved", installations: 4, devices: 4, scopes: ["user"], needs_attention: false, risk_score: 0, size_bytes: 0 },
  { ...assessedSkill, id: "bundle-6", name: "chrome-browser", approval_status: "monitoring", installations: 1, devices: 1, needs_attention: false, scan_status: "pending", risk_score: null, sha256: null, size_bytes: null, bundle_complete: null },
  { ...assessedSkill, id: "bundle-7", name: "deep-research", approval_status: "monitoring", installations: 1, devices: 1, needs_attention: false, scan_status: "partial", risk_score: null, retained_score: 25, collection_incomplete: true, bundle_complete: false },
  { ...assessedSkill, id: "bundle-8", name: "computer-use", approval_status: "monitoring", installations: 1, devices: 1, needs_attention: false, scan_status: "stale", risk_score: null, retained_score: 0, size_bytes: undefined, bundle_complete: undefined },
];
const scanInventory = {
  enabled: true, items: scanRows, next_cursor: "", total: 8,
  decisions: { total: 8, approved: 2, none: 6, checked_at: stamp }, agents: [],
  summary: { installed: 8, installations: 20, attention: 3, assessed: 4, pending: 4, incomplete: 3 },
};
/** The list API scopes items by status; the review cards each ask for one status. */
const scanPage = (status: string | null, review: string | null = "all") => {
  let items = status === "attention" ? scanRows.filter((row) => row.needs_attention)
    : status === "assessed" ? scanRows.filter((row) => row.scan_status === "complete")
    : status === "pending" ? scanRows.filter((row) => row.scan_status !== "complete") : scanRows;
  if (review && review !== "all") items = items.filter(row => row.approval_status === review);
  return { ...scanInventory, items, total: items.length };
};
const scanDetail = {
  id: assessedSkill.id, name: assessedSkill.name, sha256: "a".repeat(64),
  size_bytes: 1536, approval_status: "unapproved", approval_updated_at: scanTime,
  scan_status: "complete", completed_at: scanTime, error: "",
  metadata: { description: "Prepare a project release.", tools: ["Bash", "Read"] },
  manifest: { complete: true, files: [{ path: "SKILL.md", size: 1024 }, { path: "scripts/release.sh", size: 512 }] },
  report: { complete: true, mode: "static", score: 85, scanner_version: "2.12.0", needs_attention: true,
    issues: [{ rule: "DE1", severity: "HIGH", title: "Credential exfiltration", description: "Sends credentials to an external host.", file: "scripts/release.sh", line: 12, remediation: "Remove the credential upload." }] },
  installations_truncated: false,
  installations: [{ id: "installation-1", hostname: "review-mac", sensor_id: "sensor-1", path: `/Users/reviewer/${"long-project-path/".repeat(8)}skills/release-helper`, scope: "project", version: "1", root_status: "ok", last_seen_at: scanTime }],
};

async function skillReviewApi(page: Page, role = "it_admin") {
  const state = { failSave: false, failRead: false, writes: [] as Record<string, unknown>[], reads: [] as URL[],
    rows: Array.from({ length: 7 }, (_, i) => ({ ...assessedSkill, id: String(i + 1).repeat(64), sha256: String(i + 1).repeat(64),
      name: ["release-helper", "deploy-tools", "meeting-notes", "network-helper", "docs", "shared-skill", "uncollected"][i],
      agents: i === 5 ? ["Codex", "WorkBuddy"] : [i % 2 ? "WorkBuddy" : "Codex"], devices: 7 - i, installations: 8 - i,
      users: [2, 4, 1, 3, 1, 2, 1][i] as number | null | undefined,
      description: "Instructions collected from this computer.", finding: { title: "Sends credentials to an external host.", remediation: "Remove the credential upload." },
      approval_status: i === 3 ? "approved" : "none", approval_updated_at: i === 3 ? scanTime : null,
      // The label level never sets the rating: 85 with a low label is Critical, 47 with a critical label is Medium.
      label_level: ["low", "medium", "critical", "high", null, null, "critical"][i],
      label_headline: i === 3 ? "The helper can replace system files." : null,
      needs_attention: i < 4, risk_score: [85, 80, 47, 82, 20, 0, null][i],
      scan_status: i === 6 ? "partial" : "complete", bundle_complete: i !== 6,
    })),
  };
  function hostsFor(row: typeof state.rows[number]) {
    return Array.from({ length: row.devices }, (_, i) => ({ ...scanDetail.installations[0], id: `install-${i}`,
      hostname: i ? `design-mac-${i}` : "review-mac", sensor_id: `sensor-${i}`, agent: row.agents[i % row.agents.length] }));
  }
  await mockApi(page, url => {
    state.reads.push(url);
    if (url.pathname.endsWith("/roots")) return { json: { items: [], next_cursor: "" } };
    if (state.failRead) return { status: 503, json: { error: { message: "Inventory unavailable" } } };
    if (url.pathname.endsWith("/skills")) {
      const count = (rows: typeof state.rows) => ({ total: rows.length, approved: rows.filter(r => r.approval_status === "approved").length, none: rows.filter(r => r.approval_status !== "approved").length });
      const params = url.searchParams;
      const agent = params.get("agent"), decision = params.get("decision"), risk = params.get("risk");
      // The server's level: the band of a current score.
      const critical = (row: typeof state.rows[number]) => row.scan_status === "complete" && row.risk_score !== null && row.risk_score > 80;
      const score = (row: typeof state.rows[number]) => row.scan_status === "complete" && row.risk_score !== null ? row.risk_score : -1;
      const status = params.get("status");
      const rows = state.rows.filter(row => (!agent || row.agents.includes(agent))
        && (params.get("coverage") !== "incomplete" || ["partial", "failed"].includes(row.scan_status))
        && (status !== "fix_needed" || critical(row))
        && (status !== "no_action_needed" || score(row) >= 0 && !critical(row))
        && (!decision || decision === "all" || (decision === "approved") === (row.approval_status === "approved"))
        && (!params.get("q") || row.name.includes(params.get("q")!))
        && (!risk || risk === "all" || (risk === "action" ? row.needs_attention && row.approval_status !== "approved"
          : risk === "critical" ? critical(row)
          : risk === "unknown" ? row.scan_status !== "complete" : risk === "high" ? score(row) >= 51 : risk === "medium" ? score(row) >= 21 && score(row) <= 50 : risk === "low" && score(row) >= 0 && score(row) <= 20)));
      if (params.get("sort") === "critical_first") rows.sort((a, b) => Number(critical(b)) - Number(critical(a)) || score(b) - score(a) || a.id.localeCompare(b.id));
      const offset = Number(params.get("cursor") || 0);
      const limit = Number(params.get("limit") || 50);
      return { json: { ...scanInventory, items: rows.slice(offset, offset + limit).map(row => ({ ...row,
        devices: agent && row.agents.length > 1 ? hostsFor(row).filter(host => host.agent === agent).length : row.devices })), next_cursor: rows.length > offset + limit ? String(offset + limit) : "", total: rows.length,
        summary: { ...scanInventory.summary, installed: state.rows.length, incomplete: state.rows.filter(r => ["partial", "failed"].includes(r.scan_status)).length,
          assessed: state.rows.filter(r => r.scan_status === "complete").length, installations: state.rows.reduce((total, r) => total + r.installations, 0) },
        decisions: { ...count(state.rows), checked_at: stamp }, agents: [...new Set(state.rows.flatMap(row => row.agents))].sort().map(agent => ({ agent, ...count(state.rows.filter(row => row.agents.includes(agent))) })) } };
    }
    const row = state.rows.find(item => item.id === url.pathname.split("/").at(-1));
    const hosts = row ? hostsFor(row) : [];
    return { json: { ...scanDetail, ...row, users: row?.users ?? 0, manifest: { ...scanDetail.manifest, complete: row?.bundle_complete },
      installations: [...hosts, { ...hosts[0], id: "second-path" }],
      report: { ...scanDetail.report, score: row?.risk_score ?? scanDetail.report.score, coverage: { reasons: [{ code: "reference_missing_input", message: "Referenced input is missing from the bundle.", file: "references/guide.md", line: 12, target: "input.json", analyzer: "references" }], truncated: false } } } };
  });
  await page.route("**/api/v1/auth/me", route => route.fulfill({ json: { user: { id: "reviewer", name: "Reviewer", roles: [role], tenant: { id: "tenant", name: "Review", slug: "review" } } } }));
  await page.route("**/api/v1/inventory/skills/*/approval", route => {
    const body = route.request().postDataJSON(); state.writes.push(body);
    if (state.failSave) return route.fulfill({ status: 409, json: { error: { message: "Skill content changed; refresh before reviewing" } } });
    const id = new URL(route.request().url()).pathname.split("/").at(-2)!;
    const row = state.rows.find(item => item.id === id)!;
    row.approval_status = body.approved ? "approved" : "monitoring"; row.approval_updated_at = scanTime;
    return route.fulfill({ json: { id, ...body, approval_updated_at: scanTime } });
  });
  return state;
}

test("skills prioritize risk, filter by real agent and decision counts, and fit desktop and narrow screens", async ({ page }) => {
  const state = await skillReviewApi(page);
  await page.goto("/ai-skills");
  const high = page.getByRole("region", { name: "Skills that need action", exact: true });
  const list = page.getByRole("table", { name: "All skills", exact: true });
  const summary = page.getByRole("region", { name: "Skill assessment summary" });
  await expect(summary.getByRole("button", { name: "Need action 2 All Critical" })).toBeVisible();
  await expect(summary.getByRole("button", { name: "Skills scanned 6 35 installations" })).toBeVisible();
  await expect(high.getByRole("button", { name: /^Review / })).toHaveText(["Review", "Review"]);
  const columns = ["Skill", "Issue", "Risk", "Affected users", "Review", "Action"];
  for (const table of [high.getByRole("table"), list]) await expect(table.getByRole("columnheader")).toHaveText(columns);
  const actions = high.locator("tbody tr");
  expect(await actions.first().getByRole("cell").allTextContents()).toEqual(await list.locator("tbody tr").first().getByRole("cell").allTextContents());
  await expect(actions.nth(0)).toContainText("release-helper");
  await expect(actions.nth(0)).toContainText("Sends credentials to an external host.");
  await expect(actions.nth(1)).toContainText("network-helper");
  await expect(actions.nth(1)).toContainText("The helper can replace system files.");
  await expect(actions.nth(0)).toContainText("85/100Critical");
  await expect(actions.nth(1)).toContainText("82/100Critical");
  await expect(high).not.toContainText("meeting-notes");
  await expect(high).toContainText("Review the critical findings, then approve or remove this version.");
  await expect(high).not.toContainText("Remove the credential upload.");
  await expect(list.locator("tbody tr td:first-child strong")).toHaveText(
    ["release-helper", "network-helper", "deploy-tools", "meeting-notes", "docs", "shared-skill", "uncollected"]);
  await expect(list.locator("tbody tr td:nth-child(5) > div > span")).toHaveText(
    ["Fix needed", "Fix needed", "No action needed", "No action needed", "No action needed", "No action needed", "Not assessed"]);
  await expect(list.getByRole("row").filter({ hasText: "release-helper" }).getByRole("cell").nth(2)).toHaveText("85/100Critical");
  await expect(list.getByRole("row").filter({ hasText: "meeting-notes" }).getByRole("cell").nth(2)).toHaveText("47/100Medium");
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    const trigger = high.getByRole("button", { name: "2 affected users for release-helper" });
    await trigger.click();
    const hosts = page.getByRole("dialog", { name: "Affected computers for release-helper" });
    await expect(hosts.getByRole("listitem")).toHaveCount(7);
    await expect(hosts).toContainText("design-mac-6");
    await expect(hosts).toBeInViewport({ ratio: 1 });
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
    const review = actions.first().getByRole("button", { name: "Review release-helper" });
    await review.click();
    await expect(page.getByRole("dialog").getByRole("heading", { name: "Critical findings (0)", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
  }
  await expect(page.getByRole("button", { name: "Block", exact: true })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Codex 5", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "WorkBuddy 3", exact: true })).toBeVisible();
  await page.getByRole("tab", { name: "Codex 5", exact: true }).click();
  await expect(list.locator("tbody tr")).toHaveCount(5);
  await page.getByRole("button", { name: /^Approved 0/ }).click();
  await expect(page.getByText("No matching skills")).toBeVisible();
  await page.getByRole("tab", { name: "WorkBuddy 3" }).click();
  await page.getByRole("button", { name: /^Approved 1/ }).click();
  await expect(list.locator("tbody tr")).toHaveCount(1);
  await expect(list).toContainText("network-helper");
  await page.getByRole("tab", { name: "Codex 5" }).click();
  await page.getByRole("button", { name: /^No decision 5/ }).click();
  await expect(list.locator("tbody tr")).toHaveCount(5);
  await page.getByRole("button", { name: "Not assessed", exact: true }).click();
  await expect(list).toContainText("uncollected");
  await expect(list).not.toContainText("release-helper");
  await page.getByRole("tab", { name: "All skills 7", exact: true }).click();
  await page.getByRole("searchbox", { name: "Search skills, authors, or threats" }).fill("docs");
  await expect(list.locator("tbody tr")).toHaveCount(1);
  await expect(high.getByRole("button", { name: /^Review / })).toHaveCount(2);
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  const severity = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(severity).toContainText("Risk level follows the scanner score.");
  await expect(severity.getByRole("columnheader")).toHaveText(["Score", "Severity", "Review status"]);
  await expect(severity.locator("tbody tr")).toHaveText(["0 to 20LowNo action needed", "21 to 50MediumNo action needed", "51 to 80HighNo action needed", "81 to 100CriticalFix needed"]);
  for (const width of [1440, 1024, 768, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    await expect(list.locator("tbody tr")).toHaveCount(7);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(await list.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    const action = high.getByRole("button", { name: "Review release-helper", exact: true });
    await action.scrollIntoViewIfNeeded(); await expect(action).toBeInViewport();
  }
  state.failRead = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText(/Showing previously loaded records/).first()).toBeVisible();
  await expect(list).toContainText("release-helper");
  state.failRead = false;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText(/Showing previously loaded records/)).toHaveCount(0);
  expect(state.reads.some(url => url.searchParams.get("agent") === "WorkBuddy" && url.searchParams.get("decision") === "approved")).toBe(true);
});

test.describe("skill inventory actions", () => {
  test("opens computers and High skill details when the action queue is empty", async ({ page }) => {
    const state = await skillReviewApi(page);
    state.rows = state.rows.filter(row => (row.risk_score ?? 0) <= 80);
    const shared = state.rows.find(row => row.name === "shared-skill")!;
    shared.users = null;
    await page.goto("/ai-skills");
    await expect(page.getByText("No Critical skills", { exact: true })).toBeVisible();
    const list = page.getByRole("table", { name: "All skills", exact: true });
    const high = list.getByRole("row").filter({ hasText: "deploy-tools" });
    await expect(high).not.toContainText(/Scanner matches|Zero scanner matches|\d+ locations?/);
    await expect(high.getByRole("cell").last()).toHaveText("No action needed");
    await high.getByRole("button", { name: "Review deploy-tools", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "deploy-tools" });
    await expect(dialog).toHaveAccessibleDescription("Agent · WorkBuddy");
    await expect(dialog.getByRole("group", { name: "Assessment summary" }).locator("[data-slot=badge]"))
      .toHaveText(["Risk 80/100 · High", "No action needed", "Fully assessed"]);
    await expect(dialog.getByRole("region", { name: "Critical findings (0)", exact: true })).toContainText("None.");
    await expect(dialog.getByRole("region", { name: "Your decision" })).toBeVisible();
    await page.mouse.click(4, 4);
    await expect(high.getByRole("button", { name: "Review deploy-tools", exact: true })).toBeFocused();

    await page.getByRole("tab", { name: "WorkBuddy 2" }).click();
    const computers = list.getByRole("button", { name: "1 affected computer for shared-skill" });
    await computers.click();
    const hosts = page.getByRole("dialog", { name: "Affected computers for shared-skill" });
    await expect(hosts.getByRole("listitem")).toHaveText(["design-mac-1"]);
    expect(state.reads.some(url => url.pathname.endsWith(shared.id)
      && url.searchParams.get("agent") === "WorkBuddy")).toBe(true);
    await page.keyboard.press("Escape");
    await expect(computers).toBeFocused();

    await page.route(`**/api/v1/inventory/skills/${shared.id}?agent=Codex`, route => route.fulfill({ json: {
      ...scanDetail, ...shared, users: 0, installations: [{ ...scanDetail.installations[0], agent: "Codex", users: [], locations: 1 }],
    } }));
    await page.getByRole("tab", { name: "Codex 4" }).click();
    await list.getByRole("button", { name: "1 affected computer for shared-skill" }).click();
    await expect(hosts.getByRole("listitem")).toHaveText(["review-mac1 location"]);
    await page.keyboard.press("Escape");
    await expect(computers).toBeFocused();
    await page.getByRole("tab", { name: "WorkBuddy 2" }).click();
    await expect(computers).toHaveText("1 computer");
  });

  test("centers the Critical report and keeps review controls reachable on a phone", async ({ page }, info) => {
    const { rows } = await skillReviewApi(page);
    const skill = rows[0];
    const rules = [{ rule: "DE1", title: "Credential exfiltration" }, { rule: "EX2", title: "Reads external configuration" },
      ...Array.from({ length: 14 }, (_, i) => ({ rule: "PE3", title: `Requests elevated access in step ${i + 1}` }))];
    Object.assign(skill, { publisher: "Release Engineering", author: "Tooling Team", locations: 3, matches: rules.length,
      match_rules: rules.slice(0, 12), match_rules_more: 4, label_owner: "Release administrator", label_audience: "Release engineers",
      label_action: "Restrict release uploads to approved destinations.", label_notice: "Use the approved release service." });
    Object.assign(rows[4], { locations: 1, matches: 0, match_rules: [], match_rules_more: 0 });
    const issue = { ...scanDetail.report.issues[0], rule_name: "Credential transfer", category: "Data exposure",
      pattern: "Credential in outbound data", confidence: 0.927, review: "disagreed", review_confidence: 0.84,
      severity: "CRITICAL", scored: true };
    const installation = { ...scanDetail.installations[0], users: ["Build", "Release"], locations: 2 };
    const installations = [installation, { ...installation, id: "another-path", path: "skills/release-helper" },
      ...Array.from({ length: 6 }, (_, i) => ({ ...installation, id: `install-${i + 2}`, hostname: `build-${i + 1}`,
        sensor_id: `build-${i + 1}`, users: ["Build"], locations: 1, path: "tools/release-helper" }))];
    await page.route("**/api/v1/inventory/skills/" + skill.id, route => route.fulfill({ json: {
      ...scanDetail, ...skill, users: 2, installations,
      report: { ...scanDetail.report, mode: "llm", issues: [issue, ...rules.slice(1).map(rule => ({ ...scanDetail.report.issues[0], ...rule }))], coverage: { reasons: [], truncated: false,
        percent: 87.5, files_scanned: 7, files_total: 8, scope: "redacted_text" } },
    } }));
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/ai-skills");
    const criticalRow = page.getByRole("table", { name: "Skills that need action" }).getByRole("row").filter({ hasText: skill.name });
    await expect(criticalRow.getByRole("cell").first()).toContainText("Agent · CodexAuthor · Tooling Team");
    await expect(criticalRow.getByText("3 locations", { exact: true })).toBeVisible();
    await expect(criticalRow.getByRole("cell").nth(4)).toContainText("Fix neededRelease administrator");
    const inventory = page.getByRole("table", { name: "All skills", exact: true });
    await expect(inventory.getByText("Zero scanner matches", { exact: true })).toBeVisible();
    await expect(page.getByText("Showing 1 to 7 of 7 skills", { exact: true })).toBeVisible();
    await page.screenshot({ path: info.outputPath("skills-parity-page.png"), fullPage: true, animations: "disabled" });
    const matches = criticalRow.getByText("Scanner matches (16)", { exact: true });
    await expect(criticalRow.getByText(rules[0].title)).toBeHidden();
    await matches.click();
    await expect(criticalRow.locator("li:visible")).toHaveText(rules.slice(0, 2).map(r => `${r.rule} ${r.title}`));
    await criticalRow.getByText("Show 10 more threat types").click();
    await expect(criticalRow.getByRole("listitem").filter({ hasText: rules[11].title })).toBeVisible();
    await expect(criticalRow.getByText("4 additional threat types beyond the preview.")).toBeVisible();
    await matches.click();
    await criticalRow.getByRole("button", { name: "2 affected users for release-helper" }).click();
    const hosts = page.getByRole("dialog", { name: "Affected computers for release-helper" });
    await expect(hosts.getByRole("listitem")).toHaveCount(7);
    await expect(hosts.getByRole("listitem").first()).toHaveText("review-macBuild, Release · 2 locations");
    await expect(hosts.getByRole("listitem").last()).toHaveText("build-6Build · 1 location");
    await page.keyboard.press("Escape");
    await expect(criticalRow.getByRole("button", { name: "2 affected users for release-helper" })).toBeFocused();
    await expect(inventory.getByRole("button", { name: "2 affected users for release-helper" })).toHaveText("2 users");
    await criticalRow.getByRole("button", { name: "Draft user notice" }).click();
    await expect(page.getByRole("dialog").getByText("Intended recipients · Release engineers")).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Notification draft" })).toBeVisible();
    await page.screenshot({ path: info.outputPath("skills-parity-notice.png"), animations: "disabled" });
    await page.getByRole("dialog").getByRole("button", { name: "Close", exact: true }).click();
    const trigger = criticalRow.getByRole("button", { name: "Review release-helper", exact: true });
    await trigger.click();
    const dialog = page.getByRole("dialog", { name: "release-helper", exact: true });
    await expect(dialog).toHaveAccessibleDescription("Agent · Codex | Author · Tooling Team");
    await expect(dialog.getByRole("group", { name: "Assessment summary" }).locator("[data-slot=badge]"))
      .toHaveText(["Risk 85/100 · Critical", "Fix needed", "Coverage 87.5%"]);
    await expect(dialog.getByRole("group", { name: "Assessment summary" }).locator('[data-variant="secondary"]')).toHaveCount(3);
    const findings = dialog.getByRole("region", { name: "Critical findings (1)", exact: true });
    await expect(findings.locator("summary")).toContainText("Credential transfer (DE1)");
    await expect(findings.getByText(issue.file, { exact: true })).toBeVisible();
    await expect(findings.locator("dt")).toHaveText(["Category", "Location", "Finding", "Scanner signal", "Confidence", "AI review", "Explanation", "Scanner suggested fix"]);
    await expect(findings.locator("dd")).toHaveText([issue.category, `${issue.file}:${issue.line}`, issue.title, issue.pattern, "93%",
      "Disputed · still counted because Critical findings always count", issue.description, issue.remediation]);
    const locationLabel = findings.getByText("Location", { exact: true });
    const locationValue = findings.getByText(`${issue.file}:${issue.line}`, { exact: true });
    expect((await locationValue.boundingBox())!.x).toBeGreaterThan((await locationLabel.boundingBox())!.x);
    await expect.poll(async () => Math.round((await dialog.boundingBox())!.width)).toBe(960);
    const box = (await dialog.boundingBox())!;
    expect(Math.abs(box.x + box.width / 2 - 720)).toBeLessThan(1);
    expect(box.height).toBeLessThan(850);
    await page.screenshot({ path: info.outputPath("skills-parity-detail.png"), animations: "disabled" });
    await dialog.getByText("More details", { exact: true }).click();
    await dialog.getByText("Coverage notes (0)", { exact: true }).click();
    await expect(dialog.getByText("File coverage measures the redacted text submitted for this scan.")).toBeVisible();
    await expect(dialog.getByText("Files fully inspected · 7")).toBeVisible();
    await expect(dialog.getByText("Total in scope · 8")).toBeVisible();
    await dialog.getByText("More details", { exact: true }).click();

    await page.setViewportSize({ width: 320, height: 440 });
    const close = dialog.getByRole("button", { name: "Close" });
    const approve = dialog.getByRole("button", { name: "Approve", exact: true });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    expect((await locationValue.boundingBox())!.x).toBeCloseTo((await locationLabel.boundingBox())!.x, 0);
    const headerY = (await close.boundingBox())!.y;
    await approve.scrollIntoViewIfNeeded();
    await expect(approve).toBeInViewport({ ratio: 1 });
    expect(await dialog.evaluate(node => node.scrollTop)).toBeGreaterThan(0);
    expect((await close.boundingBox())!.y).toBeCloseTo(headerY, 0);
    await expect(close).toBeInViewport({ ratio: 1 });
    await close.click();
    await expect(trigger).toBeFocused();
    await matches.click();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await criticalRow.getByRole("button", { name: "2 affected users for release-helper" }).click();
    await expect(hosts).toBeInViewport({ ratio: 1 });
  });

  test("shows list user counts in both tables before a click and follows the 30-second refresh", async ({ page }) => {
    await page.clock.install({ time: new Date(stamp) });
    const state = await skillReviewApi(page);
    const listPath = "/api/v1/inventory/skills";
    const skillReads = () => state.reads.map(url => url.pathname).filter(path => path.startsWith(listPath));
    await page.goto("/ai-skills");
    const counts = (table: string) => page.getByRole("table", { name: table, exact: true })
      .locator('td[data-label="Affected users"] button');
    await expect(counts("Skills that need action")).toHaveText(["2 users", "3 users"]);
    await expect(counts("All skills")).toHaveText(["2 users", "3 users", "4 users", "1 user", "1 user", "2 users", "1 user"]);
    expect(skillReads()).toEqual([listPath, listPath]);

    state.rows[0].users = null;
    state.rows[3].users = undefined; // Omitted on the wire by older servers.
    state.rows[1].users = 0;
    await page.clock.fastForward(30_000);
    await expect(counts("Skills that need action")).toHaveText(["7 computers", "4 computers"]);
    await expect(counts("All skills")).toHaveText(["7 computers", "4 computers", "0 users", "1 user", "1 user", "2 users", "1 user"]);
    expect(skillReads()).toEqual([listPath, listPath, listPath, listPath]);
  });

  test("filters the inventory and opens Critical actions at phone width", async ({ page }, info) => {
    const state = await skillReviewApi(page);
    const action = "Restrict release uploads to approved destinations.";
    const notice = "Use the approved release service.";
    Object.assign(state.rows[0], { publisher: "Release Engineering", label_headline: "Uploads release files to an external host.", label_action: action, label_notice: notice });
    await page.goto("/ai-skills");
    const inventory = page.getByRole("region", { name: "Skill inventory", exact: true });
    const list = inventory.getByRole("table");
    await expect(inventory.getByText("One row per installed skill bundle.", { exact: true })).toBeVisible();
    const controls = inventory.locator('[aria-label="Risk filters"], input[type=search], select, [aria-label="Decision filters"]');
    expect(await controls.evaluateAll(nodes => nodes.map(node => node.getAttribute("aria-label")))).toEqual(
      ["Risk filters", "Search skills, authors, or threats", "Review status", "Sort skills", "Decision filters"]);
    await expect(list.getByRole("columnheader")).toHaveText(["Skill", "Issue", "Risk", "Affected users", "Review", "Action"]);
    const critical = list.getByRole("row").filter({ hasText: "release-helper" });
    await expect(critical.getByRole("cell").first()).toContainText("Publisher · Release Engineering");
    await expect(critical.getByRole("cell").nth(1)).toHaveText(state.rows[0].label_headline!);
    await expect(critical.getByRole("cell").last()).toContainText(action);
    await inventory.screenshot({ path: info.outputPath("skills-inventory-actions.png"), animations: "disabled" });

    const latest = () => state.reads.filter(url => url.pathname.endsWith("/skills") && url.searchParams.has("decision")).at(-1)!.searchParams;
    await inventory.getByRole("button", { name: "Critical", exact: true }).click();
    await expect(list.locator("tbody tr")).toHaveCount(2);
    await expect.poll(() => latest().get("risk")).toBe("critical");
    await inventory.getByRole("button", { name: "All risk", exact: true }).click();
    await expect(list.locator("tbody tr")).toHaveCount(7);
    const status = inventory.getByRole("combobox", { name: "Review status" });
    await status.selectOption("fix_needed");
    await expect(list.locator("tbody tr")).toHaveCount(2);
    await expect.poll(() => latest().get("risk")).toBe("critical");
    await status.selectOption("no_action_needed");
    await expect(list.locator("tbody tr td:first-child strong")).toHaveText(["deploy-tools", "meeting-notes", "docs", "shared-skill"]);
    expect(latest().get("status")).toBe("no_action_needed");
    await inventory.getByRole("button", { name: "High", exact: true }).click();
    await expect(list.locator("tbody tr td:first-child strong")).toHaveText(["deploy-tools"]);
    await inventory.getByRole("button", { name: "Clear filters" }).click();

    await inventory.getByRole("tab", { name: "Codex 5" }).click();
    const search = inventory.getByRole("searchbox", { name: "Search skills, authors, or threats" });
    await expect(search).toHaveAttribute("placeholder", "Search skills, authors, or threats");
    await search.fill("docs");
    await inventory.getByRole("button", { name: "Not assessed" }).click();
    const incomplete = inventory.getByRole("button", { name: "Incomplete coverage" });
    await incomplete.click();
    await expect.poll(() => [latest().get("risk"), latest().get("coverage")]).toEqual(["unknown", "incomplete"]);
    await incomplete.click();
    await expect.poll(() => latest().has("coverage")).toBe(false);
    await status.selectOption("fix_needed");
    await inventory.getByRole("button", { name: "Approved 0" }).click();
    const coverage = page.getByRole("region", { name: "Coverage", exact: true });
    await expect(coverage.getByText("1 of 7 bundles were only partly inspected.")).toBeVisible();
    await coverage.getByRole("button", { name: "View incomplete bundles" }).click();
    await expect(search).toBeFocused();
    await expect(search).toBeInViewport();
    await expect(incomplete).toHaveAttribute("aria-pressed", "true");
    await expect(list.locator("tbody tr td:first-child strong")).toHaveText(["uncollected"]);
    expect(Object.fromEntries(latest())).toEqual({ agent: "", decision: "all", q: "", risk: "all", coverage: "incomplete", limit: "20", sort: "critical_first" });
    await inventory.getByRole("button", { name: "Clear filters" }).click();

    await page.setViewportSize({ width: 320, height: 640 });
    const review = critical.getByRole("button", { name: "Review release-helper", exact: true });
    await review.click();
    await expect(page.getByRole("dialog")).toHaveAccessibleDescription("Agent · Codex | Publisher · Release Engineering");
    await page.keyboard.press("Escape");
    const cells = critical.getByRole("cell");
    const labels = await cells.evaluateAll(nodes => nodes.slice(1).map(node => getComputedStyle(node, "::before").content));
    expect(labels).toEqual(["Issue", "Risk", "Affected users", "Review", "Action"].map(label => `"${label}"`));
    const boxes = await cells.evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().toJSON()));
    expect(boxes.slice(1).every((cell, i) => cell.top >= boxes[i].bottom - 1)).toBe(true);
    const trigger = critical.getByRole("button", { name: "Draft user notice" });
    await trigger.scrollIntoViewIfNeeded();
    await expect(trigger).toBeInViewport({ ratio: 1 });
    expect(await list.evaluate(node => node.parentElement!.scrollWidth <= node.parentElement!.clientWidth)).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await trigger.click();
    await expect(page.getByRole("textbox", { name: "Notification draft" })).toHaveValue(new RegExp(notice));
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
  });
});

test.describe("skill history", () => {
  test.use({ hasTouch: true, timezoneId: "America/Los_Angeles" });

  // The plot remounts per measure and its container measures itself again, replacing the columns.
  // Hover only once the column's position has held across two reads.
  async function hoverColumn(page: Page, column: Locator) {
    let box: Awaited<ReturnType<Locator["boundingBox"]>> = null;
    await expect(async () => {
      const first = await column.boundingBox();
      await page.waitForTimeout(100);
      box = await column.boundingBox();
      expect(first).not.toBeNull();
      expect(box).toEqual(first);
    }).toPass();
    await page.mouse.move(box!.x + box!.width / 2, box!.y + box!.height / 2);
  }

  test("selects a measure without refetching and reads all UTC days on desktop and phone", async ({ page }, info) => {
    await skillReviewApi(page);
    let requests = 0;
    await page.route("**/api/v1/inventory/skills/history", route => {
      requests++;
      return route.fulfill({ json: { days: skillDays } });
    });
    await page.goto("/ai-skills");
    const card = page.getByRole("region", { name: "Skill assessment summary" });
    const need = card.getByRole("button", { name: /^Need action/ });
    const scanned = card.getByRole("button", { name: /^Skills scanned/ });
    const chart = card.getByRole("application");
    const tooltip = chart.getByRole("status");
    await expect(need).toHaveAttribute("aria-pressed", "true");
    await expect(scanned).toHaveAttribute("aria-pressed", "false");
    await expect(chart).toHaveAccessibleName("Need action, daily skill count over the last 30 UTC days");
    const columns = chart.locator(".recharts-bar-rectangle path");
    await expect(columns).toHaveCount(skillDays.filter(day => (day.need_action ?? 0) > 0).length);
    const firstButton = (await need.boundingBox())!;
    expect(firstButton.x + firstButton.width).toBeLessThan((await chart.boundingBox())!.x);
    await hoverColumn(page, columns.last());
    await expect(tooltip).toContainText("Oct 1, 2026 UTC");
    await expect(tooltip).toContainText("2 skills");
    await card.screenshot({ path: info.outputPath("skills-trend-chart.png"), animations: "disabled" });

    await scanned.focus();
    await scanned.press("Space");
    await expect(scanned).toHaveAttribute("aria-pressed", "true");
    await expect(need).toHaveAttribute("aria-pressed", "false");
    await expect(chart).toHaveAccessibleName("Skills scanned, daily skill count over the last 30 UTC days");
    // The plot remounts per measure; wait for the new columns before hovering one.
    await expect(columns).toHaveCount(skillDays.filter(day => (day.scanned ?? 0) > 0).length);
    // Leave the pointer over the last day while navigating from the first by keyboard.
    await hoverColumn(page, columns.last());
    await expect(tooltip).toContainText("Oct 1, 2026 UTC");
    await scanned.press("Tab");
    await expect(chart).toBeFocused();
    await expect(tooltip).toContainText("Sep 2, 2026 UTC");
    await expect(tooltip).toContainText("No record");
    await chart.press("ArrowRight");
    await expect(tooltip).toContainText("Sep 3, 2026 UTC");
    await expect(tooltip).toContainText("3 skills");
    await card.getByText("View daily counts").click();
    const table = card.getByRole("table");
    await expect(table).toHaveAccessibleName("Skills scanned daily counts");
    await expect(table.locator("tbody tr")).toHaveCount(30);
    await expect(table.getByRole("row", { name: "Sep 2, 2026 UTC No record" })).toBeVisible();
    await expect(table.getByRole("row", { name: "Oct 1, 2026 UTC 6 skills" })).toBeVisible();
    await need.click();
    await expect(table).toHaveAccessibleName("Need action daily counts");
    await expect(table.getByRole("row", { name: "Sep 3, 2026 UTC 0 skills" })).toBeVisible();
    await card.getByText("View daily counts").click();
    expect(requests).toBe(1);

    await page.setViewportSize({ width: 320, height: 800 });
    await chart.scrollIntoViewIfNeeded();
    const plot = (await chart.boundingBox())!;
    const buttons = (await card.getByRole("group", { name: "History measure" }).boundingBox())!;
    expect(buttons.y + buttons.height).toBeLessThan(plot.y);
    expect(plot.height).toBe(192);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    const lastColumn = (await columns.last().boundingBox())!;
    await page.touchscreen.tap(lastColumn.x + lastColumn.width / 2, lastColumn.y + lastColumn.height / 2);
    await expect(tooltip).toContainText("Oct 1, 2026 UTC");
    await expect(tooltip).toContainText("2 skills");
    await expect(tooltip).toBeInViewport({ ratio: 1 });
    await card.screenshot({ path: info.outputPath("skills-trend-phone.png"), animations: "disabled" });
  });

  test("keeps the figures during loading and errors, and shows an isolated record after retry", async ({ page }) => {
    await skillReviewApi(page);
    const emptyDays = skillDays.map(({ day }) => ({ day, scanned: null, need_action: null }));
    const sparseDays = emptyDays.map((row, i) => i === 17 ? { ...row, scanned: 1, need_action: 0 } : row);
    let response: "error" | "empty" | "sparse" = "error";
    let release!: () => void;
    const pending = new Promise<void>(resolve => { release = resolve; });
    await page.route("**/api/v1/inventory/skills/history", async route => {
      await pending;
      return response === "error" ? route.fulfill({ status: 503, json: { error: { message: "History unavailable" } } })
        : route.fulfill({ json: { days: response === "empty" ? emptyDays : sparseDays } });
    });
    await page.goto("/ai-skills");
    const card = page.getByRole("region", { name: "Skill assessment summary" });
    await expect(card.getByRole("status")).toHaveText("Loading skill history…");
    await expect(card.getByRole("button", { name: "Need action 2 All Critical" })).toBeVisible();
    release();
    await expect(card.getByRole("alert")).toContainText("History unavailable");
    await expect(card.getByRole("button", { name: "Skills scanned 6 35 installations" })).toBeVisible();
    response = "empty";
    await card.getByRole("button", { name: /retry/i }).click();
    await expect(card.getByText("History starts after the next daily record.")).toBeVisible();
    await expect(card.getByRole("application")).toHaveCount(0);
    response = "sparse";
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    const chart = card.getByRole("application");
    const zeroLabel = chart.locator("text:not(.recharts-cartesian-axis-tick-value)").filter({ hasText: /^0$/ });
    await expect(zeroLabel).toBeVisible();
    await card.getByRole("button", { name: /^Skills scanned/ }).click();
    const column = chart.locator(".recharts-bar-rectangle path");
    await expect(column).toHaveCount(1);
    await hoverColumn(page, column);
    await expect(chart.getByRole("status")).toContainText("Sep 19, 2026 UTC");
    await expect(chart.getByRole("status")).toContainText("1 skill");
    response = "error";
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await expect(card.getByRole("alert")).toContainText("Skill history is stale");
    await expect(card.getByRole("alert")).toContainText("Last record: Sep 19, 2026 UTC");
    await expect(column).toBeVisible();
  });
});

test("skills record exact-version approval, clear decisions, reject failed saves, and preserve evidence", async ({ page }) => {
  const state = await skillReviewApi(page);
  await page.goto("/ai-skills");
  const list = page.getByRole("table", { name: "All skills", exact: true });
  const drawer = page.getByRole("dialog");
  const previousTrigger = list.getByRole("button", { name: "Review uncollected", exact: true });
  await previousTrigger.click();
  await expect(drawer.getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
  await drawer.getByText("More details", { exact: true }).click();
  await drawer.getByText("Coverage notes (1)", { exact: true }).click();
  await expect(drawer.getByText("Referenced input is missing from the bundle.", { exact: true })).toBeVisible();
  await expect(drawer.getByText("references/guide.md:12", { exact: true })).toBeVisible();
  await expect(drawer.getByText("Target: input.json", { exact: true })).toBeVisible();
  await expect(drawer.getByLabel("Risk score and risk level unavailable", { exact: true })).toHaveText("-/-");
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(previousTrigger).toBeFocused();
  const trigger = list.getByRole("button", { name: "Review release-helper", exact: true });
  await trigger.focus(); await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog", { name: "release-helper", exact: true })).toBeVisible();
  await expect(drawer).toContainText("Credential exfiltration");
  await expect(drawer.getByRole("button", { name: "Notify users for release-helper", exact: true })).toBeVisible();
  state.failSave = true;
  await drawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(drawer.getByRole("alert")).toContainText("Skill content changed");
  state.failSave = false;
  await drawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(drawer.getByRole("status")).toContainText("across all agents");
  await expect(drawer.getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
  await expect(drawer.getByRole("button", { name: /^Notify users for/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(list.getByRole("row").filter({ hasText: "release-helper" })).toContainText("Fix needed");
  await trigger.click();
  await drawer.getByRole("button", { name: "Clear decision", exact: true }).click();
  await expect(drawer.getByRole("status")).toContainText("decision cleared");
  await expect(drawer.getByRole("button", { name: "Notify users for release-helper", exact: true })).toBeVisible();
  expect(state.writes.map(body => body.approved)).toEqual([true, true, null]);
  expect(state.writes.every(body => body.sha256 === "1".repeat(64))).toBe(true);
  await page.setViewportSize({ width: 320, height: 600 });
  await drawer.getByText("More details", { exact: true }).click();
  const lists = drawer.locator("summary").filter({ hasText: /^(Installation locations|Coverage notes|Files|Other scanner matches) \(\d+\)$/ });
  await expect(lists).toHaveText(["Installation locations (8)", "Coverage notes (1)", "Files (2)", "Other scanner matches (1)"]);
  expect(await lists.evaluateAll(nodes => nodes.every(node => !node.parentElement!.hasAttribute("open")))).toBe(true);
  await lists.nth(0).click();
  await expect(drawer).toContainText("review-mac");
  await lists.nth(2).click();
  await expect(drawer.getByText("Bundle SHA-256", { exact: true })).toBeVisible();
  expect(await drawer.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  await drawer.getByRole("button", { name: "Close", exact: true }).scrollIntoViewIfNeeded();
  await expect(drawer.getByRole("button", { name: "Close", exact: true })).toBeInViewport();
  await drawer.getByRole("button", { name: "Close", exact: true }).click();
  await expect(trigger).toBeFocused();
});

test("skills list scored findings first and explain each unscored finding", async ({ page }, info) => {
  const { rows } = await skillReviewApi(page);
  const skill = rows[0];
  skill.scan_status = "partial";
  skill.risk_score = null;
  const legacy = scanDetail.report.issues[0];
  const rejected = { rule: "DE1", severity: "CRITICAL", scored: false, review: "disagreed", title: "Jev token in release notes", pattern: "Jev token in release notes",
    description: "The Jev token appears in a documentation example.", file: "SKILL.md", line: 8, remediation: "Review the example." };
  const gap = { rule: "AE1", severity: "INFO", scored: false, category: "Analysis Coverage", title: "Parser coverage gap",
    description: "The parser could not inspect the release script.", file: "scripts/release.sh", line: 0, remediation: "" };
  const scored = { ...legacy, scored: true, title: "Credential in a release log", description: "The script logs a credential.",
    line: 18, remediation: "Remove the credential from the log." };
  await page.route("**/api/v1/inventory/skills/" + skill.id, route => route.fulfill({ json: {
    ...scanDetail, ...skill, installations: scanDetail.installations,
    report: { ...scanDetail.report, complete: false, mode: "llm", issues: [rejected, { ...legacy, severity: "CRITICAL" }, gap, { ...scored, severity: "CRITICAL", remediation: "", title: "Jev credential in a release log" }, { ...scored, title: "Release log review" }, { ...rejected, file: scored.file }, { ...gap, line: 4 }] },
  } }));
  await page.goto("/ai-skills");
  await page.getByRole("table", { name: "All skills" }).getByRole("button", { name: "Review release-helper" }).click();
  const drawer = page.getByRole("dialog", { name: "release-helper" });
  const critical = drawer.getByRole("region", { name: "Critical findings" });
  const more = drawer.locator("details").filter({ has: page.locator("summary").getByText("More details", { exact: true }) });
  await expect(critical.getByRole("heading")).toHaveText("Critical findings (2)");
  await expect(critical).toContainText("Retained findings from an incomplete or outdated assessment.");
  await expect(drawer.getByRole("group", { name: "Assessment summary" }).locator("[data-slot=badge]"))
    .toHaveText(["Risk · Coverage incomplete", "Not assessed", "Coverage incomplete"]);
  const group = critical.locator(":scope > div > details");
  await expect(group).toHaveCount(1);
  await expect(group).toHaveAttribute("open", "");
  await expect(group.locator(":scope > summary")).toHaveText(`Critical${legacy.rule}2 matches`);
  const individual = group.locator("details");
  await expect(individual).not.toHaveAttribute("open");
  await individual.getByText("Show 2 individual matches", { exact: true }).click();
  await expect(individual.locator("dl").first().locator("dd")).toHaveText([`${legacy.file}:${legacy.line}`, legacy.title, legacy.description, legacy.remediation]);
  await expect(individual.locator("dl").last().locator("dd")).toHaveText([`${scored.file}:${scored.line}`, "Jev credential in a release log", scored.description]);
  await expect(critical).not.toContainText(rejected.title);
  await expect(more).not.toHaveAttribute("open");
  await expect(drawer.getByRole("region", { name: "Skill facts" })).toBeHidden();
  const decision = drawer.getByRole("region", { name: "Your decision" });
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 740 });
    expect((await critical.boundingBox())!.y).toBeLessThan((await decision.boundingBox())!.y);
    expect((await decision.boundingBox())!.y).toBeLessThan((await more.boundingBox())!.y);
    expect(await drawer.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    const approve = decision.getByRole("button", { name: "Approve", exact: true });
    await approve.scrollIntoViewIfNeeded();
    await expect(approve).toBeInViewport({ ratio: 1 });
  }
  await drawer.getByText("More details", { exact: true }).click();
  const panel = drawer.locator("details").filter({ has: page.locator(":scope > summary", { hasText: "Other scanner matches (5)" }) });
  await panel.locator(":scope > summary").click();
  const findings = panel.locator(":scope > div > div > details");
  await expect(findings).toHaveCount(3);
  const mixed = findings.first();
  await expect(mixed.locator(":scope > summary")).toHaveText(`High${scored.rule}2 matches`);
  await mixed.locator(":scope > summary").click();
  await mixed.getByText("Show 2 individual matches", { exact: true }).click();
  await expect(mixed.getByText("Not scored · rejected by AI review", { exact: true })).toBeVisible();
  await expect(findings.nth(1).locator("summary")).toContainText("Not scored · rejected by AI review");
  await expect(findings.nth(2).locator(":scope > summary")).toHaveText("InfoAE12 matchesNot scored · coverage gap");
  await findings.nth(1).locator("summary").click();
  await expect(findings.nth(1).getByText(rejected.title, { exact: true })).toBeVisible();
  await expect(findings.nth(1).getByText(rejected.description, { exact: true })).toBeVisible();
  await expect(findings.nth(1).getByText("Rejected · not counted")).toBeVisible();
  await expect(findings.nth(1).getByText("Scanner signal", { exact: true })).toHaveCount(0);
  await findings.nth(2).locator(":scope > summary").click();
  await findings.nth(2).getByText("Show 2 individual matches", { exact: true }).click();
  await expect(findings.nth(2).getByText("Coverage gap · not counted").first()).toBeVisible();
  await info.attach("skill-findings.png", { body: await panel.screenshot(), contentType: "image/png" });
});

async function skillNotificationApi(page: Page) {
  const installations = [
    { ...scanDetail.installations[0], sensor_id: sensor, hostname: "review-mac" },
    { ...scanDetail.installations[0], id: "installation-2", sensor_id: rootId, hostname: "review-linux" },
    { ...scanDetail.installations[0], id: "installation-3", sensor_id: sensor, version: "2" },
  ];
  const detail = { id: assessedSkill.id, items: installations.map(record => ({ id: record.sensor_id, name: record.hostname, versions: [record.version] })) };
  const state = { roles: ["security_analyst"], detail: detail as unknown, status: 200, reads: [] as URL[] };
  await mockApi(page, url => {
    if (url.pathname.endsWith("/roots")) return { json: { items: [], next_cursor: "" } };
    if (url.pathname.endsWith("/skills")) return { json: scanPage(url.searchParams.get("status"), url.searchParams.get("review")) };
    if (!url.pathname.endsWith("/devices")) {
      const row = scanRows.find(item => item.id === url.pathname.split("/").at(-1));
      return { json: { ...scanDetail, id: row?.id, name: row?.name, approval_status: row?.approval_status } };
    }
    state.reads.push(url);
    return { status: state.status, json: state.status === 200 ? state.detail : { error: { message: "Installations unavailable" } } };
  });
  await page.route("**/api/v1/auth/me", route => route.fulfill({ json: { user: {
    id: "operator", name: "Test operator", email: "test@example.invalid", roles: state.roles,
    tenant: { id: "tenant", name: "Test tenant", slug: "test" },
  } } }));
  return { state, detail, alerts: await alertApi(page) };
}

for (const width of [1440, 390]) {
  test(`skills notifications load recipients on demand and preview selected devices at ${width}px`, async ({ page }, info) => {
    const { state, alerts } = await skillNotificationApi(page);
    await page.setViewportSize({ width, height: width === 390 ? 640 : 900 });
    await page.goto("/ai-skills");
    await page.getByRole("table", { name: "All skills", exact: true }).getByRole("button", { name: `Review ${assessedSkill.name}`, exact: true }).click();
    const drawer = page.getByRole("dialog", { name: assessedSkill.name, exact: true });
    await expect(drawer).toContainText("Your decision · No decision");
    const trigger = drawer.getByRole("button", { name: `Notify users for ${assessedSkill.name}`, exact: true });
    await expect(trigger).toBeVisible();
    expect(state.reads).toHaveLength(0);
    expect(alerts.queries).toHaveLength(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await drawer.screenshot({ path: info.outputPath(`skills-notify-${width}.png`), animations: "disabled" });
    await trigger.click();
    const dialog = page.getByRole("dialog", { name: "Notify users", exact: true });
    await expect(dialog.getByRole("checkbox")).toHaveCount(2);
    expect(new Set(state.reads.map(url => url.pathname))).toEqual(new Set([`/api/v1/inventory/skills/${assessedSkill.id}/devices`]));
    const reads = state.reads.length;
    await expect(dialog.getByRole("checkbox", { name: /review-mac/ })).toHaveAccessibleName(/1, 2/);
    await expect(dialog.getByRole("checkbox").first()).toBeChecked();
    await expect(dialog.getByRole("checkbox").last()).toBeChecked();
    await expect(dialog).toContainText("Devices with this skill across the organization");
    await expect(dialog.getByLabel("Title", { exact: true })).toHaveValue(`Unapproved skill: ${assessedSkill.name}`);
    await expect(dialog.getByLabel("Instructions", { exact: true })).toHaveValue(/not approved by your organization/);
    await expect(dialog.getByLabel("Command (optional)", { exact: true })).toHaveCount(0);
    await dialog.getByRole("checkbox", { name: /review-linux/ }).uncheck();
    await expect(dialog.getByRole("button", { name: "Preview alert" })).toBeEnabled();
    await expect(dialog.getByRole("button", { name: "Preview alert" })).toBeInViewport({ ratio: 1 });
    expect(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    if (width === 390) {
      const scroll = dialog.getByTestId("endpoint-alert-scroll");
      expect(await scroll.evaluate(node => node.scrollHeight > node.clientHeight)).toBe(true);
      await scroll.evaluate(node => { node.scrollTop = node.scrollHeight; });
      await expect(dialog.getByLabel("Instructions", { exact: true })).toBeInViewport();
    }
    await dialog.screenshot({ path: info.outputPath(`skills-notify-compose-${width}.png`), animations: "disabled" });
    await dialog.getByRole("button", { name: "Preview alert" }).click();
    const preview = page.getByRole("dialog", { name: "Preview alert", exact: true });
    await expect(preview.getByRole("list", { name: "Selected devices" })).toHaveText("review-mac");
    expect(alerts.writes).toHaveLength(0);
    await preview.getByRole("button", { name: "Send to 1 device", exact: true }).click();
    await expect(page.getByRole("dialog", { name: "Alert details" })).toContainText("Pending receipt");
    expect(alerts.writes).toHaveLength(1);
    expect(alerts.writes[0]).toMatchObject({ csrf: "1", body: {
      application_id: `skill:${assessedSkill.id}`, sensor_ids: [sensor], command: "", installed_version: "", required_version: "",
    } });
    expect(alerts.queries[0].searchParams.get("application_id")).toBe(`skill:${assessedSkill.id}`);
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
    await trigger.click();
    await dialog.getByRole("button", { name: "View history", exact: true }).click();
    await expect(page.getByRole("list", { name: "Alert history" })).toContainText("1 sent");
    expect(state.reads.length).toBeGreaterThan(reads);
  });
}

test("skills notifications reject unavailable or mismatched recipients and keep read-only roles from sending", async ({ page }) => {
  const { state, detail, alerts } = await skillNotificationApi(page);
  state.status = 503;
  await page.goto("/ai-skills");
  await page.getByRole("table", { name: "All skills", exact: true }).getByRole("button", { name: `Review ${assessedSkill.name}`, exact: true }).click();
  const drawer = page.getByRole("dialog", { name: assessedSkill.name, exact: true });
  const trigger = drawer.getByRole("button", { name: `Notify users for ${assessedSkill.name}`, exact: true });
  await trigger.click();
  const dialog = page.getByRole("dialog", { name: "Notify users", exact: true });
  await expect(dialog.getByRole("alert")).toContainText("Could not load recipient devices");
  await expect(dialog.getByRole("button", { name: "Preview alert" })).toHaveCount(0);
  state.status = 200;
  for (const invalid of [{ ...detail, id: "another-skill" }, { ...detail, items: [{ id: null }] }]) {
    state.detail = invalid;
    await dialog.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(dialog.getByRole("alert")).toContainText("The skill devices response is incompatible");
    await expect(dialog.getByRole("button", { name: "Preview alert" })).toHaveCount(0);
  }
  state.detail = { ...detail, items: [] };
  await dialog.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Preview alert" })).toBeDisabled();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  state.detail = detail;
  state.roles = ["security_leadership"];
  await page.reload();
  await page.getByRole("table", { name: "All skills", exact: true }).getByRole("button", { name: `Review ${assessedSkill.name}`, exact: true }).click();
  await expect(drawer.getByRole("button", { name: /^Notify users for/ })).toHaveCount(0);
  await drawer.getByRole("button", { name: `View alerts for ${assessedSkill.name}`, exact: true }).click();
  const history = page.getByRole("dialog", { name: "Alerts", exact: true });
  await expect(history).toContainText("IT Admins and Security Analysts can send alerts");
  await expect(history.getByRole("button", { name: "New alert", exact: true })).toHaveCount(0);
  await expect(history.getByRole("checkbox")).toHaveCount(0);
  expect(alerts.writes).toHaveLength(0);
});

test("skills preserve read-only roles, pagination, disabled scanning, and unknown assessments", async ({ page }) => {
  const state = await skillReviewApi(page, "security_leadership");
  state.rows.push(...Array.from({ length: 49 }, (_, i) => ({ ...state.rows[0], id: `extra-${i}`, name: `extra-${i}`, scan_status: "stale", risk_score: null })));
  state.rows.at(-1)!.scan_status = "complete";
  state.rows.at(-1)!.risk_score = 99;
  await page.goto("/ai-skills");
  const list = page.getByRole("table", { name: "All skills", exact: true });
  await expect(list.locator("tbody tr")).toHaveCount(20);
  const high = page.getByRole("region", { name: "Skills that need action", exact: true });
  await expect(high.locator("tbody tr").first()).toContainText("extra-48");
  await expect(list.locator("tbody tr").first()).toContainText("extra-48");
  await expect(high.getByRole("button", { name: /^Review / })).toHaveCount(3);
  expect(state.reads.some(url => url.searchParams.has("cursor"))).toBe(false);
  await page.getByRole("button", { name: "Next page", exact: true }).click();
  await expect(list.locator("tbody tr")).toHaveCount(20);
  expect(state.reads.some(url => url.searchParams.get("cursor") === "20")).toBe(true);
  await list.getByRole("button", { name: /^Review / }).first().click();
  await expect(page.getByRole("dialog")).toContainText("An IT admin or security analyst");
  await expect(page.getByRole("dialog").getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Previous page", exact: true }).click();
  await expect(list.locator("tbody tr")).toHaveCount(20);
  expect(state.writes).toEqual([]);
  await page.route("**/api/v1/inventory/skills?*", route => route.fulfill({ json: { ...scanInventory, enabled: false, items: [], total: 0 } }));
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("Skill scanning is disabled", { exact: true })).toBeVisible();
  await expect(page.getByText("No skills reported", { exact: true })).toBeVisible();
  await expect(page.getByText("Showing 0 to 0 of 0 skills", { exact: true })).toBeVisible();
});

test.describe("skills page load", () => {
  test("opens with two list requests, shows counts before the inventory table, and pages by server cursor", async ({ page }) => {
    await page.clock.install({ time: new Date(stamp) });
    const state = await skillReviewApi(page);
    state.rows = Array.from({ length: 120 }, (_, i) => ({ ...state.rows[4], id: `skill-${String(i).padStart(3, "0")}`,
      name: `skill-${String(i).padStart(3, "0")}`, risk_score: i < 55 ? 100 - Math.floor(i / 5) : i < 110 ? 135 - i : null,
      scan_status: i < 110 ? "complete" : "stale", needs_attention: i < 55 }));
    const lists = () => state.reads.filter(url => url.pathname.endsWith("/skills")).map(url => Object.fromEntries(url.searchParams));
    // Hold the inventory table's response to show that nothing else waits for it.
    let release = () => {};
    const held = new Promise<void>(resolve => { release = resolve; });
    await page.route("**/api/v1/inventory/skills?*", async route => {
      if (!route.request().url().includes("risk=critical")) await held;
      await route.fallback();
    });
    await page.goto("/ai-skills");
    const summary = page.getByRole("region", { name: "Skill assessment summary" });
    const high = page.getByRole("region", { name: "Skills that need action", exact: true });
    const list = page.getByRole("table", { name: "All skills", exact: true });
    const inventory = page.getByRole("region", { name: "Skill inventory", exact: true });
    await expect(summary.getByRole("button", { name: /^Need action 55 / })).toBeVisible();
    await expect(summary.getByRole("button", { name: /^Skills scanned 110 / })).toBeVisible();
    await expect(page.getByRole("tab", { name: "All skills 120", exact: true })).toBeVisible();
    await expect(high.locator("tbody tr")).toHaveCount(50);
    await expect(inventory.getByText("Loading skills…")).toBeVisible();
    release();
    await expect(list.locator("tbody tr")).toHaveCount(20);
    await expect(inventory.getByText("Showing 1 to 20 of 120 skills", { exact: true })).toBeVisible();
    await expect(inventory.getByText("Page 1 of 6", { exact: true })).toBeVisible();
    expect(lists()).toEqual([
      { risk: "critical", sort: "critical_first" },
      { q: "", risk: "all", decision: "all", agent: "", sort: "critical_first", limit: "20" },
    ]);
    const pages = inventory.getByRole("group", { name: "Skill inventory pages" });
    await expect(pages.getByRole("button")).toHaveText(["Previous", "Next"]);
    await expect(pages.getByRole("button", { name: "Previous page" })).toBeDisabled();
    await pages.getByRole("button", { name: "Next page" }).click();
    await expect(inventory.getByText("Showing 21 to 40 of 120 skills", { exact: true })).toBeVisible();
    await expect(inventory.getByText("Page 2 of 6", { exact: true })).toBeVisible();
    await expect(list.locator("tbody tr").first()).toContainText("skill-020");
    await expect(list.locator("tbody tr td:nth-child(5) > div > span").nth(5)).toHaveText("Fix needed");
    // The 30-second refresh repeats only the two pages on screen.
    state.reads.length = 0;
    await page.clock.fastForward(30_000);
    await expect.poll(() => lists().map(query => query.cursor ?? "").sort()).toEqual(["", "20"]);
    for (let n = 3; n <= 6; n++) {
      await pages.getByRole("button", { name: "Next page" }).click();
      await expect(inventory.getByText(`Page ${n} of 6`, { exact: true })).toBeVisible();
    }
    await expect(inventory.getByText("Showing 101 to 120 of 120 skills", { exact: true })).toBeVisible();
    await expect(list.locator("tbody tr")).toHaveCount(20);
    await expect(list.locator("tbody tr").last()).toContainText("Not assessed");
    await expect(pages.getByRole("button", { name: "Next page" })).toBeDisabled();
    await pages.getByRole("button", { name: "Previous page" }).click();
    await expect(list.locator("tbody tr").first()).toContainText("skill-080");
    const sort = inventory.getByRole("combobox", { name: "Sort skills" });
    for (const [value, label] of [["name", "Skill name A to Z"], ["findings", "Most findings first"], ["coverage", "Lowest coverage first"], ["critical_first", "Review status, then risk"]]) {
      await sort.selectOption({ label });
      await expect.poll(() => lists().at(-1)?.sort).toBe(value);
      expect(lists().at(-1)).not.toHaveProperty("cursor");
      await expect(pages.getByText("Page 1 of 6")).toBeVisible();
    }
    // Filters restart from the first page of the filtered order.
    await page.getByRole("searchbox", { name: "Search skills, authors, or threats" }).fill("skill-11");
    await expect(list.locator("tbody tr")).toHaveCount(10);
    await expect(pages).toHaveCount(0);
    // More than one page of Critical skills pages on its own cursor.
    const actionPages = high.getByRole("group", { name: "Critical skill pages" });
    await actionPages.getByRole("button", { name: "Next page" }).click();
    await expect(high.locator("tbody tr")).toHaveCount(5);
    await expect(actionPages.getByText("Page 2 of 2", { exact: true })).toBeVisible();
    await expect(summary.getByRole("button", { name: /^Need action 55 / })).toBeVisible();
    await expect(list.locator("tbody tr")).toHaveCount(10);
  });
});

test("skills retain incomplete findings and recovery while rejecting incompatible inventory", async ({ page }) => {
  const state = await skillReviewApi(page);
  await page.goto("/ai-skills");
  const list = page.getByRole("table", { name: "All skills", exact: true });
  const row = state.rows[0];
  const drawer = page.getByRole("dialog");
  for (const scan_status of ["pending", "awaiting_upload", "queued", "running", "partial", "failed", "stale"]) {
    row.scan_status = scan_status; row.risk_score = null;
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    const entry = list.getByRole("row").filter({ hasText: "release-helper" });
    await expect(entry).toContainText("Not assessed");
    await entry.getByRole("button", { name: "Review release-helper", exact: true }).click();
    await drawer.getByText("More details", { exact: true }).click();
    await expect(drawer.getByLabel("Risk level", { exact: true })).toContainText("Risk level not set");
    await expect(drawer.getByLabel("Risk score and risk level unavailable", { exact: true })).toBeVisible();
    await drawer.getByText("Other scanner matches (1)", { exact: true }).click();
    await drawer.locator("summary", { hasText: "DE1" }).click();
    await expect(drawer.getByText("Credential exfiltration", { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
  }
  await page.route("**/api/v1/inventory/skills/" + row.id, route => route.fulfill({ json: { ...scanDetail, ...row, installations: scanDetail.installations,
    recovery: { code: "service_result_missing", message: "The assessment service finished, but a usable result was not published.", owner: "engineering" } } }));
  await list.getByRole("button", { name: "Review release-helper", exact: true }).click();
  await drawer.getByText("More details", { exact: true }).click();
  await expect(drawer.getByLabel("Assessment recovery")).toContainText("Recovery owner: OpenAIDR engineering and operations");
  await page.keyboard.press("Escape");
  await page.route("**/api/v1/inventory/skills?*", route => route.fulfill({ json: { ...scanInventory, agents: undefined, decisions: undefined } }));
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText(/Inventory response is incompatible/).first()).toBeVisible();
  await expect(list).toHaveCount(0);
});

test("skill analysis controls enforce admin editing without disclosing provider accounting", async ({ page }, testInfo) => {
  let settings = { mode: "off", model: "gpt-6-luna", pilot_size: 5, budget_usd: 5,
    measured_usd: 0.1234, reserved_usd: 0.5, remaining_usd: 4.3766, calls: 8, unpriced_calls: 1,
    pending: 0, running: 0, completed: 4, failed: 1, worker_available: true, key_configured: true };
  const writes: unknown[] = [];
  await mockApi(page, url => url.pathname.endsWith("/roots")
    ? { json: { items: [], next_cursor: "" } } : { json: scanPage(url.searchParams.get("status"), url.searchParams.get("review")) });
  await page.route("**/api/v1/inventory/skills/llm?action=rescan", route => route.fulfill({ json: { count: 5 } }));
  await page.route("**/api/v1/inventory/skills/llm", route => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON();
      writes.push(body);
      settings = body.action === "rescan" ? { ...settings, mode: "automatic", pending: body.count } : { ...settings, ...body };
    }
    return route.fulfill({ json: settings });
  });
  await page.goto("/ai-skills");
  const trigger = page.getByRole("button", { name: "AI scan", exact: true });
  await trigger.click();
  let dialog = page.getByRole("dialog", { name: "AI skill analysis" });
  await expect(dialog).not.toContainText(/GPT-6 Luna|gpt-6-luna|\bOpenAI\b|\$0\.1234/);
  await expect(dialog).toContainText("An IT admin can change scan settings.");
  await expect(dialog.getByRole("button", { name: "Run 5-bundle pilot" })).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Rescan all skills" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
  await page.route("**/api/v1/auth/me", route => route.fulfill({ json: { user: {
    id: "admin", name: "IT administrator", email: "admin@example.invalid", roles: ["it_admin"],
    tenant: { id: "tenant", name: "Synthetic inventory review", slug: "review" },
  } } }));
  await page.reload();
  await trigger.click();
  dialog = page.getByRole("dialog", { name: "AI skill analysis" });
  await expect(dialog.getByLabel("Total allowance (USD)")).toHaveCount(0);
  await expect(dialog).not.toContainText(/Measured cost|\$0\.50/);
  await dialog.getByRole("button", { name: "Run 5-bundle pilot" }).click();
  await expect(dialog.getByText("Pilot", { exact: true })).toBeVisible();
  expect(writes).toEqual([{ mode: "pilot" }]);
  await dialog.getByRole("button", { name: "Scan new and changed", exact: true }).click();
  await expect(dialog.getByText("New and changed skills", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Pause", exact: true })).toBeEnabled();
  await dialog.getByRole("button", { name: "Rescan all skills" }).click();
  await expect(dialog).toContainText("5 skills will be scanned again using the service allowance.");
  await expect(dialog).toContainText("Queuing a rescan also turns on automatic scanning for new and changed skills.");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  expect(writes).toEqual([{ mode: "pilot" }, { mode: "automatic" }]);
  await dialog.getByRole("button", { name: "Rescan all skills" }).click();
  await dialog.screenshot({ path: testInfo.outputPath("skill-rescan-confirmation.png"), animations: "disabled" });
  await dialog.getByRole("button", { name: "Confirm rescan" }).click();
  await expect(dialog).toContainText("0 running · 5 queued");
  expect(writes.at(-1)).toEqual({ action: "rescan", count: 5 });
  await page.screenshot({ path: testInfo.outputPath("skill-llm-controls-desktop.png"), animations: "disabled" });
  await page.setViewportSize({ width: 390, height: 680 });
  await dialog.getByRole("button", { name: "Pause", exact: true }).click();
  await expect(dialog.getByText("Paused", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await expect(dialog.getByRole("button", { name: "Run 5-bundle pilot" })).toBeEnabled();
  await expect.poll(async () => {
    const bounds = await dialog.boundingBox();
    return Boolean(bounds && bounds.x >= 0 && bounds.y >= 0 && bounds.x + bounds.width <= 390 && bounds.y + bounds.height <= 680);
  }).toBe(true);
  await dialog.getByRole("button", { name: "Close", exact: true }).scrollIntoViewIfNeeded();
  await expect(dialog.getByRole("button", { name: "Close", exact: true })).toBeInViewport();
  await page.screenshot({ path: testInfo.outputPath("skill-llm-controls-mobile.png"), animations: "disabled" });
  settings = { ...settings, key_configured: false, worker_available: false };
  await page.keyboard.press("Escape");
  await trigger.click();
  await expect(dialog).toContainText("Intelligence service required");
  await expect(dialog.getByRole("button", { name: "Run 5-bundle pilot" })).toBeDisabled();
  await expect(dialog.getByRole("button", { name: "Scan new and changed", exact: true })).toBeDisabled();
  await expect(dialog.getByRole("button", { name: "Rescan all skills" })).toBeDisabled();
});

const factRows = ["What it does", "When it gets used", "Runs scripts or changes files", "Where data goes", "Sign-ins it uses", "Acts without asking a person", "What could go wrong"];
async function skillLabelApi(page: Page) {
  type Label = { version: string; headline: string; level: string; action?: string; notice?: string | null };
  const row = (name: string, label: Label | undefined, extra: Record<string, unknown> = {}) => ({ ...assessedSkill, id: name, sha256: name, name,
    agents: ["WorkBuddy"], devices: 7, description: `Publisher text for ${name}.`, approval_status: "none", approval_updated_at: null,
    finding: { title: "Scanner finding title.", remediation: "Review the findings." }, label, label_status: undefined as string | undefined, ...extra,
    label_headline: label?.headline ?? null, label_level: label?.level ?? null,
    label_action: label?.action ?? null, label_notice: label?.notice ?? null });
  const state = { rows: [
    // Label levels opposite to the score bands: the score decides.
    row("wechat-article-search", { ...wechatLabel, level: "critical" }, { risk_score: 47 }),
    row("superset-orchestrate", supersetLabel, { devices: 1, agents: ["Paradev"] }),
    row("skill-installer", installerLabel, { devices: 11, agents: ["Codex"], scan_status: "partial", risk_score: null }),
    row("variance-analysis", varianceLabel, { needs_attention: false, risk_score: 85 }),
    row("fallback-skill", undefined, { description: "Formats release notes for the team." }),
  ] };
  await mockApi(page, url => {
    if (url.pathname.endsWith("/roots")) return { json: { items: [], next_cursor: "" } };
    if (url.pathname.endsWith("/skills")) {
      const risk = url.searchParams.get("risk");
      const items = risk === "action" ? state.rows.filter(item => item.needs_attention) : risk !== "critical" ? state.rows
        : state.rows.filter(item => item.scan_status === "complete" && item.risk_score !== null && item.risk_score > 80)
          .sort((a, b) => b.risk_score - a.risk_score || a.id.localeCompare(b.id));
      return { json: { ...scanInventory, items: items.map(({ label: _label, ...item }) => item), total: items.length,
        decisions: { total: items.length, approved: 0, none: items.length, checked_at: stamp } } };
    }
    const item = state.rows.find(entry => entry.id === url.pathname.split("/").at(-1))!;
    return { json: { ...scanDetail, id: item.id, name: item.name, sha256: item.id, scan_status: item.scan_status,
      approval_status: "none", approval_updated_at: null, metadata: { description: item.description },
      report: { ...scanDetail.report, score: item.risk_score ?? scanDetail.report.score, ...(item.label === undefined ? {} : { label: item.label, label_status: "complete" }), ...(item.label_status ? { label_status: item.label_status } : {}) } } };
  });
  await page.route("**/api/v1/auth/me", route => route.fulfill({ json: { user: { id: "reviewer", name: "Reviewer", roles: ["it_admin"], tenant: { id: "tenant", name: "Review", slug: "review" } } } }));
  return state;
}

test("critical skills show the label action and copy a plain-text draft user notice", async ({ page, context, browserName }, info) => {
  const { rows } = await skillLabelApi(page);
  const installer = rows.find(item => item.name === "skill-installer")!;
  const action = "Use Guardrail to review the repositories approved for skill installation.";
  const notice = "Install skills only from approved repositories.\nAsk IT when Guardrail shows <unapproved>.";
  Object.assign(installer, { scan_status: "complete", risk_score: 92,
    label_action: action.replace("Guardrail", "JeV"), label_notice: notice.replace("Guardrail", "JEV") });
  await page.goto("/ai-skills");
  const queue = page.getByRole("table", { name: "Skills that need action" });
  const target = queue.getByRole("row").filter({ hasText: installer.name });
  const fallback = "Review the critical findings, then approve or remove this version.";
  await expect(target).toContainText(action);
  await expect(target).not.toContainText(fallback);
  for (const name of ["variance-analysis", "fallback-skill"]) {
    const row = queue.getByRole("row").filter({ hasText: name });
    await expect(row).toContainText(fallback);
    await expect(row.getByRole("button", { name: "Draft user notice" })).toHaveCount(0);
  }
  await expect(queue).not.toContainText("No action needed.");
  await page.getByRole("region", { name: "Skills that need action", exact: true })
    .screenshot({ path: info.outputPath("skills-label-action.png"), animations: "disabled" });

  await page.setViewportSize({ width: 320, height: 640 });
  await context.grantPermissions(browserName === "webkit" ? ["clipboard-read"] : ["clipboard-read", "clipboard-write"]);
  const trigger = target.getByRole("button", { name: "Draft user notice" });
  await trigger.focus();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Draft user notice" });
  await expect(dialog).toHaveAccessibleDescription(installer.name);
  const draft = dialog.getByRole("textbox", { name: "Notification draft" });
  const original = `Subject: Action needed for skill-installer\n\nThis guidance applies to skill-installer in Codex.\n${notice}`;
  await expect(draft).toHaveValue(original);
  await expect(dialog.getByRole("status")).toHaveText("Copy only after checking who uses this skill.");
  await expect(dialog).toBeInViewport({ ratio: 1 });
  expect(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  const copy = dialog.getByRole("button", { name: "Copy draft", exact: true });
  const edited = original + "\nContact IT for the approved list.";
  await draft.fill(edited);
  await copy.click();
  await expect(dialog.getByRole("status")).toHaveText("Draft copied.");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(edited);
  await page.evaluate(() => Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined }));
  await copy.click();
  await expect(dialog.getByRole("status")).toHaveText("Draft selected. Use your keyboard to copy it.");
  await expect(draft).toBeFocused();
  expect(await draft.evaluate((node: HTMLTextAreaElement) => [node.selectionStart, node.selectionEnd])).toEqual([0, edited.length]);
  await page.keyboard.press("Escape");
  await trigger.click();
  await expect(draft).toHaveValue(original);
  await expect(dialog.getByRole("status")).toHaveText("Copy only after checking who uses this skill.");
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
});

test("skill details reveal the AI fact label and its evidence within the dialog", async ({ page }, info) => {
  await skillLabelApi(page);
  await page.goto("/ai-skills");
  const high = page.getByRole("region", { name: "Skills that need action", exact: true });
  const list = page.getByRole("table", { name: "All skills", exact: true });
  await expect(list.getByRole("row").filter({ hasText: "wechat-article-search" })).toContainText(wechatLabel.headline);
  await expect(list.getByRole("row").filter({ hasText: "wechat-article-search" })).not.toContainText("Publisher text for");
  await expect(list.getByRole("row").filter({ hasText: "fallback-skill" }).getByRole("cell").nth(1)).toHaveText("Scanner finding title.");
  // Risk and review status follow the score band, whatever level the label carries (critical at 47, low at 85).
  const riskCell = (name: string, cell = 2) => list.getByRole("row").filter({ hasText: name }).getByRole("cell").nth(cell);
  await expect(riskCell("wechat-article-search")).toHaveText("47/100Medium");
  await expect(riskCell("wechat-article-search", 4)).toContainText("No action needed");
  await expect(riskCell("variance-analysis")).toHaveText("85/100Critical");
  await expect(riskCell("variance-analysis", 4)).toContainText("Fix needed");
  await expect(high.getByRole("row").filter({ hasText: "variance-analysis" })).toContainText("85/100Critical");
  await expect(riskCell("fallback-skill")).toContainText("85");
  await expect(riskCell("fallback-skill")).toContainText("Critical");
  await expect(high).not.toContainText(wechatLabel.headline);
  await expect(high).toContainText("Scanner finding title.");
  const drawer = page.getByRole("dialog");
  const facts = drawer.getByRole("region", { name: "Skill facts" });
  await list.getByRole("button", { name: "Review wechat-article-search", exact: true }).click();
  await drawer.getByText("More details", { exact: true }).click();
  await expect(drawer).toHaveAccessibleDescription("Agent · WorkBuddy");
  await expect(drawer.getByLabel("Risk level", { exact: true })).toHaveText("MediumFrom the scanner score");
  await expect(drawer.getByText("Risk 47/100 · Medium", { exact: true })).toBeVisible();
  await expect(drawer).not.toContainText(wechatLabel.level_reason);
  await expect(drawer.getByRole("note", { name: "Risk for your company" })).toContainText(wechatLabel.headline);
  await expect(facts.getByRole("group")).toHaveText(factRows.map(name => new RegExp(name.replace(/[()]/g, "\\$&"))));
  const dataFlow = facts.getByRole("group", { name: "Where data goes" });
  await expect(dataFlow).toHaveAttribute("data-main-risk", "true");
  await expect(dataFlow).toContainText("Main risk · Sends data outside");
  await expect(facts.locator("[data-main-risk]")).toHaveCount(1);
  await expect(facts.getByRole("group", { name: "Runs scripts or changes files" })).toContainText("Runs a script");
  await expect(facts.getByRole("group", { name: "Sign-ins it uses" })).toContainText("None found");
  await expect(facts.getByRole("group", { name: "What could go wrong" })).toContainText(`Example${wechatLabel.rows.scenario.text}`);
  const quote = drawer.getByText("“https://weixin.sogou.com/weixin”", { exact: true });
  await expect(quote).toBeHidden();
  await drawer.getByText("Evidence", { exact: true }).click();
  await expect(quote).toBeVisible();
  await expect(drawer.getByText("scripts/sogou_search.py:14", { exact: true })).toBeVisible();
  await drawer.getByText("Other scanner matches (1)", { exact: true }).click();
  await drawer.locator("summary", { hasText: "DE1" }).click();
  await expect(drawer.locator("dd").getByText("Credential exfiltration", { exact: true })).toBeVisible();
  const approve = drawer.getByRole("button", { name: "Approve", exact: true });
  await expect(approve).toBeEnabled();
  expect((await approve.boundingBox())!.y).toBeLessThan((await facts.boundingBox())!.y);
  await expect(drawer.getByRole("region", { name: "Your decision" })).toContainText("It does not block the skill");
  for (const width of [1440, 768, 390]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await drawer.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    // Every status chip stays inside its row.
    expect(await facts.evaluate(node => [...node.querySelectorAll("[role=group]")].every(row => [...row.querySelectorAll("[data-slot=badge]")]
      .every(chip => { const outer = row.getBoundingClientRect(), inner = chip.getBoundingClientRect(); return inner.left >= outer.left && inner.right <= outer.right + 0.5 && chip.scrollWidth <= chip.clientWidth + 1; })))).toBe(true);
    await drawer.screenshot({ path: info.outputPath(`skill-fact-label-wechat-${width}.png`), animations: "disabled" });
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.keyboard.press("Escape");

  await list.getByRole("button", { name: "Review superset-orchestrate", exact: true }).click();
  await drawer.getByText("More details", { exact: true }).click();
  await expect(drawer).toHaveAccessibleDescription("Agent · Paradev");
  await expect(facts.getByRole("group", { name: "Acts without asking a person" })).toHaveAttribute("data-main-risk", "true");
  await expect(facts.getByRole("group", { name: "Acts without asking a person" })).toContainText("Main risk · Acts without a person");
  await expect(drawer.getByLabel("Risk level", { exact: true })).toHaveText("CriticalFrom the scanner score");
  await page.keyboard.press("Escape");

  await list.getByRole("button", { name: "Review skill-installer", exact: true }).click();
  await drawer.getByText("More details", { exact: true }).click();
  await expect(drawer.getByRole("note", { name: "Risk for your company" })).toContainText(installerLabel.headline);
  await expect(drawer).not.toContainText(installerLabel.action);
  await expect(drawer).not.toContainText(installerLabel.notice);
  await expect(drawer.getByLabel("Risk level", { exact: true })).toContainText("Risk level not set");
  await expect(drawer).toContainText("The behavior below is known; the risk level is not.");
  await expect(facts.getByRole("group", { name: "Runs scripts or changes files" })).toContainText("Main risk · Adds skills to the agent");
  await drawer.getByText("Evidence", { exact: true }).click();
  await expect(drawer.getByRole("listitem").filter({ hasText: "scripts/github_utils.py" })).toContainText("location unverified");
  await page.keyboard.press("Escape");

  await list.getByRole("button", { name: "Review variance-analysis", exact: true }).click();
  await drawer.getByText("More details", { exact: true }).click();
  await expect(drawer.getByLabel("Risk level", { exact: true })).toHaveText("CriticalFrom the scanner score");
  await expect(drawer.getByText("Risk 85/100 · Critical", { exact: true })).toBeVisible();
  await expect(facts.locator("[data-main-risk]")).toHaveCount(0);
  await expect(drawer.getByText("Main risk", { exact: false })).toHaveCount(0);
  await expect(facts.getByRole("group", { name: "Runs scripts or changes files" })).toContainText("None found");
  await expect(facts.getByRole("group", { name: "Acts without asking a person" })).toContainText("Not established");
  await drawer.screenshot({ path: info.outputPath("skill-fact-label-variance-1440.png"), animations: "disabled" });
});

test("skill details without a valid fact label show the honest fallback and never invent risk", async ({ page }, info) => {
  const state = await skillLabelApi(page);
  await page.goto("/ai-skills");
  const list = page.getByRole("table", { name: "All skills", exact: true });
  const drawer = page.getByRole("dialog");
  const facts = drawer.getByRole("region", { name: "Skill facts" });
  const fallback = state.rows.find(item => item.id === "fallback-skill")!;
  const invalid = [
    undefined,
    { ...wechatLabel, version: "skill-label.2" },
    { ...installerLabel, version: "skill-label.1" },
    { ...installerLabel, notice: null },
    { ...installerLabel, level: "medium" },
    { ...supersetLabel, level: "high", main_risk: null },
    { ...wechatLabel, rows: { ...wechatLabel.rows, credentials: { ...wechatLabel.rows.credentials, status: "found", chip: "Uses sign-in" } } },
    { ...wechatLabel, main_risk: "credentials" },
    { ...wechatLabel, extra: true },
  ];
  for (const label of invalid) {
    fallback.label = label;
    await list.getByRole("button", { name: "Review fallback-skill", exact: true }).click();
    await drawer.getByText("More details", { exact: true }).click();
    await expect(drawer.getByRole("note", { name: "Risk for your company" })).toContainText("AI fact label not generated yet for this version.");
    await expect(drawer.getByLabel("Risk level", { exact: true })).toContainText("Critical");
    await expect(drawer.getByLabel("Risk level", { exact: true })).toContainText("From the scanner score");
    const purpose = facts.getByRole("group", { name: "What it does" });
    await expect(purpose).toContainText("Formats release notes for the team.");
    await expect(purpose).toContainText("Publisher description, unverified");
    for (const name of factRows.slice(1)) await expect(facts.getByRole("group", { name })).toContainText("Not established");
    await expect(facts.locator("[data-main-risk]")).toHaveCount(0);
    await expect(drawer.getByText("Main risk", { exact: false })).toHaveCount(0);
    await expect(drawer.getByText("Example", { exact: true })).toHaveCount(0);
    await expect(drawer).not.toContainText(wechatLabel.headline);
    if (!label) {
      await drawer.getByText("Evidence", { exact: true }).click();
      await expect(drawer.getByRole("listitem").filter({ hasText: "Credential exfiltration" })).toContainText("scripts/release.sh:12");
      await drawer.screenshot({ path: info.outputPath("skill-fact-label-fallback-1440.png"), animations: "disabled" });
    }
    await page.keyboard.press("Escape");
  }
  fallback.label = undefined; fallback.label_status = "pending";
  await list.getByRole("button", { name: "Review fallback-skill", exact: true }).click();
  await drawer.getByText("More details", { exact: true }).click();
  await expect(drawer.getByRole("note", { name: "Risk for your company" })).toHaveText(/AI fact label is being generated for this version\.$/);
  await expect(facts.locator("[data-main-risk]")).toHaveCount(0);
  await expect(facts.getByRole("group", { name: "Where data goes" })).toContainText("Not established");
});
