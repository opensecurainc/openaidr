import { test, expect, type Page } from "./dialog-fixture";

const stamp = "2026-11-11T12:00:00Z";
const kinds = ["mcp", "plugin", "npm", "python"];
function component(id: string, type: string, name: string, level = "high") {
  return { id, type, name, component_count: 1, bundled_by: "", packages: [] as string[], catalog_only: false, computer_count: 3,
    installed_with: ["Codex"], decision: "pending", retained: false, last_seen_at: stamp, action: ["npm", "python"].includes(type) ? `Update ${name}` : "Review access",
    risk: { kind: ["npm", "python"].includes(type) ? "Vulnerability" : "Capability", level,
      reason: type === "plugin" ? "Can access email" : "A reported security risk needs review", evidence: [], findings: [] },
    computers: [{ id: "computer", hostname: "engineering-mac" }],
    instances: [{ name, version: "1.0", path: "/Users/alex/very-long-project-name/node_modules/example/package", hostname: "engineering-mac", publisher: "Example publisher", metadata: {}, root_status: "ok", last_seen_at: stamp }] };
}
async function mock(page: Page, role = "it_admin", extraCount = 0) {
  const packages = ["tar", "undici", ...Array.from({ length: 118 }, (_, i) => `bundled-dependency-${i}`)];
  const base = component("npm", "npm", "npm CLI", "critical");
  const bundle = { ...base, bundled_by: "npm CLI", component_count: packages.length, packages, retained: true,
    risk: { ...base.risk, findings: [
      { id: "GHSA-tar", summary: "node-tar: Decompression/parse DoS via unlimited input", severity: "critical", package: "tar", version: "7.0.0", fixed_versions: ["7.5.2"] },
      { id: "GHSA-undici", summary: "undici request smuggling", severity: "medium", package: "undici", version: "6.1.0" }] } };
  const certifiBase = component("python", "python", "certifi", "critical");
  const certifi = { ...certifiBase, risk: { ...certifiBase.risk, findings: [
    { id: "GHSA-ca", summary: "certifi bundles emSign root CAs with compromised intermediate CA keys", severity: "critical", package: "certifi", version: "2024.2.2" }] } };
  const mailDescription = "Search and send email from your inbox.";
  const mailBase = component("plugin", "plugin", "Mail tools");
  const mail = { ...mailBase, instances: [{ ...mailBase.instances[0], metadata: { description: mailDescription } }],
    risk: { ...mailBase.risk, evidence: [{ rule: "email-access", description: mailDescription, reason: "Can access email" }] } };
  const atlassianBase = component("mcp", "mcp", "atlassian", "unknown");
  const atlassian = { ...atlassianBase, installed_with: [] as string[], instances: [{ ...atlassianBase.instances[0], path: "/Users/alex/.claude.json" }] };
  const sdkBase = component("sdk", "npm", "codeburn", "high");
  const codeburn = { ...sdkBase, bundled_by: "codeburn", packages: ["@modelcontextprotocol/sdk", "hono"], component_count: 2,
    risk: { ...sdkBase.risk, findings: [{ id: "CVE-2026-104850", summary: "MCP TypeScript SDK: OAuth client could send credentials to an authorization server chosen by the MCP server",
      severity: "high", package: "@modelcontextprotocol/sdk", version: "1.29.0", fixed_versions: ["1.31.0"] }] } };
  const pypdfBase = component("pypdf", "python", "pypdf", "high");
  const pypdf = { ...pypdfBase, risk: { ...pypdfBase.risk, findings: [
    { id: "GHSA-p1", summary: "Denial of service when parsing malformed tokens", severity: "high", package: "pypdf", version: "4.0.0", fixed_versions: ["4.1.0"] },
    { id: "GHSA-p2", summary: "Possible large memory usage when retrieving Roman page labels", severity: "medium", package: "pypdf", version: "4.0.0", fixed_versions: ["4.2.0"] }] } };
  const loaderBase = component("loader", "python", "pathloader", "medium");
  const loader = { ...loaderBase, risk: { ...loaderBase.risk, findings: [
    { id: "GHSA-sp", summary: "Uncontrolled search path element when tokens are sent to the plugin loader", severity: "medium", package: "pathloader", version: "1.0" }] } };
  const logBase = component("logkit", "python", "logkit", "medium");
  const logkit = { ...logBase, risk: { ...logBase.risk, findings: [
    { id: "GHSA-lg", summary: "Exposure of password in log files", severity: "medium", package: "logkit", version: "1.0" },
    { id: "GHSA-lf", summary: "Incorrect log rotation", severity: "low", package: "logkit", version: "1.0", fixed_versions: ["1.5"] }] } };
  const rows = [bundle, certifi, mail, pypdf, loader, logkit, component("browser", "plugin", "Browser tools"), atlassian, codeburn,
    { ...component("catalog", "plugin", "Marketplace-only tools", "unknown"), catalog_only: true, computer_count: 0 }];
  rows.push(...Array.from({ length: extraCount }, (_, i) => component(`extra-${i}`, "mcp", `Extra ${i}`, "unknown")));
  let failSave = false, failRead = false;
  let summaryResponse = (summary: Record<string, unknown>): unknown => summary;
  const requests: URL[] = [];
  await page.clock.setFixedTime(new Date(stamp));
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("auth/me")) return route.fulfill({ json: { user: { id: "test", name: "Reviewer", email: "reviewer@example.invalid", roles: [role], tenant: { id: "tenant", name: "Design test tenant", slug: "test" } } } });
    if (!url.pathname.includes("inventory/supply-chain")) return route.fulfill({ status: 503, json: { error: { message: "Unavailable" } } });
    requests.push(url);
    if (route.request().method() === "PUT") {
      if (failSave) return route.fulfill({ status: 503, json: { error: { message: "Unavailable" } } });
      const row = rows.find((r) => r.id === url.pathname.split("/").at(-2))!;
      const value = route.request().postDataJSON().approved;
      row.decision = value === null ? "pending" : value ? "approved" : "rejected";
      return route.fulfill({ json: { id: row.id, approved: value } });
    }
    if (failRead) return route.fulfill({ status: 503, json: { error: { message: "Unavailable" } } });
    if (!url.pathname.endsWith("supply-chain")) return route.fulfill({ json: rows.find((r) => r.id === url.pathname.split("/").at(-1)) });
    const q = url.searchParams, installed = rows.filter((r) => !r.catalog_only);
    const high = installed.filter((r) => ["critical", "high"].includes(r.risk.level));
    const filteredHigh = high.filter((r) => (q.get("high_type") === "all" || q.get("high_type") === r.type) && r.name.toLowerCase().includes((q.get("q") || "").toLowerCase()));
    const filtered = rows.filter((r) => r.type === q.get("type") && (!r.catalog_only || q.get("catalog") === "true") && (q.get("decision") === "all" || q.get("decision") === r.decision));
    return route.fulfill({ json: summaryResponse({ items: filtered.slice(Number(q.get("offset")), Number(q.get("offset")) + 50), total: filtered.length, offset: Number(q.get("offset")),
      counts: Object.fromEntries(kinds.map((kind) => [kind, Object.fromEntries(["all", "pending", "approved", "rejected"].map((state) => [state, installed.filter((r) => r.type === kind && (state === "all" || state === r.decision)).reduce((sum, r) => sum + r.component_count, 0)]))])),
      high_risk: filteredHigh.slice(0, Number(q.get("high_limit"))), high_total: filteredHigh.length,
      high_counts: Object.fromEntries(kinds.map((kind) => [kind, high.filter((r) => r.type === kind).length])), catalog_count: 252,
      scan_failures: [{ id: "scan", root: "/Users/alex/project/node_modules", hostname: "engineering-mac", status: "error", message: "Package scan failed" }], updated_at: stamp }) });
  });
  return { requests, failSave: (value: boolean) => { failSave = value; }, failRead: (value: boolean) => { failRead = value; },
    summaryResponse: (transform: typeof summaryResponse) => { summaryResponse = transform; } };
}
const all = (page: Page) => page.getByRole("region", { name: "All components", exact: true });
const high = (page: Page) => page.getByRole("region", { name: "High-risk components", exact: true });
async function noOverflow(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();
  const clipped = await page.getByRole("main").getByRole("button").evaluateAll((buttons) => buttons.filter((button) => {
    const r = button.getBoundingClientRect();
    return r.width > 0 && (r.left < 0 || r.right > window.innerWidth + 1 || button.scrollWidth > button.clientWidth + 1);
  }).map((button) => button.textContent));
  expect(clipped).toEqual([]);
}

test("full-data hierarchy, filters, real decision requests, Undo, catalogs and evidence", async ({ page }, info) => {
  const api = await mock(page);
  await page.goto("/ai-supply-chain");
  await expect(high(page).getByRole("button", { name: "npm CLI", exact: true })).toBeVisible();
  await expect(high(page).getByRole("button", { name: "Browser tools", exact: true })).toHaveCount(0);
  await high(page).getByRole("button", { name: "Show more (3)" }).click();
  await expect(high(page).getByRole("button", { name: "Browser tools", exact: true })).toBeVisible();
  await high(page).getByRole("button", { name: "Show top 3 only" }).click();
  await expect(high(page).getByText("Comes with npm CLI")).toBeVisible();
  await expect(high(page).getByText("120 bundled packages · Affected: tar, undici", { exact: true })).toBeVisible();
  await expect(high(page).getByText(/bundled-dependency-0/)).toHaveCount(0);
  await page.getByRole("textbox", { name: "Search high-risk components" }).fill("certifi");
  await expect(high(page).getByRole("button", { name: "npm CLI", exact: true })).toHaveCount(0);
  await page.getByRole("textbox", { name: "Search high-risk components" }).clear();
  await expect(high(page).getByRole("button", { name: "npm CLI", exact: true })).toBeVisible();
  await expect(all(page).getByText("Not rated · Capability")).toBeVisible();
  await page.getByRole("button", { name: "Details ›", exact: true }).click();
  await expect(page.getByRole("dialog").getByText("Package scan failed")).toBeVisible();
  await page.getByRole("dialog").getByRole("button", { name: "Close", exact: true }).click();
  const mcp = all(page).getByRole("row").filter({ hasText: "atlassian" });
  await mcp.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(mcp.getByRole("button", { name: "Undo" })).toBeVisible();
  await mcp.getByRole("button", { name: "Undo" }).click();
  await expect(mcp.getByText("Needs decision", { exact: true })).toBeVisible();
  api.failSave(true);
  await mcp.getByRole("button", { name: "Not approve", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "could not be saved" })).toBeVisible();
  await expect(mcp.getByText("Needs decision", { exact: true })).toBeVisible();
  api.failSave(false);
  await mcp.getByRole("button", { name: "Not approve", exact: true }).click();
  await expect(mcp.getByText("Not approved", { exact: true })).toBeVisible();
  await all(page).getByRole("group", { name: "Decision filter" }).getByRole("button", { name: "Approved 0", exact: true }).click();
  await expect(all(page).getByText("Nothing here")).toBeVisible();
  await all(page).getByRole("group", { name: "Component type", exact: true }).getByRole("button", { name: "Agent plugins 2" }).click();
  await expect(all(page).getByRole("button", { name: "Marketplace-only tools", exact: true })).toHaveCount(0);
  await all(page).getByRole("checkbox", { name: "Show 252 not installed" }).check();
  await expect(all(page).getByText("Not installed", { exact: true })).toBeVisible();
  await high(page).getByRole("button", { name: "npm CLI", exact: true }).click();
  await expect(page.getByRole("dialog").getByText(/bundled-dependency-0/)).toBeHidden();
  await page.getByRole("dialog").getByText("Details for security teams").click();
  await expect(page.getByRole("dialog").getByText("engineering-mac", { exact: true }).first()).toBeVisible();
  await page.getByRole("dialog").getByText("Bundled packages · 120").click();
  await expect(page.getByRole("dialog").getByText(/tar, undici, bundled-dependency-0/)).toBeVisible();
  await page.getByRole("dialog").getByRole("button", { name: "Close", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(high(page).getByRole("button", { name: "npm CLI", exact: true })).toBeFocused();
  await noOverflow(page);
  await page.screenshot({ path: info.outputPath("supply-chain-desktop.png"), fullPage: true, animations: "disabled" });
  await page.setViewportSize({ width: 390, height: 844 });
  await noOverflow(page);
  await all(page).getByRole("button", { name: "Not approve", exact: true }).first().scrollIntoViewIfNeeded();
  await expect(all(page).getByRole("button", { name: "Not approve", exact: true }).first()).toBeInViewport();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: info.outputPath("supply-chain-mobile.png"), fullPage: true, animations: "disabled" });
  expect(api.requests.some((url) => url.searchParams.get("high_limit") === "53")).toBeTruthy();
  expect(api.requests.some((url) => url.searchParams.get("decision") === "approved")).toBeTruthy();
});

test("read-only role and failed refresh never invent decisions or hide errors", async ({ page }) => {
  const api = await mock(page, "security_leadership");
  await page.goto("/ai-supply-chain");
  await expect(all(page).getByText("Needs decision", { exact: true })).toBeVisible();
  await expect(all(page).getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  api.failRead(true);
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("Supply chain results could not be refreshed.")).toBeVisible();
  await expect(page.getByText("30-day", { exact: false })).toHaveCount(0);
});

test("query changes retain search and filter focus without enabling stale decisions", async ({ page }) => {
  const api = await mock(page);
  await page.goto("/ai-supply-chain");
  const search = page.getByRole("textbox", { name: "Search high-risk components" });
  await expect(all(page).getByRole("button", { name: "Approve", exact: true })).toBeEnabled();
  let pending: Promise<void> | null = null;
  let release = () => {};
  const hold = () => { pending = new Promise<void>((resolve) => { release = () => { pending = null; resolve(); }; }); };
  await page.route("**/api/v1/inventory/supply-chain?**", async (route) => { await pending; await route.fallback(); });
  try {
    hold();
    await search.pressSequentially("certifi", { delay: 30 });
    await expect(search).toHaveValue("certifi");
    await expect(search).toBeFocused();
    await expect(all(page).getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
    release();
    await expect(high(page).getByRole("button", { name: "npm CLI", exact: true })).toHaveCount(0);
    await expect(high(page).getByRole("button", { name: "certifi", exact: true })).toBeVisible();
    await expect(search).toBeFocused();

    hold();
    const plugins = all(page).getByRole("group", { name: "Component type", exact: true }).getByRole("button", { name: "Agent plugins 2" });
    // Activate by keyboard: macOS WebKit drops focus on mouse clicks.
    await plugins.focus();
    await plugins.press("Enter");
    await expect(plugins).toBeFocused();
    const oldRow = all(page).getByRole("row").filter({ hasText: "atlassian" });
    await expect(oldRow.getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
    await expect(page.getByText("Updating results. Showing previous results.")).toBeVisible();
    release();
    const mail = all(page).getByRole("row").filter({ hasText: "Mail tools" });
    await expect(mail.getByRole("button", { name: "Approve", exact: true })).toBeEnabled();
    await expect(plugins).toBeFocused();
    await mail.getByRole("button", { name: "Approve", exact: true }).click();
    await expect(mail.getByRole("button", { name: "Undo", exact: true })).toBeEnabled();
    expect(api.requests.filter((url) => url.pathname.endsWith("/approval")).map((url) => url.pathname)).toEqual(["/api/v1/inventory/supply-chain/plugin/approval"]);

    hold();
    const pendingFilter = all(page).getByRole("group", { name: "Decision filter" }).getByRole("button", { name: "Needs decision 1", exact: true });
    await pendingFilter.focus();
    await pendingFilter.press("Enter");
    await expect(pendingFilter).toBeFocused();
    await expect(mail.getByRole("button", { name: "Undo", exact: true })).toBeDisabled();
    release();
    await expect(mail).toHaveCount(0);
    await expect(all(page).getByRole("button", { name: "Browser tools", exact: true })).toBeVisible();
    await expect(pendingFilter).toBeFocused();
  } finally { release(); }
});

test("retained results stay read-only after invalid data and disappear on access denial", async ({ page }) => {
  const api = await mock(page);
  await page.goto("/ai-supply-chain");
  await expect(all(page).getByRole("button", { name: "Approve", exact: true })).toBeEnabled();
  api.summaryResponse(() => null);
  await all(page).getByRole("group", { name: "Component type", exact: true }).getByRole("button", { name: "Agent plugins 2" }).click();
  await expect(page.getByText("Supply chain results could not be refreshed.")).toBeVisible();
  await expect(all(page).getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
  api.summaryResponse((summary) => summary);
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(all(page).getByRole("button", { name: "Approve", exact: true }).first()).toBeEnabled();
  await page.route("**/api/v1/inventory/supply-chain?**", (route) => route.fulfill({ status: 403, json: { error: { message: "Access denied" } } }));
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("Supply chain results could not be refreshed.")).toBeVisible();
  await expect(all(page)).toHaveCount(0);
});


test("malformed summaries show a recoverable error instead of crashing", async ({ context }) => {
  const errors: string[] = [];
  const malformed: [string, (summary: Record<string, unknown>) => unknown][] = [
    ["null response", () => null],
    ["missing high counts", (summary) => ({ ...summary, high_counts: undefined })],
    ["missing scans", (summary) => ({ ...summary, scan_failures: undefined })],
    ["missing type counts", (summary) => ({ ...summary, counts: { mcp: { all: 1, pending: 1, approved: 0, rejected: 0 } } })],
    ["invalid count", (summary) => ({ ...summary, high_counts: { mcp: {}, plugin: 2, npm: 1, python: 1 } })],
    ["invalid item context", (summary) => ({ ...summary, items: [{ ...component("mcp", "mcp", "Atlassian"), installed_with: null }] })],
    ["invalid risk", (summary) => ({ ...summary, high_risk: [{ ...component("npm", "npm", "npm CLI"), risk: { level: [] } }] })],
    ["invalid scan", (summary) => ({ ...summary, scan_failures: [null] })],
  ];
  for (const [label, transform] of malformed) {
    await test.step(label, async () => {
      // Keep each response in its own document so navigation cannot abort its prefetches.
      const page = await context.newPage();
      page.on("pageerror", (error) => errors.push(error.message));
      try {
        const api = await mock(page);
        api.summaryResponse(transform);
        await page.goto("/ai-supply-chain");
        await expect(page.getByRole("main").getByText("Supply chain results could not be refreshed.")).toBeVisible();
        await expect(all(page)).toHaveCount(0);
        api.summaryResponse((summary) => summary);
        await page.getByRole("button", { name: "Retry", exact: true }).click();
        await expect(all(page).getByText("Needs decision", { exact: true })).toBeVisible();
      } finally {
        await page.close();
      }
    });
  }
  expect(errors).toEqual([]);
});

test("inventory pagination uses server totals and remains usable at 768px", async ({ page }) => {
  const api = await mock(page, "it_admin", 55);
  await page.setViewportSize({ width: 768, height: 720 });
  await page.goto("/ai-supply-chain");
  await expect(all(page).getByText("1–50 of 56")).toBeVisible();
  await all(page).getByRole("button", { name: "Next", exact: true }).click();
  await expect(all(page).getByText("51–56 of 56")).toBeVisible();
  await expect(all(page).getByRole("button", { name: "Extra 54", exact: true })).toBeVisible();
  await expect(all(page).getByRole("button", { name: "atlassian", exact: true })).toHaveCount(0);
  await noOverflow(page);
  expect(api.requests.some((url) => url.searchParams.get("offset") === "50")).toBeTruthy();
});

for (const action of ["Approve", "Not approve"]) {
  test(`${action} on the only row on the last page returns to remaining decisions`, async ({ page }) => {
    await mock(page, "it_admin", 50);
    await page.goto("/ai-supply-chain");
    const pending = all(page).getByRole("group", { name: "Decision filter" }).getByRole("button", { name: "Needs decision 51", exact: true });
    const filtered = page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.pathname.endsWith("/inventory/supply-chain") && url.searchParams.get("decision") === "pending"
        && url.searchParams.get("offset") === "0";
    });
    await pending.click();
    expect((await filtered).ok()).toBe(true);
    await expect(pending).toHaveAttribute("aria-pressed", "true");
    await expect(all(page).getByRole("button", { name: "Approve", exact: true }).first()).toBeEnabled();
    await all(page).getByRole("button", { name: "Next", exact: true }).click();
    await expect(all(page).getByText("51–51 of 51")).toBeVisible();
    await all(page).getByRole("row").filter({ hasText: "Extra 49" }).getByRole("button", { name: action, exact: true }).click();
    await expect(all(page).getByRole("button", { name: "atlassian", exact: true })).toBeVisible();
    await expect(all(page).getByRole("button", { name: "Needs decision 50", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(all(page).getByRole("row")).toHaveCount(51);
    await expect(all(page).getByText("Nothing here")).toHaveCount(0);
  });
}

test("clicking a component or a type says what it is and what could go wrong", async ({ page }, info) => {
  await mock(page);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/ai-supply-chain");
  const dialog = page.getByRole("dialog");
  const summary = dialog.getByRole("region", { name: "Risk summary" });
  const close = () => dialog.getByRole("button", { name: "Close", exact: true }).click();

  // The table states the concrete risk, not a raw advisory title.
  await expect(high(page).getByText("A bad file or input could make npm CLI stop responding or fail.")).toBeVisible();

  // Vulnerability in a bundle: the consequence, the steps, and an update step for the shipping tool.
  await high(page).getByRole("button", { name: "npm CLI", exact: true }).click();
  await expect(dialog.getByText("npm package · the code installer", { exact: true })).toBeVisible();
  await expect(summary.getByText("Critical risk", { exact: true })).toBeVisible();
  await expect(summary).toContainText("…tar might not handle it safely.");
  await expect(summary).toContainText("This is a published flaw, not a detected attack.");
  await expect(summary).toContainText("To do: Update npm CLI on 3 computers.");
  expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
  await page.screenshot({ path: info.outputPath("risk-npm.png"), animations: "disabled" });
  await close();

  // Certificate flaw: explained as trusting a fake website; no fix is invented.
  await high(page).getByRole("button", { name: "certifi", exact: true }).click();
  await expect(summary).toContainText("Apps using certifi could mistake a fake website for the real one.");
  await expect(summary).toContainText("Fixed version not reported.");
  await close();

  // A credential flaw in bundled code says it depends on code use we can't confirm, and High stays below Critical.
  await high(page).getByRole("button", { name: "Show more (3)" }).click();
  await high(page).getByRole("button", { name: "codeburn", exact: true }).click();
  await expect(summary.getByText("High risk", { exact: true })).toBeVisible();
  await expect(summary).toContainText("codeburn could send sign-in credentials to a server it shouldn't trust.");
  await expect(summary).toContainText("Depends on codeburn using that sign-in code in @modelcontextprotocol/sdk, which we can't confirm.");
  await expect(dialog.getByRole("region", { name: "What it is" })).toContainText("We don't know what codeburn does");
  await page.screenshot({ path: info.outputPath("risk-codeburn.png"), animations: "disabled" });
  await close();

  // A crash advisory that mentions tokens is not a credential leak, and differing fixes give no single target.
  await high(page).getByRole("button", { name: "pypdf", exact: true }).click();
  await expect(summary).toContainText("A bad file or input could make pypdf stop responding or fail.");
  await expect(summary).not.toContainText("credentials");
  await expect(summary).toContainText("Update pypdf to a version that fixes all 2 published flaws (see details).");
  await close();

  // Loose words ("uncontrolled", bare "tokens … sent") don't turn other flaw types into a freeze or a credential leak.
  await all(page).getByRole("group", { name: "Component type", exact: true }).getByRole("button", { name: /Python packages/ }).click();
  await all(page).getByRole("button", { name: "pathloader", exact: true }).click();
  await expect(summary).toContainText("pathloader has a published flaw that attackers could use.");
  await close();
  // An exposed password is not described as being sent to a server.
  await all(page).getByRole("button", { name: "logkit", exact: true }).click();
  await expect(summary).toContainText("logkit could reveal passwords or other secrets.");
  await expect(summary).not.toContainText("server");
  // One fixed and one unfixed flaw: no "fixes all" claim.
  await expect(summary).toContainText("No fixed version is reported for 1 of 2 published flaws");
  await expect(summary).not.toContainText("fixes all");
  await close();
  await all(page).getByRole("group", { name: "Component type", exact: true }).getByRole("button", { name: /MCP servers/ }).click();

  // Plugin capability: concrete harm from its own description.
  await high(page).getByRole("button", { name: "Mail tools", exact: true }).click();
  await expect(summary).toContainText("This plugin could let an AI agent work with email on 3 computers as if it were the person.");
  await expect(summary).toContainText("Its actual permissions and use are not verified.");
  await expect(dialog.getByRole("region", { name: "What it is" })).toContainText("Search and send email from your inbox.");
  await close();

  // A plugin with no matched ability never shows a severity it has no evidence for.
  await high(page).getByRole("button", { name: "Browser tools", exact: true }).click();
  await expect(summary.getByText("Risk unknown", { exact: true })).toBeVisible();
  await expect(summary.getByText("High risk", { exact: true })).toHaveCount(0);
  await close();
  await all(page).getByRole("group", { name: "Component type", exact: true }).getByRole("button", { name: /Agent plugins/ }).click();
  await all(page).getByRole("button", { name: "What are Agent plugins? ›" }).click();
  await expect(dialog).toContainText("1 plugin at high risk: Mail tools could let AI agents work with email.");
  await expect(dialog.getByText("1 High risk", { exact: true })).toBeVisible();
  await close();
  await all(page).getByRole("group", { name: "Component type", exact: true }).getByRole("button", { name: /MCP servers/ }).click();

  // MCP server: agent from the config path, the service stays unknown, and the name never becomes a service.
  await all(page).getByRole("button", { name: "atlassian", exact: true }).click();
  await expect(summary.getByText("Risk unknown", { exact: true })).toBeVisible();
  await expect(summary).toContainText("Claude Code's AI could read or change data in a service we can't identify.");
  await expect(dialog.getByText(/Jira|Confluence/)).toHaveCount(0);
  await page.screenshot({ path: info.outputPath("risk-mcp.png"), animations: "disabled" });
  await close();

  // Type view: what the type is and each high-risk item's concrete risk; rows open the component.
  await all(page).getByRole("group", { name: "Component type", exact: true }).getByRole("button", { name: /npm packages/ }).click();
  await all(page).getByRole("button", { name: "What are npm packages? ›" }).click();
  await expect(dialog.getByRole("heading", { name: /npm packages \(\d+\)/ })).toBeVisible();
  await expect(dialog).toContainText("2 components have high-risk published flaws: npm CLI could stop responding or fail; codeburn could send sign-in credentials to the wrong server.");
  await expect(dialog.getByText("1 Critical risk", { exact: true })).toBeVisible();
  await expect(dialog.getByText("1 High risk", { exact: true })).toBeVisible();
  await page.screenshot({ path: info.outputPath("risk-type-npm.png"), animations: "disabled" });
  await dialog.getByRole("button", { name: /^codeburn/ }).click();
  await expect(summary).toContainText("codeburn could send sign-in credentials");
  await close();

  await page.setViewportSize({ width: 390, height: 844 });
  await high(page).getByRole("button", { name: "npm CLI", exact: true }).click();
  await summary.getByText(/To do:/).scrollIntoViewIfNeeded();
  await expect(summary.getByText(/To do:/)).toBeInViewport();
  expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
});
