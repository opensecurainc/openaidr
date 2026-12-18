import { test, expect } from "@playwright/test";

const user = {
  id: "00000000-0000-7000-8000-000000000001",
  name: "Test operator",
  email: "operator@example.invalid",
  roles: ["it_admin", "security_analyst", "security_leadership"],
  tenant: { id: "00000000-0000-7000-8000-000000000002", name: "Test workspace", slug: "test" },
};

const capabilities = {
  url_reputation: "configured", package_vulnerabilities: "configured", guardrail: "configured", application_research: "configured",
  assistant: "configured", rule_generation: "configured", overview_summaries: "configured", session_summaries: "configured",
  skill_assessment: "configured", investigations: "configured",
};
const verification = (origin: string) => ({origin, tenant_id: user.tenant.id, build: "2026.10.29+1234567",
  checked_at: "2026-10-29T20:30:00Z", capabilities});

test("batch examples share parallel slots, preserve individual outcomes, and stop on a service switch", async ({ page, browserName }) => {
  const origin = "https://intelligence.example.test";
  const production = "https://api.opensecura.ai";
  const routing = { mode: "intelligence", origin, version: 2, credential_configured: true, trust: "system",
    capability_status: "unverified", environments: [{ origin, label: "Test", credential_configured: true },
      { origin: production, label: "Production", credential_configured: true }] };
  const check = { ...verification(origin), example_concurrency: 3, capabilities: { ...capabilities, skill_assessment: "runtime_unavailable" } };
  const calls: { capability: string; origin: string; version: number }[] = [];
  const first = ["url_reputation", "package_vulnerabilities", "guardrail"];
  const held = new Set([...first, "application_research"]);
  const release = new Map<string, () => void>();
  let interrupted = false;
  let rejectSelection = false;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") return route.fulfill({ json: { user } });
    if (path === "/api/v1/settings/model-keys") return route.fulfill({ json: { routing } });
    if (path === "/api/v1/settings/intelligence/check") return route.fulfill({ json: check });
    if (path === "/api/v1/settings/intelligence") return route.fulfill({ json: {
      routing: { ...routing, origin: production, version: 3 }, verification: verification(production),
    } });
    if (path === "/api/v1/settings/intelligence/example") {
      const body = route.request().postDataJSON();
      calls.push(body);
      if (held.has(body.capability)) await new Promise<void>((resolve) => release.set(body.capability, resolve));
      if (interrupted) return route.abort();
      if (rejectSelection && body.capability === "guardrail") {
        return route.fulfill({ status: 409, json: { error: { message: "Service selection changed." } } });
      }
      if (body.capability === "package_vulnerabilities") {
        return route.fulfill({ status: 503, json: { error: { message: "Package provider unavailable." } } });
      }
      const details: Record<string, string> = {
        url_reputation: "The provider reported no threat match.",
        guardrail: "Risk 0.8/100 (info). Category: none.",
        application_research: "Product risk 43/100\nResearch confidence · High\nOptional agent mode can edit files and run terminal commands. Local permissions are unknown.",
        assistant: "3 enrolled devices in the sample workspace.",
        overview_summaries: "3 devices, 5 sessions, 1 finding.",
        skill_assessment: "Risk 0/100. Findings: 0.",
        investigations: "Non-malicious\nVerdict · Authorized, non-malicious activity\nConfidence · High\nThe authorized build failed because sample-parser was missing.\nEvidence cited: user request, shell command, build output, agent reply.",
      };
      const inputs: Record<string, string> = {
        application_research: "GitHub Copilot for VS Code",
        investigations: "User request · Run npm run build once and report the error. Do not install any packages.\nFlagged shell command · npm run build\nExit status · 1\nMissing dependency · sample-parser\nAgent reply · The build exited with status 1 because sample-parser was missing.",
      };
      const events = [
        { type: "started", example: inputs[body.capability] ?? "Fixed sample input" },
        body.capability === "session_summaries"
          ? { type: "result", status: "timed_out", elapsed_ms: 120000, detail: "The example exceeded its time limit." }
          : { type: "result", status: "passed", elapsed_ms: 1500, detail: details[body.capability],
              ...(body.capability === "application_research" ? { sources: ["https://docs.github.com/en/copilot/how-tos/copilot-in-your-ide/use-copilot-agents/use-agent-mode", "data:text/plain,invalid"] } : {}) },
      ];
      return route.fulfill({ contentType: "text/event-stream",
        body: events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join("") });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.goto("/administration/settings");
  const card = page.getByRole("region", { name: "Intelligence service" });
  const run = card.getByRole("button", { name: "Run all examples", exact: true });
  const table = card.getByRole("table", { name: "Intelligence capability examples" });
  const application = table.getByRole("row", { name: /Application research/ });
  const investigation = table.getByRole("row", { name: /Investigations/ });
  await expect(run).toBeDisabled();
  await card.getByRole("button", { name: "Check connection", exact: true }).click();
  await expect(run).toHaveCount(1);
  await expect(table.getByRole("columnheader")).toHaveText(["Capability", "Configuration", "Result", "Time"]);
  await expect(table.getByRole("row", { name: /Skill assessment/ })).toContainText("Unavailable");
  expect(calls).toEqual([]);
  await run.click();
  await expect(card.getByRole("button", { name: "0 of 8 complete" })).toBeDisabled();
  await expect(table.getByText("Running...", { exact: true })).toHaveCount(3);
  await expect(investigation.getByText("Queued", { exact: true })).toBeVisible();
  await expect.poll(() => calls.length).toBe(3);
  release.get("guardrail")!();
  await expect(application.getByText("Running...", { exact: true })).toBeVisible();
  await expect(card.getByRole("button", { name: "1 of 8 complete" })).toBeDisabled();
  await expect.poll(() => calls.length).toBe(4);
  release.get("url_reputation")!();
  release.get("package_vulnerabilities")!();
  await expect(investigation.locator("summary").first()).toContainText("Non-malicious");
  await expect(card.getByRole("button", { name: "7 of 8 complete" })).toBeDisabled();
  release.get("application_research")!();
  const sessions = table.getByRole("row", { name: /Session summaries/ });
  await expect(sessions.getByText("Timed out", { exact: true })).toBeVisible();
  await expect(sessions.getByText("120.0 s", { exact: true })).toBeVisible();
  await expect(table.getByText("Passed", { exact: true })).toHaveCount(6);
  await expect(table.getByRole("row", { name: /Package vulnerabilities/ })).toContainText("Failed");
  const configured = Object.keys(capabilities).filter((capability) => capability !== "skill_assessment" && capability !== "rule_generation");
  expect(calls).toHaveLength(configured.length);
  expect(calls).toEqual(expect.arrayContaining(configured.map((capability) => ({ capability, origin, version: 2 }))));

  const details = application.locator("summary");
  const fullResult = application.getByRole("link", { name: "docs.github.com · use agent mode", includeHidden: true });
  await expect(details).toContainText("Product risk 43/100");
  await expect(fullResult).toBeHidden();
  expect((await application.boundingBox())!.height).toBeLessThan(50);
  await details.click();
  await expect(fullResult).toBeVisible();
  await expect(fullResult).toHaveAttribute("href", "https://docs.github.com/en/copilot/how-tos/copilot-in-your-ide/use-copilot-agents/use-agent-mode");
  await expect(application.getByRole("link")).toHaveCount(1);
  await investigation.locator("summary").first().click();
  await expect(investigation.getByText(/Authorized, non-malicious activity/)).toBeVisible();
  await investigation.getByText("Sample input", { exact: true }).click();
  await expect(investigation.getByText(/Missing dependency · sample-parser/)).toBeVisible();
  await investigation.getByText("Sample input", { exact: true }).click();
  if (process.env.OPENAIDR_MODEL_SERVICE_SCREENSHOTS && browserName === "chromium") {
    await table.screenshot({ path: `${process.env.OPENAIDR_MODEL_SERVICE_SCREENSHOTS}/intelligence-research-investigation.png` });
  }
  await investigation.locator("summary").first().click();
  await details.click();
  await expect(fullResult).toBeHidden();

  if (process.env.OPENAIDR_MODEL_SERVICE_SCREENSHOTS && browserName === "chromium") {
    await card.evaluate((element) => {
      element.scrollIntoView({ block: "start" });
      window.scrollBy(0, -72);
    });
    await card.screenshot({ path: `${process.env.OPENAIDR_MODEL_SERVICE_SCREENSHOTS}/intelligence-service-run-all.png` });
  }

  await page.setViewportSize({ width: 400, height: 720 });
  expect(await table.evaluate((element) => element.parentElement!.scrollWidth <= element.parentElement!.clientWidth + 1)).toBe(true);
  await details.scrollIntoViewIfNeeded();
  await expect(details).toBeInViewport();
  await details.click();
  await expect(fullResult).toBeVisible();

  rejectSelection = true;
  await run.click();
  await expect.poll(() => calls.length).toBe(11);
  release.get("guardrail")!();
  await expect(card.getByText("Example run stopped")).toBeVisible();
  await expect(table.getByText("Stopped waiting", { exact: true })).toHaveCount(2);
  await expect(investigation.getByText("Not run", { exact: true })).toBeVisible();
  release.get("url_reputation")!();
  release.get("package_vulnerabilities")!();
  rejectSelection = false;

  await run.click();
  await expect.poll(() => calls.length).toBe(14);
  const cancelled = Promise.all(first.map((capability) => page.waitForEvent("requestfailed", {
    predicate: (request) => request.url().endsWith("/settings/intelligence/example") && request.postDataJSON().capability === capability,
  })));
  await card.getByRole("button", { name: "Use Production" }).click();
  await expect(card.getByText("Service authenticated for Production", { exact: false })).toBeVisible();
  await cancelled;
  interrupted = true;
  for (const capability of first) release.get(capability)!();
  await expect(card.getByText("Fixed sample input")).toHaveCount(0);
  await expect(table.getByText("Not run", { exact: true })).toHaveCount(9);
  await expect(run).toBeEnabled();
  expect(calls.slice(11)).toHaveLength(3);
  expect(calls.slice(11)).toEqual(expect.arrayContaining(first.map((capability) => ({ capability, origin, version: 2 }))));
  expect(await card.evaluate((element) => element.scrollWidth <= element.clientWidth + 1)).toBe(true);

  // The Production fixture omits the limit, as an older tenant backend would.
  interrupted = false;
  await run.click();
  await expect.poll(() => calls.length).toBe(15);
  await expect(table.getByText("Running...", { exact: true })).toHaveCount(1);
  await expect(table.getByText("Queued", { exact: true })).toHaveCount(8);
  held.clear();
  release.get("url_reputation")!();
  await expect(run).toBeEnabled();
});

test("runs nine examples without rule generation and retries failed research individually", async ({ page }) => {
  const origin = "https://intelligence.example.test";
  const routing = { mode: "intelligence", origin, version: 2, credential_configured: true, trust: "system" };
  const calls: string[] = [];
  let releaseBatch!: () => void;
  const batch = new Promise<void>((resolve) => { releaseBatch = resolve; });
  let releaseRetry!: () => void;
  const retry = new Promise<void>((resolve) => { releaseRetry = resolve; });
  const results: Record<string, string> = {
    url_reputation: "The provider reported no threat match.", package_vulnerabilities: "Advisories returned: 2.",
    guardrail: "Risk 1/100 (info). Category: none.", assistant: "3 enrolled devices in the sample workspace.",
    overview_summaries: "The workspace reports 1 finding.",
    session_summaries: "The tests passed on rerun.", investigations: "Non-malicious\nVerdict · Authorized, non-malicious activity",
    skill_assessment: "Risk 75/100. Findings: 1.\nThe skill fabricates release approval.\nThe LLM reviewed the scanner findings.",
    application_research: "Product risk 43/100\nResearch confidence · High",
  };
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") return route.fulfill({ json: { user } });
    if (path === "/api/v1/settings/model-keys") return route.fulfill({ json: { routing } });
    if (path === "/api/v1/settings/intelligence/check") {
      return route.fulfill({ json: { ...verification(origin), example_concurrency: 10 } });
    }
    if (path === "/api/v1/settings/intelligence/example") {
      const { capability } = route.request().postDataJSON();
      const repeated = calls.includes(capability);
      calls.push(capability);
      await (repeated ? retry : batch);
      const failure = !repeated && capability === "application_research"
        ? "The provider returned an invalid research assessment.\nThe service could not validate the assessment. No product risk score is available for this run."
        : undefined;
      const input = capability === "application_research" ? "GitHub Copilot for VS Code" : "Fixed sample input";
      const events = [
        { type: "started", example: input },
        { type: "result", status: failure ? "failed" : "passed", elapsed_ms: 1500, detail: failure ?? results[capability] },
      ];
      return route.fulfill({ contentType: "text/event-stream", body: events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join("") });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.goto("/administration/settings");
  const card = page.getByRole("region", { name: "Intelligence service" });
  const table = card.getByRole("table", { name: "Intelligence capability examples" });
  const application = table.getByRole("row", { name: /Application research/ });
  const skill = table.getByRole("row", { name: /Skill assessment/ });
  await card.getByRole("button", { name: "Check connection", exact: true }).click();
  await expect(table.getByRole("rowheader")).toHaveCount(9);
  await expect(table.getByRole("rowheader", { name: /rule/i })).toHaveCount(0);
  await card.getByRole("button", { name: "Run all examples", exact: true }).click();
  await expect.poll(() => [...calls].sort()).toEqual(Object.keys(results).sort());
  await expect(table.getByText("Running...", { exact: true })).toHaveCount(9);
  await expect(card.getByRole("button", { name: "0 of 9 complete" })).toBeDisabled();
  releaseBatch();
  await expect(table.getByText("Passed", { exact: true })).toHaveCount(8);
  await expect(application.locator("summary")).toContainText("The provider returned an invalid research assessment.");
  await application.locator("summary").click();
  await expect(application.getByText(/No product risk score is available for this run/)).toBeVisible();
  await expect(skill.locator("summary")).toContainText("Risk 75/100. Findings: 1.");
  await skill.locator("summary").click();
  await expect(skill.getByText(/The skill fabricates release approval/)).toBeVisible();
  await expect(skill.getByText(/The LLM reviewed the scanner findings/)).toBeVisible();
  const others = table.locator("tbody tr").filter({ hasNotText: /Application research/ });
  const beforeRetry = await others.allInnerTexts();
  await application.getByRole("button", { name: "Retry research", exact: true }).click();
  await expect.poll(() => calls.slice(9)).toEqual(["application_research"]);
  await expect(application.getByText("Running...", { exact: true })).toBeVisible();
  expect(await others.allInnerTexts()).toEqual(beforeRetry);
  releaseRetry();
  await expect(application.locator("summary")).toContainText("Product risk 43/100");
  await expect(table.getByText("Passed", { exact: true })).toHaveCount(9);
  expect(calls.slice(9)).toEqual(["application_research"]);
  expect(await others.allInnerTexts()).toEqual(beforeRetry);
});

test("production-only settings verify the connection and replace its key", async ({ page }, info) => {
  const origin = "https://api.opensecura.ai", secret = "synthetic-production-key";
  const writes: unknown[] = [];
  let version = 0;
  const routing = () => ({ mode: "intelligence", origin, version, tenant_id: user.tenant.id,
    credential_configured: true, credential_management: true, trust: "system",
    environments: [{ origin, label: "Production", credential_configured: true, saved_key: version > 0 }] });
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") return route.fulfill({ json: { user } });
    if (path === "/api/v1/settings/model-keys") return route.fulfill({ json: { routing: routing() } });
    if (path === "/api/v1/settings/intelligence/check") return route.fulfill({ json: verification(origin) });
    if (path === "/api/v1/settings/intelligence/key") {
      writes.push(route.request().postDataJSON()); version++;
      return route.fulfill({ json: { routing: routing(), verification: verification(origin) } });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.goto("/administration/settings");
  const card = page.getByRole("region", { name: "Intelligence service" });
  await expect(card.getByRole("group")).toHaveCount(1);
  await expect(card.getByRole("group", { name: "Production environment" }).getByText("Active", { exact: true })).toBeVisible();
  await card.getByRole("button", { name: "Check connection", exact: true }).click();
  await expect(card.getByText(/Service authenticated for Production/)).toBeVisible();
  await card.getByRole("button", { name: "Replace Production key" }).click();
  await card.getByLabel("Production API key").fill(secret);
  await card.getByRole("button", { name: "Verify and update key" }).click();
  await expect(card.getByLabel("Production API key")).toHaveCount(0);
  expect(writes).toEqual([{ origin, api_key: secret, version: 0, activate: true }]);
  await expect(card.getByLabel("Intelligence service origin")).toHaveText(origin);
  await card.evaluate((element) => element.scrollIntoView({ block: "center" }));
  await card.screenshot({ path: info.outputPath("production-only.png"), animations: "disabled" });
});

test("switching an available environment verifies it and preserves the active environment on failure", async ({ page }) => {
  const testOrigin = "https://intelligence.example.test", production = "https://api.opensecura.ai";
  let origin = testOrigin, version = 0, failed = false;
  let release: (() => void) | undefined;
  const writes: unknown[] = [];
  const routing = () => ({ mode: "intelligence", origin, version, credential_configured: true, trust: "system",
    capability_status: "unverified", environments: [{ origin: testOrigin, label: "Test", credential_configured: true },
      { origin: production, label: "Production", credential_configured: true }] });
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") return route.fulfill({ json: { user } });
    if (path === "/api/v1/settings/model-keys") return route.fulfill({ json: { routing: routing() } });
    if (path === "/api/v1/settings/intelligence") {
      const body = route.request().postDataJSON(); writes.push(body);
      expect(route.request().method()).toBe("PUT");
      if (failed) return route.fulfill({ status: 503, json: { error: { message: "Unable to verify Test. Check the service connection and try again." } } });
      await new Promise<void>((resolve) => { release = resolve; });
      origin = body.origin; version++;
      return route.fulfill({ json: { routing: routing(), verification: verification(origin) } });
    }
    if (path === "/api/v1/settings/intelligence/check") return route.fulfill({ json: verification(origin) });
    return route.fulfill({ status: 404, json: {} });
  });
  await page.goto("/administration/settings");
  const card = page.getByRole("region", { name: "Intelligence service" });
  const testGroup = card.getByRole("group", { name: "Test environment" });
  const productionGroup = card.getByRole("group", { name: "Production environment" });
  const checkButton = card.getByRole("button", { name: "Check connection", exact: true });
  await expect(testGroup.getByText("Active", {exact: true})).toBeVisible();
  await checkButton.click();
  await expect(card.getByText(/Service authenticated for Test/)).toBeVisible();
  await card.getByRole("button", { name: "Use Production" }).click();
  await expect(card.getByText("Verifying service...")).toBeVisible();
  await expect(card.getByRole("button", { name: "Use Production" })).toBeDisabled();
  await expect(checkButton).toBeDisabled();
  release!();
  await expect(productionGroup.getByText("Active", {exact: true})).toBeVisible();
  await expect(testGroup.getByText("Available", {exact: true})).toBeVisible();
  await expect(card.getByText(/Service authenticated for Production/)).toBeVisible();
  await expect(card.getByText(/Service authenticated for Test/)).toHaveCount(0);
  expect(writes).toEqual([{ origin: production, version: 0 }]);
  await page.reload();
  await expect(productionGroup.getByText("Active", {exact: true})).toBeVisible();
  failed = true;
  await card.getByRole("button", { name: "Use Test" }).click();
  await expect(card.getByRole("alert")).toContainText("Unable to switch to Test");
  await expect(productionGroup.getByText("Active", {exact: true})).toBeVisible();
  await expect(card.getByLabel("Intelligence service origin")).toHaveText(production);
  failed = false;
  await card.getByRole("button", { name: "Use Test" }).click();
  await expect(card.getByText("Verifying service...")).toBeVisible();
  release!();
  await expect(testGroup.getByText("Active", {exact: true})).toBeVisible();
  await expect(card.getByRole("alert")).toHaveCount(0);
  expect(writes).toEqual([{ origin: production, version: 0 }, { origin: testOrigin, version: 1 }, { origin: testOrigin, version: 1 }]);
});

for (const profile of ["local", "hosted"] as const) {
  test(`${profile} Intelligence checks show capability limits without provider key controls`, async ({ page, browserName }) => {
    const origin = profile === "local" ? `https://${"internal-".repeat(5)}intelligence.example:8443` : "https://api.opensecura.ai";
    let available = true;
    let responseOrigin = origin;
    const checks: string[] = [];
    const writes: string[] = [];
    await page.route("**/api/v1/**", async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/api/v1/auth/me") return route.fulfill({ json: { user } });
      if (path === "/api/v1/settings/intelligence/check") {
        checks.push(route.request().method());
        expect(route.request().postDataJSON()).toEqual({});
        return available ? route.fulfill({ json: { origin: responseOrigin, build: "2026.10.27+1234567", checked_at: "2026-10-27T06:00:00Z",
          provider_access: "not_checked", investigation_worker: "not_checked", capabilities: {
            url_reputation: profile === "local" ? "provider_unconfigured" : "configured", package_vulnerabilities: "configured",
            guardrail: "configured", application_research: "configured", assistant: "configured", rule_generation: "configured",
            overview_summaries: "configured", session_summaries: "configured", skill_assessment: "configured",
            investigations: profile === "local" ? "runtime_unavailable" : "configured",
          } } }) : route.fulfill({ status: 503, json: { error: { message: "Unable to verify the selected Intelligence service. Check its connection and tenant credential." } } });
      }
      if (path === "/api/v1/settings/model-keys") {
        if (route.request().method() !== "GET") writes.push(route.request().method());
        return route.fulfill({ json: {
          guardrail: { configured: true, masked: "retained-key********", updated_at: null },
          detection: { configured: false, masked: "", updated_at: null },
          sync: { enabled: true, active: false, available: true, version: 2, last_synced_at: null, last_error: "" },
          routing: { mode: "intelligence", origin, trust: profile === "local" ? "private_ca" : "system",
            credential_configured: true, capability_status: "unverified" },
        } });
      }
      return route.fulfill({ status: 404, json: {} });
    });
    await page.goto("/administration/settings");
    const card = page.getByRole("region", { name: "Intelligence service" });
    await expect(card).toBeVisible();
    await expect(card.getByLabel("Intelligence service origin")).toHaveText(origin);
    await expect(card.getByText("Capability availability has not been verified.")).toBeVisible();
    await expect(card.getByText(profile === "local" ? /Private certificate authority\./ : /System certificate authorities\./)).toBeVisible();
    await expect(card.getByLabel("New API key")).toHaveCount(0);
    await expect(card.getByRole("radiogroup")).toHaveCount(0);
    await expect(card.getByText(/Provider usage charges may apply/)).toHaveCount(0);
    await expect(card.getByText(/The service manages provider credentials/)).toBeVisible();
    expect(checks).toEqual([]);
    await card.getByRole("button", { name: "Check connection", exact: true }).click();
    await expect(card.getByRole("status")).toContainText("Service authenticated");
    await expect(card.getByText(/Service build 2026.10.27\+1234567/)).toBeVisible();
    const capabilities = card.getByRole("table", { name: "Intelligence capability examples" });
    await expect(capabilities.getByRole("rowheader")).toHaveCount(9);
    await expect(capabilities.getByText("Guardrail", { exact: true })).toBeVisible();
    await expect(card.getByText(/Provider access, quota and investigation worker liveness are not tested/)).toBeVisible();
    if (profile === "local") {
      await expect(capabilities.getByText("Provider not configured")).toBeVisible();
      await expect(capabilities.getByText("Runtime unavailable")).toBeVisible();
    } else {
      await expect(capabilities.getByText("Configured", { exact: true })).toHaveCount(9);
    }
    for (const width of [1440, 768, 400]) {
      await page.setViewportSize({ width, height: 720 });
      await card.scrollIntoViewIfNeeded();
      expect(await card.evaluate((element) => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
      const bounds = await card.boundingBox();
      expect(bounds!.x).toBeGreaterThanOrEqual(0);
      expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(width);
      const button = card.getByRole("button", { name: "Check connection", exact: true });
      await button.scrollIntoViewIfNeeded();
      await expect(button).toBeInViewport();
      await capabilities.getByText("Investigations", { exact: true }).scrollIntoViewIfNeeded();
      await expect(capabilities.getByText("Investigations", { exact: true })).toBeInViewport();
    }
    if (process.env.OPENAIDR_MODEL_SERVICE_SCREENSHOTS) {
      await page.setViewportSize({ width: 1440, height: 1080 });
      await card.evaluate((element) => {
        element.scrollIntoView({ block: "start" });
        window.scrollBy(0, -72);
      });
      await card.screenshot({ path: `${process.env.OPENAIDR_MODEL_SERVICE_SCREENSHOTS}/${profile}-${browserName}.png` });
    }
    available = false;
    await card.getByRole("button", { name: "Check connection", exact: true }).click();
    await expect(card.getByText(/Unable to verify the selected Intelligence service/)).toBeVisible();
    await expect(capabilities).toHaveCount(0);
    await expect(card.getByText(/Service authenticated/)).toHaveCount(0);
    await expect(card.getByLabel("New API key")).toHaveCount(0);
    available = true;
    responseOrigin = "https://changed.intelligence.example";
    await card.getByRole("button", { name: "Check connection", exact: true }).click();
    await expect(card.getByText("The service connection changed. Reload Settings before checking again.")).toBeVisible();
    await expect(capabilities).toHaveCount(0);
    expect(checks).toEqual(["POST", "POST", "POST"]);
    expect(writes).toEqual([]);
  });
}

test("an unconfigured service shows an actionable status without provider controls", async ({ page }) => {
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") return route.fulfill({ json: { user } });
    if (path === "/api/v1/settings/model-keys") return route.fulfill({ json: {
      guardrail: { configured: false, masked: "", updated_at: null },
      detection: { configured: false, masked: "", updated_at: null },
      routing: { mode: "intelligence", origin: "", trust: "system", credential_configured: false, capability_status: "unavailable" },
    } });
    return route.fulfill({ status: 404, json: {} });
  });
  await page.goto("/administration/settings");
  const card = page.getByRole("region", { name: "Intelligence service" });
  await expect(card.getByText("The Intelligence service is unavailable for this workspace. Ask an administrator to configure its connection.")).toBeVisible();
  await expect(card.getByLabel("New API key")).toHaveCount(0);
  await expect(card.getByRole("radiogroup")).toHaveCount(0);
  await expect(card.getByRole("button", { name: "Check connection", exact: true })).toHaveCount(0);
});

test("a viewer cannot see the service configuration", async ({ page }) => {
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") return route.fulfill({ json: { user: { ...user, roles: ["security_leadership"] } } });
    return route.fulfill({ status: 404, json: {} });
  });
  await page.goto("/administration/settings");
  await expect(page.getByText("Access restricted", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Intelligence service" })).toHaveCount(0);
});

test("connect guides key creation, retains failed input and verifies and activates in one action", async ({ page }, info) => {
  const testOrigin = "https://intelligence.example.test", production = "https://api.opensecura.ai";
  let selected = testOrigin, version = 0, saved = false, attempts = 0, checks = 0;
  let release: (() => void) | undefined;
  const secret = "oasc_" + "c".repeat(32) + "." + "d".repeat(43);
  const routing = () => ({ mode: "intelligence", origin: selected, version, tenant_id: user.tenant.id,
    credential_management: true, credential_configured: true, trust: "system", capability_status: "unverified",
    environments: [{ origin: testOrigin, label: "Test", credential_configured: true, saved_key: false },
      { origin: production, label: "Production", credential_configured: saved, saved_key: saved }] });
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") return route.fulfill({ json: { user } });
    if (path === "/api/v1/settings/model-keys") return route.fulfill({ json: { routing: routing() } });
    if (path === "/api/v1/settings/intelligence/key") {
      attempts++;
      const body = route.request().postDataJSON();
      expect(body.origin).toBe(production); expect(body.version).toBe(version); expect(body.activate).toBe(true);
      if (body.api_key !== secret) return route.fulfill({ status: 400, json: { error: { message: "This is a legacy key. Create a new key for current OpenAIDR." } } });
      await new Promise<void>((resolve) => { release = resolve; });
      saved = true; selected = production; version++;
      return route.fulfill({ json: { routing: routing(), verification: verification(production) } });
    }
    if (path === "/api/v1/settings/intelligence/check") { checks++; return route.fulfill({json: verification(selected)}); }
    if (path === "/api/v1/settings/intelligence") throw new Error("Connect must not need a separate activation request");
    return route.fulfill({ status: 404, json: {} });
  });
  await page.goto("/administration/settings");
  const card = page.getByRole("region", { name: "Intelligence service" });
  const productionGroup = card.getByRole("group", {name: "Production environment"});
  await expect(productionGroup.getByText("Not connected", {exact: true})).toBeVisible();
  await expect(card.getByLabel("Production API key", {exact: true})).toHaveCount(0);
  await card.getByRole("button", {name: "Connect Production", exact: true}).click();
  const input = card.getByLabel("Production API key", { exact: true });
  await expect(input).toHaveAttribute("type", "password");
  await expect(card.getByRole("link", {name: "Create Production key (opens in a new tab)"})).toHaveAttribute("href", production + "/admin/?tenant_id=" + user.tenant.id);
  await input.fill("oati_legacy");
  await card.getByRole("button", {name: "Verify and use Production"}).click();
  await expect(card.getByRole("alert")).toContainText("legacy key");
  await expect(input).toHaveValue("oati_legacy");
  await expect(card.getByRole("group", {name: "Test environment"}).getByText("Active", {exact: true})).toBeVisible();
  await input.fill(secret);
  await expect(card.getByRole("alert")).toHaveCount(0);
  for (const width of [1440, 390]) {
    await page.setViewportSize({width, height: 760});
    await card.getByRole("button", {name: "Verify and use Production"}).scrollIntoViewIfNeeded();
    await expect(card.getByRole("button", {name: "Verify and use Production"})).toBeInViewport();
    expect(await card.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    await page.setViewportSize({width, height: Math.ceil((await card.boundingBox())!.height) + 220});
    await card.evaluate(element => element.scrollIntoView({block: "center"}));
    await card.screenshot({path: info.outputPath(`connect-production-${width}.png`), animations: "disabled"});
  }
  await card.getByRole("button", {name: "Verify and use Production"}).click();
  await expect(card.getByRole("button", {name: "Verifying connection..."})).toBeDisabled();
  await expect(input).toBeDisabled();
  release!();
  await expect(card.getByText("Production is active. New requests use this environment.")).toBeVisible();
  await expect(productionGroup.getByText("Active", {exact: true})).toBeVisible();
  await expect(card.getByText(/Service authenticated for Production/)).toBeVisible();
  await expect(input).toHaveCount(0);
  await page.setViewportSize({width: 390, height: Math.ceil((await card.boundingBox())!.height) + 220});
  await card.evaluate(element => element.scrollIntoView({block: "center"}));
  await card.screenshot({path: info.outputPath("production-connected.png"), animations: "disabled"});
  await page.reload();
  await expect(productionGroup.getByText("Active", {exact: true})).toBeVisible();
  await card.getByRole("button", {name: "Replace Production key"}).click();
  await expect(input).toHaveValue("");
  await expect(card.getByRole("button", {name: "Verify and update key"})).toBeDisabled();
  await input.fill("cancelled-key");
  await card.getByRole("button", {name: "Cancel", exact: true}).click();
  await card.getByRole("button", {name: "Replace Production key"}).click();
  await expect(input).toHaveValue("");
  expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]))).not.toContain(secret);
  expect(attempts).toBe(2); expect(checks).toBe(0);
});
