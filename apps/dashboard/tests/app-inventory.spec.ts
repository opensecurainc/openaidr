import { test, expect, type Page } from "./dialog-fixture";
import { alertApi, alertExample } from "./endpoint-alert-fixture";

const scanned = "2026-10-18T09:00:00Z";

test("inventory preview uses the shared publisher artwork for coding agents", async ({ page }, info) => {
  await page.route("https://www.google.com/s2/favicons**", (route) => route.abort());
  await page.goto("/previews/ai-inventory.html");
  for (const [name, icon] of [
    ["Codex CLI", "codex.png"], ["Claude Code", "claude-code.png"],
    ["GitHub Copilot", "github-copilot.png"], ["Cursor", "cursor.png"],
    ["Windsurf", "windsurf.svg"],
  ]) {
    const row = page.getByRole("row").filter({ has: page.getByRole("button", { name, exact: true }) }).first();
    const image = row.locator(".app-logo img");
    await image.scrollIntoViewIfNeeded();
    await expect(image).toHaveAttribute("src", `/agent-icons/${icon}`);
    await expect.poll(() => image.evaluate((node: HTMLImageElement) => node.complete && node.naturalWidth > 0)).toBe(true);
  }
  await page.getByRole("button", { name: "Codex CLI", exact: true }).first().click();
  await expect(page.locator('.drawer-title img')).toHaveAttribute("src", "/agent-icons/codex.png");
  await page.screenshot({ path: info.outputPath("inventory-agent-icons.png") });
});

const deviceUser = (index: number) =>
  index < 2
    ? "alice"
    : index < 5
      ? "bob"
      : index === 5
        ? ""
        : `developer-${index}`;
function users(devices: number) {
  const counts = new Map<string, number>();
  for (let i = 0; i < devices; i++)
    counts.set(deviceUser(i), (counts.get(deviceUser(i)) ?? 0) + 1);
  return Array.from(counts, ([user, device_count]) => ({ user, device_count }));
}
function research(
  levels: (number | null)[] = [3, 3, 3, 3],
  confidence = "high",
  riskScore?: number | null,
) {
  const fact = (level: number | null) => ({
    level,
    reason: level === null
      ? "The retrieved documentation does not establish this capability."
      : "The product documentation supports this capability.",
    sources: level === null ? [] : ["https://example.com/capabilities"],
  });
  return {
    capability_score:
      confidence === "low" || levels.includes(null)
        ? null
        : Math.round(
            (levels.reduce<number>((sum, value) => sum + value!, 0) * 100) / 12,
          ),
    confidence,
    summary:
      "Documented capabilities; enabled settings on these devices are not verified.",
    report: undefined as {
      purpose: { reason: string; sources: string[] };
      harms: { damage: string; likelihood: string; sources: string[] }[];
    } | undefined,
    code_execution: fact(levels[0]),
    file_access: fact(levels[1]),
    external_transmission: fact(levels[2]),
    autonomy: fact(levels[3]),
    risk: {
      score:
        riskScore !== undefined
          ? riskScore
          : confidence === "low"
            ? null
            : levels.includes(null)
              ? 72
              : Math.round(
                  (levels.reduce<number>((sum, level) => sum + level!, 0) *
                    100) /
                    12,
                ),
      reason:
        "The researched capabilities and safeguards support this estimated risk; local settings are unverified.",
      sources: ["https://example.com/risk"],
    } as
      { score: number | null; provisional_score?: number | null; reason: string; sources: string[] } | undefined,
    reputation: {
      reason:
        "Documented security practices; community allegations are unconfirmed.",
      sources: ["https://example.com/security"],
    },
    controls: {
      reason:
        "Approval prompts and sandbox controls are available; their enabled state is unknown.",
      sources: ["https://example.com/controls"],
    },
  };
}
const apps = [
  ["claude-code", "Claude Code", "coding_agent", "approved", 18],
  ["codex", "Codex", "coding_agent", "approved", 14],
  ["chatgpt", "ChatGPT", "chat_assistant", "approved", 22],
  ["claude", "Claude", "chat_assistant", "approved", 9],
  ["cursor", "Cursor", "coding_agent", "unapproved", 5],
  ["opencode", "OpenCode", "coding_agent", "monitoring", 3],
  ["ollama", "Ollama", "local_model_runtime", "monitoring", 4],
  ["helper", "Internal Dev Helper", null, "monitoring", 2],
  ["chrome", "Google Chrome", "ordinary", "monitoring", 24],
  ["git", "Git", "ordinary", "monitoring", 18],
].map(([id, name, category, approval_status, device_count]) => ({
  id: id as string,
  name: name as string,
  category: category as string | null,
  approval_status: approval_status as string,
  device_count: device_count as number,
  users: users(device_count as number),
  needs_attention: category !== "ordinary",
  classification_status: category === null ? "pending" : "complete",
  checked_at: category === null ? null : scanned,
  assessment: (category === null
    ? null
    : research(
        category === "chat_assistant"
          ? [3, 2, 2, 2]
          : category === "local_model_runtime"
            ? [0, 2, 0, 1]
            : [3, 3, 3, 3],
      )) as ReturnType<typeof research> | null | undefined,
  research_status: undefined as string | undefined,
  assessment_status: (category === null ? "pending" : "complete") as
    string | undefined,
  approval_updated_at: null as string | null,
  reason: "The product documentation identifies this application.",
  sources: ["https://example.com/product"],
  display_name: undefined as string | undefined,
  reported_names: undefined as string[] | undefined,
  device_names: ["macbook-pro-07"],
  approval_scope: undefined as string | undefined,
  approval_conflict: undefined as boolean | undefined,
  software_type: undefined as string | undefined,
  is_builtin: undefined as boolean | undefined,
  review_required: category !== "ordinary",
  review_reason: undefined as string | undefined,
  risk_override: null as { level: string; reason: string; updated_at: string } | null,
}));
for (const app of apps)
  if (app.category === "ordinary") app.assessment!.risk!.score = null;
async function inventoryApi(page: Page) {
  const state = {
    roles: ["it_admin"],
    userId: "u",
    tenantId: "t",
    configured: true,
    reportingUsers: users(24),
    renewal: false,
    items: structuredClone(apps),
    installations: {} as Record<string, Record<string, string>[]>,
    readStatus: 200,
    writeStatus: 200,
    conditional: true,
    riskSupported: true,
    riskWrites: [] as { id: string; body: { level: string | null; reason?: string } }[],
    hookSettings: { mode: "shadow", version: 1 } as unknown,
    hookStatus: 200,
    hookReads: 0,
    delayHookRead: null as Promise<void> | null,
    failId: "",
    deviceStatus: 200,
    deviceReads: [] as string[],
    deviceIds: [] as string[],
    incompatible: false,
    delayRead: null as Promise<void> | null,
    delayWrite: null as Promise<void> | null,
    writes: [] as {
      id: string;
      body: { approved: boolean | null; expected_updated_at?: string | null };
      csrf: string | undefined;
    }[],
  };
  await page.clock.setFixedTime(new Date("2026-10-18T09:15:00Z"));
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("auth/me"))
      return route.fulfill({
        json: {
          user: {
            id: state.userId,
            name: "Test operator",
            email: "test@example.invalid",
            roles: state.roles,
            tenant: { id: state.tenantId, name: "Test tenant", slug: "test" },
          },
          session_renewal: state.renewal,
        },
      });
    if (url.pathname.endsWith("auth/config"))
      return route.fulfill({ json: { mode: "local", password_login: true } });
    if (
      ["auth/login", "auth/logout", "auth/renew"].some((path) =>
        url.pathname.endsWith(path),
      )
    )
      return route.fulfill({ status: 204 });
    if (url.pathname.endsWith("response/hook-settings")) {
      state.hookReads++;
      if (state.delayHookRead) await state.delayHookRead;
      return route.fulfill({ status: state.hookStatus, json: state.hookSettings });
    }
    if (url.pathname.endsWith("inventory/application-review")) {
      if (state.delayRead) await state.delayRead;
      return route.fulfill(
        state.readStatus !== 200
          ? {
              status: state.readStatus,
              json: { error: "Inventory unavailable" },
            }
          : {
              json: {
                items: state.items,
                device_count: state.items.length ? 24 : 0,
                users: state.items.length ? state.reportingUsers : [],
                classifier_configured: state.configured,
                approval_preconditions_supported: state.conditional,
                ...(state.riskSupported ? { risk_override_supported: true } : {}),
                ...(state.incompatible ? {} : { generated_at: scanned }),
              },
            },
      );
    }
    if (/application-review\/[^/]+\/devices$/.test(url.pathname)) {
      state.deviceReads.push(url.pathname);
      if (state.deviceStatus !== 200)
        return route.fulfill({
          status: state.deviceStatus,
          json: { error: "Devices unavailable" },
        });
      const app = state.items.find(
        (app) => app.id === url.pathname.split("/").at(-2),
      )!;
      const names = ["macbook-pro-07", "engineering-mac-12", "win-dev-04"];
      return route.fulfill({
        json: {
          id: app.id,
          name: app.name,
          items: Array.from({ length: app.device_count }, (_, i) => ({
            id: state.deviceIds[i] || `device-${i}`,
            name: names[i] || `workstation-${i}`,
            os: i === 2 ? "windows" : "darwin",
            user: deviceUser(i),
            versions: ["1.0"],
            last_seen_at: scanned,
            installations: state.installations[app.id],
          })),
        },
      });
    }
    if (/application-review\/[^/]+\/approval$/.test(url.pathname)) {
      const id = url.pathname.split("/").at(-2)!;
      const body = route.request().postDataJSON();
      state.writes.push({
        id,
        body,
        csrf: route.request().headers()["x-openaidr-csrf"],
      });
      if (state.delayWrite) await state.delayWrite;
      if (state.writeStatus !== 200 || id === state.failId)
        return route.fulfill({
          status: state.writeStatus !== 200 ? state.writeStatus : 503,
          json: { error: "Approval unavailable" },
        });
      const app = state.items.find((app) => app.id === id)!;
      if (state.conditional && Object.hasOwn(body, "expected_updated_at") && body.expected_updated_at !== app.approval_updated_at)
        return route.fulfill({ status: 409, json: { error: "The decision changed. Refresh before trying again." } });
      app.approval_status = body.approved === null ? "monitoring" : body.approved ? "approved" : "unapproved";
      if (body.approved === null) app.review_required = true;
      app.approval_updated_at = new Date(Math.max(Date.parse(app.approval_updated_at ?? scanned), Date.parse(scanned)) + 1000).toISOString();
      app.approval_conflict = false;
      return route.fulfill({
        json: { id, approved: body.approved, approval_updated_at: app.approval_updated_at },
      });
    }
    if (/application-review\/[^/]+\/risk$/.test(url.pathname)) {
      const id = url.pathname.split("/").at(-2)!;
      const body = route.request().postDataJSON();
      state.riskWrites.push({ id, body });
      const app = state.items.find((app) => app.id === id)!;
      app.risk_override = body.level === null ? null : {
        level: body.level, reason: body.reason ?? "",
        updated_at: new Date(Date.parse(scanned) + 1000 * state.riskWrites.length).toISOString(),
      };
      return route.fulfill({ json: { id, risk_override: app.risk_override } });
    }
    return route.fulfill({ json: { items: [], next_cursor: "" } });
  });
  return state;
}
async function fits(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
}
const table = (page: Page) => page.getByRole("table", { name: "All AI apps" });
async function details(page: Page, name: string) {
  await table(page).getByRole("button", { name, exact: true }).click();
  const dialog = page.getByRole("dialog", { name, exact: true });
  await expect(dialog).toBeVisible();
  await dialog.evaluate(node => Promise.all(node.getAnimations().map(animation => animation.finished)));
  return dialog;
}
async function selectApps(page: Page) {
  await page.getByRole("button", { name: "More actions", exact: true }).click();
  await page.getByRole("button", { name: "Select apps", exact: true }).click();
}
test("AI Apps tutorial loads on demand, plays, and closes without losing the current view", async ({ page }, info) => {
  const state = await inventoryApi(page);
  for (const app of state.items) {
    app.review_required = app.category !== "ordinary";
    app.software_type = "application";
  }
  const mediaRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/tutorials/")) mediaRequests.push(request.url());
  });
  await page.goto("/ai-inventory");
  const trigger = page.getByRole("button", { name: "Watch tutorial", exact: true });
  await expect(trigger).toBeVisible();
  await page.getByRole("searchbox", { name: "Search apps, computers, or users" }).fill("Codex");
  expect(mediaRequests).toEqual([]);

  for (const viewport of [
    { width: 1440, height: 900 },
    { width: 390, height: 844 },
    { width: 844, height: 390 },
  ]) {
    await page.setViewportSize(viewport);
    const title = (await page.getByRole("heading", { name: "AI Apps", exact: true }).boundingBox())!;
    const action = (await trigger.boundingBox())!;
    expect(action.x).toBeGreaterThanOrEqual(title.x + title.width);
    expect(action.x + action.width).toBeLessThanOrEqual(viewport.width);
    if (viewport.width === 1440) {
      await page.screenshot({ path: info.outputPath("ai-apps-tutorial-entry.png") });
    }
    await trigger.click();
    const dialog = page.getByRole("dialog", { name: "AI Apps tutorial", exact: true });
    await expect(dialog).toBeVisible();
    const video = dialog.getByLabel("AI Apps tutorial video", { exact: true });
    const player = (await video.elementHandle())!;
    await expect(dialog.getByRole("link", { name: "Open video in a new tab" })).toHaveAttribute("href", "/tutorials/ai-apps.mp4");
    await expect.poll(() => player.evaluate((node) => (node as HTMLVideoElement).paused)).toBe(true);
    await video.evaluate(async (node: HTMLVideoElement) => {
      node.muted = true;
      await node.play();
    });
    await expect.poll(() => player.evaluate((node) => (node as HTMLVideoElement).currentTime)).toBeGreaterThan(0);
    expect(await video.evaluate((node: HTMLVideoElement) => node.videoWidth)).toBe(1920);
    expect(await video.evaluate((node: HTMLVideoElement) => node.duration)).toBeCloseTo(159.08, 0);
    await fits(page);
    const bounds = (await dialog.boundingBox())!;
    expect(bounds.x).toBeGreaterThanOrEqual(0);
    expect(bounds.y).toBeGreaterThanOrEqual(0);
    expect(bounds.x + bounds.width).toBeLessThanOrEqual(viewport.width);
    expect(bounds.y + bounds.height).toBeLessThanOrEqual(viewport.height);
    expect(await dialog.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
    await dialog.getByRole("link", { name: "Open video in a new tab" }).scrollIntoViewIfNeeded();
    await expect(dialog.getByRole("link", { name: "Open video in a new tab" })).toBeInViewport();
    await page.screenshot({ path: info.outputPath(`ai-apps-tutorial-${viewport.width}.png`) });
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect.poll(() => player.evaluate((node) => (node as HTMLVideoElement).paused)).toBe(true);
    await expect(trigger).toBeFocused();
    await expect(page.getByRole("searchbox", { name: "Search apps, computers, or users" })).toHaveValue("Codex");
  }
  expect(mediaRequests.some((url) => url.endsWith("/ai-apps.mp4"))).toBe(true);
  const range = await page.request.get("/tutorials/ai-apps.mp4", {
    headers: { Range: "bytes=0-31" },
  });
  expect(range.status()).toBe(206);
  expect(range.headers()["content-type"]).toContain("video/mp4");
  expect(await range.body()).toHaveLength(32);
  await page.goto("/ai-skills");
  await expect(page.getByRole("heading", { name: "AI Skills", exact: true })).toBeVisible();
  await expect(trigger).toHaveCount(0);
});

for (const width of [1440, 390]) {
  test(`endpoint alerts select recipients, preview, retry safely, and track receipts at ${width}px`, async ({page}, info) => {
    const inventory = await inventoryApi(page);
    inventory.items.find(item => item.id === 'opencode')!.name = 'LiteLLM';
    inventory.deviceIds = [1, 2, 3].map(index => `11111111-1111-4111-8111-${String(index).padStart(12, '0')}`);
    const alerts = await alertApi(page);
    await page.setViewportSize({width, height: width === 390 ? 640 : 900});
    await page.goto('/ai-inventory');
    await page.getByRole("table", { name: "All AI apps" }).getByRole('button', {name:'LiteLLM', exact:true}).click();
    await page.getByRole('button', {name:'Alerts', exact:true}).click();
    await page.getByRole('button', {name:'New alert', exact:true}).click();
    const dialog = page.getByRole('dialog', {name:'New alert', exact:true});
    await expect(dialog.getByRole('checkbox')).toHaveCount(3);
    await expect(dialog.getByRole('checkbox').first()).not.toBeChecked();
    await expect(dialog.getByRole('button', {name:'Preview alert'})).toBeDisabled();
    await dialog.getByRole('checkbox', {name:/macbook-pro-07/}).check();
    await dialog.getByLabel('Title', {exact:true}).fill(alertExample.title);
    await dialog.getByLabel('Instructions', {exact:true}).fill(alertExample.message);
    await dialog.getByLabel('Command (optional)', {exact:true}).fill(alertExample.command);
    await dialog.getByLabel('Installed version (optional)', {exact:true}).fill(alertExample.installed_version);
    await expect(dialog.getByRole('button', {name:'Preview alert'})).toBeDisabled();
    await dialog.getByLabel('Required version (optional)', {exact:true}).fill(alertExample.required_version);
    const scroll = dialog.getByTestId('endpoint-alert-scroll');
    await expect.poll(() => scroll.evaluate(node => node.scrollHeight > node.clientHeight)).toBe(true);
    expect(await scroll.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    await expect(dialog.getByRole('button', {name:'Preview alert'})).toBeInViewport({ratio:1});
    await dialog.getByRole('button', {name:'Preview alert'}).click();
    const preview = page.getByRole('dialog', {name:'Preview alert', exact:true});
    await expect(preview.getByRole('region', {name:'Alert message'})).toContainText(alertExample.command);
    await expect(preview.getByRole('list', {name:'Selected devices'})).toHaveText('macbook-pro-07');
    await expect(preview.getByText('Update required', {exact:true})).toHaveCount(0);
    await expect(preview.getByText('Need help with this update?')).toHaveCount(0);
    await preview.screenshot({path:info.outputPath('endpoint-alert-preview.png')});
    alerts.failSend = true;
    await preview.getByRole('button', {name:'Send to 1 device', exact:true}).click();
    await expect(preview.getByRole('alert')).toContainText('Send was not confirmed');
    await preview.getByRole('button', {name:'Send to 1 device', exact:true}).click();
    const detail = page.getByRole('dialog', {name:'Alert details', exact:true});
    await expect(detail.getByRole('list', {name:'Delivery status'})).toContainText('Pending receipt');
    expect(alerts.writes).toHaveLength(2);
    expect(alerts.writes[0]).toEqual(alerts.writes[1]);
    expect(alerts.writes[1].csrf).toBe('1');
    expect(alerts.writes[1].body).toEqual({...Object.fromEntries(['title','message','command','installed_version','required_version'].map(key => [key,alertExample[key as keyof typeof alertExample]])), application_id:'opencode', sensor_ids:[inventory.deviceIds[0]], request_id:expect.any(String)});
    alerts.received = true;
    await detail.getByRole('button', {name:'Refresh status'}).click();
    await expect(detail.getByRole('list', {name:'Delivery status'})).toContainText('Received by app');
    alerts.acknowledged = true;
    await detail.getByRole('button', {name:'Refresh status'}).click();
    await expect(detail.getByRole('list', {name:'Delivery status'})).toContainText('Acknowledged');
    await detail.getByRole('button', {name:'Back to history'}).click();
    const history = page.getByRole('dialog', {name:'Alerts', exact:true});
    await expect(history.getByRole('list', {name:'Alert history'})).toContainText('1 sent · 1 received by app · 1 acknowledged');
    await fits(page);
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog', {name:'LiteLLM', exact:true})).toBeVisible();
  });
}

test('endpoint alerts keep leadership read only and report unsupported backends', async ({page}) => {
  const inventory = await inventoryApi(page);
  inventory.roles = ['security_leadership'];
  const alerts = await alertApi(page);
  alerts.sent = true;
  await page.goto('/ai-inventory');
  await page.getByRole("table", { name: "All AI apps" }).getByRole('button', {name:'OpenCode', exact:true}).click();
  await page.getByRole('button', {name:'Alerts', exact:true}).click();
  const history = page.getByRole('dialog', {name:'Alerts', exact:true});
  await expect(history.getByRole('button', {name:'New alert'})).toHaveCount(0);
  await history.getByRole('button', {name:alertExample.title, exact:true}).click();
  await expect(page.getByRole('list', {name:'Delivery status'})).toContainText('Pending receipt');
  await page.getByRole('button', {name:'Back to history'}).click();
  alerts.unavailable = true;
  await history.getByRole('button', {name:'Refresh history'}).click();
  await expect(history.getByRole('alert')).toContainText('deploy the endpoint alerts API first');
  expect(alerts.writes).toHaveLength(0);
});

test("apps outside approval review stay Monitoring and out of Needs decision", async ({ page }) => {
  const state = await inventoryApi(page);
  state.items.find(app => app.id === "opencode")!.review_required = false;
  // Older responses without review_required retain the existing review default.
  Reflect.deleteProperty(state.items.find(app => app.id === "ollama")!, "review_required");
  await page.goto("/ai-inventory");
  const row = table(page).getByRole("row").filter({ has: page.getByRole("button", { name: "OpenCode", exact: true }) });
  await expect(row.getByText("Monitoring", { exact: true })).toBeVisible();
  await expect(row.getByText("Needs decision", { exact: true })).toHaveCount(0);
  await expect(row.getByRole("button", { name: "Details for OpenCode" })).toHaveText("Details");
  const dialog = await details(page, "OpenCode");
  await expect(dialog.getByText("Outside approval review", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("combobox", { name: "App filter" }).selectOption("monitoring");
  await expect(table(page).getByRole("row")).toHaveCount(2);
  await expect(table(page)).not.toContainText("OpenCode");
  await expect(table(page)).toContainText("Ollama");
  await expect(page.getByText("Showing 1 of 7 apps", { exact: true })).toBeVisible();
  await page.getByRole("combobox", { name: "App filter" }).selectOption("approved");
  await expect(table(page).getByRole("row")).toHaveCount(5);
});

test("AI Apps uses one risk-sorted table, real filters, and an on-demand software inventory", async ({ page }) => {
  const state = await inventoryApi(page);
  state.items.find(app => app.id === "opencode")!.assessment!.risk!.score = 40;
  state.items.find(app => app.id === "ollama")!.assessment!.risk!.score = 10;
  state.items.find(app => app.id === "codex")!.device_names = ["unique-computer"];
  await page.goto("/ai-inventory");
  await expect(page.getByRole("heading", { name: "AI Apps", exact: true })).toHaveCount(1);
  await expect(page.getByText("AI tools found on your computers.")).toBeVisible();
  await expect(page.locator("main").getByRole("table")).toHaveCount(1);
  await expect(table(page).getByRole("row")).toHaveCount(8);
  await expect(table(page)).not.toContainText("Internal Dev Helper");
  await expect(table(page).getByRole("row").nth(1)).toContainText("Claude Code");
  await page.getByRole("combobox", { name: "App filter" }).selectOption("approved");
  await expect(table(page).getByRole("row")).toHaveCount(5);
  await page.getByRole("combobox", { name: "Risk level" }).selectOption("Low risk");
  await expect(page.getByText("No apps match this search or filters.")).toBeVisible();
  await page.getByRole("button", { name: "Clear search and filters" }).click();
  const search = page.getByRole("searchbox", { name: "Search apps, computers, or users" });
  await search.fill("unique-computer");
  await expect(table(page).getByRole("row")).toHaveCount(2);
  await expect(table(page)).toContainText("Codex");
  await search.fill("alice");
  await expect(table(page).getByRole("row")).toHaveCount(8);
  await expect(page.getByText("1 software item not yet checked ·")).toBeVisible();
  await page.getByRole("button", { name: "View", exact: true }).click();
  const software = page.getByRole("dialog", { name: "Installed software", exact: true });
  await expect(software.getByRole("table")).toContainText("Internal Dev Helper");
  await expect(software.getByRole("table")).not.toContainText("Google Chrome");
  await software.getByRole("button", { name: "All software", exact: true }).click();
  await expect(software.getByRole("table")).toContainText("Google Chrome");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "View", exact: true })).toBeFocused();
});

test("decisions, clear, and Undo persist through the real approval contract without altering evidence", async ({ page }) => {
  const state = await inventoryApi(page);
  const app = state.items.find(app => app.id === "opencode")!;
  app.reason = "Captured Jev evidence must stay unchanged.";
  app.assessment!.report = { purpose: { reason: "A sourced coding tool.", sources: ["https://example.com/product"] }, harms: [{ damage: "Files could be deleted.", likelihood: "Depends on local settings.", sources: ["https://example.com/risk"] }] };
  app.assessment!.autonomy = { level: null, reason: "The retrieved documentation does not establish this capability.", sources: ["https://example.com/autonomy"] };
  app.assessment!.capability_score = null;
  await page.goto("/ai-inventory");
  const dialog = await details(page, "OpenCode");
  // First glance: a plain headline, the estimated rating, and harms paired with the abilities behind them.
  await expect(dialog.getByText("AI coding agent that can run commands and access files", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Estimated high risk", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Installed: 3 · settings not checked")).toBeVisible();
  const harms = dialog.getByRole("list", { name: "Possible harms" });
  await expect(harms.getByRole("listitem")).toHaveText([
    /Runs commands.*Could change or delete files/, /Accesses many files.*Could expose files beyond the project/,
    /Sends data in background.*Could send sensitive data elsewhere/]);
  await expect(dialog.getByText("Not confirmed from docs: acting alone")).toBeVisible();
  await expect(dialog.getByLabel("Check on these computers")).toContainText("Command approvalsFile access scopeWhere data is sent");
  // Every stored sentence stays one click away, verbatim.
  await harms.getByText("Runs commands").click();
  await expect(harms.getByText("The product documentation supports this capability.").first()).toBeVisible();
  await dialog.getByText("Researched scenarios (1)").click();
  await expect(dialog.getByRole("list", { name: "Researched scenarios" })).toContainText("Files could be deleted.When: Depends on local settings.");
  await expect(dialog.getByText("Approval prompts and sandbox controls are available; their enabled state is unknown.")).toBeHidden();
  await dialog.getByText("Evidence", { exact: true }).click();
  await expect(dialog.getByText("A sourced coding tool.")).toBeVisible();
  await expect(dialog.getByText("Approval prompts and sandbox controls are available; their enabled state is unknown.")).toBeVisible();
  await expect(dialog.getByText("The retrieved documentation does not establish this capability.")).toBeVisible();
  await expect(dialog.getByRole("link", { name: /example\.com\/autonomy/ })).toBeVisible();
  await expect(dialog.getByText(/^Risk score \d+\/100/)).toBeVisible();
  await expect(dialog.getByRole("list", { name: "Installed devices", exact: true })).toContainText("macbook-pro-07");
  await dialog.getByText("Why this classification?", { exact: true }).click();
  await expect(dialog.getByText("Captured Jev evidence must stay unchanged.")).toBeVisible();
  await dialog.getByRole("button", { name: "Mark approved", exact: true }).click();
  await expect(dialog.getByText("Approved", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Undo decision for OpenCode", exact: true }).click();
  await expect(dialog.getByText("Needs decision", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Mark not approved", exact: true }).click();
  await dialog.getByRole("button", { name: "Clear decision", exact: true }).click();
  await expect(dialog.getByText("Needs decision", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(table(page).getByRole("button", { name: "OpenCode", exact: true })).toBeFocused();
  await page.reload();
  await expect(table(page).getByRole("row").filter({ hasText: "OpenCode" })).toContainText("Needs decision");
  expect(state.writes.map(write => write.body.approved)).toEqual([true, null, false, null]);
  expect(state.writes.every(write => write.csrf === "1")).toBe(true);
  expect(state.writes[1].body.expected_updated_at).toBeTruthy();
});

test("drawer Undo names and reverts only the open app after single and bulk decisions", async ({ page }) => {
  const state = await inventoryApi(page);
  state.items.find(app => app.id === "opencode")!.assessment!.risk!.score = 40;
  state.items.find(app => app.id === "ollama")!.assessment!.risk!.score = 10;
  await page.goto("/ai-inventory");
  let dialog = await details(page, "OpenCode");
  await dialog.getByRole("button", { name: "Mark approved", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Undo decision for OpenCode", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  dialog = await details(page, "Ollama");
  await expect(dialog.getByRole("button", { name: /^Undo/ })).toHaveCount(0);
  expect(state.writes).toHaveLength(1);
  await page.keyboard.press("Escape");
  dialog = await details(page, "OpenCode");
  await dialog.getByRole("button", { name: "Undo decision for OpenCode", exact: true }).click();
  await expect(dialog.getByText("Needs decision", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await selectApps(page);
  await page.getByRole("checkbox", { name: /Select all shown/ }).check();
  await page.getByRole("button", { name: "Mark selected approved", exact: true }).click();
  await expect(page.getByText("2 of 2 decisions confirmed. No app settings were changed.")).toBeVisible();
  dialog = await details(page, "Ollama");
  await dialog.getByRole("button", { name: "Undo decision for Ollama", exact: true }).click();
  await expect(dialog.getByText("Needs decision", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("button", { name: /^Undo/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(table(page).getByRole("row").filter({ hasText: "OpenCode" })).toContainText("Approved");
  await page.getByRole("button", { name: "Undo", exact: true }).click();
  await expect(table(page).getByRole("row").filter({ hasText: "OpenCode" })).toContainText("Needs decision");
  expect(state.writes.map(write => [write.id, write.body.approved])).toEqual([
    ["opencode", true], ["opencode", null], ["opencode", true], ["ollama", true], ["ollama", null], ["opencode", null],
  ]);
});

test("bulk decisions exclude high-risk and provisional apps, stop on failure, and Undo only confirmed writes", async ({ page }) => {
  const state = await inventoryApi(page);
  const open = state.items.find(app => app.id === "opencode")!;
  open.assessment!.risk!.score = 40;
  state.items.find(app => app.id === "ollama")!.assessment!.risk!.score = 10;
  state.failId = "ollama";
  await page.goto("/ai-inventory");
  await selectApps(page);
  await expect(page.getByRole("checkbox", { name: "Select Cursor", exact: true })).toHaveCount(0);
  await expect(page.getByRole("checkbox", { name: "Select Claude Code", exact: true })).toHaveCount(0);
  await page.getByRole("checkbox", { name: /Select all shown/ }).check();
  await page.getByRole("button", { name: "Mark selected approved", exact: true }).click();
  await expect(page.getByText("1 of 2 decisions confirmed. No app settings were changed.")).toBeVisible();
  await expect(page.getByText(/Could not confirm approval for Ollama/)).toBeVisible();
  await page.getByRole("button", { name: "Undo", exact: true }).click();
  await expect(table(page).getByRole("row").filter({ hasText: "OpenCode" })).toContainText("Needs decision");
  expect(state.writes.map(write => [write.id, write.body.approved])).toEqual([["opencode", true], ["ollama", true], ["opencode", null]]);
  state.failId = "";
  open.assessment!.risk = { score: null, provisional_score: 20, reason: "Provisional", sources: [] };
  open.assessment!.confidence = "low";
  open.assessment!.capability_score = null;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await selectApps(page);
  await expect(page.getByRole("checkbox", { name: "Select OpenCode", exact: true })).toHaveCount(0);
  await page.getByRole("checkbox", { name: /Select all shown/ }).check();
  await page.getByRole("button", { name: "Mark selected not approved", exact: true }).click();
  await expect(table(page).getByRole("row").filter({ hasText: "Ollama" })).toContainText("Not approved");
});

test("organization risk levels replace generated levels, keep the generated score, and can be shown generated again", async ({ page }, info) => {
  const state = await inventoryApi(page);
  const open = state.items.find(app => app.id === "opencode")!;
  open.assessment!.risk!.score = 40;
  state.items.find(app => app.id === "ollama")!.assessment!.risk!.score = 10;
  await page.goto("/ai-inventory");
  const queue = page.getByRole("list", { name: "High-risk apps needing a decision" });
  const row = table(page).getByRole("row").filter({ hasText: "OpenCode" });
  await expect(row).toContainText("Moderate risk");
  await expect(queue).not.toContainText("OpenCode");
  await expect(page.getByRole("checkbox", { name: /Show generated risk/ })).toHaveCount(0);
  let dialog = await details(page, "OpenCode");
  await expect(dialog.getByText("Not set. The generated level is shown.")).toBeVisible();
  await dialog.getByRole("combobox", { name: "Organization risk level" }).selectOption("high");
  await dialog.getByRole("textbox", { name: "Reason for this risk level (optional)" }).fill("  Runs unreviewed plugins ");
  await dialog.getByRole("button", { name: "Save risk level", exact: true }).click();
  await expect(dialog.getByText("Set by your organization")).toBeVisible();
  await dialog.getByText("Evidence", { exact: true }).click();
  await expect(dialog.getByText("Generated risk score 40/100 · Moderate risk")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Save risk level", exact: true })).toBeDisabled();
  await dialog.getByRole("heading", { name: "Your organization's risk level" }).scrollIntoViewIfNeeded();
  await page.screenshot({ path: info.outputPath("organization-risk-drawer.png") });
  await page.keyboard.press("Escape");
  await expect(row).toContainText("High risk");
  await expect(queue).toContainText("OpenCode");
  await expect(queue).toContainText("Runs unreviewed plugins");
  await page.screenshot({ path: info.outputPath("organization-risk-table.png"), fullPage: true });
  // An organization-set high level keeps the app out of bulk decisions.
  await selectApps(page);
  await expect(page.getByRole("checkbox", { name: "Select OpenCode", exact: true })).toHaveCount(0);
  await expect(page.getByRole("checkbox", { name: "Select Ollama", exact: true })).toHaveCount(1);
  await page.getByRole("button", { name: "Cancel selection", exact: true }).click();
  // Viewers can show generated levels again without changing the saved level.
  const generated = page.getByRole("checkbox", { name: /Show generated risk/ });
  await generated.check();
  await expect(row).toContainText("Moderate risk");
  await expect(row).not.toContainText("Set by your organization");
  await expect(queue).not.toContainText("OpenCode");
  await generated.uncheck();
  await expect(row).toContainText("High risk");
  await page.reload();
  await expect(row).toContainText("High risk");
  dialog = await details(page, "OpenCode");
  await dialog.getByRole("combobox", { name: "Organization risk level" }).selectOption("");
  await dialog.getByRole("button", { name: "Save risk level", exact: true }).click();
  await expect(dialog.getByText("Not set. The generated level is shown.")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(row).toContainText("Moderate risk");
  expect(state.riskWrites).toEqual([
    { id: "opencode", body: { level: "high", reason: "Runs unreviewed plugins" } },
    { id: "opencode", body: { level: null } },
  ]);
  // Read-only roles see the saved level but cannot change it.
  open.risk_override = { level: "low", reason: "", updated_at: scanned };
  state.roles = ["security_leadership"];
  await page.reload();
  dialog = await details(page, "OpenCode");
  await expect(dialog.getByRole("heading", { name: "Your organization's risk level" })).toBeVisible();
  await expect(dialog.getByText("Set by your organization")).toBeVisible();
  await expect(dialog.getByRole("combobox", { name: "Organization risk level" })).toHaveCount(0);
  // Backends without the risk API show no editor.
  open.risk_override = null;
  state.roles = ["it_admin"]; state.riskSupported = false;
  await page.reload();
  dialog = await details(page, "OpenCode");
  await expect(dialog.getByRole("heading", { name: "Your organization's risk level" })).toHaveCount(0);
  await fits(page);
  expect(state.riskWrites).toHaveLength(2);
});

test("Undo rejects concurrent decisions; read-only roles and old backends retain honest controls", async ({ page }) => {
  const state = await inventoryApi(page);
  await page.goto("/ai-inventory");
  const dialog = await details(page, "OpenCode");
  await dialog.getByRole("button", { name: "Mark approved", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Undo decision for OpenCode", exact: true })).toBeVisible();
  const app = state.items.find(app => app.id === "opencode")!;
  app.approval_status = "unapproved";
  app.approval_updated_at = "2026-10-18T10:00:00Z";
  await dialog.getByRole("button", { name: "Undo decision for OpenCode", exact: true }).click();
  await expect(dialog.getByRole("alert").last()).toContainText("The decision changed");
  await expect(dialog.getByText("Not approved", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Undo decision for OpenCode", exact: true })).toHaveCount(0);
  await expect(dialog.getByRole("link", { name: "View security cases" })).toHaveCount(0);
  state.roles = ["security_leadership"];
  await page.reload();
  await details(page, "OpenCode");
  await expect(page.getByRole("button", { name: "Mark approved", exact: true })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "More actions" }).click();
  await expect(page.getByRole("button", { name: "Select apps", exact: true })).toHaveCount(0);
  state.roles = ["security_analyst"]; state.conditional = false;
  await page.reload();
  await details(page, "OpenCode");
  await page.getByRole("button", { name: "Mark approved", exact: true }).click();
  await expect(page.getByRole("dialog").getByText("Approved", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Undo", exact: true })).toHaveCount(0);
  expect(state.writes.at(-1)!.body).toEqual({ approved: true });
  await expect(page.getByRole("link", { name: "View security cases" })).toHaveAttribute("href", "/security-cases");
  await expect(page.getByRole("link", { name: "Open Guardrail settings" })).toHaveAttribute("href", "/guardrail/configuration");
});

test("CSV exports every AI app regardless of filters and escapes spreadsheet formulas", async ({ page }) => {
  const state = await inventoryApi(page);
  state.items.find(app => app.id === "opencode")!.name = '=HYPERLINK("bad")';
  state.items.find(app => app.id === "codex")!.risk_override = { level: "low", reason: "=cmd", updated_at: scanned };
  await page.goto("/ai-inventory");
  await page.getByRole("searchbox", { name: "Search apps, computers, or users" }).fill("Codex");
  await page.getByRole("button", { name: "More actions" }).click();
  const downloadPromise = page.waitForEvent("download");
  await expect(page.getByText("Every AI app, with risk and decision", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Export all apps (CSV)", exact: true }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("ai-apps.csv");
  const stream = await download.createReadStream();
  let csv = ""; for await (const chunk of stream!) csv += chunk.toString();
  expect(csv.split("\r\n")).toHaveLength(8);
  expect(csv).toContain('"\'=HYPERLINK(""bad"")"');
  expect(csv).toContain('"Claude Code"');
  // Organization-set levels export beside the retained generated level.
  expect(csv).toContain('"Codex","Coding agent","Low risk (set by your organization)","\'=cmd","High risk"');
  expect(csv).not.toContain("Google Chrome");
});

test("failed reads, malformed data, unrated apps, and empty inventories stay explicit", async ({ page }) => {
  const state = await inventoryApi(page);
  state.items.find(app => app.id === "opencode")!.assessment = null;
  await page.goto("/ai-inventory");
  await expect(table(page).getByRole("row").filter({ hasText: "OpenCode" })).toContainText("Not yet rated");
  state.incompatible = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("Application inventory may be out of date")).toBeVisible();
  await details(page, "OpenCode");
  await expect(page.getByRole("button", { name: "Mark approved", exact: true })).toBeDisabled();
  await page.keyboard.press("Escape");
  state.incompatible = false; state.readStatus = 503;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(table(page)).toContainText("OpenCode");
  state.readStatus = 200; state.items = [];
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("No AI apps have been identified in the computer reports received.")).toBeVisible();
});

for (const width of [1440, 390]) {
  test(`AI Apps and populated details fit at ${width}px`, async ({ page }, info) => {
    const state = await inventoryApi(page);
    state.items.find(app => app.id === "opencode")!.display_name = "An app with a very long product name and installation identity";
    await page.setViewportSize({ width, height: 800 });
    await page.goto("/ai-inventory");
    await expect(table(page)).toBeVisible();
    await fits(page);
    expect(await table(page).evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    expect(await table(page).locator("td").evaluateAll(cells => cells.every(cell => {
      const bounds = cell.getBoundingClientRect();
      return [...cell.querySelectorAll("button, [data-slot=badge], [data-slot=status]")].every(control => {
        const rect = control.getBoundingClientRect();
        return rect.left >= bounds.left && rect.right <= bounds.right;
      });
    }))).toBe(true);
    await page.screenshot({ path: info.outputPath(`ai-apps-${info.project.name}-${width}.png`), fullPage: true, style: "nextjs-portal { display: none }" });
    await selectApps(page);
    expect(await table(page).evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    await page.getByRole("checkbox", { name: /Select all shown/ }).check();
    await page.getByRole("button", { name: "Mark selected approved", exact: true }).scrollIntoViewIfNeeded();
    await expect(page.getByRole("button", { name: "Mark selected approved", exact: true })).toBeInViewport();
    await page.getByRole("button", { name: "Cancel selection", exact: true }).click();
    const dialog = await details(page, "An app with a very long product name and installation identity");
    await expect(dialog.getByRole("list", { name: "Installed devices", exact: true })).toBeVisible();
    await fits(page);
    expect(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    await expect(dialog.getByRole("button", { name: "Mark approved", exact: true })).toBeInViewport();
    await dialog.getByRole("list", { name: "Installed devices", exact: true }).scrollIntoViewIfNeeded();
    await expect(dialog.getByRole("list", { name: "Installed devices", exact: true })).toBeInViewport();
    await page.screenshot({ path: info.outputPath(`ai-apps-details-${info.project.name}-${width}.png`), style: "nextjs-portal { display: none }" });
    if (width === 390) {
      await page.setViewportSize({ width, height: 420 });
      await expect(dialog.getByRole("button", { name: "Mark approved", exact: true })).toBeInViewport();
      const scroller = dialog.locator(".overflow-y-auto");
      expect(await scroller.evaluate(node => node.clientHeight > 0 && node.scrollHeight > node.clientHeight)).toBe(true);
      await fits(page);
    }
  });
}

test("a visibility check during a failed session renewal is retried once", async ({ page }) => {
  const state = await inventoryApi(page);
  state.renewal = true;
  let finish!: () => void;
  const held = new Promise<void>((resolve) => { finish = resolve; });
  let calls = 0;
  await page.route("**/api/v1/auth/renew", async (route) => {
    if (++calls === 1) {
      await held;
      return route.fulfill({ status: 503, json: { error: { message: "temporarily unavailable" } } });
    }
    return route.fulfill({ status: 204 });
  });
  await page.goto("/ai-inventory");
  await expect.poll(() => calls).toBe(1);
  await page.evaluate(() => {
    document.dispatchEvent(new Event("visibilitychange"));
    document.dispatchEvent(new Event("visibilitychange"));
  });
  expect(calls).toBe(1);
  finish();
  await expect.poll(() => calls, { timeout: 4000 }).toBe(2);
});

test("pending decisions cannot leak across an expired session or continue a bulk write", async ({ page }) => {
  const state = await inventoryApi(page);
  state.items.find(app => app.id === "opencode")!.assessment!.risk!.score = 40;
  state.items.find(app => app.id === "ollama")!.assessment!.risk!.score = 10;
  let finish!: () => void;
  state.delayWrite = new Promise<void>(resolve => { finish = resolve; });
  state.writeStatus = 401;
  await page.goto("/ai-inventory");
  await selectApps(page);
  await page.getByRole("checkbox", { name: /Select all shown/ }).check();
  await page.getByRole("button", { name: "Mark selected approved", exact: true }).click();
  await expect.poll(() => state.writes.length).toBe(1);
  finish();
  await expect(page).toHaveURL(/\/login/);
  expect(state.writes).toHaveLength(1);
  await expect(page.getByRole("button", { name: "Undo", exact: true })).toHaveCount(0);
});

test("malformed approval responses never claim success or offer Undo", async ({ page }) => {
  const state = await inventoryApi(page);
  await page.route("**/application-review/opencode/approval", route => route.fulfill({ json: { id: "wrong-app", approved: true, approval_updated_at: scanned } }));
  await page.goto("/ai-inventory");
  const dialog = await details(page, "OpenCode");
  await dialog.getByRole("button", { name: "Mark approved", exact: true }).click();
  await expect(dialog.getByRole("alert").last()).toContainText("approval response is incompatible");
  await expect(dialog.getByText("Needs decision", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Undo decision for OpenCode", exact: true })).toHaveCount(0);
  expect(state.writes).toHaveLength(0);
});

for (const width of [1440, 390]) {
  test(`high-risk queue reviews the top three, updates decisions, and fits at ${width}px`, async ({ page }, info) => {
    const state = await inventoryApi(page);
    for (const [index, id] of ["claude-code", "codex", "chatgpt", "claude"].entries()) {
      const app = state.items.find(app => app.id === id)!;
      app.approval_status = "monitoring";
      app.assessment!.risk!.score = 95 - index * 10;
      app.assessment!.report = { purpose: { reason: "A researched AI app.", sources: [] }, harms: [{ damage: `${app.name} could change files. Jev appears in this captured report.`, likelihood: "Depends on local settings.", sources: ["https://example.com/research"] }] };
    }
    state.items.find(app => app.id === "opencode")!.approval_status = "approved";
    await page.setViewportSize({ width, height: 800 });
    await page.goto("/ai-inventory");
    const high = page.getByRole("region", { name: "High-risk apps needing a decision (4)", exact: true });
    const queue = high.getByRole("list");
    await expect(queue.getByRole("listitem")).toHaveCount(3);
    for (const [index, name] of ["Claude Code", "Codex", "ChatGPT"].entries()) await expect(queue.getByRole("listitem").nth(index)).toContainText(name);
    await expect(queue.getByRole("listitem").first()).toContainText("18 computers · 14 users");
    await expect(queue.getByRole("listitem").first().getByText(/could change files/)).toHaveAttribute("title", "Claude Code could change files. Jev appears in this captured report.");
    expect(state.hookReads).toBe(0);
    await expect(high.getByText("Guardrail: record only")).toHaveCount(0);
    await expect(high.getByText(/Turn on Guardrail blocking/)).toHaveCount(0);
    expect((await high.boundingBox())!.y).toBeLessThan((await table(page).boundingBox())!.y);
    await fits(page);
    expect(await high.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    for (const button of await queue.getByRole("button").all()) {
      await button.scrollIntoViewIfNeeded();
      await expect(button).toBeInViewport();
    }
    await page.screenshot({ path: info.outputPath(`ai-apps-high-risk-${info.project.name}-${width}.png`), fullPage: true, style: "nextjs-portal { display: none }" });
    await page.getByRole("searchbox", { name: "Search apps, computers, or users" }).fill("no-match");
    await expect(table(page).getByRole("row")).toHaveCount(1);
    await expect(queue.getByRole("listitem")).toHaveCount(3);
    await high.getByRole("button", { name: "Show all 4" }).click();
    await expect(queue.getByRole("listitem")).toHaveCount(4);
    await expect(high.getByRole("button", { name: "Show top 3" })).toHaveAttribute("aria-expanded", "true");
    await high.getByRole("button", { name: "Show top 3" }).click();
    await expect(queue.getByRole("listitem")).toHaveCount(3);
    await high.getByRole("button", { name: "Show all 4" }).click();
    await queue.getByRole("listitem").last().getByRole("button", { name: "Review and decide" }).click();
    const dialog = page.getByRole("dialog", { name: "Claude", exact: true });
    await dialog.getByRole("button", { name: "Mark approved", exact: true }).click();
    await expect(dialog.getByText("Approved", { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    const updated = page.getByRole("region", { name: "High-risk apps needing a decision (3)", exact: true });
    // Decided apps leave the card, whether approved (Claude) or not approved (Cursor).
    await expect(updated.getByText(/approved/i)).toHaveCount(0);
    await expect(updated.getByRole("button", { name: "Claude", exact: true })).toHaveCount(0);
    await expect(updated.getByRole("button", { name: "Cursor", exact: true })).toHaveCount(0);
    state.items.filter(app => app.approval_status === "monitoring").forEach(app => { app.approval_status = "approved"; });
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await expect(page.getByText("No high-risk apps need a decision.")).toBeVisible();
    await expect(page.getByRole("heading", { name: "All AI apps (7)", exact: true })).toBeVisible();
  });
}

test("apps outside review are excluded from the high-risk queue and bulk decisions", async ({ page }) => {
  const state = await inventoryApi(page);
  const app = state.items.find(app => app.id === "opencode")!;
  app.review_required = false;
  await page.goto("/ai-inventory");
  await expect(page.getByRole("heading", { name: "High-risk apps needing a decision (0)", exact: true })).toBeVisible();
  await expect(page.getByText("No high-risk apps need a decision.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Review and decide", exact: true })).toHaveCount(0);
  app.assessment!.risk!.score = 40;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(table(page).getByRole("row").filter({ hasText: "OpenCode" })).toContainText("Moderate risk");
  await selectApps(page);
  await expect(page.getByRole("checkbox", { name: "Select OpenCode", exact: true })).toHaveCount(0);
  await page.getByRole("checkbox", { name: /Select all shown/ }).check();
  await expect(page.getByText("1 selected", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Cancel selection", exact: true }).click();
  await page.getByRole("button", { name: "More actions" }).click();
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export all apps (CSV)", exact: true }).click();
  const stream = await (await downloadPromise).createReadStream();
  let csv = ""; for await (const chunk of stream!) csv += chunk.toString();
  expect(csv.split("\r\n").find(row => row.startsWith('"OpenCode"'))).toContain('"Monitoring"');
});

test("Guardrail record-only tag requires a current authorized Shadow response", async ({ page }) => {
  const state = await inventoryApi(page);
  state.roles = ["security_analyst"];
  await page.goto("/ai-inventory");
  await expect(page.getByText("Guardrail: record only", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Settings", exact: true })).toHaveAttribute("href", "/guardrail/configuration");
  for (const [response, status] of [[{ mode: "enforce", version: 2 }, 200], [{ mode: "shadow" }, 200], [{ mode: "shadow", version: 3 }, 503]] as const) {
    state.hookSettings = response; state.hookStatus = status;
    await page.reload();
    await expect(table(page)).toBeVisible();
    await expect(page.getByText("Guardrail: record only", { exact: true })).toHaveCount(0);
  }
});

for (const refresh of ["remount", "poll"] as const) {
  test(`cached Shadow mode stays hidden during ${refresh} revalidation to Enforce`, async ({ page }) => {
    const state = await inventoryApi(page);
    state.roles = ["security_analyst"];
    await page.clock.install();
    await page.goto("/ai-inventory");
    const badge = page.getByText("Guardrail: record only", { exact: true });
    await expect(badge).toBeVisible(); // Prime the authenticated page cache with Shadow.
    const reads = state.hookReads;
    let finish!: () => void;
    state.delayHookRead = new Promise<void>(resolve => { finish = resolve; });
    state.hookSettings = { mode: "enforce", version: 2 };
    if (refresh === "remount") {
      await page.getByRole("link", { name: "AI Skills", exact: true }).click();
      await expect(page.getByRole("heading", { name: "AI Skills", exact: true })).toBeVisible();
      await page.getByRole("link", { name: "AI Apps", exact: true }).click();
    } else {
      await page.clock.fastForward(30_000);
    }
    await expect.poll(() => state.hookReads).toBeGreaterThan(reads);
    await expect(table(page)).toBeVisible();
    await expect(badge).toHaveCount(0);
    const response = page.waitForResponse(response => response.url().endsWith("/response/hook-settings") && response.request().method() === "GET");
    finish();
    expect(await (await response).json()).toEqual({ mode: "enforce", version: 2 });
    await expect(badge).toHaveCount(0);
  });
}
