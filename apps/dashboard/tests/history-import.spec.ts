import { test, expect, type Page } from "./dialog-fixture";

type Setting = {
  enabled: boolean; lookback_days: number; paused: boolean; version: number; updated_at: string | null;
  max_lookback_days: number; deployment_paused: boolean;
};
type Scope = {
  home: string; product: string; files: number; files_total: number; events: number; limited: boolean;
  round?: number; next_round_at?: string | null;
};

const HOUR = 3600_000;
const ago = (hours: number) => new Date(Date.now() - hours * HOUR).toISOString();
const scope = (home: string, product: string, files: number, files_total: number, events: number, limited = false): Scope =>
  ({ home, product, files, files_total, events, limited });

// A realistic fleet: one failure, importing and waiting Windows users, and older sensors without progress.
function fleet() {
  const sensors = [
    { hostname: "build-agent-07.corp.example.invalid", username: "SYSTEM", os: "windows", state: "failed",
      error: "upload failed: 507 Insufficient Storage while sending history batch " + "x".repeat(300), queued_bytes: 3 * 1024 * 1024,
      // A round fell due while the device was off.
      scopes: [{ ...scope("C:/Users/svc-build", "codex-cli", 3, 9, 1200, true), round: 3, next_round_at: ago(2) }] },
    { hostname: "alice-laptop", username: "alice", os: "darwin", state: "running", error: "", queued_bytes: 512 * 1024,
      // Kiro reached the limit on a sensor without rounds; Codex continues in another round.
      scopes: [scope("/Users/alice", "claude-code", 12, 40, 5321), scope("/Users/alice", "kiro", 2, 2, 100000, true),
        { ...scope("/Users/alice", "codex-cli", 3, 9, 100000, true), round: 1, next_round_at: ago(-14.5) },
        { ...scope("/Users/alice", "cowork", 1, 1, 20, false), round: 1, next_round_at: null }],
      lease: { home: "/Users/alice", expires_at: new Date(Date.now() + 600_000).toISOString() } },
    ...Array.from({ length: 50 }, (_, index) => ({
      hostname: `win-workstation-${String(index).padStart(3, "0")}-with-a-long-asset-tag-name`, username: `user${index}`,
      os: "windows", state: index % 3 ? "waiting" : "complete", error: "", queued_bytes: 0,
      scopes: [scope(`C:/Users/user${index}/AppData/Roaming/very/long/profile/path`, "gemini-cli", 4, 4, 250)] })),
    ...Array.from({ length: 8 }, (_, index) => ({
      hostname: `legacy-${index}`, username: "bob", os: "linux", state: "unreported", error: "", queued_bytes: 0, scopes: [] })),
  ].map((sensor, index) => ({
    sensor_id: `00000000-0000-7000-8000-${String(index).padStart(12, "0")}`, version: "2026.11.12+490b03d",
    last_heartbeat_at: ago(0.1), reported_at: sensor.state === "unreported" ? null : ago(0.2), lease: null, ...sensor,
  }));
  const states: Record<string, number> = {};
  for (const sensor of sensors) states[sensor.state] = (states[sensor.state] ?? 0) + 1;
  const total = (name: "files" | "files_total" | "events") =>
    sensors.flatMap((sensor) => sensor.scopes).reduce((sum, item) => sum + item[name], 0);
  return { sensors, truncated: false,
    totals: { sensors: sensors.length, states, files: total("files"), files_total: total("files_total"), events: total("events") } };
}

async function settingsPage(page: Page, setting: Partial<Setting> = {}, progress = fleet()) {
  const state = {
    setting: { enabled: false, lookback_days: 30, paused: false, version: 0, updated_at: null, max_lookback_days: 90,
      deployment_paused: false, ...setting } as Setting,
    conflict: false,
    progress,
    scoring: { enabled: false, weekly_credits: "0", version: 0, updated_at: null as string | null, spent_credits: "0", receipt_pending: false },
    // While set, a history scoring save waits for this promise before the server replies.
    scoringHold: null as Promise<void> | null,
    recovery: { enabled: false, version: 0, updated_at: null as string | null },
  };
  const writes: unknown[] = [];
  const scoringWrites: unknown[] = [];
  const recoveryWrites: unknown[] = [];
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") return route.fulfill({ json: { user: {
      id: "00000000-0000-7000-8000-000000000001", name: "Test operator", email: "operator@example.invalid", roles: ["it_admin"],
      tenant: { id: "00000000-0000-7000-8000-000000000002", name: "Test workspace", slug: "test" },
    } } });
    if (path === "/api/v1/settings/history-import") {
      if (route.request().method() === "PUT") {
        const payload = route.request().postDataJSON();
        writes.push(payload);
        if (state.conflict) {
          state.conflict = false;
          state.setting = { ...state.setting, version: state.setting.version + 1 };
          return route.fulfill({ status: 409, json: { error: { message: "History import settings changed. Refresh and try again." } } });
        }
        const { version: _, ...values } = payload;
        state.setting = { ...state.setting, ...values, version: state.setting.version + 1, updated_at: new Date().toISOString() };
      }
      return route.fulfill({ json: state.setting });
    }
    if (path === "/api/v1/settings/history-import/progress") return route.fulfill({ json: state.progress });
    if (path === "/api/v1/settings/history-scoring") {
      if (route.request().method() === "PUT") {
        const payload = route.request().postDataJSON();
        scoringWrites.push(payload);
        if (state.scoringHold) await state.scoringHold;
        const { version: _, ...values } = payload;
        state.scoring = { ...state.scoring, ...values, version: state.scoring.version + 1, updated_at: new Date().toISOString() };
      }
      return route.fulfill({ json: state.scoring });
    }
    if (path === "/api/v1/settings/downtime-recovery") {
      if (route.request().method() === "PUT") {
        const payload = route.request().postDataJSON();
        recoveryWrites.push(payload);
        state.recovery = { enabled: payload.enabled, version: state.recovery.version + 1, updated_at: new Date().toISOString() };
      }
      return route.fulfill({ json: state.recovery });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.goto("/administration/settings");
  const card = page.getByRole("region", { name: "Agent history import", exact: true });
  await expect(card.getByRole("group", { name: "History import", exact: true })).toBeVisible();
  return { state, writes, scoringWrites, recoveryWrites, card,
    recovery: page.getByRole("region", { name: "Activity while the sensor was stopped", exact: true }), progress: page.getByRole("region", { name: "History import progress", exact: true }),
    scoring: page.getByRole("region", { name: "Guardrail scoring of history", exact: true }) };
}

test("IT admin confirms before history is uploaded, and pausing or narrowing saves directly", async ({ page }) => {
  const { state, writes, card } = await settingsPage(page);
  const mode = card.getByRole("group", { name: "History import", exact: true });
  const lookback = card.getByRole("spinbutton", { name: "Lookback", exact: true });
  const save = card.getByRole("button", { name: "Save history import", exact: true });
  await expect(card.getByRole("status")).toHaveText("History import is off. Downtime recovery has its own setting.");
  await expect(mode.getByRole("radio", { name: "Off", exact: true })).toBeChecked();
  await expect(lookback).toHaveValue("30");
  await expect(save).toBeDisabled();

  await mode.getByRole("radio", { name: "On", exact: true }).check();
  await lookback.fill("120");
  await expect(lookback).toHaveAttribute("aria-invalid", "true");
  await expect(save).toBeDisabled();
  await lookback.fill("14");
  await save.click();
  await expect(page.getByRole("dialog")).toContainText("recorded in the last 14 days");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(writes).toEqual([]);
  await save.click();
  await page.getByRole("button", { name: "Allow history upload", exact: true }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  expect(writes).toEqual([{ enabled: true, lookback_days: 14, paused: false, version: 0 }]);
  await expect(card.getByRole("status")).toHaveText("History import saved.");
  await page.reload();
  await expect(mode.getByRole("radio", { name: "On", exact: true })).toBeChecked();
  await expect(lookback).toHaveValue("14");
  await expect(card.getByRole("status")).toHaveText("Sensors import agent history from the last 14 days.");

  // Pausing and a shorter lookback upload nothing new, so they save without confirmation.
  await mode.getByRole("radio", { name: "Paused", exact: true }).check();
  await lookback.fill("7");
  await save.click();
  await expect(card.getByRole("status")).toHaveText("History import paused.");
  expect(writes[1]).toEqual({ enabled: true, lookback_days: 7, paused: true, version: 1 });
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // A longer lookback uploads older history, so it is confirmed again.
  await lookback.fill("21");
  await save.click();
  await expect(page.getByRole("dialog")).toContainText("Uploads start when you turn the import on.");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(writes).toHaveLength(2);

  // A concurrent change is reported, and Retry loads the current setting.
  state.conflict = true;
  await lookback.fill("7");
  await mode.getByRole("radio", { name: "On", exact: true }).check();
  await save.click();
  const failure = card.getByRole("alert");
  await expect(failure).toContainText("History import settings changed. Refresh and try again.");
  await failure.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(failure).toHaveCount(0);
  await expect(mode.getByRole("radio", { name: "Paused", exact: true })).toBeChecked();
  await mode.getByRole("radio", { name: "Off", exact: true }).check();
  await save.click();
  await expect(card.getByRole("status")).toHaveText("History import turned off.");
  expect(writes.at(-1)).toEqual({ enabled: false, lookback_days: 7, paused: false, version: 3 });
});

test("a lookback longer than retention is lowered, and an operator pause is shown", async ({ page }) => {
  const { writes, card } = await settingsPage(page, {
    enabled: true, lookback_days: 90, max_lookback_days: 30, version: 4, deployment_paused: true, updated_at: ago(30),
  });
  await expect(card.getByText("Paused for this deployment", { exact: true })).toBeVisible();
  await expect(card.getByRole("status")).toHaveText("Sensors import agent history from the last 30 days.");
  const lookback = card.getByRole("spinbutton", { name: "Lookback", exact: true });
  await expect(lookback).toHaveValue("30");
  await expect(lookback).toHaveAccessibleDescription(/Retention now limits the saved 90-day lookback to 30 days\./);
  await card.getByRole("button", { name: "Save history import", exact: true }).click();
  await expect(card.getByRole("status")).toHaveText("History import saved.");
  expect(writes).toEqual([{ enabled: true, lookback_days: 30, paused: false, version: 4 }]);
});

test("progress lists each sensor, opens its home folders, and scrolls inside its section", async ({ page }) => {
  const data = fleet();
  const { progress } = await settingsPage(page, { enabled: true }, { ...data, truncated: true,
    totals: { ...data.totals, sensors: 640, states: { ...data.totals.states, complete: data.totals.states.complete + 580 } } });
  await expect(progress).toContainText(
    `${data.totals.files} of ${data.totals.files_total} files and ${data.totals.events.toLocaleString("en-US")} events imported across 640 sensors.`);
  await expect(progress.getByText("Showing 60 of 640 sensors", { exact: true })).toBeVisible();
  const byState = progress.getByRole("list", { name: "Sensors by state" });
  await expect(byState.getByRole("listitem")).toHaveText(["Failed 1", "Importing 1", "Waiting 33", "Finished 597", "Not reported 8"]);

  const table = progress.getByRole("region", { name: "Sensor import progress" });
  const rows = table.getByRole("row");
  await expect(rows).toHaveCount(61);
  await expect(rows.nth(1)).toContainText("build-agent-07.corp.example.invalid");
  await expect(rows.nth(1)).toContainText("Failed");
  await expect(rows.nth(1)).toContainText("upload failed: 507 Insufficient Storage");
  await expect(rows.nth(1)).toContainText("3.0 MiB");
  await expect(rows.nth(1)).toContainText("Next round due now");
  await expect(rows.nth(1)).not.toContainText("Limit reached");
  await expect(rows.nth(2)).toContainText("Next round in 14h");
  await expect(rows.nth(2)).toContainText("Limit reached");
  await expect(rows.nth(2)).toContainText("18 of 52");
  await expect(rows.last()).toContainText("Not reported");
  await expect(rows.last().getByRole("button")).toHaveCount(0);

  await rows.nth(2).getByRole("button", { name: "Details for alice-laptop", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "alice-laptop" });
  await expect(dialog).toContainText("Importing /Users/alice until");
  const scopes = dialog.getByRole("row");
  await expect(scopes).toHaveCount(5);
  await expect(scopes.nth(1)).toContainText("Claude Code");
  await expect(scopes.nth(1)).toContainText("12 of 40");
  await expect(scopes.nth(2)).toContainText("Kiro");
  await expect(scopes.nth(2)).toContainText("Limit reached");
  await expect(scopes.nth(3)).toContainText("Round 1 done · next in 14h");
  await expect(scopes.nth(3)).not.toContainText("Limit reached");
  await expect(scopes.nth(4)).toContainText("Cowork");
  await expect(scopes.nth(4).getByText(/Round|Limit reached/)).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();

  for (const width of [1440, 1024, 390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    await table.scrollIntoViewIfNeeded();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    const box = (await table.boundingBox())!;
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
    // The list scrolls inside its section, with its header kept in view.
    expect(await table.evaluate((node) => node.scrollHeight > node.clientHeight)).toBe(true);
    await table.evaluate((node) => { node.scrollTop = node.scrollHeight; });
    await expect(rows.last()).toBeInViewport();
    const header = (await rows.first().boundingBox())!;
    expect(Math.abs(header.y - (await table.boundingBox())!.y)).toBeLessThan(2);
    // Wide columns scroll horizontally inside the table, and row actions stay reachable.
    const action = rows.nth(1).getByRole("button", { name: /^Details for / });
    await action.scrollIntoViewIfNeeded();
    await expect(action).toBeInViewport();
    await table.evaluate((node) => { node.scrollTop = 0; node.scrollLeft = 0; });
    const save = page.getByRole("button", { name: "Save history import", exact: true });
    await save.scrollIntoViewIfNeeded();
    await expect(save).toBeInViewport();
    const saveBox = (await save.boundingBox())!;
    expect(saveBox.x + saveBox.width).toBeLessThanOrEqual(width);
  }
  if (process.env.OPENAIDR_HISTORY_IMPORT_SCREENSHOT) {
    await page.setViewportSize({ width: 1440, height: 1600 });
    const setting = page.getByRole("region", { name: "Agent history import", exact: true });
    await setting.evaluate((node) => node.scrollIntoView({ block: "start" }));
    const top = (await setting.boundingBox())!;
    const bottom = (await progress.boundingBox())!;
    await page.screenshot({ path: process.env.OPENAIDR_HISTORY_IMPORT_SCREENSHOT,
      clip: { x: top.x, y: top.y, width: top.width, height: bottom.y + bottom.height - top.y } });
  }
});

test("unexpected responses show errors without breaking Settings", async ({ page }) => {
  // Later routes take precedence: other Settings requests get 404.
  await page.route("**/api/v1/**", (route) => route.fulfill({ status: 404, json: {} }));
  await page.route("**/api/v1/settings/history-import**", (route) => route.fulfill({ json: {} }));
  await page.route("**/api/v1/auth/me", (route) => route.fulfill({ json: { user: {
    id: "00000000-0000-7000-8000-000000000001", name: "Test operator", email: "operator@example.invalid", roles: ["it_admin"],
    tenant: { id: "00000000-0000-7000-8000-000000000002", name: "Test workspace", slug: "test" },
  } } }));
  await page.goto("/administration/settings");
  await expect(page.getByRole("region", { name: "Agent history import", exact: true }).getByRole("alert"))
    .toContainText("The server returned an invalid history import setting.");
  await expect(page.getByRole("region", { name: "History import progress", exact: true }).getByRole("alert"))
    .toContainText("The server returned invalid history import progress.");
  await expect(page.getByRole("region", { name: "Telemetry retention", exact: true })).toBeVisible();
});

test("progress explains when no sensor reports history", async ({ page }) => {
  const { progress } = await settingsPage(page, {}, { sensors: [], truncated: false,
    totals: { sensors: 0, states: {}, files: 0, files_total: 0, events: 0 } });
  await expect(progress.getByText("No sensors report agent history", { exact: true })).toBeVisible();
  await expect(progress.getByRole("region", { name: "Sensor import progress" })).toHaveCount(0);
});

test("IT admin confirms the weekly credit cap before history scoring spends credits", async ({ page }) => {
  const { state, scoringWrites, scoring } = await settingsPage(page);
  const mode = scoring.getByRole("group", { name: "History scoring", exact: true });
  const cap = scoring.getByRole("textbox", { name: "Weekly credit cap", exact: true });
  const save = scoring.getByRole("button", { name: "Save history scoring", exact: true });
  await expect(scoring.getByRole("status")).toHaveText("History scoring is off. Existing scores are kept.");
  await expect(scoring).toContainText("Spent or held in the last seven days: 0 credits");
  await expect(save).toBeDisabled();

  // Turning scoring on needs a cap above zero with at most six decimal places.
  await mode.getByRole("radio", { name: "On", exact: true }).check();
  await expect(cap).toHaveAttribute("aria-invalid", "true");
  await expect(save).toBeDisabled();
  await cap.fill("1.1234567");
  await expect(save).toBeDisabled();
  await cap.fill("25.5");
  await save.click();
  const dialog = page.getByRole("dialog", { name: "Spend credits on history scoring?" });
  await expect(dialog).toContainText("charge up to 25.5 credits in any seven days");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(scoringWrites).toEqual([]);
  await save.click();
  await dialog.getByRole("button", { name: "Allow history scoring", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(scoringWrites).toEqual([{ enabled: true, weekly_credits: "25.5", version: 0 }]);
  await expect(scoring.getByRole("status")).toHaveText("History scoring saved.");

  // Spend comes from the server; a lower cap or turning scoring off saves without confirmation.
  state.scoring = { ...state.scoring, spent_credits: "3.125", receipt_pending: true };
  await scoring.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(scoring).toContainText("Spent or held in the last seven days: 3.125 credits");
  await expect(scoring.getByRole("status")).toHaveText("Guardrail scores imported actions, up to 25.5 credits in any seven days.");
  await expect(scoring).toContainText("Unconfirmed requests hold up to their credit limit");
  await cap.fill("10");
  await save.click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(scoringWrites.at(-1)).toEqual({ enabled: true, weekly_credits: "10", version: 1 });
  await mode.getByRole("radio", { name: "Off", exact: true }).check();
  await save.click();
  await expect(scoring.getByRole("status")).toHaveText("History scoring turned off.");
  expect(scoringWrites.at(-1)).toEqual({ enabled: false, weekly_credits: "10", version: 2 });

  // Raising the cap again is confirmed, and the dialog shows the save in progress.
  await mode.getByRole("radio", { name: "On", exact: true }).check();
  await cap.fill("40");
  await save.click();
  await expect(dialog).toContainText("charge up to 40 credits");
  let release = () => {};
  state.scoringHold = new Promise<void>((resolve) => { release = resolve; });
  await dialog.getByRole("button", { name: "Allow history scoring", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Saving…", exact: true })).toBeDisabled();
  release();
  await expect(dialog).toBeHidden();
  expect(scoringWrites.at(-1)).toEqual({ enabled: true, weekly_credits: "40", version: 3 });
});

test("downtime recovery is off by default and only changes when the IT admin saves", async ({ page }) => {
  const { recoveryWrites, recovery } = await settingsPage(page);
  const mode = recovery.getByRole("group", { name: "Downtime recovery", exact: true });
  const save = recovery.getByRole("button", { name: "Save downtime recovery", exact: true });
  await expect(recovery.getByRole("status")).toHaveText(
    "Downtime recovery is off. Activity while a sensor is stopped is not recovered.");
  await expect(mode.getByRole("radio", { name: "Off", exact: true })).toBeChecked();
  await expect(save).toBeDisabled();
  await mode.getByRole("radio", { name: "On", exact: true }).check();
  expect(recoveryWrites).toEqual([]);
  await save.click();
  await expect(recovery.getByRole("status")).toHaveText("Downtime recovery turned on.");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await mode.getByRole("radio", { name: "Off", exact: true }).check();
  await save.click();
  await expect(recovery.getByRole("status")).toHaveText("Downtime recovery turned off.");
  expect(recoveryWrites).toEqual([{ enabled: true, version: 0 }, { enabled: false, version: 1 }]);
  await page.reload();
  await expect(recovery.getByText(/^Last changed /)).toBeVisible();
  // The section fits a phone without a horizontal scroll.
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await save.scrollIntoViewIfNeeded();
  await expect(save).toBeInViewport();
});
