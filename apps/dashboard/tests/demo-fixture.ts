import { test as base } from "@playwright/test";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline";

export { expect, type Page } from "@playwright/test";
export type Credentials = { email: string; password: string };
type Demo = { origin: string; credentials: Credentials };

export const test = base.extend<{}, { demo: Demo | undefined; credentials: Credentials }>({
  demo: [async ({}, use) => {
    if (process.env.OPENAIDR_DASHBOARD_DEMO_CI !== "1") {
      await use(undefined);
      return;
    }
    const child = spawn(process.env.OPENAIDR_TEST_PYTHON || "python3", ["tests/fixtures/demo-server.py"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    const exited = once(child, "close");
    let output = "";
    child.stderr.on("data", chunk => { output += chunk.toString(); });
    const lines = createInterface({ input: child.stdout });
    let timer: NodeJS.Timeout | undefined;
    try {
      const demo = await new Promise<Demo>((accept, reject) => {
        timer = setTimeout(() => reject(new Error("Dashboard fixture startup timed out: " + output)), 90_000);
        child.once("error", reject);
        exited.then(([code]) => reject(new Error(`Dashboard fixture exited (${code}): ${output}`)), reject);
        lines.on("line", line => {
          if (line.startsWith("{")) {
            try { accept(JSON.parse(line)); } catch (error) { reject(error); }
          } else output += line + "\n";
        });
      });
      clearTimeout(timer);
      await use(demo);
    } finally {
      clearTimeout(timer);
      lines.close();
      if (!child.stdin.destroyed) child.stdin.end();
      const terminate = setTimeout(() => child.kill("SIGTERM"), 10_000);
      const kill = setTimeout(() => child.kill("SIGKILL"), 15_000);
      const [code, signal] = await exited.finally(() => {
        clearTimeout(terminate);
        clearTimeout(kill);
      });
      if (code !== 0) throw new Error(`Dashboard fixture exited (${signal || code}): ${output}`);
    }
  }, { scope: "worker", timeout: 120_000 }],
  credentials: [async ({ demo }, use) => {
    await use(demo?.credentials || JSON.parse(readFileSync(
      process.env.OPENAIDR_DEMO_CREDENTIALS || resolve("../../.demo/login.json"), "utf8")));
  }, { scope: "worker" }],
  baseURL: async ({ demo, baseURL }, use) => { await use(demo?.origin || baseURL); },
  ignoreHTTPSErrors: async ({ demo, ignoreHTTPSErrors }, use) => { await use(demo ? true : ignoreHTTPSErrors); },
});
