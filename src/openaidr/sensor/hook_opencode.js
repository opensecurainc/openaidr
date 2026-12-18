import { execFile } from "node:child_process";
import { userInfo } from "node:os";

const count = value => Number.isSafeInteger(value) && value >= 0;
const identifier = value => typeof value === "string" && value.length > 0 && value.length <= 256;
const zero = tokens => tokens && [tokens.input, tokens.output, tokens.reasoning,
  tokens.cache?.read, tokens.cache?.write].every(value => value === 0);

function makeHelpers(defaultDirectory) {
  async function sendUsage({ sessionID, requestID, turnID, model, provider, tokens, cost, cwd }) {
    if (!openaidr.telemetry) return;
    if (!tokens || ![tokens.input, tokens.output, tokens.reasoning,
      tokens.cache?.read, tokens.cache?.write].every(count)) return;
    const output = tokens.output + tokens.reasoning;
    if (!count(output)) return;
    const values = {
      "session.id": sessionID, "request_id": requestID, "turn.id": turnID,
      "model": model, "gen_ai.provider.name": provider,
      "input_token_count": tokens.input, "output_token_count": output,
      "cached_token_count": tokens.cache.read, "cache_write_token_count": tokens.cache.write,
      "reasoning_token_count": tokens.reasoning, "cost.kind": "agent_estimate",
    };
    // OpenCode also produces zero when model prices are missing. It cannot
    // establish a free request, so retain the usage with an unknown cost.
    if (Number.isFinite(cost) && cost > 0) values.cost_usd = cost;
    const attributes = data => Object.entries(data).filter(([,value]) =>
      typeof value === "number" || typeof value === "string" && value.length <= 4096)
      .map(([key,value]) => ({key,value:typeof value === "number" ? {doubleValue:value} : {stringValue:value}}));
    const resource = {"service.name":"opencode", "process.cwd":cwd};
    try { resource["os.user"] = userInfo().username; } catch {}
    try {
      const response = await fetch(openaidr.telemetry.endpoint, {
        method:"POST", headers:{"Content-Type":"application/json"},
        signal:AbortSignal.timeout(1000), redirect:"error",
        body:JSON.stringify({resourceLogs:[{resource:{attributes:attributes(resource)},scopeLogs:[{
          scope:{name:"openaidr.opencode"},logRecords:[{eventName:"opencode.api_request",
            timeUnixNano:(BigInt(Date.now()) * 1000000n).toString(),attributes:attributes(values)}],
        }]}]}),
      });
      await response.body?.cancel();
    } catch {}
  }

  async function check(event, payload, cwd = defaultDirectory) {
    try {
      const started = performance.now();
      const input = JSON.stringify({ ...payload, hook_event_name: event, cwd });
      if (Buffer.byteLength(input) > 4 * 1024 * 1024) return {};
      const [file, ...args] = openaidr.invocations[event];
      const result = await new Promise((resolve) => {
        const child = execFile(file, args, {
          // This plugin is the agent's hook host. It owns the native cap;
          // the shared launcher and client retain their existing deadlines.
          timeout: openaidr.timeout * 1000,
          maxBuffer: 4 * 1024 * 1024,
          windowsHide: true,
        }, (error, stdout) => {
          if (error || !stdout.trim()) return resolve({});
          try {
            const value = JSON.parse(stdout);
            resolve(value && typeof value === "object" && !Array.isArray(value) ? value : {});
          } catch {
            resolve({});
          }
        });
        child.stdin.on("error", () => {});
        child.stdin.end(input);
      });
      return performance.now() - started < openaidr.timeout * 1000 ? result : {};
    } catch {
      return {};
    }
  }

  return { sendUsage, check };
}

function toolResponseV2(event) {
  if (event?.status === "error") return event.error?.message ?? event.error;
  const result = event?.result;
  if (typeof result?.output === "string") return result.output;
  if (typeof result?.content === "string") return result.content;
  if (Array.isArray(result?.content)) {
    return result.content
      .map(item => (item?.type === "text" && typeof item.text === "string" ? item.text : item?.uri ?? ""))
      .filter(Boolean)
      .join("\n");
  }
  return result?.output ?? result?.content ?? result;
}

// OpenCode 1.x loads the same server plugin for its desktop app and CLI.
export const OpenAIDR = async (instance) => {
  // A copy is installed in the global directory and in OPENCODE_CONFIG_DIR.
  // OpenCode loads both in sessions that set the variable and passes every
  // plugin of an instance the same input, so only the first copy registers.
  const instances = globalThis[Symbol.for("openaidr.opencode.instances")] ??= new WeakSet();
  if (instance && typeof instance === "object") {
    if (instances.has(instance)) return {};
    instances.add(instance);
  }
  const { directory } = instance ?? {};
  const { sendUsage, check } = makeHelpers(directory);
  // Only messages observed before inference are live requests. Fork/import
  // events also replay completed steps with new IDs and must not add usage.
  const messages = new Map();
  const key = value => JSON.stringify([value.sessionID, value.messageID ?? value.id]);
  async function usage(event) {
    if (!openaidr.telemetry) return;
    if (event?.type === "message.updated") {
      const info = event.properties?.info;
      if (info?.role !== "assistant" || !identifier(info.id) || !identifier(info.sessionID)) return;
      if (info.time?.completed !== undefined) messages.delete(key(info));
      else if (!info.finish && info.cost === 0 && zero(info.tokens)) {
        messages.set(key(info), {model: info.modelID, provider: info.providerID});
        if (messages.size > 4096) messages.delete(messages.keys().next().value);
      }
      return;
    }
    if (event?.type !== "message.part.updated") return;
    const part = event.properties?.part;
    if (part?.type !== "step-finish" || !identifier(part.id) || !identifier(part.messageID)
        || !identifier(part.sessionID)) return;
    const message = messages.get(key(part));
    if (!message) return;
    await sendUsage({
      sessionID: part.sessionID,
      requestID: part.id,
      turnID: part.messageID,
      model: message.model,
      provider: message.provider,
      tokens: part.tokens,
      cost: part.cost,
      cwd: directory,
    });
  }
  return {
    "tool.execute.before": async (input, output) => {
      const reply = await check("PreToolUse", {
        session_id: input?.sessionID, tool_use_id: input?.callID,
        tool_name: input?.tool, tool_input: output?.args,
      });
      if (reply.decision === "deny" && typeof reply.reason === "string") {
        throw new Error(reply.reason || "Blocked by OpenAIDR policy");
      }
    },
    "tool.execute.after": async (input, output) => {
      await check("PostToolUse", {
        session_id: input?.sessionID, tool_use_id: input?.callID,
        tool_name: input?.tool, tool_input: input?.args, tool_response: output?.output,
      });
    },
    "chat.message": async (input, output) => {
      if (!Array.isArray(output?.parts)) return;
      const text = output.parts.filter(part => part?.type === "text" && !part.synthetic && typeof part.text === "string")
        .map(part => part.text).join("\n");
      if (text) await check("UserPromptSubmit", { session_id: input?.sessionID, prompt: text });
    },
    event: async ({ event }) => {
      await usage(event);
      if (event?.type === "session.created") {
        await check("SessionStart", { session_id: event.properties?.info?.id });
      }
    },
  };
};

// OpenCode 2.x requires a default export with an id and setup/effect function.
export default {
  id: "openaidr",
  async setup(ctx) {
    const directory = ctx?.location?.directory;
    const active = globalThis[Symbol.for("openaidr.opencode.v2.locations")] ??= new Set();
    const locationKey = JSON.stringify([directory ?? "", ctx?.location?.workspaceID ?? ""]);
    if (active.has(locationKey)) return;
    active.add(locationKey);
    const { sendUsage, check } = makeHelpers(directory);
    const steps = new Map();
    const stepKey = data => JSON.stringify([data.sessionID, data.assistantMessageID]);
    const controller = new AbortController();
    try {
      await ctx.tool.hook("execute.before", async (event) => {
        const reply = await check("PreToolUse", {
          session_id: event?.sessionID, tool_use_id: event?.id,
          tool_name: event?.tool, tool_input: event?.input,
        });
        if (reply.decision === "deny" && typeof reply.reason === "string") {
          throw new Error(reply.reason || "Blocked by OpenAIDR policy");
        }
      });
      await ctx.tool.hook("execute.after", async (event) => {
        await check("PostToolUse", {
          session_id: event?.sessionID, tool_use_id: event?.id,
          tool_name: event?.tool, tool_input: event?.input, tool_response: toolResponseV2(event),
        });
      });
      await ctx.session.hook("prompt", async (event) => {
        const text = event?.prompt?.text;
        if (typeof text === "string" && text) {
          await check("UserPromptSubmit", { session_id: event?.sessionID, prompt: text });
        }
      });
      const stream = ctx.event.subscribe({
        types: ["session.created", "session.step.started", "session.step.ended", "session.step.failed"],
        signal: controller.signal,
      });
      void (async () => {
        try {
          for await (const event of stream) {
            const data = event?.data;
            const eventDirectory = event?.location?.directory ?? directory;
            if (event?.type === "session.created") {
              const sessionID = data?.sessionID ?? event.properties?.info?.id;
              if (sessionID) {
                await check("SessionStart", { session_id: sessionID }, eventDirectory);
              }
              continue;
            }
            if (!openaidr.telemetry) continue;
            if (event?.type === "session.step.started") {
              if (!identifier(data?.sessionID) || !identifier(data?.assistantMessageID)
                  || !identifier(data?.model?.id) || !identifier(data?.model?.providerID)) continue;
              steps.set(stepKey(data), { model: data.model.id, provider: data.model.providerID });
              if (steps.size > 4096) steps.delete(steps.keys().next().value);
              continue;
            }
            if (event?.type === "session.step.failed") {
              if (identifier(data?.sessionID) && identifier(data?.assistantMessageID)) {
                steps.delete(stepKey(data));
              }
              continue;
            }
            if (event?.type === "session.step.ended") {
              if (!identifier(data?.sessionID) || !identifier(data?.assistantMessageID)) continue;
              const k = stepKey(data);
              const step = steps.get(k);
              steps.delete(k);
              if (!step) continue;
              await sendUsage({
                sessionID: data.sessionID,
                requestID: identifier(event.id) ? event.id : data.assistantMessageID,
                turnID: data.assistantMessageID,
                model: step.model,
                provider: step.provider,
                tokens: data.tokens,
                cost: data.cost,
                cwd: eventDirectory,
              });
            }
          }
        } catch {}
      })();
    } catch (error) {
      active.delete(locationKey);
      controller.abort();
      throw error;
    }
    return () => {
      active.delete(locationKey);
      controller.abort();
    };
  },
  async server(instance) {
    return OpenAIDR(instance);
  },
};
