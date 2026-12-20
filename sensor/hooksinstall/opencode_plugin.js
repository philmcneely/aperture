// OpenCode decision plugin (plan E2) — installed by
// `aperture-sensor hooks install --tool opencode`.
//
// Deny-only backstop: every tool call is checked against the local
// Aperture decision endpoint BEFORE execution; block/hold throws,
// which OpenCode surfaces to the model as the tool error. Supports
// both plugin APIs: v1 (exported function, @opencode-ai/plugin) and
// v2 (Plugin.define shape, @opencode/plugin) — detected at load time,
// no imports needed (plain JS, fetch only).
//
// Fail-closed: an unreachable endpoint blocks the call. Limits: this
// is cooperative enforcement inside the harness — a hostile process
// can bypass plugins entirely (see README enforcement notes).
//
// aperture-decision-hook
const ENDPOINT = "__APERTURE_ENDPOINT__";
const TOKEN_FILE = "__APERTURE_TOKEN_FILE__";
const AGENT = "opencode:default";

async function authHeaders() {
  const headers = { "Content-Type": "application/json" };
  try {
    const fs = await import("node:fs");
    const token = fs.readFileSync(TOKEN_FILE, "utf8").trim();
    if (token) headers["Authorization"] = "Bearer " + token;
  } catch {}
  return headers;
}

async function decide(toolName, args) {
  const headers = await authHeaders();
  const command =
    args && typeof args === "object"
      ? args.command || args.cmd || args.script || ""
      : "";
  const url = args && typeof args === "object" ? args.url || "" : "";
  let targetHost = "";
  try {
    if (url) targetHost = new URL(url).hostname;
  } catch {}
  const res = await fetch(ENDPOINT + "/decide", {
    method: "POST",
    headers,
    body: JSON.stringify({
      agentId: AGENT,
      toolName: String(toolName || ""),
      toolClass: "",
      riskSignals: [],
      command: String(command || ""),
      targetHost,
    }),
    signal: AbortSignal.timeout(2500),
  });
  return res.json();
}

function enforceDecision(d, toolName) {
  const dec = (d && d.decision) || "hold";
  if (dec === "allow") return;
  let reason = "Aperture " + ((d && d.rule) || "policy");
  if (dec === "hold")
    reason +=
      ": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry";
  throw new Error(reason + " [" + toolName + "]");
}

async function check(toolName, args) {
  let d;
  try {
    d = await decide(toolName, args);
  } catch {
    throw new Error(
      "Aperture endpoint unreachable - fail closed [" + toolName + "]",
    );
  }
  enforceDecision(d, toolName);
}

// v2: Plugin.define({ id, setup(ctx) }) — ctx.tool.hook("execute.before").
const v2 = {
  id: "aperture-decision",
  async setup(ctx) {
    await ctx.tool.hook("execute.before", async (event) => {
      await check(event.tool, event.input);
    });
  },
};

// v1: exported async function returning named hooks.
const v1 = async () => ({
  "tool.execute.before": async (input, output) => {
    await check(input.tool, output && output.args);
  },
});

// Dual export: v2 loaders read the default definition (id + setup);
// v1 loaders call the default as a function. A function object carries
// both: callable for v1, with id/setup properties for v2.
const dual = Object.assign(async (input, options) => v1(input, options), {
  id: v2.id,
  setup: v2.setup,
});
export default dual;
