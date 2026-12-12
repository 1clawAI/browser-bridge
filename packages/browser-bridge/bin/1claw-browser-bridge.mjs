#!/usr/bin/env node
// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/**
 * Start a browser bridge.
 *
 * This is the layer that picks a backend. The core deliberately cannot — see
 * core-has-no-driver-conditionals.test.ts — so driver selection lives out here,
 * where it is one decision in one place rather than a branch inside the fill
 * rules.
 *
 * Usage:
 *   1claw-browser-bridge --chrome /path/to/chrome                    # hosted vault
 *   1claw-browser-bridge --vault ~/.1claw/vault.json --chrome ...    # local file
 *
 * Env:
 *   ONECLAW_API_URL            vault base (default https://api.1claw.co)
 *   ONECLAW_BRIDGE_CREDENTIAL  the bb_ credential from `1claw browser-bridge login`
 *   ONECLAW_TOKEN              optional: your user session token or 1ck_ key.
 *                              The vault accepts the bb_ credential alone for
 *                              opening a session and collecting a fill.
 *   ONECLAW_AGENT_TOKEN        the agent's JWT — asks whether a fill is allowed
 *   ONECLAW_AGENT_ID           the agent fills are requested for
 *   ONECLAW_BRIDGE_PORT        loopback port (default: ephemeral)
 *   ONECLAW_BRIDGE_DEBUG       directory to write step-by-step trace + screenshots to
 *   ONECLAW_BRIDGE_CHROME_ARGS extra Chromium flags, space-separated (a container
 *                              needs "--headless=new --no-sandbox --disable-dev-shm-usage")
 *   ONECLAW_BRIDGE_TOOLS       "1": also serve the MCP tools on loopback HTTP, for
 *                              an agent on the same machine (see tool-server.ts)
 *   ONECLAW_BRIDGE_INFO_FILE   write {version, cdp_url, tools_url, tools_token} here (mode
 *                              0600) so an agent process can find the bridge
 *   ONECLAW_RUNTIME_ID         set inside a hosted 1Claw runtime: the agent token
 *                              is renewed before it expires
 *
 * Two credentials are required because the vault checks two distinct things:
 * which machine (bb_, approved by a person when it was paired) and which agent
 * (ONECLAW_AGENT_TOKEN). Neither can stand in for the other.
 */

import { startBridge, startToolServer, SaasDriver, LocalVaultDriver } from "../dist/index.js";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeDebugStep } from "./debug-trace.mjs";

const argv = process.argv.slice(2);
const arg = (name) => {
  const i = argv.indexOf(`--${name}`);
  return i > -1 ? argv[i + 1] : undefined;
};

// Same directory-of-JSONL-plus-PNGs debug sink for either backend below —
// never a credential's own concern, so it is built once, up front.
const debugDir = arg("debug") || process.env.ONECLAW_BRIDGE_DEBUG;
const onStep = debugDir ? makeDebugStep(debugDir) : undefined;

const version = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "package.json"), "utf8"),
).version;

const chrome =
  arg("chrome") ||
  process.env.ONECLAW_BRIDGE_CHROME ||
  {
    darwin: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    linux: "/usr/bin/google-chrome",
  }[process.platform];

if (!chrome) {
  console.error("No Chromium found. Pass --chrome /path/to/chrome.");
  process.exit(2);
}

const chromeArgs = (process.env.ONECLAW_BRIDGE_CHROME_ARGS || "").split(/\s+/).filter(Boolean);

/** The tool server and info file, when asked for. Same for either backend. */
async function exposeForLocalAgent(bridge) {
  let tools;
  if (process.env.ONECLAW_BRIDGE_TOOLS === "1") {
    tools = await startToolServer(bridge);
    console.error(`tools over loopback HTTP at ${tools.url}`);
  }
  const infoFile = process.env.ONECLAW_BRIDGE_INFO_FILE;
  if (infoFile) {
    writeFileSync(
      infoFile,
      // `version` lets whoever runs this container see which bridge it has
      // without asking the bridge: a running container keeps its image, so
      // a new release reaches it only after a restart.
      JSON.stringify({
        version,
        cdp_url: bridge.url,
        tools_url: tools?.url ?? null,
        tools_token: tools?.token ?? null,
      }),
      { mode: 0o600 },
    );
  }
  return tools;
}

// ── Local vault: your own credentials, no account ────────────────────────────
//
// Checked before the hosted path so `--vault` short-circuits the three env vars
// the SaaS backend needs. A person running the community backend should not be
// told to set ONECLAW_TOKEN.
const vaultPath = arg("vault") || process.env.ONECLAW_BRIDGE_VAULT;
if (vaultPath) {
  const passphrase = process.env.ONECLAW_BRIDGE_VAULT_PASSPHRASE;
  if (!passphrase) {
    console.error("ONECLAW_BRIDGE_VAULT_PASSPHRASE is not set.");
    console.error("Not a flag on purpose: argv is world-readable in `ps`.");
    process.exit(2);
  }
  const local = new LocalVaultDriver({ path: vaultPath, passphrase });
  // Opened here so a wrong passphrase fails now, rather than at the first fill
  // when someone has already pointed an agent at a browser. A wrong passphrase
  // is an ordinary mistake, so it gets one line — not a stack trace that buries
  // the message it needs to convey.
  try {
    await local.open();
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(2);
  }

  const localBridge = await startBridge({
    executablePath: chrome,
    backend: local,
    host: "127.0.0.1",
    ...(chromeArgs.length ? { args: chromeArgs } : {}),
    ...(process.env.ONECLAW_BRIDGE_PORT ? { port: Number(process.env.ONECLAW_BRIDGE_PORT) } : {}),
    ...(onStep ? { onStep } : {}),
  });
  const localTools = await exposeForLocalAgent(localBridge);
  console.log(localBridge.url);
  console.error(`browser bridge ${version} listening on ${localBridge.host}:${localBridge.port}`);
  console.error(`vault: ${vaultPath}`);
  console.error(`tools: ${localBridge.tools.map((t) => t.name).join(", ") || "(none)"}`);
  const stop = async (signal) => {
    console.error(`\n${signal} — closing`);
    await localTools?.close();
    await localBridge.close();
    process.exit(0);
  };
  process.on("SIGINT", () => void stop("SIGINT"));
  process.on("SIGTERM", () => void stop("SIGTERM"));
} else {

const credential = process.env.ONECLAW_BRIDGE_CREDENTIAL;
if (!credential) {
  console.error("ONECLAW_BRIDGE_CREDENTIAL is not set. Run: 1claw browser-bridge login");
  process.exit(2);
}
if (!credential.startsWith("bb_")) {
  // A prefix check is not authentication — the vault resolves the credential —
  // but pasting an agent key here would send it to the wrong endpoint entirely.
  console.error("ONECLAW_BRIDGE_CREDENTIAL does not look like a bridge credential (bb_…).");
  process.exit(2);
}

const required = {
  ONECLAW_AGENT_TOKEN: "the agent's JWT",
  ONECLAW_AGENT_ID: "the agent id fills are for",
};
for (const [name, what] of Object.entries(required)) {
  if (!process.env[name]) {
    console.error(`${name} is not set (${what}).`);
    process.exit(2);
  }
}

const baseUrl = (process.env.ONECLAW_API_URL || "https://api.1claw.co").replace(/\/$/, "");

// Inside a hosted runtime the agent JWT lives about two hours and the
// environment holds the one the container started with. Renew at 70% of its
// remaining life with the runtime's renew route (authenticated by the token
// it replaces), and hand the driver whatever is current.
let agentToken = process.env.ONECLAW_AGENT_TOKEN;
const runtimeId = process.env.ONECLAW_RUNTIME_ID;
function expMs(jwt) {
  try {
    const p = JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString("utf8"));
    return typeof p.exp === "number" ? p.exp * 1000 : undefined;
  } catch {
    return undefined;
  }
}
function scheduleRenewal() {
  if (!runtimeId) return;
  const exp = expMs(agentToken);
  const remaining = exp ? exp - Date.now() : 30 * 60_000;
  const delay = Math.min(30 * 60_000, Math.max(60_000, Math.floor(remaining * 0.7)));
  setTimeout(async () => {
    try {
      const res = await fetch(`${baseUrl}/v1/runtimes/${encodeURIComponent(runtimeId)}/agent-token/renew`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${agentToken}`,
          "content-type": "application/json",
          // The runtime's agent token is bound to the runtime.
          "x-1claw-runtime-id": runtimeId,
        },
        body: "{}",
      });
      if (res.ok) {
        const next = (await res.json())?.access_token;
        if (typeof next === "string" && next.split(".").length === 3) agentToken = next;
      } else {
        console.error(`[browser-bridge] agent token renewal failed (${res.status}); retrying`);
      }
    } catch {
      console.error("[browser-bridge] agent token renewal failed; retrying");
    }
    scheduleRenewal();
  }, delay).unref();
}
scheduleRenewal();

const backend = new SaasDriver({
  baseUrl,
  bridgeCredential: credential,
  userToken: process.env.ONECLAW_TOKEN,
  agentToken: () => agentToken,
  ...(runtimeId ? { runtimeId } : {}),
  agentId: process.env.ONECLAW_AGENT_ID,
  bridgeVersion: version,
});

const bridge = await startBridge({
  executablePath: chrome,
  backend,
  host: "127.0.0.1",
  ...(chromeArgs.length ? { args: chromeArgs } : {}),
  ...(process.env.ONECLAW_BRIDGE_PORT ? { port: Number(process.env.ONECLAW_BRIDGE_PORT) } : {}),
  ...(onStep ? { onStep } : {}),
});

// The URL carries the session token, so it is the one secret this process
// prints. It goes to stdout because that is what the caller captures; nothing
// else here writes there.
const tools = await exposeForLocalAgent(bridge);
console.log(bridge.url);
console.error(`browser bridge ${version} listening on ${bridge.host}:${bridge.port}`);
console.error(`tools: ${bridge.tools.map((t) => t.name).join(", ") || "(none)"}`);

const shutdown = async (signal) => {
  console.error(`\n${signal} — closing`);
  await tools?.close();
  await bridge.close();
  process.exit(0);
};
process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
}
