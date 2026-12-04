// Copyright (C) 2026 1Claw
// SPDX-License-Identifier: Apache-2.0

/**
 * A sign-in that asks for an emailed code, against a real Chromium.
 *
 * The bridge cannot make that code, so the fill pauses: `code_wanted`, with a
 * handle. The page it typed the password into stays open, sealed from the
 * agent, until `submit_code` finishes it, it expires, or the bridge closes.
 * The agent fetches the code itself and hands it back; it never gets near the
 * page that saw the password.
 */
import { existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { WebSocket } from "ws";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { startBridge, type BridgeHandle } from "./bridge.js";
import type { CdpMessage, CdpTransport } from "./cdp-transport.js";
import { MockVaultDriver } from "./drivers/mock.js";
import { PipeCdpTransport } from "./pipe-transport.js";

const CHROME =
  process.env.ONECLAW_BRIDGE_CHROME ??
  { darwin: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", linux: "/usr/bin/google-chrome" }[
    process.platform as "darwin" | "linux"
  ] ??
  "";
const HAVE_CHROME = CHROME !== "" && existsSync(CHROME);
const ARGS = ["--headless=new", ...(process.env.CI && process.platform === "linux" ? ["--no-sandbox", "--disable-dev-shm-usage"] : [])];
const PASSWORD = "hunter2-email-code!";
const EMAILED = "735190";

let server: Server;
let origin = "";
let port = 0;
/** Every code the site received, in order. */
const received: string[] = [];

beforeAll(async () => {
  server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const cookie = req.headers.cookie ?? "";
    const html = (b: string) => res.writeHead(200, { "content-type": "text/html" }).end(`<!doctype html><body>${b}</body>`);
    if (url.pathname === "/login") {
      const next = url.searchParams.get("next") ?? "/emailed";
      return html(`<form method="POST" action="/password?next=${encodeURIComponent(next)}">
        <input id="pass" name="p" type="password"><button>Sign in</button></form>`);
    }
    if (url.pathname === "/password" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        if (new URLSearchParams(body).get("p") !== PASSWORD) return void res.writeHead(302, { location: "/login" }).end();
        res.writeHead(302, { location: url.searchParams.get("next") ?? "/emailed", "set-cookie": "pw=ok; Path=/" }).end();
      });
      return;
    }
    // "We emailed you a code."
    if (url.pathname === "/emailed") {
      return html(`<p>Check your email.</p><form method="POST" action="/verify">
        <input autocomplete="one-time-code" name="c" inputmode="numeric"><button>Verify</button></form>`);
    }
    if (url.pathname === "/verify" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const c = new URLSearchParams(body).get("c") ?? "";
        received.push(c);
        const ok = c === EMAILED && cookie.includes("pw=ok");
        res.writeHead(302, { location: ok ? "/account" : "/emailed", ...(ok ? { "set-cookie": "session=ada; Path=/" } : {}) }).end();
      });
      return;
    }
    if (url.pathname === "/account") {
      return html(`<div id="who">${cookie.includes("session=ada") ? "ada" : "anonymous"}</div>`);
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as AddressInfo).port;
  origin = `http://127.0.0.1:${port}`;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));

/**
 * The real transport, recording the pages the bridge itself opens (the fill
 * engine opens about:blank; an agent's pages name their URL). Lets the test
 * name the sealed page the agent must not reach.
 */
class Recording implements CdpTransport {
  readonly bridgePages: string[] = [];
  constructor(readonly inner: PipeCdpTransport) {}
  async send(msg: CdpMessage): Promise<CdpMessage> {
    const reply = await this.inner.send(msg);
    if (msg.method === "Target.createTarget" && msg.params?.url === "about:blank") {
      const id = (reply.result as { targetId?: string } | undefined)?.targetId;
      if (id) this.bridgePages.push(id);
    }
    return reply;
  }
  onEvent(listener: (evt: CdpMessage) => void): void {
    this.inner.onEvent(listener);
  }
  close(): Promise<void> {
    return this.inner.close();
  }
}

class Agent {
  #ws: WebSocket;
  #n = 1;
  readonly #p = new Map<number, (m: Record<string, any>) => void>();
  private constructor(ws: WebSocket) {
    this.#ws = ws;
    this.#ws.on("message", (d) => {
      const m = JSON.parse(String(d)) as { id?: number };
      if (typeof m.id === "number") { this.#p.get(m.id)?.(m as Record<string, any>); this.#p.delete(m.id); }
    });
  }
  static async connect(url: string) {
    const ws = new WebSocket(url);
    await new Promise((res, rej) => { ws.once("open", res); ws.once("error", rej); });
    return new Agent(ws);
  }
  send(m: Record<string, unknown>): Promise<Record<string, any>> {
    const id = this.#n++;
    return new Promise((r) => { this.#p.set(id, r); this.#ws.send(JSON.stringify({ id, ...m })); });
  }
  close() { this.#ws.close(); }
}

let bridge: BridgeHandle | undefined;
let transport: Recording | undefined;
let agent: Agent | undefined;
afterEach(async () => {
  agent?.close();
  agent = undefined;
  await bridge?.close();
  bridge = undefined;
  transport = undefined;
  received.length = 0;
});

/** Start a bridge, open the agent's tab on /account, and ask for a fill. */
async function fillTo(next: string, opts: { codeWaitMs?: number } = {}) {
  const backend = new MockVaultDriver({
    bindings: [{ id: "site", secret: PASSWORD, loginUrl: `${origin}/login?next=${encodeURIComponent(next)}`, allowedHosts: ["127.0.0.1"] }],
  });
  transport = new Recording(PipeCdpTransport.launch({ executablePath: CHROME, args: ARGS }));
  bridge = await startBridge({
    executablePath: CHROME, backend, host: "127.0.0.1", port: 0, transport,
    ...(opts.codeWaitMs !== undefined ? { codeWaitMs: opts.codeWaitMs } : {}),
  });
  agent = await Agent.connect(bridge.url);
  const made = await agent.send({ method: "Target.createTarget", params: { url: `${origin}/account` } });
  const target = made.result.targetId as string;
  const att = await agent.send({ method: "Target.attachToTarget", params: { targetId: target, flatten: true } });
  const session = att.result.sessionId as string;
  const fill = await bridge.callTool(
    "request_fill",
    { binding_id: "site", target_id: target, selector: "#pass" },
    () => ({ tabOrigin: origin, frameOrigin: origin, formActionOrigin: origin, frameId: target, generation: 0, formPath: "/login", fieldNames: ["p"], redirectChain: [], currentGeneration: 0 }),
  );
  return { fill: fill as Record<string, any>, target, session };
}

async function whoIs(session: string): Promise<string> {
  await agent!.send({ sessionId: session, method: "Page.reload" });
  for (let i = 0; i < 40; i++) {
    const out = await agent!.send({ sessionId: session, method: "Runtime.evaluate", params: { expression: "document.querySelector('#who')?.textContent ?? ''", returnByValue: true } });
    const v = out.result?.result?.value ?? "";
    if (v) return v;
    await new Promise((r) => setTimeout(r, 150));
  }
  return "";
}

/** Whether the browser still has this target, asked of Chromium directly. */
async function exists(targetId: string): Promise<boolean> {
  // Target.closeTarget answers before Chromium drops the target from
  // getTargets, so a closed page can still be listed for a moment (CI 12-04,
  // Ubuntu). Give it up to two seconds to go; a page that stays is open.
  for (let i = 0; i < 20; i++) {
    const all = await transport!.inner.send({ method: "Target.getTargets" });
    const listed = ((all.result as { targetInfos: { targetId: string }[] }).targetInfos ?? []).some((t) => t.targetId === targetId);
    if (!listed) return false;
    await new Promise((r) => setTimeout(r, 100));
  }
  return true;
}

describe.skipIf(!HAVE_CHROME)("a sign-in that asks for an emailed code", () => {
  it("pauses with code_wanted, keeps the page sealed, and signs in with the code the agent hands back", async () => {
    const { fill, session } = await fillTo("/emailed");
    expect(fill).toMatchObject({ status: "code_wanted", bindingId: "site", attemptsLeft: 3, passwordFieldShown: false });
    expect(typeof fill.handle).toBe("string");
    expect(fill.handle.length).toBeGreaterThanOrEqual(32);
    expect(fill.expiresAt).toBeGreaterThan(Date.now());
    expect(JSON.stringify(fill)).not.toContain(PASSWORD);

    // The sealed page: alive, and out of the agent's reach.
    const sealed = transport!.bridgePages.at(-1)!;
    expect(await exists(sealed)).toBe(true);
    const listed = await agent!.send({ method: "Target.getTargets" });
    expect(JSON.stringify(listed)).not.toContain(sealed);
    const attach = await agent!.send({ method: "Target.attachToTarget", params: { targetId: sealed, flatten: true } });
    expect(attach.error).toBeDefined();
    expect(attach.result).toBeUndefined();
    const info = await agent!.send({ method: "Target.getTargetInfo", params: { targetId: sealed } });
    expect(info.error).toBeDefined();
    // Not signed in yet.
    expect(await whoIs(session)).toBe("anonymous");

    const done = (await bridge!.callTool("submit_code", { handle: fill.handle, code: EMAILED }, () => { throw new Error("not observed"); })) as Record<string, any>;
    expect(done).toMatchObject({ status: "filled", bindingId: "site", secondFactor: "typed", codeFieldShown: false, passwordFieldShown: false });
    expect(JSON.stringify(done)).not.toContain(EMAILED);
    expect(received).toEqual([EMAILED]);
    expect(await whoIs(session)).toBe("ada");
    expect(await exists(sealed)).toBe(false);

    // Single use.
    const again = await bridge!.submitCode(fill.handle, EMAILED);
    expect(again).toMatchObject({ status: "error" });
    expect(received).toEqual([EMAILED]);
  }, 120_000);

  it("takes a wrong code, asks again on a new handle, then accepts the right one", async () => {
    const { fill, session } = await fillTo("/emailed");
    expect(fill.status).toBe("code_wanted");
    const wrong = (await bridge!.submitCode(fill.handle, "000000")) as Record<string, any>;
    expect(wrong).toMatchObject({ status: "code_wanted", attemptsLeft: 2 });
    expect(wrong.handle).not.toBe(fill.handle);
    // The old handle is spent.
    expect(await bridge!.submitCode(fill.handle, EMAILED)).toMatchObject({ status: "error" });
    const right = await bridge!.submitCode(wrong.handle, EMAILED);
    expect(right).toMatchObject({ status: "filled", secondFactor: "typed" });
    expect(received).toEqual(["000000", EMAILED]);
    expect(await whoIs(session)).toBe("ada");
  }, 120_000);

  it("gives up after three wrong codes and closes the page", async () => {
    const { fill } = await fillTo("/emailed");
    const sealed = transport!.bridgePages.at(-1)!;
    let h = fill.handle as string;
    for (const n of [2, 1]) {
      const r = (await bridge!.submitCode(h, "111111")) as Record<string, any>;
      expect(r).toMatchObject({ status: "code_wanted", attemptsLeft: n });
      h = r.handle;
    }
    const last = await bridge!.submitCode(h, "111111");
    expect(last).toMatchObject({ status: "error" });
    expect(received).toEqual(["111111", "111111", "111111"]);
    expect(await exists(sealed)).toBe(false);
  }, 120_000);

  it("expires: the page closes and a late code is refused", async () => {
    const { fill } = await fillTo("/emailed", { codeWaitMs: 1_500 });
    const sealed = transport!.bridgePages.at(-1)!;
    expect(fill.status).toBe("code_wanted");
    await new Promise((r) => setTimeout(r, 2_500));
    expect(await exists(sealed)).toBe(false);
    expect(await bridge!.submitCode(fill.handle, EMAILED)).toMatchObject({ status: "error" });
    expect(received).toEqual([]);
  }, 120_000);

  it("refuses a malformed code without spending the handle", async () => {
    const { fill } = await fillTo("/emailed");
    expect(await bridge!.submitCode(fill.handle, "<script>")).toMatchObject({ status: "error" });
    expect(await bridge!.submitCode(fill.handle, "1234567890123")).toMatchObject({ status: "error" });
    expect(received).toEqual([]);
    expect(await bridge!.submitCode(fill.handle, ` ${EMAILED} `)).toMatchObject({ status: "filled" });
  }, 120_000);

  it("closes paused pages when the bridge closes", async () => {
    const { fill } = await fillTo("/emailed");
    expect(fill.status).toBe("code_wanted");
    const inner = transport!.inner;
    const sealed = transport!.bridgePages.at(-1)!;
    // Close everything but the browser, to look at it afterwards.
    const closeBrowser = inner.close.bind(inner);
    let closed = false;
    inner.close = async () => { closed = true; };
    await bridge!.close();
    bridge = undefined;
    const all = await inner.send({ method: "Target.getTargets" });
    expect(JSON.stringify(all)).not.toContain(sealed);
    expect(closed).toBe(true);
    await closeBrowser();
  }, 120_000);

  it("does not pause when the code page is on a host the binding does not name", async () => {
    // Same server, `localhost` instead of 127.0.0.1: not on the binding.
    const { fill } = await fillTo(`http://localhost:${port}/emailed`);
    expect(fill).toMatchObject({ status: "filled", codeFieldShown: true });
    expect(transport!.bridgePages.every((id) => id)).toBe(true);
    expect(await exists(transport!.bridgePages.at(-1)!)).toBe(false);
  }, 120_000);
});
