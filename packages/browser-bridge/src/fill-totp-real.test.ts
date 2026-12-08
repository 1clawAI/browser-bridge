// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/**
 * A two-page sign-in against a real Chromium: password, then an authenticator
 * code on a second page. The bridge follows the sign-in to the code page only
 * on the binding's own hosts, types the code the backend supplies, and the
 * agent gets back a status and nothing it could use to sign in again.
 */
import { existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { WebSocket } from "ws";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { startBridge, type BridgeHandle } from "./bridge.js";
import { MockVaultDriver } from "./drivers/mock.js";

const CHROME =
  process.env.ONECLAW_BRIDGE_CHROME ??
  { darwin: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", linux: "/usr/bin/google-chrome" }[
    process.platform as "darwin" | "linux"
  ] ??
  "";
const HAVE_CHROME = CHROME !== "" && existsSync(CHROME);
const ARGS = ["--headless=new", ...(process.env.CI && process.platform === "linux" ? ["--no-sandbox", "--disable-dev-shm-usage"] : [])];
const PASSWORD = "hunter2-totp-test!";
const CODE = "482913";

let server: Server;
let origin = "";
let port = 0;
const typed: string[] = [];

beforeAll(async () => {
  server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const cookie = req.headers.cookie ?? "";
    const html = (b: string) => res.writeHead(200, { "content-type": "text/html" }).end(`<!doctype html><body>${b}</body>`);
    // Password page. `next` says where a right password leads.
    if (url.pathname === "/login") {
      const next = url.searchParams.get("next") ?? "/code";
      return html(`<form method="POST" action="/password?next=${encodeURIComponent(next)}">
        <input id="pass" name="p" type="password"><button>Sign in</button></form>`);
    }
    if (url.pathname === "/password" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const ok = new URLSearchParams(body).get("p") === PASSWORD;
        const next = url.searchParams.get("next") ?? "/code";
        if (!ok) return void res.writeHead(302, { location: "/login" }).end();
        // "/account" means the site did not ask for a code.
        const location = next.startsWith("http") ? next : next;
        const headers: Record<string, string> = { location, "set-cookie": next === "/account" ? "session=ada; Path=/" : "pw=ok; Path=/" };
        res.writeHead(302, headers).end();
      });
      return;
    }
    if (url.pathname === "/code") {
      return html(`<form method="POST" action="/verify"><input autocomplete="one-time-code" name="c" inputmode="numeric"><button>Verify</button></form>`);
    }
    // A code page whose server answers slowly, so the page is still there
    // after the bridge presses Enter: the case that posted codes twice.
    if (url.pathname === "/code-slow") {
      // Script-driven, like many real code pages: the submit handler posts the
      // code itself and leaves only when the server answers, so the page is
      // still here after Enter and a second submit would post a second code.
      return html(`<form onsubmit="event.preventDefault();
          fetch('/verify-js', { method: 'POST', body: new URLSearchParams({ c: this.c.value }) })
            .then(() => setTimeout(() => { location.href = '/account'; }, 300));">
        <input autocomplete="one-time-code" name="c" inputmode="numeric"><button>Verify</button></form>`);
    }
    if (url.pathname === "/verify-js" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const c = new URLSearchParams(body).get("c") ?? "";
        typed.push(c);
        const ok = c === CODE && cookie.includes("pw=ok");
        setTimeout(() => res.writeHead(204, ok ? { "set-cookie": "session=ada; Path=/" } : {}).end(), 800);
      });
      return;
    }
    if (url.pathname === "/verify" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const c = new URLSearchParams(body).get("c") ?? "";
        typed.push(c);
        const ok = c === CODE && cookie.includes("pw=ok");
        res.writeHead(302, { location: ok ? "/account" : "/code", ...(ok ? { "set-cookie": "session=ada; Path=/" } : {}) }).end();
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

class Agent {
  #ws: WebSocket;
  #n = 1;
  readonly #p = new Map<number, (m: Record<string, unknown>) => void>();
  private constructor(ws: WebSocket) {
    this.#ws = ws;
    this.#ws.on("message", (d) => {
      const m = JSON.parse(String(d)) as { id?: number };
      if (typeof m.id === "number") { this.#p.get(m.id)?.(m as Record<string, unknown>); this.#p.delete(m.id); }
    });
  }
  static async connect(url: string) {
    const ws = new WebSocket(url);
    await new Promise((res, rej) => { ws.once("open", res); ws.once("error", rej); });
    return new Agent(ws);
  }
  send(m: Record<string, unknown>): Promise<Record<string, unknown>> {
    const id = this.#n++;
    return new Promise((r) => { this.#p.set(id, r); this.#ws.send(JSON.stringify({ id, ...m })); });
  }
  close() { this.#ws.close(); }
}

let bridge: BridgeHandle | undefined;
afterEach(async () => { await bridge?.close(); bridge = undefined; typed.length = 0; });

async function fillWith(loginPath: string, opts: { withKey?: boolean } = {}) {
  const backend = new MockVaultDriver({
    bindings: [{
      id: "site", secret: PASSWORD, loginUrl: `${origin}${loginPath}`, allowedHosts: ["127.0.0.1"],
      ...(opts.withKey === false ? {} : { totpCode: CODE }),
    }],
  });
  bridge = await startBridge({ executablePath: CHROME, backend, host: "127.0.0.1", port: 0, args: ARGS });
  const agent = await Agent.connect(bridge.url);
  const made = await agent.send({ method: "Target.createTarget", params: { url: `${origin}/account` } });
  const target = (made as { result?: { targetId?: string } }).result?.targetId!;
  const att = await agent.send({ method: "Target.attachToTarget", params: { targetId: target, flatten: true } });
  const session = (att as { result?: { sessionId?: string } }).result?.sessionId!;
  const fill = await bridge.callTool(
    "request_fill",
    { binding_id: "site", target_id: target, selector: "#pass" },
    () => ({ tabOrigin: origin, frameOrigin: origin, formActionOrigin: origin, frameId: target, generation: 0, formPath: "/login", fieldNames: ["p"], redirectChain: [], currentGeneration: 0 }),
  );
  await agent.send({ sessionId: session, method: "Page.reload" });
  let who = "";
  for (let i = 0; i < 40 && !who; i++) {
    const out = await agent.send({ sessionId: session, method: "Runtime.evaluate", params: { expression: "document.querySelector('#who')?.textContent ?? ''", returnByValue: true } });
    who = (out as { result?: { result?: { value?: string } } }).result?.result?.value ?? "";
    if (!who) await new Promise((r) => setTimeout(r, 150));
  }
  agent.close();
  return { fill, who };
}

describe.skipIf(!HAVE_CHROME)("a fill with an authenticator code on a second page", () => {
  it("types the code on the binding's host and the agent ends up signed in", async () => {
    const { fill, who } = await fillWith("/login?next=/code");
    expect(fill).toMatchObject({ status: "filled", secondFactor: "typed" });
    expect(typed).toEqual([CODE]);
    expect(who).toBe("ada");
    const out = JSON.stringify(fill);
    expect(out).not.toContain(PASSWORD);
    expect(out).not.toContain(CODE);
  }, 120_000);

  it("posts the code once when the code page submits by script and stays put", async () => {
    const { fill, who } = await fillWith("/login?next=/code-slow");
    expect(fill).toMatchObject({ status: "filled", secondFactor: "typed" });
    expect(typed).toEqual([CODE]);
    expect(who).toBe("ada");
  }, 120_000);

  it("reports not_asked when the site goes straight in", async () => {
    const { fill, who } = await fillWith("/login?next=/account");
    expect(fill).toMatchObject({ status: "filled", secondFactor: "not_asked" });
    expect(typed).toEqual([]);
    expect(who).toBe("ada");
  }, 120_000);

  it("pauses with code_wanted when the site asks for a code and no key is saved", async () => {
    // Since 0.4.0: rather than finishing with codeFieldShown, the sign-in
    // waits for submit_code (fill-code-wanted-real.test.ts covers the rest).
    const { fill, who } = await fillWith("/login?next=/code", { withKey: false });
    expect(fill).toMatchObject({ status: "code_wanted", attemptsLeft: 3 });
    expect((fill as { secondFactor?: string }).secondFactor).toBeUndefined();
    expect(typed).toEqual([]);
    expect(who).toBe("anonymous");
  }, 120_000);

  it("reports no code field once the code was typed and accepted", async () => {
    const { fill } = await fillWith("/login?next=/code");
    expect(fill).toMatchObject({ status: "filled", secondFactor: "typed", codeFieldShown: false });
  }, 120_000);

  it("types nothing when the sign-in continues on a host the binding does not name", async () => {
    // Same server, different host name: `localhost` is not on the binding.
    const { fill } = await fillWith(`/login?next=${encodeURIComponent(`http://localhost:${port}/code`)}`);
    expect(fill).toMatchObject({ status: "filled", secondFactor: "off_binding_host" });
    expect(typed).toEqual([]);
  }, 120_000);
});
