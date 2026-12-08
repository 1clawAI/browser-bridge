// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/**
 * Username-first sign-in against a real Chromium: the first page asks only for
 * the username, and the password field comes after "Next", on a new page or
 * revealed in place. The password is typed only once the page is still on the
 * binding's own hosts.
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
const PASSWORD = "hunter2-uf-test!";
const USER = "ada@example.com";

let server: Server;
let origin = "";
let port = 0;
const passwords: string[] = [];

beforeAll(async () => {
  server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const cookie = req.headers.cookie ?? "";
    const html = (b: string) => res.writeHead(200, { "content-type": "text/html" }).end(`<!doctype html><body>${b}</body>`);
    const form = (cb: (f: URLSearchParams) => void) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => cb(new URLSearchParams(body)));
    };
    // Two pages: username, then a password page (optionally on another host).
    if (url.pathname === "/two") {
      const next = url.searchParams.get("next") ?? "/two/password";
      return html(`<form method="POST" action="/two/user?next=${encodeURIComponent(next)}"><input id="user" name="u" type="email"><button>Next</button></form>`);
    }
    if (url.pathname === "/two/user" && req.method === "POST") {
      return form((f) => {
        const ok = f.get("u") === USER;
        res.writeHead(302, { location: ok ? (url.searchParams.get("next") ?? "/two/password") : "/two", ...(ok ? { "set-cookie": "u=ok; Path=/" } : {}) }).end();
      });
    }
    if (url.pathname === "/two/password") {
      return html(`<form method="POST" action="/signin"><input id="pass" name="p" type="password"><button>Sign in</button></form>`);
    }
    // One page: the password field appears after Next, without navigating.
    if (url.pathname === "/spa") {
      return html(`<form id="f" method="POST" action="/signin" onsubmit="
          if (!document.getElementById('pass')) { event.preventDefault();
            if (document.getElementById('user').value !== '${USER}') return;
            document.cookie='u=ok; Path=/';
            setTimeout(() => { const p=document.createElement('input'); p.id='pass'; p.name='p'; p.type='password'; this.appendChild(p); }, 300); }">
        <input id="user" type="email"><button>Next</button></form>`);
    }
    if (url.pathname === "/signin" && req.method === "POST") {
      return form((f) => {
        const p = f.get("p") ?? "";
        passwords.push(p);
        const ok = p === PASSWORD && cookie.includes("u=ok");
        res.writeHead(302, { location: "/account", ...(ok ? { "set-cookie": "session=ada; Path=/" } : {}) }).end();
      });
    }
    if (url.pathname === "/account") return html(`<div id="who">${cookie.includes("session=ada") ? "ada" : "anonymous"}</div>`);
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
afterEach(async () => { await bridge?.close(); bridge = undefined; passwords.length = 0; });

async function fillWith(loginPath: string) {
  const backend = new MockVaultDriver({
    bindings: [{ id: "site", secret: PASSWORD, loginUrl: `${origin}${loginPath}`, allowedHosts: ["127.0.0.1"], username: USER, usernameSelector: "#user" }],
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
    () => ({ tabOrigin: origin, frameOrigin: origin, formActionOrigin: origin, frameId: target, generation: 0, formPath: loginPath, fieldNames: ["u"], redirectChain: [], currentGeneration: 0 }),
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

describe.skipIf(!HAVE_CHROME)("username-first sign-in", () => {
  it("submits the username, then types the password on the next page", async () => {
    const { fill, who } = await fillWith("/two");
    expect(fill).toMatchObject({ status: "filled" });
    expect(passwords).toEqual([PASSWORD]);
    expect(who).toBe("ada");
    expect(JSON.stringify(fill)).not.toContain(PASSWORD);
  }, 120_000);

  it("waits for a password field revealed on the same page", async () => {
    const { fill, who } = await fillWith("/spa");
    expect(fill).toMatchObject({ status: "filled" });
    expect(passwords).toEqual([PASSWORD]);
    expect(who).toBe("ada");
  }, 120_000);

  it("types no password when the username step moves to a host the binding does not name", async () => {
    const { fill } = await fillWith(`/two?next=${encodeURIComponent(`http://localhost:${port}/two/password`)}`);
    expect(fill).toMatchObject({ status: "error" });
    expect(passwords).toEqual([]);
  }, 120_000);
});
