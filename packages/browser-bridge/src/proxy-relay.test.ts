// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/**
 * A proxy that wants a password, answered by the bridge rather than the agent.
 *
 * The upstream here is a real HTTP proxy that refuses (407) anything without
 * the right Basic credentials. Through `startBridge({ proxy })` a page loads;
 * pointed straight at the upstream, the same page does not, because nothing in
 * the browser can answer the prompt (the Fetch domain is refused to agents).
 */
import { existsSync } from "node:fs";
import { createServer, request as httpRequest, type Server } from "node:http";
import { connect as netConnect, type AddressInfo, type Socket } from "node:net";
import { WebSocket } from "ws";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { startBridge, type BridgeHandle } from "./bridge.js";
import { MockVaultDriver } from "./drivers/mock.js";
import { startProxyRelay, type ProxyRelay } from "./proxy-relay.js";

const CHROME =
  process.env.ONECLAW_BRIDGE_CHROME ??
  { darwin: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", linux: "/usr/bin/google-chrome" }[
    process.platform as "darwin" | "linux"
  ] ??
  "";
const HAVE_CHROME = CHROME !== "" && existsSync(CHROME);
// Chromium never proxies loopback by default; the test site is on loopback.
const ARGS = [
  "--headless=new",
  "--proxy-bypass-list=<-loopback>",
  ...(process.env.CI && process.platform === "linux" ? ["--no-sandbox", "--disable-dev-shm-usage"] : []),
];
const USER = "crm-worker";
const PASS = "proxy-pass-7f3!";
const GOOD = `Basic ${Buffer.from(`${USER}:${PASS}`).toString("base64")}`;

let site: Server;
let siteOrigin = "";
let upstream: Server;
let upstreamUrl = "";
/** Every Proxy-Authorization the upstream saw, and the requests it served. */
const seenAuth: string[] = [];
const served: string[] = [];

beforeAll(async () => {
  site = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html" }).end("<!doctype html><title>through</title><h1 id=x>through the proxy</h1>");
  });
  await new Promise<void>((r) => site.listen(0, "127.0.0.1", r));
  siteOrigin = `http://127.0.0.1:${(site.address() as AddressInfo).port}`;

  upstream = createServer((req, res) => {
    const auth = req.headers["proxy-authorization"] ?? "";
    seenAuth.push(auth);
    if (auth !== GOOD) {
      res.writeHead(407, { "proxy-authenticate": 'Basic realm="test"' }).end();
      return;
    }
    served.push(req.url ?? "");
    const target = new URL(req.url ?? "");
    const out = httpRequest(
      { host: target.hostname, port: target.port, path: target.pathname + target.search, method: req.method, headers: { host: target.host } },
      (up) => {
        res.writeHead(up.statusCode ?? 502, up.headers);
        up.pipe(res);
      },
    );
    out.on("error", () => res.writeHead(502).end());
    req.pipe(out);
  });
  upstream.on("connect", (req, client: Socket) => {
    const auth = req.headers["proxy-authorization"] ?? "";
    seenAuth.push(auth);
    if (auth !== GOOD) {
      client.end("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
      return;
    }
    served.push(`CONNECT ${req.url}`);
    const [host, port] = (req.url ?? "").split(":");
    const up = netConnect(Number(port), host);
    client.on("error", () => up.destroy());
    up.on("error", () => client.destroy());
    up.once("connect", () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      up.pipe(client);
      client.pipe(up);
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  upstreamUrl = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => site.close(() => r()));
  upstream.closeAllConnections();
  await new Promise<void>((r) => upstream.close(() => r()));
});

let bridge: BridgeHandle | undefined;
let relay: ProxyRelay | undefined;
afterEach(async () => {
  await bridge?.close();
  bridge = undefined;
  await relay?.close();
  relay = undefined;
  // Nothing from this test's browser may be counted in the next one.
  upstream.closeAllConnections();
  seenAuth.length = 0;
  served.length = 0;
});

/** Open a page through the bridge and read #x, or "" if it never appears. */
async function loadThrough(b: BridgeHandle): Promise<string> {
  const ws = new WebSocket(b.url);
  await new Promise((res, rej) => { ws.once("open", res); ws.once("error", rej); });
  let n = 1;
  const pending = new Map<number, (m: Record<string, any>) => void>();
  ws.on("message", (d) => {
    const m = JSON.parse(String(d)) as { id?: number };
    if (typeof m.id === "number") { pending.get(m.id)?.(m as Record<string, any>); pending.delete(m.id); }
  });
  const send = (m: Record<string, unknown>) =>
    new Promise<Record<string, any>>((r) => { const id = n++; pending.set(id, r); ws.send(JSON.stringify({ id, ...m })); });
  try {
    const made = await send({ method: "Target.createTarget", params: { url: `${siteOrigin}/` } });
    const att = await send({ method: "Target.attachToTarget", params: { targetId: made.result.targetId, flatten: true } });
    const sessionId = att.result.sessionId;
    for (let i = 0; i < 30; i++) {
      const out = await send({ sessionId, method: "Runtime.evaluate", params: { expression: "document.querySelector('#x')?.textContent ?? ''", returnByValue: true } });
      const v = out.result?.result?.value ?? "";
      if (v) return v;
      await new Promise((r) => setTimeout(r, 150));
    }
    return "";
  } finally {
    ws.close();
  }
}

const backend = () => new MockVaultDriver({ bindings: [] });

describe.skipIf(!HAVE_CHROME)("startBridge({ proxy })", () => {
  it("loads pages through a proxy that wants a password, which the browser never sees", async () => {
    bridge = await startBridge({
      executablePath: CHROME, backend: backend(), host: "127.0.0.1", port: 0, args: ARGS,
      proxy: { server: upstreamUrl, username: USER, password: async () => PASS },
    });
    expect(await loadThrough(bridge)).toBe("through the proxy");
    expect(served.some((u) => u.startsWith(siteOrigin))).toBe(true);
    expect(seenAuth.every((a) => a === GOOD)).toBe(true);
  }, 60_000);

  it("without it, the same proxy refuses the browser (407) and the page never loads", async () => {
    bridge = await startBridge({
      executablePath: CHROME, backend: backend(), host: "127.0.0.1", port: 0,
      args: [...ARGS, `--proxy-server=${upstreamUrl}`],
    });
    expect(await loadThrough(bridge)).toBe("");
    expect(served).toEqual([]);
    expect(seenAuth.length).toBeGreaterThan(0);
    expect(seenAuth.every((a) => a !== GOOD)).toBe(true);
  }, 60_000);

  it("refuses proxy together with --proxy-server", async () => {
    await expect(
      startBridge({
        executablePath: CHROME, backend: backend(), args: [...ARGS, "--proxy-server=http://x:1"],
        proxy: { server: upstreamUrl, username: USER, password: PASS },
      }),
    ).rejects.toThrow(/not both/);
  });
});

describe("the relay", () => {
  it("tunnels CONNECT through the upstream with the credentials added", async () => {
    relay = await startProxyRelay({ server: upstreamUrl, username: USER, password: PASS });
    const port = Number(new URL(relay.url).port);
    const sitePort = new URL(siteOrigin).port;
    const sock = netConnect(port, "127.0.0.1");
    sock.on("error", () => {});
    await new Promise((r) => sock.once("connect", r));
    let data = "";
    sock.on("data", (c) => (data += c.toString()));
    sock.write(`CONNECT 127.0.0.1:${sitePort} HTTP/1.1\r\nHost: 127.0.0.1:${sitePort}\r\n\r\n`);
    for (let i = 0; i < 40 && !data.includes("\r\n\r\n"); i++) await new Promise((r) => setTimeout(r, 25));
    expect(data).toMatch(/^HTTP\/1\.1 200/);
    // Through the tunnel, a plain request to the site.
    data = "";
    sock.write(`GET / HTTP/1.1\r\nHost: 127.0.0.1:${sitePort}\r\nConnection: close\r\n\r\n`);
    for (let i = 0; i < 40 && !data.includes("through the proxy"); i++) await new Promise((r) => setTimeout(r, 25));
    expect(data).toContain("through the proxy");
    expect(served).toContain(`CONNECT 127.0.0.1:${sitePort}`);
    expect(seenAuth).toEqual([GOOD]);
    sock.destroy();
  });

  it("passes the upstream's refusal on when the password is wrong, and never echoes it", async () => {
    relay = await startProxyRelay({ server: upstreamUrl, username: USER, password: "wrong" });
    const port = Number(new URL(relay.url).port);
    const sock = netConnect(port, "127.0.0.1");
    sock.on("error", () => {});
    await new Promise((r) => sock.once("connect", r));
    let data = "";
    sock.on("data", (c) => (data += c.toString()));
    sock.write("CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n");
    for (let i = 0; i < 40 && !data; i++) await new Promise((r) => setTimeout(r, 25));
    expect(data).toMatch(/^HTTP\/1\.1 407/);
    expect(data).not.toContain(Buffer.from(`${USER}:wrong`).toString("base64"));
    sock.destroy();
  });

  it("only takes http:// upstreams", async () => {
    await expect(startProxyRelay({ server: "socks5://127.0.0.1:1080", username: "u", password: "p" })).rejects.toThrow(/http:\/\//);
  });
});
