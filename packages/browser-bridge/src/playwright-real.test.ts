// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/**
 * Playwright, end to end, through the bridge.
 *
 * Connecting and navigating worked already (framework-connect.test.ts). What
 * did not: clicks (DOM.scrollIntoViewIfNeeded was refused) and the cookie API
 * (Storage.* was refused). This drives the calls a Playwright agent makes in a
 * real session, then a bridge fill on a page Playwright opened, and checks
 * the one thing the Storage.* allowance could break: another client's cookies.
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
const PASSWORD = "pw-playwright-test!";

async function optional(name: string): Promise<any | null> {
  try {
    return await import(/* @vite-ignore */ name);
  } catch {
    return null;
  }
}
const playwright = await optional("playwright-core");

let server: Server;
let origin = "";

beforeAll(async () => {
  server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const cookie = req.headers.cookie ?? "";
    const html = (b: string) => res.writeHead(200, { "content-type": "text/html" }).end(`<!doctype html><body>${b}</body>`);
    if (url.pathname === "/app") {
      // A button far below the fold: Playwright scrolls it into view first.
      return html(`<input id="q" name="q"><div style="height:3000px"></div>
        <button id="go" onclick="document.querySelector('#out').textContent='clicked:'+document.querySelector('#q').value">Go</button>
        <div id="out"></div>`);
    }
    if (url.pathname === "/login") {
      return html(`<form method="POST" action="/password"><input id="pass" name="p" type="password"><button>Sign in</button></form>`);
    }
    if (url.pathname === "/password" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const ok = new URLSearchParams(body).get("p") === PASSWORD;
        res.writeHead(302, { location: ok ? "/account" : "/login", ...(ok ? { "set-cookie": "session=ada; Path=/" } : {}) }).end();
      });
      return;
    }
    if (url.pathname === "/account") {
      return html(`<div id="who">${cookie.includes("session=ada") ? "ada" : "anonymous"}</div>`);
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));

let bridge: BridgeHandle | undefined;
afterEach(async () => {
  await bridge?.close();
  bridge = undefined;
});

async function start(): Promise<BridgeHandle> {
  const backend = new MockVaultDriver({
    bindings: [{ id: "site", secret: PASSWORD, loginUrl: `${origin}/login`, allowedHosts: ["127.0.0.1"] }],
  });
  bridge = await startBridge({ executablePath: CHROME, backend, host: "127.0.0.1", port: 0, args: ARGS });
  return bridge;
}

/** A raw CDP client, for the confinement check Playwright cannot express. */
async function raw(url: string) {
  const ws = new WebSocket(url);
  await new Promise((res, rej) => { ws.once("open", res); ws.once("error", rej); });
  let n = 1;
  const pending = new Map<number, (m: Record<string, unknown>) => void>();
  ws.on("message", (d) => {
    const m = JSON.parse(String(d)) as { id?: number };
    if (typeof m.id === "number") { pending.get(m.id)?.(m as Record<string, unknown>); pending.delete(m.id); }
  });
  return {
    send(m: Record<string, unknown>): Promise<Record<string, any>> {
      const id = n++;
      return new Promise((r) => { pending.set(id, r); ws.send(JSON.stringify({ id, ...m })); });
    },
    close: () => ws.close(),
  };
}

const run = HAVE_CHROME && playwright ? it : it.skip;

describe("Playwright through the bridge", () => {
  run("clicks, fills, waits, and reads and writes cookies", async () => {
    const b = await start();
    const browser = await playwright.chromium.connectOverCDP(b.url);
    try {
      const ctx = browser.contexts()[0] ?? (await browser.newContext());
      const page = await ctx.newPage();
      await page.goto(`${origin}/app`);
      await page.fill("#q", "hello");
      await page.click("#go");
      await page.waitForSelector("#out:has-text('clicked:hello')", { timeout: 10_000 });
      expect(await page.textContent("#out")).toBe("clicked:hello");

      await ctx.addCookies([{ name: "pref", value: "dark", url: origin }]);
      const cookies = await ctx.cookies(origin);
      expect(cookies.find((c: { name: string }) => c.name === "pref")?.value).toBe("dark");
      await ctx.clearCookies();
      expect(await ctx.cookies(origin)).toEqual([]);
    } finally {
      await browser.close();
    }
  }, 60_000);

  run("a bridge fill on a page Playwright opened signs that page in", async () => {
    const b = await start();
    const browser = await playwright.chromium.connectOverCDP(b.url);
    try {
      const ctx = browser.contexts()[0] ?? (await browser.newContext());
      const page = await ctx.newPage();
      await page.goto(`${origin}/account`);
      expect(await page.textContent("#who")).toBe("anonymous");
      const cdp = await ctx.newCDPSession(page);
      const { targetInfo } = await cdp.send("Target.getTargetInfo");
      const fill = await b.callTool(
        "request_fill",
        { binding_id: "site", target_id: targetInfo.targetId, selector: "#pass" },
        () => {
          const g = b.currentGeneration(targetInfo.targetId);
          return { tabOrigin: origin, frameOrigin: origin, formActionOrigin: origin, frameId: targetInfo.targetId, generation: g, formPath: "/login", fieldNames: ["p"], redirectChain: [], currentGeneration: g };
        },
      );
      expect(fill).toMatchObject({ status: "filled", leftLoginPage: true, passwordFieldShown: false });
      expect(JSON.stringify(fill)).not.toContain(PASSWORD);
      await page.reload();
      expect(await page.textContent("#who")).toBe("ada");
      // The session cookie is in the agent's own context, where its cookie API sees it.
      expect((await ctx.cookies(origin)).some((c: { name: string }) => c.name === "session")).toBe(true);
    } finally {
      await browser.close();
    }
  }, 60_000);

  run("Storage.getCookies for another client's context is refused", async () => {
    const b = await start();
    const a = await raw(b.url);
    const other = await raw(b.url);
    try {
      const ctxA = (await a.send({ method: "Target.getBrowserContexts" })).result.browserContextIds[0];
      const ctxB = (await other.send({ method: "Target.getBrowserContexts" })).result.browserContextIds[0];
      expect(ctxA).toBeTruthy();
      expect(ctxA).not.toBe(ctxB);
      const made = await a.send({ method: "Target.createTarget", params: { url: `${origin}/app` } });
      expect(made.result?.targetId).toBeTruthy();
      await a.send({ method: "Storage.setCookies", params: { cookies: [{ name: "mine", value: "a-secret", url: origin }] } });

      const stolen = await other.send({ method: "Storage.getCookies", params: { browserContextId: ctxA } });
      expect(stolen.error?.message).toMatch(/another client/);
      expect(JSON.stringify(stolen)).not.toContain("a-secret");

      // Without an id, B gets its own context's cookies: none of A's.
      const own = await other.send({ method: "Storage.getCookies" });
      expect(JSON.stringify(own)).not.toContain("a-secret");
      // A, asking for its own, sees them.
      const mine = await a.send({ method: "Storage.getCookies", params: { browserContextId: ctxA } });
      expect(JSON.stringify(mine)).toContain("a-secret");
    } finally {
      a.close();
      other.close();
    }
  }, 60_000);
});
