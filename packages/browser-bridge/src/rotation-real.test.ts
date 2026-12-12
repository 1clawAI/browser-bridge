// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import { existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { RotationGrant, RotationReport } from "@1claw/browser-bridge-protocol";
import { CdpGate } from "./cdp-policy.js";
import { PipeCdpTransport } from "./pipe-transport.js";
import { RotationEngine } from "./rotation-engine.js";
import { SecretHandle } from "./secret-handle.js";

/**
 * Rotation against a real change-password form in a real Chromium.
 *
 * What matters is the report to the vault, because it decides whether the
 * stored password is switched: `confirmed` only when the site showed success,
 * `rejected` when nothing reached the site or it said no, and `unconfirmed`
 * when the new password was submitted and the site said nothing either way.
 * The fake site changes its password only on a correct current password and
 * a matching confirmation, as a real one does.
 */
const CHROME =
  process.env.ONECLAW_BRIDGE_CHROME ??
  {
    darwin: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    linux: "/usr/bin/google-chrome",
  }[process.platform as "darwin" | "linux"] ??
  "";
const HAVE_CHROME = CHROME !== "" && existsSync(CHROME);
const LAUNCH_ARGS = [
  "--headless=new",
  ...(process.env.CI && process.platform === "linux" ? ["--no-sandbox", "--disable-dev-shm-usage"] : []),
];

const OLD = "Old-Password-1!x";
const NEW = "N3w-Strong-Pass-#42xyz";

let server: Server;
let origin = "";
let port = 0;
/** The password the site currently has. */
let sitePassword = OLD;
/** A change waiting for the authenticator code (the TOTP flow). */
let pendingPassword: string | null = null;
const CODE = "123456";

const form = (action: string, error: boolean) => `<!doctype html><body>
  ${error ? '<p class="error">That did not work</p>' : ""}
  <form action="${action}" method="post">
    <input id="current" name="current" type="password">
    <input id="new" name="new" type="password">
    <input id="confirm" name="confirm" type="password">
    <button type="submit" id="save">Save</button>
  </form></body>`;

beforeAll(async () => {
  server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const html = (body: string) => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end(body);
    };
    if (req.method === "GET" && url.pathname === "/settings/password") {
      return html(form("/settings/password", url.searchParams.has("error")));
    }
    if (req.method === "GET" && url.pathname === "/settings/silent") {
      return html(form("/settings/silent", false));
    }
    if (req.method === "GET" && url.pathname === "/settings/locked") {
      // Not signed in: the site sends you to its login page, on its own host.
      res.writeHead(302, { location: "/login" });
      return res.end();
    }
    if (req.method === "GET" && url.pathname === "/login") {
      return html('<!doctype html><body><form><input id="user"><input id="pw" type="password"></form></body>');
    }
    if (req.method === "GET" && url.pathname === "/moved") {
      res.writeHead(302, { location: `http://localhost:${port}/settings/password` });
      return res.end();
    }
    // Forms with no ids, found by the bridge: autocomplete hints, or three
    // plain password fields in order, or two that cannot be told apart.
    if (req.method === "GET" && url.pathname.startsWith("/auto/")) {
      const kind = url.pathname.slice("/auto/".length);
      const inputs =
        kind === "hints"
          ? `<input name="current" type="password" autocomplete="current-password">
             <input name="new" type="password" autocomplete="new-password">
             <input name="confirm" type="password" autocomplete="new-password">`
          : kind === "three"
            ? `<input name="current" type="password"><input name="new" type="password"><input name="confirm" type="password">`
            : `<input name="current" type="password"><input name="new" type="password">`;
      return html(`<!doctype html><body>${url.searchParams.has("error") ? "<p>Wrong password</p>" : ""}
        <form action="${url.pathname}" method="post">${inputs}<button type="submit">Save</button></form></body>`);
    }
    if (req.method === "GET" && url.pathname === "/totp/password") {
      return html(`<!doctype html><body><form action="/totp/password" method="post">
        <input name="current" type="password" autocomplete="current-password">
        <input name="new" type="password" autocomplete="new-password">
        <input name="confirm" type="password" autocomplete="new-password">
        <button type="submit">Save</button></form></body>`);
    }
    if (req.method === "GET" && url.pathname === "/totp/code") {
      return html(`<!doctype html><body><form action="/totp/code" method="post">
        <input name="code" autocomplete="one-time-code" inputmode="numeric"><button type="submit">Verify</button></form></body>`);
    }
    if (req.method === "GET" && url.pathname === "/done-plain") {
      return html("<!doctype html><body><p>All set.</p></body>");
    }
    if (req.method === "GET" && url.pathname === "/settings/done") {
      return html('<!doctype html><body><p class="changed">Password changed</p></body>');
    }
    if (req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const f = new URLSearchParams(body);
        if (url.pathname === "/totp/password") {
          const good = f.get("current") === sitePassword && f.get("new") === f.get("confirm");
          if (good) pendingPassword = f.get("new");
          res.writeHead(302, { location: good ? "/totp/code" : "/totp/password?error=1" });
          return res.end();
        }
        if (url.pathname === "/totp/code") {
          const good = pendingPassword !== null && f.get("code") === CODE;
          if (good) sitePassword = pendingPassword!;
          pendingPassword = null;
          res.writeHead(302, { location: good ? "/done-plain" : "/totp/code?error=1" });
          return res.end();
        }
        const ok = f.get("current") === sitePassword && f.get("new") === f.get("confirm") && (f.get("new") ?? "").length >= 12;
        if (ok) sitePassword = f.get("new") ?? sitePassword;
        // The silent page changes the password and then says nothing.
        const to = url.pathname.startsWith("/auto/")
          ? ok
            ? "/done-plain"
            : `${url.pathname}?error=1`
          : url.pathname === "/settings/silent"
            ? "/settings/silent"
            : ok
              ? "/settings/done"
              : "/settings/password?error=1";
        res.writeHead(302, { location: to });
        res.end();
      });
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as AddressInfo).port;
  origin = `http://127.0.0.1:${port}`;
});

afterAll(() => new Promise<void>((r) => server.close(() => r())));

function grant(path: string, over: Partial<RotationGrant> = {}): RotationGrant {
  return {
    kind: "rotation_grant",
    rotationId: "rot-1",
    bindingId: "bind-1",
    changePasswordUrl: `${origin}${path}`,
    allowedHosts: ["127.0.0.1"],
    currentSelector: "#current",
    newSelector: "#new",
    confirmSelector: "#confirm",
    submitSelector: "#save",
    success: { selector: ".changed", errorSelector: ".error" },
    ...over,
  };
}

/** A vault stand-in: the two passwords and what the engine reported. */
function backend(current = OLD, code = CODE) {
  const taken: string[] = [];
  const reports: RotationReport[] = [];
  return {
    taken,
    reports,
    takeSecret: async (_id: string, which: "current" | "new" | "totp") => {
      taken.push(which);
      const v = which === "current" ? current : which === "new" ? NEW : code;
      return SecretHandle.adopt(new TextEncoder().encode(v), `test:${which}`);
    },
    finish: async (_id: string, r: RotationReport) => {
      reports.push(r);
    },
  };
}

describe.skipIf(!HAVE_CHROME)("rotating a password against a real change-password form", { timeout: 30_000 }, () => {
  let transport: PipeCdpTransport;
  beforeAll(() => {
    transport = PipeCdpTransport.launch({ executablePath: CHROME, args: LAUNCH_ARGS });
  });
  afterAll(async () => {
    await transport.close?.();
  });
  beforeEach(() => {
    sitePassword = OLD;
    pendingPassword = null;
  });

  const engine = (b: ReturnType<typeof backend>, settleMs = 6000) =>
    new RotationEngine({ transport, gate: new CdpGate(), takeSecret: b.takeSecret, finish: b.finish, settleMs });

  it("changes the password and reports confirmed only when the site shows success", async () => {
    const b = backend();
    const out = await engine(b).rotate("agent-tab", grant("/settings/password"));
    expect(out).toEqual({ status: "rotated", bindingId: "bind-1" });
    expect(sitePassword).toBe(NEW);
    expect(b.taken).toEqual(["current", "new"]);
    expect(b.reports).toEqual(["confirmed"]);
  });

  it("reports rejected when the site refuses (wrong current password), so nothing is switched", async () => {
    const b = backend("not-the-current-one");
    const out = await engine(b).rotate("agent-tab", grant("/settings/password"));
    expect(out).toEqual({ status: "rejected", reason: "site_rejected_password" });
    expect(sitePassword).toBe(OLD);
    expect(b.reports).toEqual(["rejected"]);
  });

  it("reports unconfirmed when the site takes it but says nothing, so the new password is kept", async () => {
    const b = backend();
    const out = await engine(b, 2500).rotate("agent-tab", grant("/settings/silent"));
    expect(out).toEqual({ status: "unconfirmed", bindingId: "bind-1", reason: "no_signal" });
    expect(sitePassword).toBe(NEW);
    expect(b.reports).toEqual(["unconfirmed"]);
  });

  it("types nothing when the browser is not signed in (the form never appears)", async () => {
    const b = backend();
    const out = await engine(b, 2500).rotate("agent-tab", grant("/settings/locked"));
    expect(out).toEqual({ status: "rejected", reason: "change_page_not_found" });
    expect(b.taken).toEqual([]);
    expect(b.reports).toEqual(["rejected"]);
  });

  const auto = (path: string): RotationGrant => {
    const g = grant(path, { success: { formGone: true } });
    const { currentSelector: _c, newSelector: _n, confirmSelector: _f, submitSelector: _s, ...rest } = g;
    return rest as RotationGrant;
  };

  it("finds the fields by autocomplete and counts the form disappearing as success", async () => {
    const b = backend();
    const out = await engine(b).rotate("agent-tab", auto("/auto/hints"));
    expect(out).toEqual({ status: "rotated", bindingId: "bind-1" });
    expect(sitePassword).toBe(NEW);
    expect(b.reports).toEqual(["confirmed"]);
  });

  it("finds three unlabelled password fields in order", async () => {
    const b = backend();
    const out = await engine(b).rotate("agent-tab", auto("/auto/three"));
    expect(out).toEqual({ status: "rotated", bindingId: "bind-1" });
    expect(sitePassword).toBe(NEW);
  });

  it("never reads a re-rendered form as success, even at a different URL", async () => {
    const b = backend("not-the-current-one");
    const out = await engine(b, 2500).rotate("agent-tab", auto("/auto/hints"));
    expect(out).toEqual({ status: "unconfirmed", bindingId: "bind-1", reason: "no_signal" });
    expect(sitePassword).toBe(OLD);
    expect(b.reports).toEqual(["unconfirmed"]);
  });

  it("types nothing when two password fields cannot be told apart", async () => {
    const b = backend();
    const out = await engine(b, 2500).rotate("agent-tab", auto("/auto/ambiguous"));
    expect(out).toEqual({ status: "rejected", reason: "fields_not_found" });
    expect(b.taken).toEqual([]);
    expect(b.reports).toEqual(["rejected"]);
  });

  it("answers an authenticator-code prompt after the change, for a login with a key", async () => {
    const b = backend();
    const out = await engine(b).rotate("agent-tab", { ...auto("/totp/password"), hasTotp: true });
    expect(out).toEqual({ status: "rotated", bindingId: "bind-1" });
    expect(sitePassword).toBe(NEW);
    expect(b.taken).toEqual(["current", "new", "totp"]);
  });

  // ROTCODE-P2: a refused code leaves the code page up. It has no password
  // fields and a new URL, so both "form gone" and "URL changed" used to read
  // it as a successful change while the site kept the old password.
  it.each([
    ["the form disappearing", {}],
    ["the URL changing", { success: { urlChanges: true } }],
  ])("never reports rotated when the site refuses the code (success by %s)", async (_name, over) => {
    const b = backend(OLD, "000000");
    const out = await engine(b, 2500).rotate("agent-tab", { ...auto("/totp/password"), hasTotp: true, ...over });
    expect(out).toEqual({ status: "unconfirmed", bindingId: "bind-1", reason: "code_not_accepted" });
    expect(sitePassword).toBe(OLD);
    // The code is typed once, not retried.
    expect(b.taken).toEqual(["current", "new", "totp"]);
    expect(b.reports).toEqual(["unconfirmed"]);
  });

  it("reports unconfirmed, never rotated, when a code is asked for and the login has no key", async () => {
    const b = backend();
    const out = await engine(b, 2500).rotate("agent-tab", auto("/totp/password"));
    expect(out).toEqual({ status: "unconfirmed", bindingId: "bind-1", reason: "code_needed" });
    expect(sitePassword).toBe(OLD);
    expect(b.taken).toEqual(["current", "new"]);
    expect(b.reports).toEqual(["unconfirmed"]);
  });

  it("types nothing when the change page redirects off the site's hosts", async () => {
    const b = backend();
    const out = await engine(b).rotate("agent-tab", grant("/moved"));
    expect(out).toEqual({ status: "rejected", reason: "wrong_host" });
    expect(b.taken).toEqual([]);
    expect(sitePassword).toBe(OLD);
    expect(b.reports).toEqual(["rejected"]);
  });
});
