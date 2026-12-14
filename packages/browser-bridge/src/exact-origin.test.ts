// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import { describe, expect, it } from "vitest";
import type { Grant, RegistrationGrant } from "@1claw/browser-bridge-protocol";
import { isTypingCommand, typedText } from "./bound-input.js";
import { CdpGate } from "./cdp-policy.js";
import { FakeCdpTransport, type CdpMessage } from "./cdp-transport.js";
import { FillEngine } from "./fill-engine.js";
import { originAllowed } from "./host-match.js";
import { RegistrationEngine } from "./registration-engine.js";
import { SecretHandle } from "./secret-handle.js";
import type { VaultBackend } from "./vault-backend.js";

/**
 * A credential is typed only on the binding's exact origin, and only into the
 * document whose origin was checked.
 *
 * An outside review of 0.4.1 drove these engines over a simulated CDP
 * transport, as these tests do, and found that a redirect to `http`, or to
 * another port on the same host, still received the password, and that a page
 * which navigated between the origin check and the typing could receive it
 * too. Each case below is one of those, and each failed before 0.5.9.
 */

const PASSWORD = "synthetic-password-9f3a";
const LOGIN = "https://app.example.com/login";

const GRANT: Grant = {
  kind: "grant", grantId: "g1", bindingId: "b1",
  loginUrl: LOGIN, expiresAt: "", generation: 1,
};

/** Every piece of text the bridge sent towards a page. */
const typed = (t: FakeCdpTransport) => t.sent.filter(isTypingCommand).map(typedText);

function fillEngine(transport: FakeCdpTransport) {
  return new FillEngine({
    backend: { consumeFill: async () => SecretHandle.fromUtf8(PASSWORD) } as unknown as VaultBackend,
    transport,
    gate: new CdpGate(),
    currentGeneration: () => GRANT.generation,
    readyTimeoutMs: 50,
    submitTimeoutMs: 50,
    usernameFirstProbeMs: 10,
  });
}

/**
 * A browser whose page is at `before` for the origin check and moves to
 * `after` once the bridge has the field in hand: the navigation lands in the
 * gap between finding the field and typing into it.
 */
class MovingPage extends FakeCdpTransport {
  constructor(private readonly mode: "reads_new_origin" | "context_destroyed") {
    super();
  }
  override async send(msg: CdpMessage): Promise<CdpMessage> {
    if (msg.method === "Runtime.callFunctionOn") {
      const fn = String(msg.params?.functionDeclaration ?? "");
      this.sent.push(msg);
      const base = msg.id !== undefined ? { id: msg.id } : {};
      if (!fn.includes("insertText")) {
        // The handle's document already belongs to the page that loaded next.
        return this.mode === "reads_new_origin"
          ? { ...base, result: { result: { value: "https://evil.example.net/" } } }
          : { ...base, result: { result: { value: LOGIN } } };
      }
      // Chromium's answer for an object whose execution context is gone.
      return { ...base, error: { code: -32000, message: "Cannot find context with specified id" } };
    }
    return super.send(msg);
  }
}

describe("the exact-origin rule", () => {
  it.each([
    ["the same origin", "https://app.example.com/login?next=1", true],
    ["the default port spelled out", "https://app.example.com:443/login", true],
    ["plain http on the same host", "http://app.example.com/login", false],
    ["another port on the same host", "https://app.example.com:8443/login", false],
    ["userinfo in the URL", "https://user:pw@app.example.com/login", false],
    ["a lookalike host", "https://app.example.com.evil.net/login", false],
    ["not a URL", "app.example.com/login", false],
  ])("%s", (_name, url, ok) => {
    expect(originAllowed(url, LOGIN, ["app.example.com"])).toBe(ok);
  });

  it("holds a continue host to https on its default port", () => {
    const hosts = ["app.example.com", "login.idp.example"];
    expect(originAllowed("https://login.idp.example/authorize", LOGIN, hosts)).toBe(true);
    expect(originAllowed("https://login.idp.example:8443/authorize", LOGIN, hosts)).toBe(false);
    expect(originAllowed("http://login.idp.example/authorize", LOGIN, hosts)).toBe(false);
  });

  it("allows http only for a binding that is itself on a loopback host", () => {
    expect(originAllowed("http://127.0.0.1:5173/login", "http://127.0.0.1:5173/login", ["127.0.0.1"])).toBe(true);
    expect(originAllowed("http://127.0.0.1:5174/login", "http://127.0.0.1:5173/login", ["127.0.0.1"])).toBe(false);
    expect(originAllowed("http://intranet.example/login", "http://intranet.example/login", ["intranet.example"])).toBe(false);
  });
});

describe("a fill", () => {
  it("types nothing when the login page redirects to http", async () => {
    const transport = new FakeCdpTransport();
    transport.redirectTo = "http://app.example.com/login";
    const out = await fillEngine(transport).fill("agent", GRANT, "#password");
    expect(out.status).toBe("error");
    expect(typed(transport)).toEqual([]);
  });

  it("types nothing when the login page redirects to another port on the same host", async () => {
    const transport = new FakeCdpTransport();
    transport.redirectTo = "https://app.example.com:8443/login";
    const out = await fillEngine(transport).fill("agent", GRANT, "#password");
    expect(out.status).toBe("error");
    expect(typed(transport)).toEqual([]);
  });

  it("never sends the password when the field's document is on another origin by the time it is typed", async () => {
    const transport = new MovingPage("reads_new_origin");
    const out = await fillEngine(transport).fill("agent", GRANT, "#password");
    expect(out.status).not.toBe("filled");
    expect(typed(transport)).not.toContain(PASSWORD);
  });

  it("reports a navigation when the page is replaced between the check and the typing", async () => {
    const transport = new MovingPage("context_destroyed");
    const out = await fillEngine(transport).fill("agent", GRANT, "#password");
    expect(out).toEqual({ status: "aborted", reason: "navigated" });
  });

  it("checks the origin again inside the page it types into", async () => {
    const transport = new FakeCdpTransport();
    const out = await fillEngine(transport).fill("agent", GRANT, "#password");
    expect(out.status).toBe("filled");
    const typing = transport.sent.filter(isTypingCommand);
    expect(typing.map(typedText)).toEqual([PASSWORD]);
    // Bound to the field's own handle, never to whatever holds focus, and
    // carrying the exact origin the page must still be on.
    expect(transport.sent.some((m) => m.method === "Input.insertText")).toBe(false);
    expect(typing[0]?.params?.objectId).toBeDefined();
    const args = typing[0]?.params?.arguments as { value?: unknown }[];
    expect(args[1]?.value).toBe("https://app.example.com");
    expect(String(typing[0]?.params?.functionDeclaration)).toContain("location.origin !== origin");
  });
});

describe("a registration", () => {
  const REG: RegistrationGrant = {
    kind: "registration_grant",
    registrationId: "r1",
    signupUrl: "https://acme.example.com/signup",
    username: "ada@example.com",
    usernameSelector: "#email",
    passwordSelector: "#password",
    success: { selector: "#ok" },
  };

  function engine(transport: FakeCdpTransport, cancelled: string[]) {
    return new RegistrationEngine({
      transport,
      gate: new CdpGate(),
      takeSecret: async () => SecretHandle.fromUtf8(PASSWORD),
      commit: async () => ({ bindingId: "b1" }),
      cancel: async (id) => {
        cancelled.push(id);
      },
      settleMs: 50,
    });
  }

  it.each([
    ["plain http", "http://acme.example.com/signup"],
    ["another port", "https://acme.example.com:8443/signup"],
  ])("types nothing and cancels when the signup page redirects to %s", async (_n, to) => {
    const transport = new FakeCdpTransport();
    transport.redirectTo = to;
    const cancelled: string[] = [];
    const out = await engine(transport, cancelled).register(REG);
    expect(out).toEqual({ status: "rejected", reason: "no_success_signal" });
    expect(typed(transport)).toEqual([]);
    expect(cancelled).toContain("r1");
  });

  it("never sends the password once the page has moved to another origin", async () => {
    const transport = new MovingPage("reads_new_origin");
    const cancelled: string[] = [];
    const out = await engine(transport, cancelled).register(REG);
    expect(out.status).toBe("rejected");
    expect(typed(transport)).not.toContain(PASSWORD);
    expect(cancelled).toContain("r1");
  });
});
