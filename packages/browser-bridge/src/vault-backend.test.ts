// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import { describe, expect, it } from "vitest";
import type { Capabilities } from "@1claw/browser-bridge-protocol";
import { CAPABILITY_TOOLS, toolsFor } from "./vault-backend.js";
import { SaasDriver, VaultCallError } from "./drivers/saas.js";

const SAAS: Capabilities = {
  fills: true, registration: false, capture: false, rotation: false, checkout: true, signing: true,
  hitl: true, centralAudit: true, shadowReports: true,
};

const COMMUNITY: Capabilities = {
  fills: true, registration: false, capture: false, rotation: false, checkout: false, signing: false,
  hitl: false, centralAudit: false, shadowReports: false,
};

describe("capability gating", () => {
  it("registers fill tools on every backend — fills are why the bridge exists", () => {
    for (const caps of [SAAS, COMMUNITY]) {
      expect(toolsFor(caps)).toContain("request_fill");
    }
  });

  // Absent, not disabled. A tool that exists and always fails teaches an agent
  // to retry, and puts an upsell in agent-visible output.
  it("omits request_checkout entirely on the community backend", () => {
    const tools = toolsFor(COMMUNITY);
    expect(tools).not.toContain("request_checkout");
    expect(tools.join(" ")).not.toMatch(/checkout|upgrade|signing/i);
  });

  it("omits registration tools until the capability is real", () => {
    for (const caps of [SAAS, COMMUNITY]) {
      expect(toolsFor(caps)).not.toContain("begin_credential_registration");
    }
    expect(toolsFor({ ...SAAS, registration: true })).toContain("begin_credential_registration");
  });

  it("maps every capability to a decided tool list", () => {
    const declared = Object.keys(CAPABILITY_TOOLS).sort();
    expect(declared).toEqual(Object.keys(SAAS).sort());
  });

  it("returns a stable, sorted list so tool order cannot leak backend identity", () => {
    expect(toolsFor(SAAS)).toEqual([...toolsFor(SAAS)].sort());
  });
});

describe("SaasDriver", () => {
  const opts = {
    baseUrl: "https://api.1claw.co",
    bridgeCredential: "bb_test",
    userToken: "user_test",
    agentToken: "agent_test",
    agentId: "00000000-0000-0000-0000-0000000000aa",
    bridgeVersion: "0.1.0",
  };
  const driver = new SaasDriver({ ...opts, fetch: async () => new Response("{}", { status: 200 }) });

  const openedSession = (fetchImpl: typeof globalThis.fetch) =>
    new SaasDriver({ ...opts, fetch: fetchImpl });

  it("declares registration off until v0.2 ships its adversarial suite", () => {
    expect(driver.capabilities().registration).toBe(false);
  });

  it("declares only the capabilities the vault has routes for", () => {
    // A capability advertised ahead of its endpoint registers a tool that 404s
    // on first call, which teaches an agent to retry against a missing route.
    const caps = driver.capabilities();
    expect(caps.fills).toBe(true);
    for (const off of ["checkout", "signing", "hitl", "shadowReports"] as const) {
      expect(caps[off]).toBe(false);
    }
  });

  it("does not implement capability-gated methods it does not declare", () => {
    // Implementing them while declaring the capability false is how a gate ends
    // up bypassable by a caller that ignores capabilities().
    const present = driver as unknown as Record<string, unknown>;
    expect(present.beginRegistration).toBeUndefined();
    expect(present.commitRegistration).toBeUndefined();
  });

  it("rotation: begins with the agent's token, takes each password and finishes without it", async () => {
    const seen: Array<{ url: string; headers: Record<string, string>; body: unknown }> = [];
    const { userToken: _omit, ...noUser } = opts;
    const d = new SaasDriver({
      ...noUser,
      fetch: async (url, init) => {
        const i = init as RequestInit;
        seen.push({ url: String(url), headers: i.headers as Record<string, string>, body: i.body ? JSON.parse(String(i.body)) : undefined });
        if (String(url).endsWith("/browser/sessions")) {
          return new Response(JSON.stringify({ session_id: "s1", session_token: "bs_tok", expires_at: "" }), { status: 200 });
        }
        if (String(url).endsWith("/browser/rotations")) {
          return new Response(JSON.stringify({
            kind: "rotation_grant", rotation_id: "r1", binding_id: "b1",
            change_password_url: "https://x/settings/password", allowed_hosts: ["x"],
            selectors: { current: "#c", new: "#n", confirm: "#k", submit: null },
            success: { url_changes: false, selector: ".ok", error_selector: ".err" },
          }), { status: 201 });
        }
        if (String(url).endsWith("/secret")) return new Response(new Uint8Array([112, 119]), { status: 200 });
        return new Response("{}", { status: 200 });
      },
    });
    expect(d.capabilities().rotation).toBe(true);
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    const grant = await d.beginRotation("b1");
    expect(grant).toMatchObject({
      kind: "rotation_grant", rotationId: "r1", currentSelector: "#c", newSelector: "#n",
      confirmSelector: "#k", success: { selector: ".ok", errorSelector: ".err" },
    });
    expect((grant as { submitSelector?: string }).submitSelector).toBeUndefined();
    (await d.takeRotationSecret("r1", "current")).dispose?.();
    (await d.takeRotationSecret("r1", "new")).dispose?.();
    await d.finishRotation("r1", "confirmed");
    const [, begin, cur, nxt, fin] = seen as Array<(typeof seen)[number]>;
    expect(begin!.url).toBe(`${opts.baseUrl}/v1/agents/${opts.agentId}/browser/rotations`);
    expect(begin!.headers.authorization).toBe("Bearer agent_test");
    expect(begin!.body).toEqual({ session_id: "s1", binding_id: "b1" });
    for (const call of [cur!, nxt!, fin!]) {
      // As consume: never the agent's token, always the device and session.
      expect(call.headers.authorization).toBeUndefined();
      expect(call.headers["x-1claw-bridge-session"]).toBe("bs_tok");
      expect(call.headers["x-1claw-bridge-credential"]).toBe("bb_test");
    }
    expect(cur!.body).toEqual({ which: "current" });
    expect(nxt!.body).toEqual({ which: "new" });
    expect(fin!.url.endsWith("/rotations/r1/finish")).toBe(true);
    expect(fin!.body).toEqual({ outcome: "confirmed" });
  });

  it("opens a fresh session before a fill when the current one is about to expire", async () => {
    const opened: string[] = [];
    const fillBodies: Array<{ session_id: string }> = [];
    let n = 0;
    const d = new SaasDriver({
      ...opts,
      fetch: async (url, init) => {
        if (String(url).endsWith("/browser/sessions")) {
          n++;
          opened.push(`s${n}`);
          // The first session is nearly over; the renewal lasts 8 hours.
          const exp = new Date(Date.now() + (n === 1 ? 5 * 60_000 : 8 * 3600_000)).toISOString();
          return new Response(JSON.stringify({ session_id: `s${n}`, session_token: `bs_${n}`, expires_at: exp }), { status: 200 });
        }
        fillBodies.push(JSON.parse(String((init as RequestInit).body)));
        return new Response(JSON.stringify({ kind: "grant", grant_id: "g", binding_id: "b", login_url: "https://x", expires_at: "" }), { status: 200 });
      },
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    const req = {
      sessionId: "s1", bindingId: "b", tabOrigin: "https://x", frameOrigin: "https://x", formActionOrigin: "https://x",
      frameId: "f", generation: 1, formPath: "/", fieldNames: [], redirectChain: [], currentGeneration: 1,
    } as never;
    await d.authorizeFill(req);
    expect(opened).toEqual(["s1", "s2"]);
    expect(fillBodies[0]!.session_id).toBe("s2");
    await d.authorizeFill(req);
    expect(opened).toEqual(["s1", "s2"]);
  });

  it("sends the runtime id beside a runtime-bound agent token", async () => {
    const seen: Array<Record<string, string>> = [];
    const d = new SaasDriver({
      ...opts,
      runtimeId: "rt-1",
      fetch: async (_url, init) => {
        seen.push((init as RequestInit).headers as Record<string, string>);
        return new Response(JSON.stringify({ session_id: "s1", session_token: "bs_t", expires_at: "" }), { status: 200 });
      },
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    expect(seen[0]!["x-1claw-runtime-id"]).toBe("rt-1");
  });

  it("sends no Authorization header when no user token is configured", async () => {
    // Hosted setup leaves a bridge with a bb_ credential and an agent key only.
    // The session and consume calls must then rely on the device credential,
    // not send "Bearer undefined".
    const seen: Array<{ url: string; headers: Record<string, string> }> = [];
    const { userToken: _omit, ...noUser } = opts;
    const d = new SaasDriver({
      ...noUser,
      fetch: async (url, init) => {
        seen.push({ url: String(url), headers: (init as RequestInit).headers as Record<string, string> });
        if (String(url).endsWith("/browser/sessions")) {
          return new Response(JSON.stringify({ session_id: "s1", session_token: "bs_tok", expires_at: "" }), { status: 200 });
        }
        if (String(url).endsWith("/browser/fills")) {
          return new Response(JSON.stringify({ kind: "grant", grant_id: "g1", binding_id: "b1", login_url: "https://x", expires_at: "" }), { status: 200 });
        }
        return new Response(new Uint8Array([112, 119]), { status: 200 });
      },
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    const decision = await d.authorizeFill({
      sessionId: "s1", bindingId: "b1", tabOrigin: "https://x", frameOrigin: "https://x",
      formActionOrigin: "https://x", frameId: "f", generation: 1, formPath: "/login",
      fieldNames: ["password"], redirectChain: [], currentGeneration: 1,
    } as never);
    const handle = await d.consumeFill(decision as never);
    handle.dispose?.();
    expect(seen).toHaveLength(3);
    const [session, fill, consume] = seen as [(typeof seen)[number], (typeof seen)[number], (typeof seen)[number]];
    expect(session.headers.authorization).toBeUndefined();
    expect(session.headers["x-1claw-bridge-credential"]).toBe("bb_test");
    // The fill still names the agent.
    expect(fill.headers.authorization).toBe("Bearer agent_test");
    expect(consume.headers.authorization).toBeUndefined();
    expect(consume.headers["x-1claw-bridge-session"]).toBe("bs_tok");
  });

  it("sends the bridge credential as its own header, never as the bearer or in a URL", async () => {
    let seen: { url: string; init: RequestInit } | null = null;
    const d = openedSession(async (url, init) => {
      seen = { url: String(url), init: init as RequestInit };
      return new Response(
        JSON.stringify({ session_id: "s1", session_token: "bs_tok", expires_at: "" }),
        { status: 200 },
      );
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    const headers = seen!.init.headers as Record<string, string>;
    // The device credential and the principal authenticate different things, so
    // they travel separately. Sending bb_ as the bearer would ask the vault to
    // resolve it as a principal, which it is not.
    expect(headers["x-1claw-bridge-credential"]).toBe("bb_test");
    expect(headers.authorization).toBe("Bearer user_test");
    expect(headers["x-1claw-protocol-version"]).toBe("0.1.0");
    // A credential in a query string lands in access logs and referrers.
    expect(seen!.url).not.toContain("bb_test");
    expect(seen!.url).not.toContain("bs_tok");
  });

  it("opens a session with the user's token and asks for fills with the agent's", async () => {
    // Two credentials because the vault requires two: it refuses a session
    // opened by an agent, and refuses a fill that does not name one.
    const bearers: string[] = [];
    const d = openedSession(async (_url, init) => {
      const h = (init as RequestInit).headers as Record<string, string>;
      bearers.push(h.authorization ?? "");
      return new Response(
        JSON.stringify({
          session_id: "s1",
          session_token: "bs_tok",
          expires_at: "",
          kind: "grant",
          grant_id: "g1",
          binding_id: "b1",
          login_url: "https://example.com/login",
        }),
        { status: 200 },
      );
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    await d.authorizeFill({
      sessionId: "s1", bindingId: "b1",
      tabOrigin: "https://example.com", frameOrigin: "https://example.com",
      formActionOrigin: "https://example.com", frameId: "T1", generation: 1,
 formPath: "/login",
 fieldNames: ["username", "password"],
 redirectChain: [],
 currentGeneration: 1,
    });
    expect(bearers).toEqual(["Bearer user_test", "Bearer agent_test"]);
  });

  it("collects the secret with the user's token, not the agent's", async () => {
    // The agent asks which binding; it does not get to hold the answer. If this
    // sent the agent token the vault would refuse, but sending it at all would
    // mean the bridge had tried.
    let bearer = "";
    const d = openedSession(async (_url, init) => {
      const h = (init as RequestInit).headers as Record<string, string>;
      bearer = h.authorization ?? "";
      return new Response(
        JSON.stringify({ session_id: "s1", session_token: "bs_tok", expires_at: "" }),
        { status: 200 },
      );
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    await d.consumeFill({
      kind: "grant", grantId: "g1", bindingId: "b1",
      loginUrl: "https://example.com/login", expiresAt: "", generation: 1,
    });
    expect(bearer).toBe("Bearer user_test");
  });

  it("sends the session id in the body and the session token in the header", async () => {
    // They are different values and the vault checks both: the body's id must
    // match the session the token resolves to. Sending the token where the id
    // belongs fails every fill, and does so at the wire rather than at compile
    // time — which is exactly the bug this pins.
    let body: Record<string, unknown> = {};
    let header = "";
    let call = 0;
    const d = openedSession(async (_url, init) => {
      call += 1;
      const i = init as RequestInit;
      if (call > 1) {
        body = JSON.parse(String(i.body));
        header = (i.headers as Record<string, string>)["x-1claw-bridge-session"] ?? "";
      }
      return call === 1
        ? new Response(
            JSON.stringify({ session_id: "sess-uuid", session_token: "bs_tok", expires_at: "" }),
            { status: 200 },
          )
        : new Response(new TextEncoder().encode("pw"), { status: 200 });
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    await d.consumeFill({
      kind: "grant", grantId: "g1", bindingId: "b1",
      loginUrl: "https://example.com/login", expiresAt: "", generation: 1,
    });
    expect(body.session_id).toBe("sess-uuid");
    expect(header).toBe("bs_tok");
    // Never the other way round.
    expect(body.session_id).not.toBe("bs_tok");
  });

  it("takes the consume body as the credential itself, not as an envelope", async () => {
    // The vault returns the raw secret with metadata in headers. If it ever
    // wrapped it in JSON, this handle would hold the wrapper and the bridge
    // would type `{"value":"…"}` into a password field.
    let call = 0;
    const d = openedSession(async () => {
      call += 1;
      return call === 1
        ? new Response(
            JSON.stringify({ session_id: "s1", session_token: "bs_tok", expires_at: "" }),
            { status: 200 },
          )
        : new Response(new TextEncoder().encode("s3cret"), {
            status: 200,
            headers: { "content-type": "application/octet-stream", "x-1claw-binding-id": "b1" },
          });
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    const handle = await d.consumeFill({
      kind: "grant", grantId: "g1", bindingId: "b1",
      loginUrl: "https://example.com/login", expiresAt: "", generation: 1,
    });
    const got = handle.use((b) => new TextDecoder().decode(b));
    expect(got).toBe("s3cret");
    expect(got).not.toContain("{");
  });

  it("refuses to consume before a session is open", async () => {
    // The session token is what binds a redemption to this bridge. Without one
    // there is nothing to present, and asking anyway would send a grant id to
    // the vault with no proof it is ours.
    const d = openedSession(async () => new Response("{}", { status: 200 }));
    await expect(
      d.consumeFill({
        kind: "grant", grantId: "g1", bindingId: "b1",
        loginUrl: "https://example.com/login", expiresAt: "", generation: 1,
      }),
    ).rejects.toThrow(/no open browser session/);
  });

  it("returns consumed fills as a handle, never a string", async () => {
    let call = 0;
    const d = openedSession(async () => {
      call += 1;
      return call === 1
        ? new Response(
            JSON.stringify({ session_id: "s1", session_token: "bs_tok", expires_at: "" }),
            { status: 200 },
          )
        : new Response(new TextEncoder().encode("s3cret"), { status: 200 });
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    const handle = await d.consumeFill({
      kind: "grant", grantId: "g1", bindingId: "b1",
      loginUrl: "https://example.com/login", expiresAt: "", generation: 1,
    });
    expect(typeof handle).not.toBe("string");
    expect(() => JSON.stringify(handle)).toThrow();
    expect(handle.use((b) => new TextDecoder().decode(b))).toBe("s3cret");
  });

  it("does not put the vault's error body into the thrown message unbounded", async () => {
    const d = openedSession(async () => new Response("x".repeat(5000), { status: 500 }));
    const call = () =>
      d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    await expect(call()).rejects.toThrow(/failed \(500\)/);
    await call().catch((e: Error) => {
      expect(e.message.length).toBeLessThan(400);
    });
  });

  it("posts every field the fill policy reads, not just the origins", async () => {
    // Three of the vault's checks are decided by fields no client used to send.
    // The vault had them all as `#[serde(default)]`, so the redirect chain
    // arrived empty and its loop never ran, the current generation defaulted to
    // the requested one and was compared against itself, and form_path
    // defaulted to "" — which matches no fingerprint pattern, so every
    // fingerprinted binding was denied. Two checks off and one feature that
    // could not work, with nothing failing anywhere to show it.
    //
    // The vault refuses a request that omits them now. This asserts the driver
    // sends them, because a required field the client does not send is the same
    // outage with a clearer error.
    let posted: Record<string, unknown> = {};
    const d = openedSession(async (url, init) => {
      const isFill = String(url).endsWith("/browser/fills");
      if (isFill) posted = JSON.parse(String((init as RequestInit).body ?? "{}"));
      return new Response(
        JSON.stringify(
          isFill
            ? {
                decision: "grant",
                grant_id: "g1",
                binding_id: "b1",
                login_url: "https://example.com/login",
                expires_at: "",
                generation: 3,
              }
            : { session_id: "s1", session_token: "bs_tok", expires_at: "" },
        ),
        { status: 200 },
      );
    });
    await d.openSession({ clientId: "c1", bridgeVersion: "0.1.0", protocolVersion: "0.1.0" });
    await d.authorizeFill({
      sessionId: "s1",
      bindingId: "b1",
      tabOrigin: "https://example.com",
      frameOrigin: "https://example.com",
      formActionOrigin: "https://example.com",
      frameId: "T1",
      generation: 3,
      formPath: "/accounts/login",
      fieldNames: ["username", "password"],
      redirectChain: ["sso.example.com"],
      // Deliberately not 3. If these are equal the driver can collapse one onto
      // the other and no assertion notices — which is the shape of the bug:
      // the vault's `unwrap_or(req.generation)` compared the value to itself.
      currentGeneration: 4,
    });

    expect(posted.form_path).toBe("/accounts/login");
    expect(posted.field_names).toEqual(["username", "password"]);
    expect(posted.redirect_chain).toEqual(["sso.example.com"]);
    expect(posted.current_generation, "the observed generation was collapsed onto the requested one").toBe(4);
    expect(posted.generation).toBe(3);
  });

  const fillReq = {
    sessionId: "s1", bindingId: "b1",
    tabOrigin: "https://example.com", frameOrigin: "https://example.com",
    formActionOrigin: "https://example.com", frameId: "T1", generation: 1,
    formPath: "/login", fieldNames: ["username", "password"], redirectChain: [], currentGeneration: 1,
  };
  const grantBody = (extra: Record<string, unknown>) =>
    new Response(JSON.stringify({
      session_id: "s1", session_token: "bs_tok", expires_at: "",
      kind: "grant", grant_id: "g1", binding_id: "b1", login_url: "https://example.com/login", ...extra,
    }), { status: 200 });

  it("carries the binding's username and selectors into the grant, so no local profile is needed", async () => {
    const d = openedSession(async () =>
      grantBody({ username: "me@example.com", selectors: { username: "#email", password: "#pw", submit: "button[type=submit]" } }),
    );
    await d.openSession({ clientId: "c1", bridgeVersion: "0.3.0", protocolVersion: "0.1.0" });
    const g = await d.authorizeFill(fillReq);
    expect(g).toMatchObject({
      kind: "grant", username: "me@example.com",
      usernameSelector: "#email", passwordSelector: "#pw", submitSelector: "button[type=submit]",
    });
  });

  it("leaves the grant as before when an older vault sends no username or selectors", async () => {
    const d = openedSession(async () => grantBody({ username: null, selectors: null }));
    await d.openSession({ clientId: "c1", bridgeVersion: "0.3.0", protocolVersion: "0.1.0" });
    const g = (await d.authorizeFill(fillReq)) as Record<string, unknown>;
    for (const k of ["username", "usernameSelector", "passwordSelector", "submitSelector"]) expect(g[k]).toBeUndefined();
  });

  it("lists the agent's bindings with its own token and never a password", async () => {
    let seen: { url: string; method: string | undefined; headers: Record<string, string> } | null = null;
    const d = openedSession(async (url, init) => {
      const i = init as RequestInit;
      seen = { url: String(url), method: i.method, headers: i.headers as Record<string, string> };
      return new Response(JSON.stringify({ credentials: [
        { id: "b1", label: "Example", login_url: "https://example.com/login", allowed_hosts: ["example.com"], username: "me", selectors: { password: "#pw" } },
      ] }), { status: 200 });
    });
    const list = await d.listBindings();
    expect(seen!.url).toBe("https://api.1claw.co/v1/browser/credentials");
    expect(seen!.method).toBe("GET");
    expect(seen!.headers.authorization).toBe("Bearer agent_test");
    expect(list).toEqual([{ id: "b1", label: "Example", loginUrl: "https://example.com/login", allowedHosts: ["example.com"], username: "me", selectors: { password: "#pw" } }]);
    expect(JSON.stringify(list)).not.toMatch(/password":"[^#]/);
  });

  it("removes a binding with the agent token and the device credential together", async () => {
    let seen: { url: string; method: string | undefined; headers: Record<string, string>; body: unknown } | null = null;
    const d = openedSession(async (url, init) => {
      const i = init as RequestInit;
      seen = { url: String(url), method: i.method, headers: i.headers as Record<string, string>, body: i.body };
      return new Response(null, { status: 204 });
    });
    await d.removeBinding("b 1");
    expect(seen!.url).toBe("https://api.1claw.co/v1/browser/credentials/b%201");
    expect(seen!.method).toBe("DELETE");
    expect(seen!.headers.authorization).toBe("Bearer agent_test");
    expect(seen!.headers["x-1claw-bridge-credential"]).toBe("bb_test");
    expect(seen!.body).toBeUndefined();
  });

  it("maps an authenticator binding into the grant with the hosts it may continue on", async () => {
    const d = openedSession(async () =>
      grantBody({ has_totp: true, allowed_hosts: ["example.com"], sso_hosts: ["sso.example.com"], selectors: { totp: "#otp" } }),
    );
    await d.openSession({ clientId: "c1", bridgeVersion: "0.3.1", protocolVersion: "0.1.0" });
    expect(await d.authorizeFill(fillReq)).toMatchObject({
      hasTotp: true, totpSelector: "#otp", continueHosts: ["example.com", "sso.example.com"],
    });
  });

  it("holds the code that came with the password and hands it over once", async () => {
    const d = openedSession(async (url) =>
      String(url).endsWith("/fills/consume")
        ? new Response(new Uint8Array([112, 119]), { status: 200, headers: { "x-1claw-totp": "482913" } })
        : grantBody({ has_totp: true, allowed_hosts: ["example.com"] }),
    );
    await d.openSession({ clientId: "c1", bridgeVersion: "0.3.1", protocolVersion: "0.1.0" });
    const g = (await d.authorizeFill(fillReq)) as Parameters<typeof d.consumeFill>[0];
    (await d.consumeFill(g)).dispose();
    const code = d.consumeTotp(g);
    expect(code?.use((b) => new TextDecoder().decode(b))).toBe("482913");
    expect(d.consumeTotp(g)).toBeUndefined();
  });

  it("records that the vault could not make a code, and ignores a malformed one", async () => {
    let header: Record<string, string> = { "x-1claw-totp-error": "unavailable" };
    const d = openedSession(async (url) =>
      String(url).endsWith("/fills/consume")
        ? new Response(new Uint8Array([1]), { status: 200, headers: header })
        : grantBody({ has_totp: true }),
    );
    await d.openSession({ clientId: "c1", bridgeVersion: "0.3.1", protocolVersion: "0.1.0" });
    const g = (await d.authorizeFill(fillReq)) as Parameters<typeof d.consumeFill>[0];
    (await d.consumeFill(g)).dispose();
    expect(d.consumeTotp(g)).toBeNull();
    header = { "x-1claw-totp": "not-digits" };
    const g2 = (await d.authorizeFill(fillReq)) as Parameters<typeof d.consumeFill>[0];
    (await d.consumeFill(g2)).dispose();
    expect(d.consumeTotp(g2)).toBeUndefined();
  });

  it("throws a typed VaultCallError with the status and the vault's error type", async () => {
    const d = openedSession(async () =>
      new Response(JSON.stringify({ type: "resource_limit_exceeded", detail: "Vault limit reached (2/2 on free tier)." }), { status: 403 }),
    );
    const err = await d.listBindings().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(VaultCallError);
    const e = err as VaultCallError;
    expect(e.status).toBe(403);
    expect(e.code).toBe("resource_limit_exceeded");
    expect(e.detail).toBe("Vault limit reached (2/2 on free tier).");
    expect(e.method).toBe("GET");
    // The old wording is kept for anything matching on it.
    expect(e.message).toMatch(/^browser bridge vault call failed \(403\)/);
  });

  it("keeps a non-JSON error body, bounded", async () => {
    const d = openedSession(async () => new Response("x".repeat(5000), { status: 502 }));
    const e = (await d.listBindings().catch((x: unknown) => x)) as VaultCallError;
    expect(e.status).toBe(502);
    expect(e.code).toBeUndefined();
    expect(e.detail.length).toBe(200);
  });

  it("writes no client-side audit — the vault keeps the chained one", async () => {
    // A second log the machine running the bridge controls, sitting beside one
    // it does not, is worse than no second log.
    let called = false;
    const d = openedSession(async () => {
      called = true;
      return new Response("{}", { status: 200 });
    });
    await d.audit({ kind: "fill", at: new Date().toISOString() } as never);
    expect(called).toBe(false);
  });
});
