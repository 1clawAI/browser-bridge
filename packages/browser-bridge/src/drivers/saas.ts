// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import {
  PROTOCOL_VERSION,
  type AuditEvent,
  type Capabilities,
  type Denied,
  type FillDecision,
  type FillRequest,
  type Grant,
  type GuardrailSnapshot,
  type RotationGrant,
  type RotationReport,
  type Session,
  type SessionCtx,
} from "@1claw/browser-bridge-protocol";
import { SecretHandle } from "../secret-handle.js";
import type { VaultBackend } from "../vault-backend.js";

/**
 * A refused or failed vault call, typed so callers can branch on it instead
 * of parsing a message: `status` is the HTTP status, `code` the vault's error
 * type (e.g. `resource_limit_exceeded`, `unauthorized`) when it sent one.
 * The message keeps the old wording, so code matching on it still works.
 */
export class VaultCallError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly detail: string;
  readonly method: string;
  readonly path: string;

  constructor(status: number, code: string | undefined, detail: string, method: string, path: string) {
    super(`browser bridge vault call failed (${status}): ${code ? `${code}: ` : ""}${detail}`);
    this.name = "VaultCallError";
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.method = method;
    this.path = path;
  }

  static async from(res: Response, method: string, path: string): Promise<VaultCallError> {
    const text = await res.text().catch(() => "");
    let code: string | undefined;
    let detail = text;
    try {
      const body = JSON.parse(text) as Record<string, unknown>;
      const err = (typeof body.error === "object" && body.error ? body.error : body) as Record<string, unknown>;
      code = typeof err.type === "string" ? err.type : typeof body.error === "string" ? body.error : undefined;
      detail = String(err.detail ?? err.message ?? body.message ?? text);
    } catch {
      // Not JSON; keep the raw text, bounded below.
    }
    return new VaultCallError(res.status, code, detail.slice(0, 200), method, path);
  }
}

/** A site this agent can sign in to, as `listBindings` returns it. Never carries a password. */
export type BindingSummary = {
  readonly id: string;
  readonly label: string;
  readonly loginUrl: string;
  readonly allowedHosts: string[];
  readonly username?: string;
  readonly selectors?: { username?: string | null; password?: string | null; submit?: string | null };
};

export type SaasDriverOptions = {
  readonly baseUrl: string;
  /** The `bb_` bridge credential from `1claw browser-bridge login`. Never leaves this process. */
  readonly bridgeCredential: string;
  /**
   * Optional bearer for opening a session and collecting a fill. Since vault
   * 2026-12-02 those two routes accept the `bb_` credential on its own, so a
   * bridge set up through hosted setup holds no human key and leaves this
   * unset. When it is set (a user session token or `1ck_` key) it is sent and
   * verified as before.
   *
   * The fill request itself always uses `agentToken`: the vault refuses a fill
   * that does not name an agent, and refuses an agent token for opening a
   * session, so one bearer could not serve every route even if we wanted it to.
   */
  readonly userToken?: string;
  /**
   * The agent's JWT, or a function returning the current one. A function lets
   * a long-running bridge (a hosted runtime renewing its token) use whatever
   * is current at each call.
   */
  readonly agentToken: string | (() => string);
  /**
   * Set inside a hosted 1Claw runtime. The runtime's agent token is bound to
   * it, and the vault requires `X-1Claw-Runtime-Id` beside such a token.
   */
  readonly runtimeId?: string;
  /** The agent fills are requested for. Part of the path on both fill routes. */
  readonly agentId: string;
  readonly bridgeVersion: string;
  readonly fetch?: typeof globalThis.fetch;
};

/**
 * The 1Claw-hosted backend: policy, audit and secrets all live in the vault.
 *
 * This driver is deliberately thin. It decides nothing about whether a fill is
 * safe — it asks the vault, and the core enforces the origin, frame, TOCTOU and
 * CDP rules regardless of what the vault says. A compromised or buggy driver
 * should not be able to widen the invariant, only to refuse.
 */
/** Renew the bridge session when less than this is left of it. */
const SESSION_RENEW_MARGIN_MS = 15 * 60_000;

export class SaasDriver implements VaultBackend {
  readonly #opts: SaasDriverOptions;
  readonly #fetch: typeof globalThis.fetch;
  /** Set by `openSession`; the vault requires both on the fill routes. */
  #session: { id: string; token: string } | undefined;
  /** How the session was opened and when it expires, so it can be renewed. */
  #sessionCtx: SessionCtx | undefined;
  #sessionExpiresMs: number | undefined;
  /** Authenticator codes collected with a password, by grant, until used. */
  readonly #totp = new Map<string, SecretHandle | null>();

  constructor(opts: SaasDriverOptions) {
    this.#opts = opts;
    this.#fetch = opts.fetch ?? globalThis.fetch;
  }

  capabilities(): Capabilities {
    return {
      fills: true,
      // v0.2. Off until the registration flow and its adversarial suite land;
      // the tool is absent rather than present-and-refusing.
      registration: false,
      capture: false,
      // The vault refuses any binding a human has not opted in, so the tool
      // being present promises nothing about a particular site.
      rotation: true,
      // Off until the vault routes exist. A capability advertised ahead of its
      // endpoint registers a tool that fails on first call, which teaches an
      // agent to retry against a 404.
      checkout: false,
      signing: false,
      hitl: false,
      centralAudit: true,
      shadowReports: false,
    };
  }

  async openSession(ctx: SessionCtx): Promise<Session> {
    const res = await this.#post<{
      session_id: string;
      session_token: string;
      expires_at: string;
    }>(`/v1/agents/${encodeURIComponent(this.#opts.agentId)}/browser/sessions`, this.#opts.userToken, {
      agent_id: this.#opts.agentId,
      client_id: ctx.clientId,
      bridge_version: ctx.bridgeVersion,
      protocol_version: PROTOCOL_VERSION,
    });
    // The token is held in this process only — it is what proves a fill belongs
    // to a session this bridge opened, so it never reaches the core or an agent.
    // The id is what the request bodies name; they are different values and
    // sending one where the other belongs fails every fill.
    this.#session = { id: res.session_id, token: res.session_token };
    this.#sessionCtx = ctx;
    const exp = Date.parse(res.expires_at);
    this.#sessionExpiresMs = Number.isFinite(exp) ? exp : undefined;
    return { id: res.session_id, createdAt: new Date().toISOString(), expiresAt: res.expires_at };
  }

  /**
   * Open a fresh session when the current one is close to expiring. The vault
   * gives a session 8 hours; a bridge in a hosted runtime runs far longer.
   * Called only where an operation starts (authorising a fill, beginning a
   * rotation), never between a grant and collecting it, so a grant is always
   * redeemed under the session that received it.
   */
  async #ensureFreshSession(now = Date.now()): Promise<void> {
    if (!this.#session || !this.#sessionCtx || this.#sessionExpiresMs === undefined) return;
    if (this.#sessionExpiresMs - now > SESSION_RENEW_MARGIN_MS) return;
    await this.openSession(this.#sessionCtx);
  }

  async closeSession(_id: string): Promise<void> {
    // No route yet. Sessions expire server-side, so dropping the token here is
    // the whole of what this process can do; pretending otherwise by calling a
    // 404 would surface as an error on every clean shutdown.
    this.#session = undefined;
  }

  async authorizeFill(req: FillRequest): Promise<FillDecision> {
    await this.#ensureFreshSession();
    const res = await this.#post<{
      kind: string;
      grant_id: string;
      binding_id: string;
      login_url: string;
      expires_at: string;
      username?: string | null;
      selectors?: {
        username?: string | null;
        password?: string | null;
        submit?: string | null;
        totp?: string | null;
      } | null;
      has_totp?: boolean;
      allowed_hosts?: string[];
      sso_hosts?: string[];
    }>(
      `/v1/agents/${encodeURIComponent(this.#opts.agentId)}/browser/fills`,
      // The agent's token: the vault requires the fill to name the agent it is
      // for, and refuses a bridge credential presented on its own.
      this.#agentToken(),
      {
        // The driver's current session, which may have been renewed since the
        // core was told its id at startup.
        session_id: this.#openSessionId(),
        binding_id: req.bindingId,
        tab_origin: req.tabOrigin,
        frame_origin: req.frameOrigin,
        form_action_origin: req.formActionOrigin,
        frame_id: req.frameId,
        generation: req.generation,
        // The vault requires these four. It used to default them, which turned
        // the redirect-chain and generation checks off and denied every
        // fingerprinted binding — and no client sent any of them, so nothing
        // ever exercised the difference.
        form_path: req.formPath,
        field_names: req.fieldNames,
        redirect_chain: req.redirectChain,
        current_generation: req.currentGeneration,
      },
    );
    // The binding's username and selectors (vault 2026-12-03). A site set up
    // once then fills on any paired machine with no local profile. Absent on
    // older vaults, which leaves the grant exactly as before.
    const sel = res.selectors ?? {};
    return {
      kind: "grant",
      grantId: res.grant_id,
      bindingId: res.binding_id,
      loginUrl: res.login_url,
      expiresAt: res.expires_at,
      generation: req.generation,
      ...(res.username ? { username: res.username } : {}),
      ...(sel.username ? { usernameSelector: sel.username } : {}),
      ...(sel.password ? { passwordSelector: sel.password } : {}),
      ...(sel.submit ? { submitSelector: sel.submit } : {}),
      ...(res.has_totp ? { hasTotp: true } : {}),
      ...(sel.totp ? { totpSelector: sel.totp } : {}),
      // Where a sign-in may continue (a password page after the username, a
      // code page after the password). Absent on older vaults; the fill then
      // stays on the login URL's own host.
      ...(res.allowed_hosts ? { continueHosts: [...res.allowed_hosts, ...(res.sso_hosts ?? [])] } : {}),
    };
  }

  /**
   * The authenticator code collected with this grant's password, once. The
   * vault sends it beside the password (`x-1claw-totp`); it is held as a
   * handle like the password, and handed over at most once. `null` means the
   * vault said it could not make one.
   */
  consumeTotp(grant: Grant): SecretHandle | null | undefined {
    const held = this.#totp.get(grant.grantId);
    this.#totp.delete(grant.grantId);
    return held;
  }

  /**
   * The sites this agent can sign in to: every binding whose password it can
   * read, wherever it was set up (dashboard, another machine). Names, URLs,
   * usernames and selectors only; never a password.
   */
  async listBindings(): Promise<BindingSummary[]> {
    const res = await this.#raw("/v1/browser/credentials", this.#agentToken(), undefined, "GET");
    const body = (await res.json()) as { credentials?: Array<Record<string, unknown>> };
    return (body.credentials ?? []).map((c) => ({
      id: String(c.id),
      label: String(c.label ?? ""),
      loginUrl: String(c.login_url ?? ""),
      allowedHosts: Array.isArray(c.allowed_hosts) ? (c.allowed_hosts as string[]) : [],
      ...(typeof c.username === "string" ? { username: c.username } : {}),
      ...(c.selectors && typeof c.selectors === "object"
        ? { selectors: c.selectors as NonNullable<BindingSummary["selectors"]> }
        : {}),
    }));
  }

  /**
   * Forget a site everywhere: deletes the binding (agent token plus this
   * device's credential, so a paired machine is required). The stored
   * password stays in the vault; deleting it is a dashboard action.
   */
  async removeBinding(bindingId: string): Promise<void> {
    await this.#raw(
      `/v1/browser/credentials/${encodeURIComponent(bindingId)}`,
      this.#agentToken(),
      undefined,
      "DELETE",
    );
  }

  async consumeFill(grant: Grant): Promise<SecretHandle> {
    const res = await this.#raw(
      `/v1/agents/${encodeURIComponent(this.#opts.agentId)}/browser/fills/consume`,
      // Never the agent's token: the vault refuses an agent principal here. The
      // agent asks which binding, the bridge collects the answer. With no user
      // token the device credential and session token carry the request.
      this.#opts.userToken,
      {
        session_id: this.#openSessionId(),
        grant_id: grant.grantId,
        generation: grant.generation,
      },
    );
    // Read as bytes, never as a string: a string would be interned and live
    // until GC with no way to zero it.
    const code = res.headers.get("x-1claw-totp");
    if (code && /^[0-9]{4,10}$/.test(code)) {
      this.#totp.get(grant.grantId)?.dispose();
      this.#totp.set(grant.grantId, SecretHandle.adopt(new TextEncoder().encode(code), `totp:${grant.bindingId}`));
    } else if (res.headers.get("x-1claw-totp-error")) {
      this.#totp.set(grant.grantId, null);
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    return SecretHandle.adopt(bytes, `binding:${grant.bindingId}`);
  }

  async beginRotation(bindingId: string): Promise<RotationGrant | Denied> {
    await this.#ensureFreshSession();
    const res = await this.#post<{
      kind: string;
      rotation_id: string;
      binding_id: string;
      change_password_url: string;
      allowed_hosts: string[];
      selectors: { current?: string | null; new?: string | null; confirm?: string | null; submit?: string | null };
      success: { url_changes?: boolean; selector?: string | null; error_selector?: string | null; form_gone?: boolean };
      has_totp?: boolean;
      totp_selector?: string | null;
    }>(
      `/v1/agents/${encodeURIComponent(this.#opts.agentId)}/browser/rotations`,
      // Like authorising a fill: the agent's token names who it is for.
      this.#agentToken(),
      { session_id: this.#openSessionId(), binding_id: bindingId },
    );
    return {
      kind: "rotation_grant",
      rotationId: res.rotation_id,
      bindingId: res.binding_id,
      changePasswordUrl: res.change_password_url,
      allowedHosts: res.allowed_hosts,
      ...(res.selectors.current ? { currentSelector: res.selectors.current } : {}),
      ...(res.selectors.new ? { newSelector: res.selectors.new } : {}),
      ...(res.selectors.confirm ? { confirmSelector: res.selectors.confirm } : {}),
      ...(res.selectors.submit ? { submitSelector: res.selectors.submit } : {}),
      ...(res.has_totp ? { hasTotp: true } : {}),
      ...(res.totp_selector ? { totpSelector: res.totp_selector } : {}),
      success: {
        ...(res.success.url_changes ? { urlChanges: true } : {}),
        ...(res.success.selector ? { selector: res.success.selector } : {}),
        ...(res.success.error_selector ? { errorSelector: res.success.error_selector } : {}),
        ...(res.success.form_gone ? { formGone: true } : {}),
      },
    };
  }

  async takeRotationSecret(rotationId: string, which: "current" | "new" | "totp"): Promise<SecretHandle> {
    const res = await this.#raw(
      `/v1/agents/${encodeURIComponent(this.#opts.agentId)}/browser/rotations/${encodeURIComponent(rotationId)}/secret`,
      // As consuming a fill: never the agent's token.
      this.#opts.userToken,
      { which },
    );
    const bytes = new Uint8Array(await res.arrayBuffer());
    return SecretHandle.adopt(bytes, `rotation:${rotationId}:${which}`);
  }

  async finishRotation(rotationId: string, report: RotationReport): Promise<void> {
    await this.#raw(
      `/v1/agents/${encodeURIComponent(this.#opts.agentId)}/browser/rotations/${encodeURIComponent(rotationId)}/finish`,
      this.#opts.userToken,
      { outcome: report },
    );
  }

  async audit(_event: AuditEvent): Promise<void> {
    // The vault writes its own hash-chained audit entry for every pair, session,
    // authorise and consume. A second, client-supplied record would be a log an
    // attacker on this machine controls, sitting beside one they do not.
  }

  async policySnapshot(): Promise<GuardrailSnapshot> {
    throw new Error("shadow reports are not available on this backend");
  }

  #agentToken(): string {
    const t = this.#opts.agentToken;
    return typeof t === "function" ? t() : t;
  }

  #openSessionId(): string {
    if (!this.#session) throw new Error("no open browser session");
    return this.#session.id;
  }

  async #raw(
    path: string,
    bearer: string | undefined,
    body: unknown,
    method: "POST" | "GET" | "DELETE" = "POST",
  ): Promise<Response> {
    const headers: Record<string, string> = {
      ...(method === "POST" ? { "content-type": "application/json" } : {}),
      // The device credential. A separate header from the bearer because it
      // authenticates a different thing: the machine, not the principal.
      "x-1claw-bridge-credential": this.#opts.bridgeCredential,
      "x-1claw-bridge-version": this.#opts.bridgeVersion,
      "x-1claw-protocol-version": PROTOCOL_VERSION,
    };
    if (bearer) headers.authorization = `Bearer ${bearer}`;
    if (this.#opts.runtimeId) headers["x-1claw-runtime-id"] = this.#opts.runtimeId;
    if (this.#session) headers["x-1claw-bridge-session"] = this.#session.token;

    const res = await this.#fetch(`${this.#opts.baseUrl}${path}`, {
      method,
      headers,
      ...(method === "POST" ? { body: JSON.stringify(body) } : {}),
    });
    if (!res.ok) {
      // The body may name a binding but never carries secret material; still,
      // only the status, the vault's error type and a bounded detail surface.
      throw await VaultCallError.from(res, method, path);
    }
    return res;
  }

  async #post<T>(path: string, bearer: string | undefined, body: unknown): Promise<T> {
    return (await this.#raw(path, bearer, body)).json() as Promise<T>;
  }
}
