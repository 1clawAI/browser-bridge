// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import { DEFAULT_TOTP_SELECTOR } from "./fill-engine.js";
import { hostAllowed, hostOf, originAllowed } from "./host-match.js";
import { typeBound } from "./bound-input.js";
import { describeError } from "./safe-error.js";
import type { RotationGrant, RotationOutcome, RotationReport, UnconfirmedReason } from "@1claw/browser-bridge-protocol";
import type { CdpGate } from "./cdp-policy.js";
import type { CdpTransport } from "./cdp-transport.js";
import type { SecretHandle } from "./secret-handle.js";
import type { TraceEvent } from "./trace.js";

export type RotationEngineDeps = {
  readonly transport: CdpTransport;
  readonly gate: CdpGate;
  /**
   * The browser context of the agent's tab, so the windowed page shares the
   * site's signed-in session. Undefined falls back to the default context.
   */
  readonly browserContextOf?: (targetId: string) => string | undefined;
  /** Each password once. Same contract as consuming a fill grant. */
  readonly takeSecret: (rotationId: string, which: "current" | "new" | "totp") => Promise<SecretHandle>;
  /** Tells the vault what the site showed. Only "confirmed" switches the password. */
  readonly finish: (rotationId: string, report: RotationReport) => Promise<void>;
  readonly onError?: (error: unknown) => void;
  /** How long to wait for the form, and then for a success or error signal. */
  readonly settleMs?: number;
  /** Same contract as the fill and registration engines' `onStep`. */
  readonly onStep?: (event: TraceEvent) => void;
};

const DEFAULT_SETTLE_MS = 15_000;
const POLL_MS = 250;

function safeHost(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "(unparseable url)";
  }
}

/**
 * Change one site's password, in a page the agent has never scripted.
 *
 * Shaped like the registration engine and for the same reasons: a throwaway
 * target in the agent's browser context (so the site's session cookies are
 * there), windowed so nothing the agent installed can watch the typing, and
 * an explicit, human-authored success signal.
 *
 * The part that differs is what a wrong answer costs. Here the site already
 * has a working password, so the report to the vault is the whole point:
 *
 * - nothing was submitted (the form never appeared, a redirect left the
 *   site's hosts, an error before submit): `rejected`, nothing changed;
 * - submitted and the site showed its error: `rejected`;
 * - submitted and the site showed success: `confirmed`, and the vault
 *   switches the stored password;
 * - submitted and no clear answer, or anything going wrong after submit:
 *   `unconfirmed`. The vault keeps the new password where the owner can find
 *   it, because the site may well have taken it.
 */
export class RotationEngine {
  readonly #deps: RotationEngineDeps;

  constructor(deps: RotationEngineDeps) {
    this.#deps = deps;
  }

  async rotate(agentTargetId: string, grant: RotationGrant): Promise<RotationOutcome> {
    const { transport, gate, takeSecret, finish } = this.#deps;
    const settleMs = this.#deps.settleMs ?? DEFAULT_SETTLE_MS;

    let target: string | undefined;
    let current: SecretHandle | undefined;
    let next: SecretHandle | undefined;
    let submitted = false;
    let reported = false;
    const report = async (r: RotationReport): Promise<void> => {
      reported = true;
      await finish(grant.rotationId, r);
    };

    try {
      const contextId = this.#deps.browserContextOf?.(agentTargetId);
      const created = (await transport.send({
        method: "Target.createTarget",
        params: { url: "about:blank", ...(contextId !== undefined ? { browserContextId: contextId } : {}) },
      })) as { result?: { targetId?: string } };
      target = created.result?.targetId;
      if (!target) return { status: "error", message: "could not open a page" };
      gate.openFillWindow(target);

      const attached = (await transport.send({
        method: "Target.attachToTarget",
        params: { targetId: target, flatten: true },
      })) as { result?: { sessionId?: string } };
      const sessionId = attached.result?.sessionId;
      if (!sessionId) return { status: "error", message: "could not attach" };

      await transport.send({ sessionId, method: "Page.enable" });
      await transport.send({ sessionId, method: "Runtime.enable" });
      // The saved settings' URL, never the agent's.
      await transport.send({ sessionId, method: "Page.navigate", params: { url: grant.changePasswordUrl } });
      // With no selector saved, wait for any password field; the finder below
      // decides which is which.
      const formReady = await this.#waitFor(sessionId, grant.currentSelector ?? 'input[type="password"]', settleMs).then(
        () => true,
        () => false,
      );
      this.#trace(grant.rotationId, "navigate", formReady, safeHost(grant.changePasswordUrl), await this.#screenshot(sessionId));

      const before = await this.#url(sessionId);
      // A site that is not signed in usually redirects to its login page: on
      // the same host, so the host check passes and the form check catches it.
      // Scheme, host and port: the change page's own origin, or one of the
      // site's hosts on the default port. Not just the host name.
      const allow = (href: string): string | undefined =>
        originAllowed(href, grant.changePasswordUrl, grant.allowedHosts) ? new URL(href).origin : undefined;
      if (hostOf(before) === undefined || allow(before) === undefined) {
        this.#trace(grant.rotationId, "host_check", false, `change page is not on the site's hosts: ${safeHost(before)}`);
        await report("rejected");
        return { status: "rejected", reason: "wrong_host" };
      }
      if (!formReady) {
        await report("rejected");
        return { status: "rejected", reason: "change_page_not_found" };
      }

      const fields = await this.#resolveFields(sessionId, grant);
      if (!fields) {
        this.#trace(grant.rotationId, "find_fields", false, "the password fields could not be told apart");
        await report("rejected");
        return { status: "rejected", reason: "fields_not_found" };
      }
      this.#trace(grant.rotationId, "find_fields", true, `${fields.current} | ${fields.next}${fields.confirm ? ` | ${fields.confirm}` : ""}`);

      current = await takeSecret(grant.rotationId, "current");
      const cur = current;
      const typedCurrent = await this.#typeSecret(sessionId, fields.current, allow, () =>
        cur.use((bytes) => new TextDecoder().decode(bytes)),
      );
      this.#trace(grant.rotationId, "type_current", typedCurrent === "typed", fields.current);
      if (typedCurrent !== "typed") {
        this.#trace(grant.rotationId, "document_check", false, `nothing typed: ${typedCurrent}`);
        await report("rejected");
        return { status: "rejected", reason: "wrong_host" };
      }
      current = undefined;

      next = await takeSecret(grant.rotationId, "new");
      // One handle, typed into "new" and "confirm" inside the same `use`, so
      // the value is decoded once and the buffer zeroed after both.
      const newFields = [fields.next, ...(fields.confirm ? [fields.confirm] : [])];
      const text = next.use((bytes) => new TextDecoder().decode(bytes));
      next = undefined;
      for (const selector of newFields) {
        const typedNew = await this.#typeSecret(sessionId, selector, allow, () => text);
        if (typedNew !== "typed") {
          // Nothing was submitted, so the site still has the old password.
          this.#trace(grant.rotationId, "document_check", false, `nothing typed: ${typedNew}`);
          await report("rejected");
          return { status: "rejected", reason: "wrong_host" };
        }
      }
      this.#trace(grant.rotationId, "type_new", true, newFields.join(", "));

      submitted = true;
      if (grant.submitSelector) {
        await this.#eval(sessionId, `document.querySelector(${JSON.stringify(grant.submitSelector)})?.click()`);
      } else {
        await this.#eval(sessionId, `document.querySelector(${JSON.stringify(fields.next)})?.form?.requestSubmit()`);
      }
      this.#trace(grant.rotationId, "submit", true, grant.submitSelector ?? "(form.requestSubmit())");

      const settled = await this.#settle(sessionId, grant, fields.next, before, settleMs, () => this.#answerCode(sessionId, grant));
      const verdict = typeof settled === "string" ? settled : "unknown";
      const why: UnconfirmedReason = typeof settled === "string" ? "no_signal" : settled.unknown;
      this.#trace(
        grant.rotationId,
        "settle",
        verdict === "ok",
        verdict === "unknown" ? `unknown (${why})` : verdict,
        await this.#screenshot(sessionId),
      );
      if (verdict === "rejected") {
        await report("rejected");
        return { status: "rejected", reason: "site_rejected_password" };
      }
      if (verdict === "unknown") {
        await report("unconfirmed");
        return { status: "unconfirmed", bindingId: grant.bindingId, reason: why };
      }
      await report("confirmed");
      return { status: "rotated", bindingId: grant.bindingId };
    } catch (err) {
      this.#deps.onError?.(err);
      this.#trace(grant.rotationId, "error", false, describeError(err));
      return { status: "error", message: "the rotation did not complete" };
    } finally {
      current?.dispose();
      next?.dispose();
      if (!reported) {
        // After submit the site may have the new password; before, it cannot.
        await finish(grant.rotationId, submitted ? "unconfirmed" : "rejected").catch(() => {});
      }
      if (target !== undefined) {
        await transport.send({ method: "Target.closeTarget", params: { targetId: target } }).catch(() => {});
        gate.closeFillWindow(target);
      }
      this.#trace(grant.rotationId, "closed", true);
    }
  }

  #trace(rotationId: string, step: string, ok: boolean, detail?: string, screenshotPng?: Uint8Array): void {
    if (!this.#deps.onStep) return;
    try {
      this.#deps.onStep({
        op: "rotation",
        id: rotationId,
        step,
        at: Date.now(),
        ok,
        ...(detail !== undefined ? { detail } : {}),
        ...(screenshotPng !== undefined ? { screenshotPng } : {}),
      });
    } catch {
      // The operator's own handler threw; not this engine's problem.
    }
  }

  async #screenshot(sessionId: string): Promise<Uint8Array | undefined> {
    try {
      const reply = (await this.#deps.transport.send({
        sessionId,
        method: "Page.captureScreenshot",
        params: { format: "png" },
      })) as { result?: { data?: unknown } };
      const data = reply.result?.data;
      return typeof data === "string" ? Buffer.from(data, "base64") : undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * Which field is which. A saved selector wins for its field; any field
   * without one is found by `autocomplete` ("current-password", then
   * "new-password", one or two of them), or, with no autocomplete hints at
   * all, a page with exactly three visible password fields taken in order.
   * Anything else is ambiguous and returns null: guessing here is how a new
   * password lands in the wrong box.
   */
  async #resolveFields(
    sessionId: string,
    grant: RotationGrant,
  ): Promise<{ current: string; next: string; confirm?: string } | null> {
    if (grant.currentSelector && grant.newSelector) {
      return { current: grant.currentSelector, next: grant.newSelector, ...(grant.confirmSelector ? { confirm: grant.confirmSelector } : {}) };
    }
    const found = (await this.#eval(
      sessionId,
      `(() => {
        const visible = (el) => !el.disabled && el.offsetParent !== null && el.type === "password";
        const all = Array.from(document.querySelectorAll('input[type="password"]')).filter(visible);
        const ac = (el) => (el.getAttribute("autocomplete") || "").toLowerCase();
        const cur = all.filter((el) => ac(el).includes("current-password"));
        const neu = all.filter((el) => ac(el).includes("new-password"));
        let pick = null;
        if (cur.length === 1 && (neu.length === 1 || neu.length === 2)) pick = [cur[0], neu[0], neu[1]];
        else if (cur.length === 0 && neu.length === 0 && all.length === 3) pick = all;
        if (!pick) return null;
        const names = ["current", "new", "confirm"];
        pick.forEach((el, i) => { if (el) el.setAttribute("data-oneclaw-rot", names[i]); });
        return { confirm: !!pick[2] };
      })()`,
    )) as { confirm: boolean } | null | undefined;
    const tag = (n: string) => `[data-oneclaw-rot="${n}"]`;
    if (!found) {
      // A partial set of saved selectors with nothing to fill the rest.
      return null;
    }
    return {
      current: grant.currentSelector ?? tag("current"),
      next: grant.newSelector ?? tag("new"),
      ...(grant.confirmSelector ? { confirm: grant.confirmSelector } : found.confirm ? { confirm: tag("confirm") } : {}),
    };
  }

  /** Error signal first: a page can show both. */
  async #settle(
    sessionId: string,
    grant: RotationGrant,
    _newField: string,
    urlBefore: string,
    settleMs: number,
    answerCode: () => Promise<void>,
  ): Promise<"ok" | "rejected" | { unknown: UnconfirmedReason }> {
    const deadline = Date.now() + settleMs;
    const codeSelector = grant.totpSelector ?? DEFAULT_TOTP_SELECTOR;
    let codeAnswered = false;
    // The prompt was showing the last time the page was read, after a code
    // had been typed: the reason given if time runs out like that.
    let codeStillAsked = false;
    // "Form gone" must hold on a loaded page twice in a row: mid-navigation
    // there is briefly no form and no code prompt, which is not success.
    let goneStreak = 0;
    let movedStreak = 0;
    while (Date.now() < deadline) {
      // A code prompt first, before any success signal: a code page usually
      // has no password fields and a new URL, and must not read as success.
      if (await this.#present(sessionId, codeSelector)) {
        if (!grant.hasTotp) return { unknown: "code_needed" }; // a code this login cannot give
        // Answered once already and the prompt is still (or again) there: the
        // code may have been refused. A code page has no password fields and
        // usually a new URL, so no success signal is read while it shows. It
        // is not answered twice; if it never goes away the result is unknown.
        if (!codeAnswered) {
          await answerCode();
          codeAnswered = true;
        }
        codeStillAsked = codeAnswered;
        goneStreak = 0;
        movedStreak = 0;
        await new Promise((r) => setTimeout(r, POLL_MS));
        continue;
      }
      codeStillAsked = false;
      if (grant.success.errorSelector && (await this.#present(sessionId, grant.success.errorSelector))) {
        return "rejected";
      }
      if (grant.success.selector && (await this.#present(sessionId, grant.success.selector))) {
        return "ok";
      }
      // A changed URL counts only on a loaded page with no code prompt, twice
      // in a row: the URL changes before the next page has drawn, and that
      // next page may be a code prompt (or the same prompt, refusing a code).
      if (grant.success.urlChanges) {
        const now = await this.#url(sessionId);
        const moved =
          !!now &&
          now !== urlBefore &&
          (await this.#loaded(sessionId)) &&
          !(await this.#present(sessionId, codeSelector));
        movedStreak = moved ? movedStreak + 1 : 0;
        if (movedStreak >= 2) return "ok";
      }
      // "Form gone" means no visible password field is left on the page, not
      // that the field we tagged is missing: an error page that re-renders the
      // form (at the same or another URL) shows password fields again, and
      // must never read as success.
      if (grant.success.formGone) {
        const gone = (await this.#visiblePasswordFields(sessionId)) === 0 && (await this.#loaded(sessionId));
        goneStreak = gone ? goneStreak + 1 : 0;
        if (goneStreak >= 2) return "ok";
      }
      await new Promise((r) => setTimeout(r, POLL_MS));
    }
    return { unknown: codeStillAsked ? "code_not_accepted" : "no_signal" };
  }

  /** Type the login's current authenticator code into the prompt and submit it. */
  async #answerCode(sessionId: string, grant: RotationGrant): Promise<void> {
    const selector = grant.totpSelector ?? DEFAULT_TOTP_SELECTOR;
    const code = await this.#deps.takeSecret(grant.rotationId, "totp");
    const allow = (href: string): string | undefined =>
      originAllowed(href, grant.changePasswordUrl, grant.allowedHosts) ? new URL(href).origin : undefined;
    let typed;
    try {
      typed = await this.#typeSecret(sessionId, selector, allow, () => code.use((bytes) => new TextDecoder().decode(bytes)));
    } finally {
      // `use()` zeroes it when it ran; this covers a page that was refused.
      code.dispose();
    }
    this.#trace(grant.rotationId, "type_code", typed === "typed", selector);
    // A code typed nowhere is not submitted.
    if (typed !== "typed") return;
    await this.#eval(
      sessionId,
      `(() => { const f = document.querySelector(${JSON.stringify(selector)}); if (f && f.form) f.form.requestSubmit(); })()`,
    );
  }

  /** The page finished loading and has content (not a blank in-between). */
  async #loaded(sessionId: string): Promise<boolean> {
    const v = await this.#eval(
      sessionId,
      `document.readyState === "complete" && location.href !== "about:blank" && !!document.body && document.body.children.length > 0`,
    );
    return v === true;
  }

  async #visiblePasswordFields(sessionId: string): Promise<number> {
    const n = await this.#eval(
      sessionId,
      `Array.from(document.querySelectorAll('input[type="password"]')).filter((el) => el.offsetParent !== null).length`,
    );
    return typeof n === "number" ? n : 1;
  }

  async #waitFor(sessionId: string, selector: string, timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (await this.#present(sessionId, selector)) return;
      await new Promise((r) => setTimeout(r, POLL_MS));
    }
    throw new Error("the change-password form never appeared");
  }

  async #present(sessionId: string, selector: string): Promise<boolean> {
    return (await this.#eval(sessionId, `!!document.querySelector(${JSON.stringify(selector)})`)) === true;
  }

  async #url(sessionId: string): Promise<string> {
    const out = await this.#eval(sessionId, "location.href");
    return typeof out === "string" ? out : "";
  }

  async #focus(sessionId: string, selector: string): Promise<void> {
    await this.#eval(sessionId, `document.querySelector(${JSON.stringify(selector)})?.focus()`);
  }

  /** Type only into a document on an approved origin, bound to it (bound-input.ts). */
  async #typeSecret(
    sessionId: string,
    selector: string,
    approve: (href: string) => string | undefined,
    value: () => string,
  ) {
    return typeBound(
      (m) => this.#deps.transport.send(m),
      sessionId,
      `document.querySelector(${JSON.stringify(selector)})`,
      approve,
      value,
    );
  }

  async #eval(sessionId: string, expression: string): Promise<unknown> {
    const out = (await this.#deps.transport.send({
      sessionId,
      method: "Runtime.evaluate",
      params: { expression, returnByValue: true },
    })) as { result?: { result?: { value?: unknown } } };
    return out.result?.result?.value;
  }
}
