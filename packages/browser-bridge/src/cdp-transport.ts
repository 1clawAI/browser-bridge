// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/**
 * The bridge's own connection to Chromium.
 *
 * Kept behind an interface for one reason that matters and one that is merely
 * convenient. The one that matters: the proxy's routing and refusal behaviour
 * is security-critical and must be testable exhaustively, and a test that needs
 * a real browser is a test that gets skipped when CI is slow. The convenient
 * one: the real transport is `--remote-debugging-pipe`, and a pipe is awkward
 * to stand up in a unit test.
 *
 * The production implementation speaks CDP over the pipe file descriptors
 * Chromium is launched with — deliberately not a WebSocket, because a
 * debugging *port* is reachable by anything on the machine, including the pages
 * being driven. The pipe is inherited by the bridge process alone.
 */
export type CdpMessage = {
  readonly id?: number;
  readonly method?: string;
  readonly sessionId?: string;
  readonly params?: Readonly<Record<string, unknown>>;
  readonly result?: unknown;
  readonly error?: { readonly code: number; readonly message: string };
};

export interface CdpTransport {
  /** Send a command upstream and resolve with Chromium's reply. */
  send(msg: CdpMessage): Promise<CdpMessage>;
  /** Register a listener for events pushed by Chromium. */
  onEvent(listener: (evt: CdpMessage) => void): void;
  close(): Promise<void>;
}

/** In-memory transport for tests: records what was sent, replays scripted events. */
export class FakeCdpTransport implements CdpTransport {
  readonly sent: CdpMessage[] = [];
  #listeners: ((evt: CdpMessage) => void)[] = [];
  closed = false;

  /** targetId → the session this fake handed out for it. */
  readonly sessions = new Map<string, string>();
  /** What Runtime.evaluate returns for non-URL expressions. */
  evaluateValue: unknown = true;
  /** The page's current URL, as the fake reports it. */
  url = "about:blank";
  /** Set once a key event has been dispatched, so the URL appears to change. */
  submitted = false;
  /** When set, a navigation ends here instead, the way a site's redirect would. */
  redirectTo: string | undefined;
  /** Where the last Page.navigate ended up. */
  #navigated: string | undefined;

  async send(msg: CdpMessage): Promise<CdpMessage> {
    this.sent.push(msg);
    const base = msg.id !== undefined ? { id: msg.id } : {};

    // Answer Target.attachToTarget the way Chromium does: with a sessionId.
    //
    // The fake used to reply `{ ok: true }` to everything, so nothing in the
    // suite ever went through the attach handshake, and both the proxy and the
    // fill engine could address pages by `params.targetId` — a dialect the
    // browser does not speak — with every test still green. A test double that
    // answers a protocol nobody implements verifies nothing about the protocol.
    // Chromium answers Target.createTarget with the new targetId.
    if (msg.method === "Target.createTarget") {
      const id = `target-${this.sent.filter((m) => m.method === "Target.createTarget").length}`;
      return { ...base, result: { targetId: id } };
    }

    // Chromium answers Target.getTargets with every target it knows about,
    // across every browser context. Modelling that is the point: a fake that
    // returns nothing would let an unfiltered reply pass a confinement test,
    // which is how the command-side gap survived a full events-confinement
    // suite in the first place.
    if (msg.method === "Target.getTargets") {
      const targetInfos = this.sent
        .filter((m) => m.method === "Target.createTarget")
        .map((m, i) => ({
          targetId: `target-${i}`,
          type: "page",
          title: "",
          url: typeof m.params?.url === "string" ? m.params.url : "",
          attached: false,
          ...(typeof m.params?.browserContextId === "string"
            ? { browserContextId: m.params.browserContextId }
            : {}),
        }));
      return { ...base, result: { targetInfos } };
    }

    if (msg.method === "Target.attachToTarget") {
      const target = typeof msg.params?.targetId === "string" ? msg.params.targetId : "unknown";
      const sessionId = `session-for-${target}`;
      this.sessions.set(target, sessionId);
      return { ...base, result: { sessionId } };
    }

    // A navigation moves the page, as it does in Chromium. The fake used to
    // report `about:blank` whatever it was sent to, so nothing could test what
    // the engines do about where a navigation ended up.
    if (msg.method === "Page.navigate" && typeof msg.params?.url === "string") {
      this.#navigated = this.redirectTo ?? msg.params.url;
    }

    // Runtime.evaluate is answered like Chromium answers it.
    //
    // This used to fall through to `{ok: true}` along with everything else,
    // and that is how a broken fill ceremony passed every test: the engine
    // asked "is the field there?" and "did it focus?" and got a shape it could
    // not read, which it treated as neither yes nor no. A double that answers
    // a protocol nobody implements verifies nothing about the protocol.
    // A field looked up as a remote object (bound-input.ts) gets a handle,
    // the way Chromium hands one back; a missing field is `null`.
    if (msg.method === "Runtime.evaluate" && msg.params?.returnByValue === false) {
      const missing = this.evaluateValue === false || this.evaluateValue === null;
      return {
        ...base,
        result: { result: missing ? { type: "object", subtype: "null", value: null } : { type: "object", objectId: `obj-${this.sent.length}` } },
      };
    }

    // Calls on that handle: read the page URL, or type into the field.
    if (msg.method === "Runtime.callFunctionOn") {
      const fn = String(msg.params?.functionDeclaration ?? "");
      if (fn.includes("insertText")) {
        return { ...base, result: { result: { value: this.evaluateValue === false ? "not_focused" : "typed" } } };
      }
      return { ...base, result: { result: { value: this.#pageUrl() } } };
    }

    if (msg.method === "Runtime.evaluate") {
      const expression = String(msg.params?.expression ?? "");
      // The page "navigates" once something has been submitted, so a caller
      // waiting for the URL to change is not left polling forever.
      if (expression.includes("location.href")) {
        return {
          ...base,
          // Before a submit: where the navigation went, unless a test set
          // `url` itself. After one: `url` as before, so what the suite
          // already asserts about the page a login leaves for is unchanged.
          result: { result: { value: this.#pageUrl() } },
        };
      }
      // Selector probes and focus checks succeed by default; a test that needs
      // a missing field sets `evaluateValue`.
      return { ...base, result: { result: { value: this.evaluateValue } } };
    }

    if (msg.method === "Input.dispatchKeyEvent") {
      this.submitted = true;
      return { ...base, result: {} };
    }

    return { ...base, result: { ok: true } };
  }

  /**
   * Before a submit: where the navigation went, unless a test set `url`
   * itself. After one: `url` as before, so what the suite already asserts
   * about the page a login leaves for is unchanged.
   */
  #pageUrl(): string {
    return this.submitted
      ? `${this.url}#done`
      : this.url !== "about:blank"
        ? this.url
        : (this.#navigated ?? this.url);
  }

  onEvent(listener: (evt: CdpMessage) => void): void {
    this.#listeners.push(listener);
  }

  /** Simulate Chromium pushing an event. */
  emit(evt: CdpMessage): void {
    for (const l of this.#listeners) l(evt);
  }

  async close(): Promise<void> {
    this.closed = true;
  }
}
