// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import type { CdpMessage } from "./cdp-transport.js";

/**
 * Typing that is bound to the document whose origin was checked.
 *
 * The engines used to check the page's URL, focus the field, and type with
 * `Input.insertText` as three separate commands. Each is a moment at which
 * the page can navigate: a script on the login page, a redirect that lands a
 * beat late, a meta refresh. `Input.insertText` types into whatever document
 * holds focus when it arrives, so a credential checked against one origin
 * could be typed into the next one. (Reported against 0.4.1 by an outside
 * reviewer, 2026-12, as "credential input is not bound to the verified
 * document"; it held until 0.5.9.)
 *
 * Here the three steps share one handle to the field:
 *
 *   1. `Runtime.evaluate` finds the field and returns a remote object, which
 *      belongs to that document's execution context.
 *   2. `Runtime.callFunctionOn` on that object reads `location.href`, and the
 *      caller decides whether that origin may receive the text.
 *   3. `Runtime.callFunctionOn` on the same object types the text, after
 *      checking inside the page that the origin is still the one approved.
 *
 * A navigation destroys the execution context, and Chromium refuses a call on
 * an object from a destroyed context. So if the page moved between 2 and 3,
 * step 3 fails and nothing is typed. The in-page origin check covers the one
 * case a context survives: a same-document URL change to another origin is
 * impossible, but it costs nothing to say so.
 *
 * The text is inserted with `document.execCommand("insertText")`, which fires
 * the same `beforeinput` and `input` events as `Input.insertText` and as
 * typing, so frameworks that track their inputs see the value.
 */

export type BoundTypeResult =
  /** Typed into the field, in the approved document. */
  | "typed"
  /** No field matched the selector. */
  | "no_field"
  /** The document's origin was not one the caller approves. Nothing typed. */
  | "wrong_origin"
  /** The document changed between the check and the typing. Nothing typed. */
  | "moved"
  /** The field could not be focused. Nothing typed. */
  | "not_focused"
  /** The page refused the insertion. */
  | "refused";

type Send = (msg: CdpMessage) => Promise<CdpMessage>;

const READ_HREF = "function () { return location.href; }";

// `this` is the field. The origin is checked again here, inside the same
// document the text goes into: no command boundary between check and use.
const TYPE_INTO = `function (text, origin, clear) {
  if (location.origin !== origin) return "moved";
  if (!this.isConnected) return "moved";
  this.focus();
  if (document.activeElement !== this) return "not_focused";
  if (clear && "value" in this) { this.value = ""; }
  return document.execCommand("insertText", false, text) ? "typed" : "refused";
}`;

/**
 * Find the field, approve its document, and type into that document only.
 *
 * `findField` is an expression that evaluates to the element or null.
 * `approve` gets the document's `location.href` and returns the exact origin
 * the text may go to, or undefined to refuse. `text` is called only once the
 * document has been approved, so a secret is decoded at the last moment.
 */
export async function typeBound(
  send: Send,
  sessionId: string,
  findField: string,
  approve: (href: string) => string | undefined,
  text: () => string,
  opts: { readonly clear?: boolean } = {},
): Promise<BoundTypeResult> {
  const found = await send({
    sessionId,
    method: "Runtime.evaluate",
    params: { expression: findField, returnByValue: false },
  });
  const remote = (found.result as { result?: { objectId?: string; subtype?: string } } | undefined)?.result;
  const objectId = remote?.objectId;
  if (found.error || !objectId || remote?.subtype === "null") return "no_field";
  try {
    const read = await send({
      sessionId,
      method: "Runtime.callFunctionOn",
      params: { objectId, functionDeclaration: READ_HREF, returnByValue: true },
    });
    const href = valueOf(read);
    if (read.error || typeof href !== "string") return "moved";
    const origin = approve(href);
    if (origin === undefined) return "wrong_origin";
    const typed = await send({
      sessionId,
      method: "Runtime.callFunctionOn",
      params: {
        objectId,
        functionDeclaration: TYPE_INTO,
        arguments: [{ value: text() }, { value: origin }, { value: opts.clear === true }],
        returnByValue: true,
      },
    });
    // An object from a destroyed context: the page navigated in between.
    if (typed.error) return "moved";
    const out = valueOf(typed);
    return out === "typed" || out === "moved" || out === "not_focused" || out === "refused" ? out : "moved";
  } catch {
    // A transport that throws instead of answering: nothing can be said
    // about where the text went, so report it the safe way.
    return "moved";
  } finally {
    await send({ sessionId, method: "Runtime.releaseObject", params: { objectId } }).catch(() => undefined);
  }
}

/** Whether a CDP command is one of the bridge's typing commands, in either form. */
export function isTypingCommand(msg: CdpMessage): boolean {
  if (msg.method === "Input.insertText") return true;
  return msg.method === "Runtime.callFunctionOn" && String(msg.params?.functionDeclaration ?? "").includes("insertText");
}

/** The text a typing command carries, for tests that check where it went. */
export function typedText(msg: CdpMessage): string {
  if (msg.method === "Input.insertText") return String(msg.params?.text ?? "");
  const args = msg.params?.arguments as readonly { value?: unknown }[] | undefined;
  return String(args?.[0]?.value ?? "");
}

function valueOf(msg: CdpMessage): unknown {
  return (msg.result as { result?: { value?: unknown } } | undefined)?.result?.value;
}
