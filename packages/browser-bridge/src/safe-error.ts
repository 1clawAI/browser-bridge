// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/**
 * What may be written to stderr or a trace about a thrown error.
 *
 * Never the message, never the stack, never the object. The text of an error
 * raised during a fill, a registration or a capture is written by whatever
 * failed: a driver that interpolates a response body, a transport that echoes
 * the command it was sending (and `Input.insertText` carries the credential as
 * its parameter), a page whose script throws what it was given. Until 0.4.1
 * the bridge handed that object to `console.error` and put its message in the
 * trace, so a credential embedded in an error reached the operator log and
 * any opt-in trace directory. An operator log is not the agent, but it is a
 * file, and files get tailed, shipped and attached to bug reports.
 *
 * What is left is fixed text plus values that cannot carry a secret: the
 * error class, from a closed list, and for a vault call its HTTP status and
 * the vault error type when that is a short identifier. The step trace already
 * says which stage failed, which is what an operator needs first.
 */

const KNOWN_NAMES: ReadonlySet<string> = new Set([
  "Error",
  "TypeError",
  "RangeError",
  "SyntaxError",
  "ReferenceError",
  "AbortError",
  "TimeoutError",
  "VaultCallError",
]);

const CODE_SHAPE = /^[a-z][a-z0-9_]{0,63}$/;

export function describeError(error: unknown): string {
  if (typeof error !== "object" || error === null) return "a non-error value was thrown";
  let name = "Error";
  let status: unknown;
  let code: unknown;
  try {
    const e = error as { name?: unknown; status?: unknown; code?: unknown };
    if (typeof e.name === "string" && KNOWN_NAMES.has(e.name)) name = e.name;
    status = e.status;
    code = e.code;
  } catch {
    // A getter that throws tells us nothing safe to print.
    return "Error";
  }
  if (name !== "VaultCallError") return name;
  const parts = [name];
  if (typeof status === "number" && Number.isInteger(status) && status >= 100 && status <= 599) {
    parts.push(`status=${status}`);
  }
  if (typeof code === "string" && CODE_SHAPE.test(code)) parts.push(`code=${code}`);
  return parts.join(" ");
}
