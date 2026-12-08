// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { describeError } from "./safe-error.js";

const SECRET = "hunter2-correct-horse";
const here = dirname(fileURLToPath(import.meta.url));

describe("what an error may say in a log", () => {
  it("never repeats the message, whatever is in it", () => {
    expect(describeError(new Error(`vault said no for ${SECRET}`))).toBe("Error");
    expect(describeError(new TypeError(SECRET))).toBe("TypeError");
  });

  it("never repeats a thrown string or object", () => {
    expect(describeError(SECRET)).not.toContain(SECRET);
    expect(describeError({ message: SECRET, stack: SECRET, detail: SECRET })).toBe("Error");
    expect(describeError(undefined)).not.toContain("undefined");
  });

  it("does not let the error choose its own label", () => {
    // `name` is as much the thrower's text as `message` is.
    const e = new Error("x");
    e.name = SECRET;
    expect(describeError(e)).toBe("Error");
  });

  it("keeps a vault call's status and error type, which is what an operator acts on", () => {
    const e = Object.assign(new Error(`failed: ${SECRET}`), {
      name: "VaultCallError",
      status: 403,
      code: "resource_limit_exceeded",
      detail: SECRET,
    });
    expect(describeError(e)).toBe("VaultCallError status=403 code=resource_limit_exceeded");
  });

  it("drops a vault error type that is not a short identifier", () => {
    const e = Object.assign(new Error("x"), { name: "VaultCallError", status: 500, code: `oops ${SECRET}` });
    expect(describeError(e)).toBe("VaultCallError status=500");
    const odd = Object.assign(new Error("x"), { name: "VaultCallError", status: SECRET, code: 7 });
    expect(describeError(odd)).toBe("VaultCallError");
  });

  it("survives an error whose properties throw", () => {
    const hostile = new Proxy({}, { get: () => { throw new Error(SECRET); } });
    expect(describeError(hostile)).toBe("Error");
  });
});

describe("the places an error leaves the engines", () => {
  // The defect was three call sites, not one function, so the call sites are
  // what is pinned: no engine or the composition root may hand a caught error,
  // or its message, to a log or a trace.
  const files = ["bridge.ts", "fill-engine.ts", "registration-engine.ts", "capture-engine.ts"];

  it.each(files)("%s logs and traces only a described error", (file) => {
    const src = readFileSync(join(here, file), "utf8");
    for (const line of src.split("\n")) {
      if (line.trimStart().startsWith("//") || line.trimStart().startsWith("*")) continue;
      if (/console\.(error|warn|log)\(/.test(line)) {
        expect(line, line).not.toMatch(/,\s*(e|err|error)\s*\)/);
      }
      if (/#trace\(/.test(line) || /console\.(error|warn|log)\(/.test(line)) {
        expect(line, line).not.toMatch(/\b(e|err|error)\.(message|stack)\b/);
        expect(line, line).not.toMatch(/String\((e|err|error)\)/);
      }
    }
  });
});
