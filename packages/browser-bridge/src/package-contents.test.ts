// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, normalize, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/**
 * What npm publishes is decided by package.json `files`, not by what is in the
 * repo. From 2026-09-09 to 0.5.2 the CLI imported ./debug-trace.mjs, which
 * `files: ["dist"]` left out, so `1claw-browser-bridge` from npm crashed on
 * start for everyone while every test here passed against the repo copy.
 */
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
  files: string[];
  bin: Record<string, string>;
};

/** Whether `path` (relative to the package root) is covered by `files`. */
function published(path: string): boolean {
  // `normalize` and `relative` answer with backslashes on Windows; `files`
  // is always written with forward slashes.
  const p = normalize(path).replace(/\\/g, "/").replace(/^\.\//, "");
  return pkg.files.some((f) => p === f || p.startsWith(`${f.replace(/\/$/, "")}/`));
}

describe("the published package", () => {
  it("contains every bin script and every file a bin script imports", () => {
    const missing: string[] = [];
    for (const bin of Object.values(pkg.bin)) {
      if (!published(bin)) missing.push(bin);
    }
    for (const file of readdirSync(join(ROOT, "bin")).filter((f) => f.endsWith(".mjs"))) {
      const src = readFileSync(join(ROOT, "bin", file), "utf8");
      for (const m of src.matchAll(/from\s+["'](\.{1,2}\/[^"']+)["']/g)) {
        const target = relative(ROOT, join(ROOT, "bin", m[1]!));
        if (!published(target)) missing.push(`${target} (imported by bin/${file})`);
      }
    }
    expect(missing).toEqual([]);
  });
});
