import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { BRIDGE_VERSION } from "./bridge.js";

describe("the version the bridge reports", () => {
  it("is the version in package.json", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
    expect(BRIDGE_VERSION).toBe(pkg.version);
  });

  it("ships the changelog in the package", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
      files: string[];
      scripts: Record<string, string>;
    };
    expect(pkg.files).toContain("CHANGELOG.md");
    expect(pkg.scripts.prepack).toContain("CHANGELOG.md");
  });
});
