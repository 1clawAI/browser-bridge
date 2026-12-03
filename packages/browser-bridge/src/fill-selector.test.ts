import { describe, expect, it } from "vitest";
import type { Grant } from "@1claw/browser-bridge-protocol";
import { chooseFillSelector } from "./fill-selector.js";

const grant = (extra: Partial<Grant> = {}): Grant => ({
  kind: "grant", grantId: "g", bindingId: "b", loginUrl: "https://x", expiresAt: "", generation: 1, ...extra,
});

describe("chooseFillSelector", () => {
  it("prefers the binding's stored selector over the agent's", () => {
    expect(chooseFillSelector(grant({ passwordSelector: "#pw" }), "input[type=text]")).toBe("#pw");
  });
  it("falls back to the agent's selector when the binding has none", () => {
    expect(chooseFillSelector(grant(), "#password")).toBe("#password");
  });
  it("returns empty when neither exists, so the caller refuses", () => {
    expect(chooseFillSelector(grant(), undefined)).toBe("");
    expect(chooseFillSelector(grant(), 42)).toBe("");
  });
});
