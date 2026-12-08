// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import type { Grant } from "@1claw/browser-bridge-protocol";

/**
 * Which password field to type into. A selector stored on the binding was set
 * by a person when the site was set up, so it wins; the agent's selector is
 * the fallback for bindings that have none. Empty string: neither exists.
 */
export function chooseFillSelector(grant: Grant, agentSelector: unknown): string {
  if (grant.passwordSelector) return grant.passwordSelector;
  return typeof agentSelector === "string" ? agentSelector : "";
}
