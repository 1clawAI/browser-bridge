// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/**
 * Whether an origin is covered by an allowlist.
 *
 * Shared rather than reimplemented per driver. Two backends already need it and
 * a third would make three subtly different ideas of "allowed" — the shape of
 * defect this codebase keeps producing, and the reason the hosted vault's own
 * policy engine sat unused for a week while a handler re-derived part of it.
 *
 * The rules, and why each one:
 *
 * - **Exact by default.** A bare entry matches only itself. A suffix match
 *   would let `evil-app.example.com` satisfy `app.example.com`, and typing a
 *   credential into a lookalike host is the failure this package exists to
 *   prevent.
 * - **A leading dot opts into subdomains.** `.example.com` matches the apex and
 *   any subdomain. Wildcards are spelled this way because `*` has no meaning
 *   here: an entry the matcher does not understand would be stored, match
 *   nothing, and leave the operator believing a host was allowed.
 * - **Userinfo is stripped explicitly.** `https://app.example.com@evil.test/`
 *   has host `evil.test`. Relying on a URL parser to get that right is a
 *   dependency on someone else's edge cases; taking the last `@` is one line.
 * - **Unparseable denies.** "Not a URL" is not evidence that it is safe.
 */
export function hostAllowed(origin: string, list: readonly string[]): boolean {
  const host = hostOf(origin);
  if (host === undefined) return false;
  return list.some((raw) => {
    const entry = raw.trim().toLowerCase();
    if (entry === "" || entry === ".") return false;
    if (entry.startsWith(".")) {
      const suffix = entry.slice(1);
      return host === suffix || host.endsWith(`.${suffix}`);
    }
    return host === entry;
  });
}

/** The host of an origin, lowercased, or undefined when it cannot be read. */
export function hostOf(value: string): string | undefined {
  if (!value) return undefined;
  const afterScheme = value.includes("://") ? value.slice(value.indexOf("://") + 3) : value;
  const authority = afterScheme.split(/[/?#]/)[0];
  if (authority === undefined || authority === "") return undefined;
  // Last '@', not first: `a@b@evil.test` has host evil.test.
  const at = authority.lastIndexOf("@");
  const hostPort = at >= 0 ? authority.slice(at + 1) : authority;
  const host = hostPort.startsWith("[")
    ? hostPort.slice(1).split("]")[0]
    : hostPort.split(":")[0];
  return host ? host.toLowerCase() : undefined;
}

/**
 * Whether a page's URL is an origin the binding authorises: scheme, host and
 * port, not the host alone.
 *
 * `hostAllowed` compares host names, which is the right question for a list
 * of hosts and the wrong one for where a credential may be typed. A login
 * page that redirects from `https://bank.example` to `http://bank.example`
 * puts the password on the wire in clear, and one that redirects to
 * `https://bank.example:8443` hands it to whatever else runs on that host;
 * both have the same host name. (Reported against 0.4.1 by an outside
 * reviewer, 2026-12; it held until 0.5.9.)
 *
 * The rules:
 *
 * - **The scheme is the binding URL's.** An `https` binding never accepts
 *   `http`. Plain `http` is accepted only for a binding that is itself on a
 *   loopback host, which is how local test sites run.
 * - **The port is the binding URL's on the binding's own host**, and the
 *   scheme's default on every other allowed host. A continue host (an
 *   identity provider the login hands off to) on a non-default port is not
 *   something an operator wrote down.
 * - **No userinfo.** A URL that carries a user name or password is refused
 *   outright rather than parsed around.
 * - **The host is checked by `hostAllowed`**, so the leading-dot subdomain
 *   rule is the same everywhere.
 * - **Unparseable denies.**
 */
export function originAllowed(url: string, bindingUrl: string, hosts: readonly string[]): boolean {
  let page: URL;
  let binding: URL;
  try {
    page = new URL(url);
    binding = new URL(bindingUrl);
  } catch {
    return false;
  }
  if (page.username !== "" || page.password !== "") return false;
  if (page.protocol !== binding.protocol) return false;
  if (page.protocol !== "https:" && !(page.protocol === "http:" && isLoopback(binding.hostname))) return false;
  if (!hostAllowed(page.href, hosts)) return false;
  return page.hostname === binding.hostname ? page.port === binding.port : page.port === "";
}

/** The exact origin of a binding URL, as `location.origin` spells it, or undefined. */
export function originOf(url: string): string | undefined {
  try {
    const u = new URL(url);
    return u.origin === "null" ? undefined : u.origin;
  } catch {
    return undefined;
  }
}

function isLoopback(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}
