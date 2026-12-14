# Changelog

Every release of `@1claw/browser-bridge`, newest first. A release that changes
how a result should be read says so under **What to do**.

## 0.5.8 (2026-12-14)

- **The bridge reports its real version.** 0.5.7 still reported `0.5.6` to the
  vault and in the info file. Nothing else differed, so a runtime that says
  `0.5.6` may be running 0.5.7; from this release the number is right, and a
  test holds it equal to the package version.
- **This changelog ships inside the npm package** as `CHANGELOG.md`.
- **The reasons on an `unconfirmed` result are `code_needed`,
  `code_not_accepted` and `no_signal`.** Those three are the contract; they are
  the `UnconfirmedReason` type in `@1claw/browser-bridge-protocol`. No other
  names are sent.
- **The local vault file's authentication tag must be 16 bytes.** A file whose
  tag was shortened is refused with the same message as any other tampering.
  Files written by the bridge always had 16-byte tags, so nothing changes for
  an untouched file.

## 0.5.7 (2026-12-12)

- **An `unconfirmed` password change says why.** The result of
  `rotate_credential` now carries `reason`:
  - `code_needed`: the site asked for a one-time code and the login has no
    authenticator key saved, so none was typed.
  - `code_not_accepted`: a code was typed and the site was still asking for
    one when time ran out. It was most likely refused.
  - `no_signal`: the site showed neither its success nor its error signal.

  In all three the site may have taken the new password, so the stored one is
  not switched and the account owner is emailed, as before.
- **The info file names the bridge version.** `ONECLAW_BRIDGE_INFO_FILE` now
  writes `{version, cdp_url, tools_url, tools_token}`. A running container
  keeps its image until it is restarted, so this is how to tell which bridge a
  runtime has.
- `@1claw/browser-bridge-protocol` 0.2.3: `RotationOutcome` gains the optional
  `reason`, and `UnconfirmedReason` is exported.

**What to do:** nothing is required. `reason` is optional, so code that reads
only `status` keeps working.

## 0.5.6 (2026-12-12)

- **A refused authenticator code is never a successful change.** During a
  password change, a code page has no password fields and usually a new URL,
  so a site that refused the code could be read as "the form is gone" and the
  change reported as `rotated`. No success signal is read while a code prompt
  is showing; if it never goes away the result is `unconfirmed`.

**What to do:** upgrade anything that calls `rotate_credential`. A change
reported as `rotated` by 0.5.5 on a site with an authenticator code is worth
checking with a sign-in.

## 0.5.5 (2026-12-09)

- Rotation without selectors: the change-password fields are found by their
  `autocomplete` hints or by order.
- "The form is gone" counts as a success signal.
- Authenticator codes are answered during a password change.

## 0.5.4 (2026-12-08)

- A long-running bridge renews its session before it expires.
- Runtime-bound agent tokens (`runtimeId`).

## 0.5.3 (2026-12-08)

- The published CLI starts again (`bin/` was missing from the package).

## 0.5.2 (2026-12-08)

- Run inside a hosted 1Claw runtime: the loopback tool server and the info
  file.

## 0.5.1 (2026-12-08)

- Password rotation (`rotate_credential`) on the hosted backend.

## 0.5.0 (2026-12-08)

- License: PolyForm Noncommercial 1.0.0, with a commercial license available
  from 1Claw Enterprises, Inc. Earlier releases remain Apache-2.0.
