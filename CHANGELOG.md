# ScamIntel Flagship — Changelog

All dates 2026-12-22 unless noted. Drafts only in every version:
nothing is submitted, sent, or filed automatically, and no removal
outcome is guaranteed.

**Live-URL note (all versions):** the seven filing-packet drafts
(`filing-packet/01_*.md` … `07_7726_sms.md`) and
`filing-packet/indicators.json` intentionally keep **un-defanged**
URLs, sender addresses, and SMS numbers so a human can copy-paste
them into registrar/host/Safe Browsing/APWG/FTC/IC3 portals without
re-typing (and mistyping) them. Everything meant for clients or
general readers — `client-summary.md`, the evidence index, tracker,
and console output — is defanged. Treat the filing packet as live
ammunition: do not click its links, and do not forward it outside
the filing workflow.

## 3.1.3 — final-audit defense-in-depth

- Subprocess values forwarded in `--flag=value` form (hyphen-prefixed
  `--sender-name` etc. cannot be misread as options by the core).
- Verified file opens use POSIX `O_NOFOLLOW` + `S_ISREG` (guarded;
  FIFO/device/symlink rejected without hanging) in verify/hash paths.

## 3.1.2 — round-6 verify/CLI Lows

- `verify` on a non-UTF-8 `filing-packet/MANIFEST.sha256` is a
  clean FAIL (rc=1), not a `UnicodeDecodeError` traceback.
- `verify` on a deeply nested `flagship.json` is a clean
  "malformed" FAIL (rc=1), not a `RecursionError` traceback.
- `--generated-at` year range validated upfront: UTC year must be
  1000–9999 (four-digit years), in flagship and core alike;
  out-of-range or conversion-overflow values exit rc=2 before any
  stage runs, never a mid-pipeline failure or traceback.
- Sample output regenerated with SMS indicators (all seven legs).

## 3.1.1 — fail-closed authserv-id

- Empty, whitespace-only, or comma-only `--authserv-id` now exits rc=2
  instead of silently falling back to default trust-all behavior
  (Gemini round-5 Low). Omit the flag for default behavior.

## 3.1.0 — polish pass (core 2.6.0)

- `--authserv-id ID` (repeatable, comma-separated ok): operator
  allowlist for `Authentication-Results`. When given, only headers
  from trusted authserv-ids contribute to the merged SPF/DKIM/DMARC
  verdict; untrusted headers are still recorded in
  `case/analysis/auth-results.json`, marked ignored, and can neither
  inject a pass nor mask a fail. If no header is trusted, the merged
  values are unrecorded (never passed) with a loud warning. Default
  behavior is unchanged: every header merges fail-wins.
- `--generated-at ISO8601`: fixed generation timestamp threaded
  through the core case (audit trail, acquisition, reports), filing
  packet, client summary, and `flagship.json`. Same input + same
  flags + same timestamp = byte-identical package, for CI checks.
- Broad `except Exception` handlers in `core_triage.py` audited:
  narrowed to specific exception types where safe (companion-module
  hashing, subprocess probe, header-only MIME fallback, base64 body
  decode, HTTP error-body read, manifest/case JSON reads, raw-message
  JSON parse); silent fallbacks now emit a structured stderr warning
  or record the error type. Remaining broad handlers are deliberate
  containment (network collection, optional detector, partial-case
  recovery, top-level CLI) and already surface the exception type.
- This `CHANGELOG.md` added; README documents the bare device-code
  keyword policy (55/55, no endpoint = not flagged, by design).
- No behavior change when the new flags are not used.
- Stress/fuzz pass (16,000 mutated .eml cases, 20,000 property
  cases, concurrency/huge-input/unicode/Windows simulation):
  stdlib header-registry crashes on malformed address headers fixed
  (raw header access); quadratic standalone-endpoint regex in the
  device-code check replaced with a linear scan; header scan caps;
  core subprocess timeout; fixed-timestamp retry directories claim
  atomically with counter suffixes; WHATWG unicode dots
  (U+3002/U+FF0E/U+FF61/U+2024) fold to `.` for defang, extraction,
  and device-code detection; verify rejects Windows ADS/reserved/
  trailing-dot manifest paths and caps manifest/record sizes;
  `SBOM.md` added (zero third-party dependencies).

## 3.0.3 — adversarial-audit hardening (core 2.5.3)

- Linear bounded email/domain extraction everywhere (core,
  scamintel, incident_summary); quadratic ReDoS fixed in all modules,
  including tag/attribute/script-stripper regexes found in a
  recursive self-attack pass.
- Fail-closed unbalanced `Authentication-Results` comments: a
  trailing `dkim=fail`/`dmarc=fail` can no longer be swallowed by an
  unclosed `(`; header flagged malformed.
- Device-code detector: HTML-entity unescape (incl. double-encoded)
  and Cyrillic/Greek/Armenian/accent/fullwidth confusable folding
  with mixed-script flag; homoglyph endpoints never classify as
  legitimate providers.
- Single-token octal IPv4 (`017700000001`) decoded and flagged.
- Clean exit 2 (no traceback) on unwritable/read-only output.
- Duplicate JSON keys in `flagship.json` rejected at parse time.
- Windows: `os.O_DIRECTORY` guarded; reserved device-name slugs
  (CON, NUL, PRN, AUX, COM1–9, LPT1–9) rejected on all platforms.
- Verify: symlinked `filing-packet/` short-circuits; manifest
  trailing whitespace rejected; completeness checks for deleted
  records/leg drafts; heading-injection fields sanitized.
- Private case permissions (dirs 0o700, files 0o600, best-effort).
- `LICENSE` (proprietary single-user) added; sample output
  regenerated; fallback `csv_cell` parity with `sanitize.py`.

## 3.0.2 — regression/stress-test hardening (core 2.5.2)

- Linear-time domain defanging in the shared `sanitize.py`
  (quadratic ReDoS fixed); wider TLD set; `[@]` email defanging;
  bare-domain/IPv4 prose defanging.
- Bidi/zero-width/ANSI/NUL stripping in single-line fields, defanger,
  fenced blocks, and device-code scans.
- H4 solicited-context suppression strengthened: requires DMARC
  pass, or DKIM pass plus another pass, with no fail/softfail, and a
  non-foreign Reply-To.
- Duplicate singleton headers (From/Reply-To/Sender/Return-Path/
  Subject/Date/Message-ID) recorded as anomalies; duplicate
  auth-mechanism tokens and RFC 5322 comments merge fail-wins.
- HTML-entity and backslash URL extraction; obfuscated-IPv4
  flagging (decimal/hex/octal/short forms).
- `mime_truncated` propagates from conversion-level truncation.
- Fence-safe 7726/filing-values blocks; CSV formula prefixes
  (incl. NBSP/BOM/VT) neutralized.
- Verify rejects symlinked root/packet, duplicate manifest entries,
  package-root extras; BOM and `./` paths normalized; clean exit 2
  on existing-file outputs.

## 3.0.1 — security hardening (core 2.5.1)

- Verify containment: path traversal, absolute paths, and symlink
  components in manifest/`flagship.json` records rejected; SHA-256
  digests validated; extra unmanifested files fail; streamed
  hashing; malformed manifest/JSON is a clean FAIL, not a traceback.
- Per-run staging isolation (`TemporaryDirectory`); stale staging no
  longer breaks runs; zero-indicator partial output removed.
- All `Authentication-Results` headers parsed; fail-wins merge — a
  spoofed header cannot mask a receiver fail or trigger suppression.
- MIME conversion bounded (depth 32 / 2,000 parts); parser
  `RecursionError` on deep nesting degrades to a loud header-only
  synthetic message, raw evidence hash preserved.
- Markdown/CSV/prompt injection sanitization via one shared
  defanger; CLI bounds (`--timeout` 1–120, `--max-hops` 0–20).
- `tests/` regression suite included in the package.

## 3.0.0 — flagship merge

- One command (`scamintel.py run`) runs the full pipeline: core
  triage evidence case + seven-leg filing packet + client executive
  summary, bound together by `flagship.json` SHA-256 records, with
  `scamintel.py verify` checking all three stages.
- Offline by default (`--network` opt-in, core stage only), Python
  3.8+ standard library only, drafts only.
- Fictional sanitized example (`examples/northbridge-bank-lure.eml`)
  and sample output included.
