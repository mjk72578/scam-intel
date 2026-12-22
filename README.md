# ScamIntel — email-phish-takedown 2.4.0

Defensive email-phishing intelligence and evidence collector.

Evidence-handling tool first, IOC analyzer second. Built for one job:
take a phishing message in, preserve it like evidence, analyze a copy,
and produce a case directory a registrar, host, or investigator can act
on — with a chain of custody that survives scrutiny.

## What it does

**Phase A — Acquisition (immutable)**
- Pulls raw Gmail API response bytes; the SHA-256 of the raw bytes is
  the primary evidence hash. The raw message is never re-serialized
  for hashing; analysis parses a copy.
- Write-once artifacts: a collision raises instead of overwriting.
- Crash-safe writes: temp file + fsync + atomic rename.

**Phase B — Analysis (derived, never mutates evidence)**
- IOC extraction, static HTML/JS redirect analysis, URL scoring,
  header/authentication analysis, attachment hashing.
- Optional validated network collection (`--network`, OFF by default):
  manual redirect tracing, per-hop SSRF validation, TLS inspection,
  DNS.
- **Device-code phishing check (new in this release):** a static,
  heuristic check for the OAuth device authorization grant abuse
  pattern — an attacker-supplied code plus a device-login endpoint
  plus entry instructions. Scores are labeled heuristic, and the flag
  names the *pattern* only. It never attributes a message to a
  specific kit, actor, or campaign, because the pattern alone cannot
  prove that.
- Abuse-report drafts for registrars/hosts, defanged, human review
  required. Nothing is submitted anywhere automatically.

**Integrity**
- `manifest.json`: tamper-evident artifact manifest with full lineage
  per artifact; its hash is anchored in `case.json`.
- `audit.json`: chain-of-custody event trail, written even on failure.
- Standalone verification: `verify --case-dir <dir>` reports
  PASS / MISMATCH / MISSING / UNEXPECTED.

## Usage

```text
# Build a case from a Gmail message
email-phish-takedown-2.4.0.py collect --message-id <id> --slug <case-slug>

# Verify a case directory
email-phish-takedown-2.4.0.py verify --case-dir <case-dir>
```

Network collection is opt-in (`--network`) and off by default.
Private/non-public destinations are blocked by default. No credential
submission, no JavaScript execution, no browser automation.

## 2.4.0 validation

- The device-code check was validated two ways: a 44-check proof
  suite (fires on device-code lures, silent on ordinary phish, silent
  on solicited brand-sent sign-in codes, gate blocks a lone legitimate
  device-login link), and an adversarial bench of 72 synthetic,
  defanged fixtures across four mutation rounds (see
  `docs/VALIDATION-REPORT-device-code.md`).
- Evidence-integrity behavior is unchanged from the 2.4.0 hardening
  pass: verify output on existing 2.4.0 case directories is
  byte-identical under this build.

## Related

- [phish-kit-fingerprints](https://github.com/mjk72578/phish-kit-fingerprints) — fingerprints and tooling from phishing-kit takedown analysis
- [qr-kit-fingerprint](https://github.com/mjk72578/qr-kit-fingerprint) — QR-code phishing kit fingerprinting

Defensive research only. Lures referenced in validation material are
synthetic and defanged; no live phishing infrastructure is touched.

## The work behind it

- **Teardown:** [I tracked 66 phishing lures and filed on seven legs each](https://mjk72578.github.io/teardown.html) — the seven-leg workflow, the honest scoreboard, and what actually kills a lure.
- **Kill board:** [Scam Kill Board — Public Edition](https://mjk72578.github.io/kill-board.html) — counts, campaign families, and confirmed dead/suspended domains, defanged.
- **Packaged skill:** [ScamIntel on Agensi](https://www.agensi.io/skills/scamintel-defensive-email-phishing-triage) — version 3.1.3, the current packaged flagship for solo consultants and small MSPs.

Built by Miles Kimmons. Defensive use only. Drafts only — a human reviews and files every report; no removal is guaranteed.

## License / terms of use

ScamIntel is **source-available, not open source**. Copyright © Miles Kimmons.

You may download, run, and evaluate this code for defensive security work — triaging suspicious mail, preserving evidence, and preparing abuse reports — inside your own organization or practice, at no charge.

You may not redistribute it, sell it, offer it as a hosted service, or use it to build a competing commercial product without written permission. Commercial licensing and the full end-to-end pipeline (seven-leg filing packet + client reporting) are available from the author: mjk72578@gmail.com.

Defensive use only. No warranty. Nothing here guarantees any provider will act on a report. See [NOTICE](NOTICE).
