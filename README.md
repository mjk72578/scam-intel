# ScamIntel

**Current version: 3.1.3**

One suspicious email in. One complete incident package out.

ScamIntel is an offline-by-default phishing-email triage tool by
Miles Kimmons (Tennessee). It preserves a suspicious message as hashed,
tamper-evident evidence, drafts the abuse reports for all seven filing
legs (registrar, host/CDN, Google Safe Browsing, APWG, FTC ReportFraud,
IC3, and 7726 for SMS lures), and writes the plain-English summary you
hand to the client.

**Drafts only.** ScamIntel never sends, submits, or files anything, and
it does not scan your inbox. You export one message as `.eml`, run it
locally, review every draft, and file through each desk's own channel.
No removal outcome is guaranteed — registrars and hosts decide for
themselves. Staged is not filed; submitted is not removed.

## Editions

- **Windows GUI** — drag-and-drop `.eml`, plain-language verdict,
  filing packet and client summary. **Free installer; a paid license
  unlocks the full pipeline.** Microsoft Store (personal publisher:
  Miles Kimmons) — link added at launch. Signed installer releases
  will be mirrored here with `SHA256SUMS.txt` for hash verification.
- **CLI (Flagship 3.1.3)** — for professionals: Python 3.8+, standard
  library only, zero dependencies, `run` / `verify` pipeline with
  hash-chained evidence manifest. Sold on Agensi; not open source.

This repository is the public front door — documentation, changelog,
SBOM, privacy/security policy, a fictional example, and signed release
hashes. The paid product source is not published here.

## Verify your download

Every installer release on this repo ships `SHA256SUMS.txt`. Check
before running:

```powershell
Get-FileHash .\ScamIntel-Setup-<version>.exe -Algorithm SHA256
```

Compare against the release's SHA256SUMS.txt. If it doesn't match,
don't run it — report it.

## Honest scope

- Offline by default; network collection is opt-in and labeled.
- Authentication results (SPF/DKIM/DMARC) are read from the supplied
  headers, not re-verified, and labeled as such.
- Heuristics are sorting aids, not verdicts. A human makes the call.
- Attachments are hashed, never executed. Handle live samples isolated.
- Impact is stated as unconfirmed until the client confirms it.

## Docs

- [CHANGELOG.md](CHANGELOG.md) — version history to 3.1.3
- [SBOM.md](SBOM.md) — zero third-party dependencies
- [PRIVACY.md](PRIVACY.md) — offline-by-default, no collection
- [SECURITY.md](SECURITY.md) — vulnerability reporting
- [examples/](examples/) — fictional Northbridge sample `.eml`
- [archive/legacy-2.4.0/](archive/legacy-2.4.0/) — superseded 2.4.0
  source, kept for history; not the current product

## Support / security

Bug reports: GitHub Issues on this repo. **Never attach real phishing
evidence, client data, or credentials to an issue** — use the fictional
example. Security reports: mjk72578@gmail.com.

## License

Proprietary single-user commercial license. Not open source.
Copyright (c) 2026 Miles Kimmons.
