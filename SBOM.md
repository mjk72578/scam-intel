# ScamIntel Flagship 3.1.3 — Software Bill of Materials

**Third-party dependencies: none.** ScamIntel Flagship is Python
3.8+ standard library only. There is nothing to install, no
`requirements.txt`, no vendored code, and no network fetch at build
or run time (network collection is opt-in at run time via
`--network` and uses only the standard library).

## Shipped components (all first-party, proprietary license)

| File | Version | Role |
|---|---|---|
| `scamintel.py` | 3.1.3-flagship | CLI (`run`/`verify`), stage orchestration |
| `core_triage.py` | 2.6.0 | Evidence case: preservation, header/auth analysis, indicators |
| `takedown_pack.py` | 1.0.3 | Seven-leg filing-packet generator |
| `incident_summary.py` | 1.0.3 | Client executive-summary renderer |
| `sanitize.py` | 3.1.0 | Shared defanging / CSV / Markdown sanitization |
| `tests/test_flagship.py` | — | Regression suite (stdlib `unittest`) |
| `examples/` | — | Fictional sanitized example + sample output |

## Standard-library modules used

`argparse`, `base64`, `binascii`, `csv`, `datetime`, `email`,
`hashlib`, `html`, `http.client`, `io`, `ipaddress`, `json`, `os`,
`pathlib`, `random`, `re`, `shutil`, `socket`, `ssl`, `stat`,
`subprocess`, `sys`, `tempfile`, `time`, `typing`, `unicodedata`,
`urllib` — all part of the Python 3.8+ standard library under the
PSF License.

## Optional integrations (not shipped, not required)

- `hatch_gws_cli` — optional Gmail acquisition fallback in
  `core_triage.py`; the `.eml` file path needs no external tool.
  When present, its path/version are recorded in the case record.
- `fake_captcha_detect` — optional companion detector module; if
  importable, its version and SHA-256 are recorded in the case
  record; analysis continues without it.

## Supply-chain notes

- No build step: the shipped `.py` files are the source.
- Reproducible output: `--generated-at <ISO8601>` pins every
  timestamp; same input + same flags = byte-identical package.
- Case directories record tool version, companion-module identity,
  and SHA-256 hashes of every artifact (`case/manifest.json`,
  `flagship.json`) for chain-of-custody verification.
