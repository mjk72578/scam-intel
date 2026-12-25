# ScamIntel Privacy

ScamIntel (current version 3.1.3) is **offline by default**.

- The tool runs locally on your machine. It does not scan your inbox,
  collect telemetry, or phone home.
- You supply one exported `.eml` message at a time. Analysis, evidence
  preservation, and report drafting happen on your device.
- **Drafts only:** ScamIntel never sends, submits, or files anything.
  Filing happens when you review a draft and submit it yourself
  through each abuse desk's own channel.
- Network collection is opt-in (`--network` in the CLI) and labeled in
  the output when used.
- Attachments in a supplied message are hashed, never executed.
- Case files stay where you put them. Nothing is uploaded to the
  publisher.

Never attach real phishing evidence, client data, or credentials to a
public GitHub issue. Security/privacy reports: mjk72578@gmail.com.
