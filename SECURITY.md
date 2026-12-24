# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 3.0.x   | :white_check_mark: |
| 2.3.x   | :white_check_mark: |
| 2.2.x   | :x:                |
| 2.1.x   | :x:                |
| 2.0.x   | :x:                |
| < 2.0   | :x:                |

## Reporting a Vulnerability

We take the security of File Integrity Monitor seriously. If you discover a security vulnerability, please follow these steps:

1. **Do not create a public GitHub issue.**
2. Send an email to Jaswanth (maintainer) via GitHub security advisories or your private contact channel.
3. Include detailed steps to reproduce the vulnerability, sample configurations, and expected vs. actual behavior.

### Security Guarantees & Scope
- **Threat Intel Privacy**: Local file contents are **NEVER** uploaded across the network. File hashes (never file contents) may be queried against VirusTotal, MalwareBazaar (abuse.ch), and CIRCL Hashlookup for reputation checks.
- **Alert Channel Privacy**: Enabled external alert channels (Slack, Telegram, webhook, email/SMTP, syslog) transmit finding metadata including **file paths**.
- **Asymmetric Ed25519 Signatures (Default)**: Monitored endpoints only require the public key for verification. When the private key is stored off-host, local root cannot forge baseline signatures.
- **HMAC Baseline Signatures**: Detects unauthorized modification of baseline snapshots by unprivileged attackers/processes without the key. It does **not** protect against a local root attacker who can read the same host's secret key. Keep master secret keys protected with `0600` permissions (or off-host).
- **Audit Chain & Anchoring**: The local SQLite ledger uses SHA-256 hash chaining with support for external signed chain-head anchors to detect retrospective tampering.
