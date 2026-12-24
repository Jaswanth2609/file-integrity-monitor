# File Integrity Monitor (FIM)

A lightweight file integrity monitor in Python (stdlib only, zero dependencies).
Detects unauthorized file changes against signed baselines and enriches changed
files with reputation data from VirusTotal and MalwareBazaar.

**Requires:** Python 3.10+ · Linux / macOS

## Quick Start

```bash
# 1. Create a signed baseline (stored under ~/.fim/)
python3 main.py baseline create ./config --name config-profile

# 2. Check for changes (exit 0 = clean, 1 = changes, 2 = error)
python3 main.py check --profile config-profile
python3 main.py check --profile config-profile --export-html reports/audit.html

# 3. Dashboard (loopback-only, token auto-generated on first run → ~/.fim/.api_token)
python3 main.py serve    # http://127.0.0.1:8000
```

Interactive menu: `python3 main.py`

## Features

- HMAC-SHA256 signed baselines (detects modification of the snapshot itself)
- Change detection: ADDED, MODIFIED, DELETED, RENAMED,
  PERMISSION_CHANGED, OWNER_CHANGED
- MITRE ATT&CK mapping: T1565 (Data Manipulation), T1070 (Indicator Removal)
- Threat intelligence: VirusTotal API v3 + MalwareBazaar,
  24h SQLite caching, token-bucket rate limiting
- Tamper-evident ledger: append-only, SHA-256 hash-chained audit log
- Alerts: console, log file, Slack, Telegram, email, syslog
- Reports: HTML / CSV / JSON export

## Configuration

```bash
export VT_API_KEY="your_virustotal_api_key"      # optional
export FIM_SECRET_KEY="custom_hmac_key"          # optional
```

## Testing

```bash
python3 -m unittest discover tests
```

CI runs the same suite on Python 3.10–3.12.

## Security Notes

- HMAC signing detects tampering by parties without the key. It does not
  protect against a root-level attacker on the monitored host who can also
  read the key — store the key off-host (or on read-only media) for that
  threat model.
- File contents are never uploaded — only hashes are queried externally.
- The dashboard binds to 127.0.0.1 only and requires a Bearer token.

## License

MIT — see [LICENSE](LICENSE).
