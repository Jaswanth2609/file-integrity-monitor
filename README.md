# File Integrity Monitor (FIM)

[![CI](https://github.com/Jaswanth2609/file-integrity-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Jaswanth2609/file-integrity-monitor/actions/workflows/ci.yml)

**Version:** `3.0.0` · **Python:** 3.10+ · **License:** [MIT](LICENSE)

A lightweight filesystem integrity monitoring and threat detection utility for Linux and macOS.
It computes cryptographic baselines of target directories, detects unauthorized changes to file
contents and metadata, verifies baselines with Ed25519 or HMAC signatures, enriches findings with
threat intelligence (VirusTotal, MalwareBazaar, CIRCL Hashlookup) and local YARA scanning, and
records events in an append-only hash-chained audit ledger.

> **Platforms:** Linux & macOS natively; Windows via WSL2 only (POSIX metadata/permission
> semantics are required).
>
> **Dependencies:** Requires `cryptography`, `pyyaml`, `requests`, and `watchdog`
> (`requirements.txt`). Optional: `yara-python` for native libyara scanning.

## Quick Start

```bash
git clone https://github.com/Jaswanth2609/file-integrity-monitor.git
cd file-integrity-monitor
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt        # or: pip install -e . for the `fim` command

# 1. Generate an Ed25519 keypair (recommended default)
python3 main.py keygen --out-key ~/.fim/fim_ed25519 --out-pub ~/.fim/fim_ed25519.pub

# 2. Baseline a directory
python3 main.py baseline create /etc --name sys-profile --sign-key ~/.fim/fim_ed25519

# 3. Verify against it
python3 main.py check --profile sys-profile --pubkey ~/.fim/fim_ed25519.pub

# 4. Open the dashboard
python3 main.py serve                  # http://127.0.0.1:8000 (token stored in .api_token)
```

Running `python3 main.py` (or `fim`) with no arguments opens the interactive terminal menu.

## Command Overview

| Command | Purpose |
|---|---|
| `fim keygen --out-key K --out-pub K.pub` | Generate an Ed25519 keypair |
| `fim baseline create <paths> --name N [--sign-type ed25519\|hmac --sign-key K]` | Create a signed baseline |
| `fim baseline list` / `fim baseline diff A B` | List / compare profiles |
| `fim check --profile N [--pubkey P] [--interval S]` | Verify filesystem vs. baseline |
| `fim watch --profile N [--public-key P]` | Real-time monitoring daemon |
| `fim scan <path>` | Reputation + local YARA scan |
| `fim hash <file> --algo sha256` | Compute file hashes |
| `fim audit verify` / `audit anchor-export` / `audit anchor-verify` | Audit ledger operations |
| `fim serve --host 127.0.0.1 --port 8000` | REST API + web dashboard |
| `fim db verify` | SQLite integrity check |
| `fim menu` | Interactive terminal UI |

Full CLI & HTTP API reference (including exit codes `0 = Clean`, `1 = Changes Found`, `2 = Error`): [docs/API.md](docs/API.md) ·
Key management & security model: [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) ·
Detection engine details: [docs/DETECTION.md](docs/DETECTION.md)

### HTTP API

Started by `fim serve`. Binds to loopback (`127.0.0.1`) only unless `--allow-remote` is passed
explicitly. A 256-bit token is generated at startup (`.api_token`, mode `0600`); supply it via
`Authorization: Bearer <token>` (or `X-API-Key: <token>`).

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Health check (unauthenticated) |
| GET | `/api/baselines` · `/api/findings` · `/api/audit` | Baselines, findings, audit chain |
| GET | `/api/reports/html\|json\|csv?profile=N` | Export escaped reports |
| POST | `/api/baselines` · `/api/checks` | Create baseline / trigger check |
| POST | `/findings/<id>/accept` | Accept finding (server-configured reviewer identity) |
| GET | `/metrics` | Prometheus metrics |

## Configuration

Copy `config/config.example.yaml` to `~/.fim/config.yaml` (or set `FIM_CONFIG`). Note that
`config/` holds YAML/YARA files, while `src/fim/config.py` is the Python config loader.
Secrets can also come from environment variables (`FIM_API_TOKEN`, `FIM_SECRET_KEY`,
`VT_API_KEY`, `FIM_API_REVIEWER`).

```yaml
signing:
  type: "ed25519"                 # ed25519 (recommended) | hmac

hashing:
  default_algorithm: "sha256"     # sha256 | sha512 | blake2b
  chunk_size_kb: 64

database:
  path: "~/.fim/fim_database.db"

alerts:
  min_severity: "MEDIUM"
  channels:
    console: { enabled: true }
    email:   { enabled: false, smtp_host: "smtp.gmail.com", smtp_port: 587 }
    slack:   { enabled: false, webhook_url: "" }
    syslog:  { enabled: false, host: "127.0.0.1", port: 514, protocol: "udp" }

api:
  host: "127.0.0.1"
  port: 8000
  reviewer_identity: "api-reviewer"
  allow_remote: false
```

All keys and defaults: [docs/CONFIGURATION.md](docs/CONFIGURATION.md). Rule definitions and path
exclusions live in `config/rules.yaml`; packaged default YARA rules live in `src/fim/data/yara/default.yar`.

## Deployment

**systemd** — hardened units run as unprivileged user `fim` with `CAP_DAC_READ_SEARCH`,
`NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, and `PrivateTmp=true`:

```bash
sudo useradd -r -s /sbin/nologin -d /var/lib/fim -m fim
sudo cp systemd/fim.service systemd/fim-scan.* /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now fim-scan.timer
```

**Docker** — non-root image with root-owned, read-only `/app`, binding to loopback by default:

```bash
docker build -t fim:v3.0.0 .
docker run -d --network host -v /etc:/monitored/etc:ro --name fim-agent fim:v3.0.0
```

To expose the API outside loopback, pass `serve --host 0.0.0.0 --port 8000 --allow-remote`
explicitly and terminate TLS at a reverse proxy. See [SECURITY.md](SECURITY.md).

## Security & Privacy

- **Ed25519 (default):** Monitored nodes hold only the public key. When the private key is kept
  off-host, a compromised local root account cannot forge baseline signatures.
- **HMAC-SHA256 (optional):** Detects unauthorized modification of baseline snapshots by
  unprivileged attackers/processes without the secret key. It does **not** protect against a local
  root attacker who can read the same host's key.
- Baselines use collision-free JSON canonicalization (`{"v": 2, "records": [...]}`).
- The audit ledger is an append-only SHA-256 hash chain with exportable external anchors
  (`fim audit anchor-export`) for WORM/remote verification.
- **File contents are never transmitted across the network.**
- External threat intelligence lookups (**VirusTotal API v3**, **MalwareBazaar / abuse.ch**,
  and **CIRCL Hashlookup**) transmit **only cryptographic file hashes** — never filenames or
  contents.
- Enabled external **alert channels** (**Slack**, **Telegram**, **webhook**, **email/SMTP**,
  **syslog**) transmit finding metadata including **file paths**, change types, and severities to
  the configured third-party services or remote hosts.
- Threat model and documented scope limits: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
  [SECURITY.md](SECURITY.md).

## Testing & Contributing

```bash
pytest                                  # full test suite (or: python3 -m unittest discover -s tests)
black --check . && ruff check .         # formatting and lint
bandit -r src/fim -ll                   # SAST
pre-commit run --all-files              # hooks
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Changelog: [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
