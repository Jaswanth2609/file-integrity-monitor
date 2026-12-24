# CLI & HTTP API Reference

## CLI Commands

Commands can be invoked with `fim <command>` (after `pip install -e .`) or `python3 main.py <command>`. Running with no arguments launches the interactive menu.

| Command | Description |
|---|---|
| `fim keygen --out-key K --out-pub K.pub` | Generate an Ed25519 keypair (private key chmod `0600`) |
| `fim baseline create <paths> --name N [--algo sha256\|sha512\|blake2b] [--sign-type ed25519\|hmac] [--sign-key K]` | Create a signed baseline |
| `fim baseline list` | List registered baseline profiles |
| `fim baseline diff A B` | Compare two baseline profiles |
| `fim baseline migrate N --old-key K` | Explicitly migrate and re-sign a baseline with the current master key |
| `fim check --profile N [--pubkey P] [--interval S] [--accept-migration] [--old-key K]` | Verify live filesystem against a signed baseline |
| `fim watch --profile N [--public-key P]` | Start real-time monitoring daemon |
| `fim scan <path>` | Scan a file or directory using threat reputation + local YARA rules |
| `fim hash <file> --algo sha256` | Calculate cryptographic hashes for a file |
| `fim audit verify` | Verify append-only audit ledger hash chain |
| `fim audit anchor-export` / `anchor-verify` | Export or verify signed chain-head anchors |
| `fim db verify` | Run SQLite integrity checks |
| `fim report --profile N --format html\|json\|csv\|txt --out <path>` | Export an audit report |
| `fim config get\|set <key> [value]` | Read or update configuration |
| `fim serve [--host 127.0.0.1] [--port 8000] [--allow-remote]` | Start REST API and web dashboard |
| `fim menu` | Launch interactive terminal UI |

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean — no integrity violations detected (or command succeeded) |
| `1` | Changes Found — one or more integrity violations detected |
| `2` | Error — missing profile, invalid arguments, unreadable path, or verification/database failure |

## HTTP API

Started by `fim serve`. Binds to loopback (`127.0.0.1`) by default unless `--allow-remote` (or `api.allow_remote: true`) is explicitly provided. Wildcard CORS (`*`) is refused on non-loopback interfaces.

### Authentication & Security

- A 256-bit bearer token is read from `api.bearer_token`, `FIM_API_TOKEN`, `FIM_API_BEARER_TOKEN`, or generated on first startup at `<db_dir>/.api_token` (`0600`).
- Supply it via HTTP header only: `Authorization: Bearer <token>` (or `X-API-Key: <token>`). Query-string tokens are rejected.
- Failed authentication attempts are rate-limited per client IP (10 failures per 60 seconds).
- All responses include `Content-Security-Policy: default-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
- Profile and baseline names are validated against `^[A-Za-z0-9._-]+$`.
- List endpoints clamp `limit` to `1000`.
- Connections are bounded (`max_connections=64`) with a 15-second socket timeout.

### Endpoints

| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | No | Health check and version (`fim.__version__`) |
| `GET` | `/metrics` | Yes | Prometheus metrics |
| `GET` | `/api/baselines` | Yes | List baseline profiles |
| `GET` | `/api/findings?limit=100` | Yes | List unresolved findings (max `limit=1000`) |
| `GET` | `/api/audit?limit=50` | Yes | Verify audit chain and list recent events (max `limit=1000`) |
| `GET` | `/api/reports/html\|json\|csv?profile=N` | Yes | Download escaped report (10s cache per profile) |
| `POST` | `/api/baselines` | Yes | Create a new baseline (`name`, `paths`, optional `algo`) |
| `POST` | `/api/checks` | Yes | Trigger a baseline verification run (`profile`) |
| `POST` | `/findings/<id>/accept` | Yes | Accept a finding (reviewer identity taken strictly from server config) |
