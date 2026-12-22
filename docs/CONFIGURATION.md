# Configuration Reference

> Note: `src/fim/config.py` is the Python configuration module; `config/` at the repository root holds YAML files (`config.example.yaml` and `rules.yaml`). Packaged default YARA rules live in `src/fim/data/yara/default.yar`.

Copy `config/config.example.yaml` to `~/.fim/config.yaml`, or point `FIM_CONFIG` / `--config` to a custom file.

## Environment Variable Overrides

| Variable | Overrides |
|---|---|
| `FIM_CONFIG` | Configuration file path |
| `FIM_SECRET_KEY` | `app.secret_key` (HMAC master key) |
| `FIM_API_TOKEN` / `FIM_API_BEARER_TOKEN` | `api.bearer_token` |
| `FIM_API_REVIEWER` / `FIM_API_USER` | `api.reviewer_identity` |
| `FIM_VIRUSTOTAL_API_KEY` / `VT_API_KEY` | `virustotal.api_key` |
| `FIM_EXTERNAL_ANCHOR_PATH` | External audit chain anchor file path |

## Key Sections (`DEFAULT_CONFIG`)

| Section | Key | Default | Notes |
|---|---|---|---|
| `app` | `secret_key` | `""` | HMAC key; if unset, persisted at `<db_dir>/.master_key` (`0600`) with entropy validation |
| `app` | `log_level` | `"INFO"` | Logging verbosity |
| `app` | `log_json` | `false` | Emit structured JSON logs |
| `signing` | `type` | `"ed25519"` | `"ed25519"` (recommended) or `"hmac"` |
| `signing` | `private_key_path` | `"~/.fim/fim_ed25519"` | Ed25519 private key path (keep off-host in production) |
| `signing` | `public_key_path` | `"~/.fim/fim_ed25519.pub"` | Ed25519 public key path |
| `hashing` | `default_algorithm` | `"sha256"` | `sha256`, `sha512`, or `blake2b` |
| `hashing` | `chunk_size_kb` | `64` | Streaming hash buffer size |
| `hashing` | `follow_symlinks` | `false` | Reject symlinks by default |
| `monitor` | `debounce_seconds` | `2.0` | Coalesce bursty filesystem events |
| `monitor` | `poll_interval_seconds` | `5.0` | Fallback polling interval |
| `virustotal` | `api_key` | `""` | Optional VT API v3 key |
| `virustotal` | `rate_limit_rpm` | `4` | Token-bucket rate limit |
| `virustotal` | `max_daily_requests` | `500` | Daily lookup cap |
| `malwarebazaar` | `enabled` | `true` | Free secondary hash lookup |
| `yara` | `rules_dir` | `"~/.fim/rules"` | Additional `.yar` / `.yara` directory |
| `alerts` | `min_severity` | `"MEDIUM"` | Minimum severity dispatched |
| `alerts.channels` | `console`, `log_file`, `email`, `slack`, `telegram`, `webhook`, `syslog` | Only console/log enabled | External channels transmit finding metadata including **file paths** |
| `database` | `path` | `"~/.fim/fim_database.db"` | SQLite database path |
| `api` | `host` | `"127.0.0.1"` | Bind address |
| `api` | `port` | `8000` | Listening port |
| `api` | `bearer_token` | `""` | API bearer token (auto-generated at `.api_token` if unset) |
| `api` | `reviewer_identity` | `"api-reviewer"` | Server-enforced audit attribution for finding acceptance |
| `api` | `allowed_origins` | localhost/127.0.0.1 origins | Strict CORS allowlist |
