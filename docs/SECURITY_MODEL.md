# Security Model & Cryptographic Guarantees

For threat actors, trust assumptions, and boundaries, also see [THREAT_MODEL.md](THREAT_MODEL.md).

## Baseline Verification (HMAC vs. Ed25519)

| Feature | Symmetric HMAC Mode | Asymmetric Ed25519 Mode (Default) |
|---|---|---|
| **Key Type** | Single shared secret key | Public / Private keypair |
| **Monitored Node Key** | Requires shared secret key | Requires **public key only** |
| **Protection Against Local Root** | Vulnerable if key is stored locally | **Protected**: Local root cannot forge private key signatures |
| **Typical Use Case** | Single-host deployments | Centralized admin workstation signing; edge node verification |

**Recommended Production Workflow:**

1. Generate the Ed25519 keypair on a secure administration workstation: `fim keygen --out-key fim_ed25519 --out-pub fim_ed25519.pub`.
2. Sign baselines with the private key: `fim baseline create /etc --name sys-profile --sign-type ed25519 --sign-key fim_ed25519`.
3. Distribute only the public key (`.pub`) to monitored servers.
4. Verify integrity on monitored servers with `fim check --profile sys-profile --pubkey /path/to/fim_ed25519.pub`.

Even if an attacker gains root access on the monitored node, they cannot forge a valid signature for a tampered baseline when the private key is kept off-host.

### Canonical Baseline Encoding

New baselines are signed using a versioned, collision-free JSON encoding (`{"v": 2, "records": [...]}` with `sort_keys=True` and compact separators) so filenames containing `:` or `\n` cannot produce ambiguous encodings across different file sets.

## Audit Ledger & External Anchoring

- Every verification run, baseline modification, and accepted finding is recorded in an append-only SHA-256 hash chain (`audit.db`).
- Operators can export the chain-head hash signed with Ed25519 (`fim audit anchor-export`) to external storage (remote syslog, WORM media, or off-host backup).
- Running `fim audit anchor-verify` validates the local ledger against the external anchor to detect retroactive modifications or deletions.
- Reviewer attribution on `POST /findings/<id>/accept` is resolved strictly from server-side configuration (`api.reviewer_identity` / `FIM_API_REVIEWER`), never from the client request body.

## Scope Limitations

- **Kernel Rootkits & VFS Hooks**: Attackers with kernel-level access (LKM or eBPF) that intercept `read()` or `stat()` can spoof file contents before userland sees them.
- **Fileless Malware**: In-memory payloads that never touch the filesystem are out of scope.
- **Same-host root attacker without off-host keys**: If the Ed25519 private key or audit anchor stays on the same host, a local root attacker can rewrite both the database and anchor.
