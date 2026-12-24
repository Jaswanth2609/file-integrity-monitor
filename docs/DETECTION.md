# Detection Mechanisms

## Content Inspection vs. Hash Reputation

Hash reputation services (VirusTotal, MalwareBazaar, CIRCL Hashlookup) only contain records for files that have been analyzed previously. When a file hash is not present in external threat databases:

1. FIM marks the result as `UNKNOWN` (`0/0` detections) rather than assuming an unindexed file is benign.
2. FIM runs its local **YARA Inspection Engine** on added and modified files to evaluate bytecode, regex, and string signatures directly on disk.

This catches custom payloads, modified scripts, and webshells whose hashes have never been submitted to public repositories.

## YARA Rule Source of Truth

Default detection rules are packaged in `src/fim/data/yara/default.yar` and loaded via `importlib.resources` by `src/fim/intel/yara_scanner.py`. Add custom `.yar` / `.yara` files to your configured `yara.rules_dir` to extend detection without editing code.

- When `yara-python` is installed, native libyara compilation is used.
- When `yara-python` is absent, FIM falls back to a pure-Python rule matcher with a startup warning.

## Package Manager Verification

To distinguish legitimate administrative updates from unauthorized modifications, FIM can cross-reference modified system files against local package managers (`dpkg`, `rpm`, `pacman`). Changes matching package manager checksums can be filtered or downgraded in severity.

## Symlink Resolution & TOCTOU Defense

`HashEngine.calculate_hashes()` avoids pre-`resolve()` before opening files, checks `os.lstat()` to reject symlinks when not configured to follow them, opens descriptors with `O_NOFOLLOW`, and compares `fstat()` against `lstat()` (`st_ino` and `st_mtime_ns`) to mitigate time-of-check to time-of-use (TOCTOU) symlink substitution attacks (MITRE ATT&CK T1036).

## Threat Intelligence Enrichment in Watch Mode

In `fim watch`, optional VirusTotal lookups run on a bounded background thread pool (`ThreadPoolExecutor(max_workers=2)`) so rate limits, retries, or network timeouts cannot stall the filesystem event worker.

## MITRE ATT&CK Mappings

| Technique | Where It Is Actually Emitted |
|---|---|
| `T1565` (Data Manipulation) | Modified or renamed files (`src/fim/core/rules.py`) |
| `T1070` (Indicator Removal) | Deleted files (`src/fim/core/rules.py`) |
| `T1222` (File & Directory Permissions Modification) | `PERMISSION_CHANGED` / `OWNER_CHANGED` (`src/fim/core/rules.py`) |
| `T1036` (Masquerading) | Symlink swaps & TOCTOU redirection (`src/fim/core/comparator.py`) |
| `T1505.003` (Web Shell) | YARA webshell signature matches (`src/fim/data/yara/default.yar`) |
