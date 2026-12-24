"""
Baseline Management Engine for FIM (stdlib-only).
Includes exceptions, JSON-only ConfigManager, file hashing, and HMAC-SHA256 signed snapshots.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .ledger import DatabaseManager

logger = logging.getLogger("fim.baseline")

ALLOWED_BASELINE_ALGORITHMS = ["sha256", "sha512", "blake2b"]


# ------------------ Exceptions ------------------


class FIMError(Exception):
    """Base exception for all File Integrity Monitor errors."""

    def __init__(self, message: str, fix: Optional[str] = None):
        super().__init__(message)
        self.message = message
        self.fix = fix

    def __str__(self) -> str:
        if self.fix:
            return f"{self.message}\nFix: {self.fix}"
        return self.message


class BaselineTamperedError(FIMError):
    """Raised when a baseline HMAC-SHA256 signature verification fails."""


class ConfigurationError(FIMError):
    """Raised when configuration loading, validation, or key persistence fails."""


class FileNotFoundError_(FIMError):
    """Raised when a requested file or baseline profile does not exist."""


class PermissionDeniedError(FIMError):
    """Raised when lacking OS permissions to read or inspect a target path."""


# ------------------ Helpers ------------------


def _glob_match(text: str, pattern: str) -> bool:
    """Pure-Python glob matcher using re (supports *, ?, [...])."""
    i, n = 0, len(pattern)
    res = []
    while i < n:
        c = pattern[i]
        i += 1
        if c == "*":
            res.append(".*")
        elif c == "?":
            res.append(".")
        elif c == "[":
            j = i
            if j < n and pattern[j] == "!":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                res.append("\\[")
            else:
                stuff = pattern[i:j].replace("\\", "\\\\")
                i = j + 1
                if stuff.startswith("!"):
                    stuff = "^" + stuff[1:]
                elif stuff.startswith("^"):
                    stuff = "\\" + stuff
                res.append(f"[{stuff}]")
        else:
            res.append(re.escape(c))
    return re.match("(?s:" + "".join(res) + r")\Z", text) is not None


def _log2(x: float) -> float:
    """Natural-series log2 helper for Shannon entropy (no external deps)."""
    if x <= 0.0:
        return 0.0
    # Reduce x into [1, 2)
    exp = 0.0
    while x >= 2.0:
        x /= 2.0
        exp += 1.0
    while x < 1.0:
        x *= 2.0
        exp -= 1.0
    # ln(x) via atanh series: y = (x-1)/(x+1)
    y = (x - 1.0) / (x + 1.0)
    y2 = y * y
    ln_x = 0.0
    term = y
    for k in range(1, 30, 2):
        ln_x += term / k
        term *= y2
    ln_x *= 2.0
    return exp + ln_x / 0.6931471805599453


def calculate_shannon_entropy(secret: str) -> float:
    """Computes Shannon entropy (bits per character) of a secret string."""
    if not secret:
        return 0.0
    length = len(secret)
    counts: Dict[str, int] = {}
    for ch in secret:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * _log2(p)
    return entropy


def validate_secret_entropy(
    secret: str, min_length: int = 16, min_entropy: float = 3.5
) -> Tuple[bool, str]:
    """Validates minimum length and Shannon entropy for HMAC master keys."""
    if not secret or len(secret) < min_length:
        return False, f"Secret must be at least {min_length} characters long."
    entropy = calculate_shannon_entropy(secret)
    if entropy < min_entropy:
        return (
            False,
            f"Secret entropy is too low ({entropy:.2f} bits/char, minimum {min_entropy:.2f}).",
        )
    return True, "OK"


# ------------------ Configuration Manager (JSON-only) ------------------

DEFAULT_CONFIG: Dict[str, Any] = {
    "version": "3.0.0",
    "app": {
        "name": "File Integrity Monitor",
        "secret_key": "",
        "log_level": "INFO",
        "log_file": "~/.fim/fim.log",
        "log_json": False,
        "auto_secure_permissions": True,
    },
    "signing": {
        "type": "hmac",
    },
    "hashing": {
        "default_algorithm": "sha256",
        "chunk_size_kb": 64,
        "max_workers": 4,
        "follow_symlinks": False,
    },
    "baseline": {
        "default_profile": "default",
        "sign_baselines": True,
        "exclude_patterns": [
            "*.log",
            "*.tmp",
            "*.swp",
            "__pycache__",
            ".git/*",
            ".DS_Store",
            "Thumbs.db",
            "~/.fim/*",
        ],
        "include_patterns": ["*"],
    },
    "monitor": {
        "debounce_seconds": 2.0,
        "poll_interval_seconds": 3.0,
        "scheduled_check_interval_seconds": 3600,
    },
    "virustotal": {
        "api_key": "",
        "rate_limit_rpm": 4,
        "timeout_seconds": 15,
        "max_retries": 3,
        "cache_ttl_hours": 24,
        "max_daily_requests": 500,
    },
    "malwarebazaar": {
        "enabled": True,
        "timeout_seconds": 10,
    },
    "alerts": {
        "min_severity": "MEDIUM",
        "cooldown_seconds": 60,
        "channels": {
            "console": {"enabled": True},
            "log_file": {"enabled": True},
            "email": {
                "enabled": False,
                "smtp_host": "smtp.gmail.com",
                "smtp_port": 587,
                "use_tls": True,
                "sender": "",
                "recipient": "",
                "username": "",
                "password": "",
            },
            "slack": {"enabled": False, "webhook_url": ""},
            "telegram": {"enabled": False, "bot_token": "", "chat_id": ""},
            "webhook": {"enabled": False, "url": "", "headers": {}},
            "syslog": {"enabled": False, "host": "127.0.0.1", "port": 514, "protocol": "udp"},
        },
    },
    "database": {
        "path": "~/.fim/fim_database.db",
        "cache_ttl_hours": 24,
        "max_history_records": 5000,
        "audit_chain_enabled": True,
    },
    "api": {
        "host": "127.0.0.1",
        "port": 8000,
        "bearer_token": "",
        "reviewer_identity": "api-reviewer",
        "allowed_origins": [
            "http://localhost:8000",
            "http://127.0.0.1:8000",
            "http://localhost",
            "http://127.0.0.1",
        ],
    },
    "rules": {
        "custom_rules_file": "",
    },
}


class ConfigManager:
    """Manages JSON configuration, environment overrides, and HMAC master key persistence."""

    def __init__(self, config_path: Optional[str] = None):
        self.config_path = self._resolve_config_path(config_path)
        self.data: Dict[str, Any] = json.loads(json.dumps(DEFAULT_CONFIG))
        self.load()

    def _resolve_config_path(self, custom_path: Optional[str]) -> Path:
        if custom_path:
            return Path(custom_path).expanduser().resolve()
        env_path = os.getenv("FIM_CONFIG")
        if env_path:
            return Path(env_path).expanduser().resolve()
        local_json = Path(__file__).resolve().parent.parent / "config" / "config.json"
        if local_json.exists():
            return local_json
        return Path("~/.fim/config.json").expanduser().resolve()

    def load(self) -> Dict[str, Any]:
        if self.config_path.exists():
            try:
                content = self.config_path.read_text(encoding="utf-8")
                loaded_data = json.loads(content) if content.strip() else {}
                if not isinstance(loaded_data, dict):
                    raise ValueError("Configuration root must be a JSON object.")
                self._merge_dicts(self.data, loaded_data)
            except Exception as e:
                raise ConfigurationError(f"Failed to load config from {self.config_path}: {e}")
        self._apply_env_overrides()
        self._ensure_secure_permissions()
        return self.data

    def _merge_dicts(self, target: Dict[str, Any], source: Dict[str, Any]) -> None:
        for k, v in source.items():
            if isinstance(v, dict) and k in target and isinstance(target[k], dict):
                self._merge_dicts(target[k], v)
            else:
                target[k] = v

    def _apply_env_overrides(self) -> None:
        vt_key = (
            os.getenv("VT_API_KEY")
            or os.getenv("VIRUSTOTAL_API_KEY")
            or os.getenv("FIM_VIRUSTOTAL_API_KEY")
        )
        if vt_key:
            self.data["virustotal"]["api_key"] = vt_key.strip()

        secret_key = os.getenv("FIM_SECRET_KEY")
        if secret_key:
            self.data["app"]["secret_key"] = secret_key.strip()

        db_path = os.getenv("FIM_DB_PATH")
        if db_path:
            self.data["database"]["path"] = db_path.strip()

        slack_url = os.getenv("SLACK_WEBHOOK_URL")
        if slack_url:
            self.data["alerts"]["channels"]["slack"]["webhook_url"] = slack_url.strip()
            self.data["alerts"]["channels"]["slack"]["enabled"] = True

        tg_token = os.getenv("TELEGRAM_BOT_TOKEN")
        tg_chat = os.getenv("TELEGRAM_CHAT_ID")
        if tg_token and tg_chat:
            self.data["alerts"]["channels"]["telegram"]["bot_token"] = tg_token.strip()
            self.data["alerts"]["channels"]["telegram"]["chat_id"] = tg_chat.strip()
            self.data["alerts"]["channels"]["telegram"]["enabled"] = True

        api_token = os.getenv("FIM_API_TOKEN") or os.getenv("FIM_API_BEARER_TOKEN")
        if api_token:
            self.data["api"]["bearer_token"] = api_token.strip()

    def save(self, path: Optional[str] = None) -> None:
        target_path = Path(path).expanduser().resolve() if path else self.config_path
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        self._set_file_0600(target_path)

    def _set_file_0600(self, path: Path) -> None:
        try:
            if os.name != "nt":
                os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except Exception:
            pass

    def _ensure_secure_permissions(self) -> None:
        if self.config_path.exists() and self.data.get("app", {}).get(
            "auto_secure_permissions", True
        ):
            self._set_file_0600(self.config_path)

    def get(self, key_path: str, default: Any = None) -> Any:
        val: Any = self.data
        for k in key_path.split("."):
            if isinstance(val, dict) and k in val:
                val = val[k]
            else:
                return default
        return val

    def set(self, key_path: str, value: Any) -> None:
        keys = key_path.split(".")
        target = self.data
        for k in keys[:-1]:
            if k not in target or not isinstance(target[k], dict):
                target[k] = {}
            target = target[k]
        target[keys[-1]] = value

    @property
    def vt_api_key(self) -> str:
        return str(self.get("virustotal.api_key", "") or "")

    @property
    def db_path(self) -> Path:
        raw = self.get("database.path", "~/.fim/fim_database.db")
        return Path(raw).expanduser().resolve()

    @property
    def secret_key(self) -> str:
        """
        Retrieves HMAC master key from FIM_SECRET_KEY, config, or ~/.fim/.master_key.
        Generates a 256-bit random hex key if none exists.
        """
        env_key = os.getenv("FIM_SECRET_KEY")
        if env_key and env_key.strip():
            k = env_key.strip()
            ok, msg = validate_secret_entropy(k, min_length=16, min_entropy=3.5)
            if not ok:
                raise ValueError(f"FIM_SECRET_KEY failed entropy/security validation: {msg}")
            return k

        cfg_key = self.get("app.secret_key", "")
        if cfg_key and str(cfg_key).strip():
            k = str(cfg_key).strip()
            ok, msg = validate_secret_entropy(k, min_length=16, min_entropy=3.5)
            if not ok:
                raise ValueError(f"app.secret_key failed entropy/security validation: {msg}")
            return k

        key_file = self.db_path.parent / ".master_key"
        try:
            if key_file.exists():
                stored = key_file.read_text(encoding="utf-8").strip()
                if stored:
                    ok, msg = validate_secret_entropy(stored, min_length=16, min_entropy=3.5)
                    if not ok:
                        raise ConfigurationError(
                            f"Master key file '{key_file}' failed entropy/security validation: {msg}"
                        )
                    return stored

            generated_key = secrets.token_hex(32)
            key_file.parent.mkdir(parents=True, exist_ok=True)
            key_file.write_text(generated_key, encoding="utf-8")
            self._set_file_0600(key_file)
            return generated_key
        except ConfigurationError:
            raise
        except Exception as e:
            raise ConfigurationError(
                f"Failed to read or persist HMAC master key at '{key_file}': {e}."
            ) from e

    @property
    def chunk_size_bytes(self) -> int:
        kb = int(self.get("hashing.chunk_size_kb", 64))
        return max(kb, 4) * 1024


# ------------------ File Hasher ------------------


@dataclass
class HashResult:
    path: str
    size: int = 0
    sha256: str = ""
    sha512: str = ""
    blake2b: str = ""
    error: Optional[str] = None

    def get_primary(self, algo: str = "sha256") -> str:
        return getattr(self, algo.lower(), self.sha256)


class HashEngine:
    """Chunked, memory-safe cryptographic file hasher using stdlib hashlib."""

    def __init__(self, chunk_size: int = 65536, default_algo: str = "sha256", max_workers: int = 4):
        self.chunk_size = max(chunk_size, 4096)
        self.default_algo = default_algo.lower()
        self.max_workers = max(1, max_workers)

    def calculate_hashes(
        self, file_path: Union[str, Path], algorithms: Optional[List[str]] = None
    ) -> Dict[str, str]:
        algos = [a.lower() for a in (algorithms or [self.default_algo])]
        hashers = {a: hashlib.new(a) for a in algos}
        p = Path(file_path)
        with open(p, "rb") as f:
            while True:
                chunk = f.read(self.chunk_size)
                if not chunk:
                    break
                for h in hashers.values():
                    h.update(chunk)
        return {a: h.hexdigest() for a, h in hashers.items()}

    def hash_single_file(
        self, file_path: Union[str, Path], algorithms: Optional[List[str]] = None
    ) -> HashResult:
        p = Path(file_path).expanduser().resolve()
        if not p.exists():
            return HashResult(path=str(p), error=f"File not found: {p}")
        try:
            st = p.stat()
            hashes = self.calculate_hashes(p, algorithms=algorithms or [self.default_algo])
            return HashResult(
                path=str(p),
                size=st.st_size,
                sha256=hashes.get("sha256", ""),
                sha512=hashes.get("sha512", ""),
                blake2b=hashes.get("blake2b", ""),
            )
        except PermissionError as e:
            return HashResult(path=str(p), error=f"Permission denied: {e}")
        except Exception as e:
            return HashResult(path=str(p), error=str(e))


# ------------------ Baseline Models & Manager ------------------


@dataclass
class BaselineEntry:
    path: str
    size: int
    hash: str
    mode: int = 0
    uid: int = 0
    gid: int = 0
    mtime: float = 0.0
    ctime: float = 0.0
    inode: int = 0
    is_symlink: bool = False
    symlink_target: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "hash": self.hash,
            "mode": self.mode,
            "uid": self.uid,
            "gid": self.gid,
            "mtime": self.mtime,
            "ctime": self.ctime,
            "inode": self.inode,
            "is_symlink": self.is_symlink,
            "symlink_target": self.symlink_target,
        }


@dataclass
class BaselineManifest:
    name: str
    created_at: float
    root_paths: List[str]
    algo: str
    signature: str
    files: Dict[str, BaselineEntry] = field(default_factory=dict)
    key_fingerprint: str = ""
    version: int = 2
    skipped: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "created_at": self.created_at,
            "root_paths": self.root_paths,
            "algo": self.algo,
            "signature": self.signature,
            "key_fingerprint": self.key_fingerprint,
            "version": self.version,
            "file_count": len(self.files),
            "skipped": self.skipped,
            "files": {p: entry.to_dict() for p, entry in self.files.items()},
        }


class BaselineManager:
    """Manages creation, loading, HMAC-SHA256 signing/verification, migration, and diffing."""

    def __init__(
        self, config: Optional[ConfigManager] = None, db: Optional[DatabaseManager] = None
    ):
        self.config = config or ConfigManager()
        self.db = db or DatabaseManager(self.config.db_path)
        self.hasher = HashEngine(
            chunk_size=self.config.chunk_size_bytes,
            default_algo=self.config.get("hashing.default_algorithm", "sha256"),
            max_workers=int(self.config.get("hashing.max_workers", 4)),
        )

    @staticmethod
    def calculate_key_fingerprint(key: str) -> str:
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]

    def _get_canonical_bytes(
        self, files: List[Dict[str, Any]], legacy_format: bool = False
    ) -> bytes:
        sorted_files = sorted(files, key=lambda x: str(x["path"]))
        if legacy_format:
            payload_parts = [
                f"{f['path']}:{f['hash']}:{f.get('size', 0)}:{f.get('mode', 0)}:{f.get('mtime', 0.0)}"
                for f in sorted_files
            ]
            return "\n".join(payload_parts).encode("utf-8")

        records = [
            {
                "path": str(f["path"]),
                "hash": str(f["hash"]),
                "size": int(f.get("size", 0)),
                "mode": int(f.get("mode", 0)),
                "mtime": float(f.get("mtime", 0.0)),
                "is_symlink": (
                    bool(f["is_symlink"]) if "is_symlink" in f else bool(f.get("symlink_target"))
                ),
                "symlink_target": str(f.get("symlink_target") or ""),
            }
            for f in sorted_files
        ]
        return json.dumps(
            {"v": 2, "records": records}, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

    def _calculate_signature(
        self,
        files: List[Dict[str, Any]],
        secret_key: Optional[str] = None,
        legacy_format: bool = False,
    ) -> str:
        """Calculates HMAC-SHA256 signature over canonical baseline records."""
        canonical_bytes = self._get_canonical_bytes(files, legacy_format=legacy_format)
        key = (secret_key or self.config.secret_key).encode("utf-8")
        return hmac.new(key, canonical_bytes, hashlib.sha256).hexdigest()

    def _calculate_hmac_signature(
        self,
        files: List[Dict[str, Any]],
        secret_key: Optional[str] = None,
        legacy_format: bool = False,
    ) -> str:
        return self._calculate_signature(
            files, secret_key=secret_key, legacy_format=legacy_format
        )

    def _load_fimignore(self, root_dir: Path) -> List[str]:
        patterns: List[str] = []
        ignore_path = root_dir / ".fimignore"
        if ignore_path.exists() and ignore_path.is_file():
            try:
                for line in ignore_path.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        patterns.append(line)
            except Exception as e:
                logger.debug(f"Could not read .fimignore at {ignore_path}: {e}")
        return patterns

    def _should_exclude(
        self, path: Path, exclude_patterns: List[str], include_patterns: List[str]
    ) -> bool:
        name = path.name
        path_str = str(path)
        for pat in exclude_patterns:
            if _glob_match(name, pat) or _glob_match(path_str, pat):
                return True
            if pat.endswith("/*") and pat[:-2] in path_str:
                return True
        if include_patterns and include_patterns != ["*"]:
            if not any(
                _glob_match(name, pat) or _glob_match(path_str, pat) for pat in include_patterns
            ):
                return True
        return False

    def collect_files(
        self,
        root_paths: List[Union[str, Path]],
        exclude_patterns: Optional[List[str]] = None,
        include_patterns: Optional[List[str]] = None,
    ) -> List[Path]:
        base_excludes = list(
            exclude_patterns
            if exclude_patterns is not None
            else self.config.get("baseline.exclude_patterns", [])
        )
        includes = (
            include_patterns
            if include_patterns is not None
            else self.config.get("baseline.include_patterns", ["*"])
        )
        collected: Set[Path] = set()
        follow = bool(self.config.get("hashing.follow_symlinks", False))

        for root in root_paths:
            rp = Path(root).expanduser().resolve()
            if not rp.exists():
                continue
            current_excludes = base_excludes + self._load_fimignore(rp if rp.is_dir() else rp.parent)
            if rp.is_file() or os.path.islink(rp):
                if not self._should_exclude(rp, current_excludes, includes):
                    collected.add(rp)
            elif rp.is_dir():
                for root_dir, dirs, files in os.walk(rp, followlinks=follow):
                    current_dir_p = Path(root_dir)
                    active_excludes = current_excludes + self._load_fimignore(current_dir_p)
                    dirs[:] = [
                        d
                        for d in dirs
                        if not self._should_exclude(current_dir_p / d, active_excludes, includes)
                    ]
                    for fname in files:
                        fp = current_dir_p / fname
                        if not self._should_exclude(fp, active_excludes, includes):
                            collected.add(fp)
        return sorted(list(collected))

    def create_baseline(
        self,
        name: str,
        paths: List[Union[str, Path]],
        algo: Optional[str] = None,
        exclude_patterns: Optional[List[str]] = None,
        include_patterns: Optional[List[str]] = None,
        progress_callback: Optional[Any] = None,
    ) -> BaselineManifest:
        selected_algo = (algo or self.config.get("hashing.default_algorithm", "sha256")).lower()
        if selected_algo not in ALLOWED_BASELINE_ALGORITHMS:
            raise ValueError(
                f"Algorithm '{selected_algo}' is not permitted for baselines. "
                f"Allowed: {', '.join(ALLOWED_BASELINE_ALGORITHMS)}"
            )
        files = self.collect_files(paths, exclude_patterns, include_patterns)
        follow_symlinks = bool(self.config.get("hashing.follow_symlinks", False))

        file_entries: List[Dict[str, Any]] = []
        skipped_files: List[Dict[str, str]] = []
        total = len(files)

        for idx, fp in enumerate(files, 1):
            try:
                is_link = os.path.islink(fp)
                link_target = os.readlink(fp) if is_link else None

                if is_link and not follow_symlinks:
                    st = os.lstat(fp)
                    f_hash = hashlib.sha256(f"SYMLINK:{link_target}".encode("utf-8")).hexdigest()
                else:
                    st = fp.stat()
                    hash_dict = self.hasher.calculate_hashes(fp, algorithms=[selected_algo])
                    f_hash = hash_dict.get(selected_algo, "")

                file_entries.append(
                    {
                        "path": str(fp),
                        "size": st.st_size,
                        "hash": f_hash,
                        "mode": st.st_mode,
                        "uid": getattr(st, "st_uid", 0),
                        "gid": getattr(st, "st_gid", 0),
                        "mtime": st.st_mtime,
                        "ctime": getattr(st, "st_ctime", 0.0),
                        "inode": getattr(st, "st_ino", 0),
                        "is_symlink": is_link,
                        "symlink_target": link_target,
                    }
                )
                if progress_callback:
                    progress_callback(idx, total, str(fp))
            except Exception as e:
                err_msg = str(e)
                logger.warning(f"Could not baseline file '{fp}': {err_msg}")
                skipped_files.append({"path": str(fp), "error": err_msg})
                if progress_callback:
                    progress_callback(idx, total, f"[SKIPPED] {fp}")

        signature = self._calculate_hmac_signature(file_entries)
        root_strs = [str(Path(p).expanduser().resolve()) for p in paths]
        key_fp = self.calculate_key_fingerprint(self.config.secret_key)

        self.db.save_baseline(
            name=name,
            root_paths=root_strs,
            algo=selected_algo,
            signature=signature,
            files_data=file_entries,
            key_fingerprint=key_fp,
        )

        manifest_files = {
            f["path"]: BaselineEntry(
                path=f["path"],
                size=f["size"],
                hash=f["hash"],
                mode=f.get("mode", 0),
                uid=f.get("uid", 0),
                gid=f.get("gid", 0),
                mtime=f.get("mtime", 0.0),
                ctime=f.get("ctime", 0.0),
                inode=f.get("inode", 0),
                is_symlink=f.get("is_symlink", False),
                symlink_target=f.get("symlink_target"),
            )
            for f in file_entries
        }
        return BaselineManifest(
            name=name,
            created_at=time.time(),
            root_paths=root_strs,
            algo=selected_algo,
            signature=signature,
            files=manifest_files,
            key_fingerprint=key_fp,
            skipped=skipped_files,
        )

    def load_baseline(
        self,
        name: str,
        verify: bool = True,
        accept_migration: bool = False,
        old_key: Optional[str] = None,
    ) -> BaselineManifest:
        raw = self.db.get_baseline(name)
        if not raw:
            raise FileNotFoundError_(f"Baseline profile '{name}' not found in database.")

        files_data = raw["files"]
        recorded_sig = raw["signature"]

        if verify and self.config.get("baseline.sign_baselines", True):
            recomputed = self._calculate_hmac_signature(files_data)
            valid = hmac.compare_digest(recorded_sig, recomputed)

            if not valid:
                legacy_sig = self._calculate_hmac_signature(files_data, legacy_format=True)
                if hmac.compare_digest(recorded_sig, legacy_sig):
                    valid = True

            if not valid and old_key:
                old_sig = self._calculate_hmac_signature(files_data, secret_key=old_key)
                old_sig_leg = self._calculate_hmac_signature(
                    files_data, secret_key=old_key, legacy_format=True
                )
                if hmac.compare_digest(recorded_sig, old_sig) or hmac.compare_digest(
                    recorded_sig, old_sig_leg
                ):
                    if accept_migration:
                        new_sig = self._calculate_hmac_signature(files_data)
                        new_fp = self.calculate_key_fingerprint(self.config.secret_key)
                        with self.db.get_connection() as conn:
                            conn.execute(
                                "UPDATE baselines SET signature = ?, key_fingerprint = ? WHERE id = ?",
                                (new_sig, new_fp, raw["id"]),
                            )
                        self.db.audit.append_event(
                            "BASELINE_MIGRATED",
                            {
                                "name": name,
                                "old_sig": recorded_sig,
                                "new_sig": new_sig,
                                "method": "explicit_key_migration",
                            },
                        )
                        self.db.remove_rotated_key(old_key)
                        recorded_sig = new_sig
                        valid = True
                    else:
                        raise BaselineTamperedError(
                            f"Baseline '{name}' was signed with a previous master key. "
                            f"Run 'python3 main.py baseline migrate {name} --old-key <key>'."
                        )

            if not valid:
                rec_fp = raw.get("key_fingerprint", "")
                curr_fp = self.calculate_key_fingerprint(self.config.secret_key)
                if rec_fp and rec_fp != curr_fp:
                    raise BaselineTamperedError(
                        f"Baseline '{name}' key fingerprint mismatch "
                        f"(baseline: {rec_fp}, current key: {curr_fp}). "
                        f"If your master key was rotated, run 'python3 main.py baseline migrate {name} --old-key <previous_key>'."
                    )
                raise BaselineTamperedError(
                    f"Baseline '{name}' HMAC-SHA256 signature mismatch! "
                    f"Expected: {recorded_sig[:12]}..., Computed: {recomputed[:12]}..."
                )

        manifest_files = {
            f["path"]: BaselineEntry(
                path=f["path"],
                size=f["size"],
                hash=f["hash"],
                mode=f.get("mode", 0),
                uid=f.get("uid", 0),
                gid=f.get("gid", 0),
                mtime=f.get("mtime", 0.0),
                ctime=f.get("ctime", 0.0),
                inode=f.get("inode", 0),
                is_symlink=(
                    bool(f["is_symlink"]) if "is_symlink" in f else bool(f.get("symlink_target"))
                ),
                symlink_target=f.get("symlink_target") or None,
            )
            for f in files_data
        }
        return BaselineManifest(
            name=raw["name"],
            created_at=raw["created_at"],
            root_paths=raw["root_paths"],
            algo=raw["algo"],
            signature=recorded_sig,
            key_fingerprint=raw.get("key_fingerprint", ""),
            files=manifest_files,
            version=raw.get("version", 2),
        )

    def diff_baselines(self, name_a: str, name_b: str) -> Dict[str, Any]:
        base_a = self.load_baseline(name_a)
        base_b = self.load_baseline(name_b)
        paths_a = set(base_a.files.keys())
        paths_b = set(base_b.files.keys())
        added = sorted(list(paths_b - paths_a))
        deleted = sorted(list(paths_a - paths_b))
        modified = [
            {"path": p, "old_hash": base_a.files[p].hash, "new_hash": base_b.files[p].hash}
            for p in sorted(paths_a & paths_b)
            if base_a.files[p].hash != base_b.files[p].hash
        ]
        return {
            "baseline_a": name_a,
            "baseline_b": name_b,
            "added_count": len(added),
            "deleted_count": len(deleted),
            "modified_count": len(modified),
            "added": added,
            "deleted": deleted,
            "modified": modified,
        }

    def migrate_baseline(self, name: str, old_key: Optional[str] = None) -> bool:
        raw = self.db.get_baseline(name)
        if not raw:
            raise FileNotFoundError_(f"Baseline profile '{name}' not found in database.")
        files_data = raw["files"]
        recorded_sig = raw["signature"]
        current_sig = self._calculate_hmac_signature(files_data)
        if hmac.compare_digest(recorded_sig, current_sig):
            return True
        if not old_key:
            raise ValueError(
                f"Migrating baseline '{name}' requires supplying previous key via --old-key."
            )
        old_sig = self._calculate_hmac_signature(files_data, secret_key=old_key)
        old_sig_leg = self._calculate_hmac_signature(
            files_data, secret_key=old_key, legacy_format=True
        )
        if not hmac.compare_digest(recorded_sig, old_sig) and not hmac.compare_digest(
            recorded_sig, old_sig_leg
        ):
            raise BaselineTamperedError(
                f"Cannot migrate baseline '{name}': supplied old key does not match recorded signature!"
            )
        new_fp = self.calculate_key_fingerprint(self.config.secret_key)
        with self.db.get_connection() as conn:
            conn.execute(
                "UPDATE baselines SET signature = ?, key_fingerprint = ? WHERE id = ?",
                (current_sig, new_fp, raw["id"]),
            )
        self.db.audit.append_event(
            "BASELINE_MIGRATED",
            {
                "name": name,
                "old_sig": recorded_sig,
                "new_sig": current_sig,
                "fingerprint": new_fp,
                "action": "explicit_migrate",
            },
        )
        self.db.remove_rotated_key(old_key)
        return True
