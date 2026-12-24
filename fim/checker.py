"""
Change Detection, Severity Scoring, MITRE ATT&CK Mapping, and Polling Monitor for FIM.
Zero dependencies (JSON rules, pure-stdlib polling loop replacing watchdog).
"""

import hashlib
import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from .baseline import (
    ALLOWED_BASELINE_ALGORITHMS,
    BaselineEntry,
    BaselineManager,
    BaselineManifest,
    ConfigManager,
    HashEngine,
    _glob_match,
    BaselineTamperedError,
)
from .ledger import DatabaseManager

logger = logging.getLogger("fim.checker")


class ChangeType(str, Enum):
    ADDED = "ADDED"
    MODIFIED = "MODIFIED"
    DELETED = "DELETED"
    PERMISSION_CHANGED = "PERMISSION_CHANGED"
    OWNER_CHANGED = "OWNER_CHANGED"
    RENAMED = "RENAMED"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @classmethod
    def rank(cls, sev: str) -> int:
        mapping = {"INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
        return mapping.get(str(sev).upper(), 1)


MITRE_ATTACK_MAP = {
    "T1565": "Data Manipulation (Stored Data Manipulation)",
    "T1070": "Indicator Removal (Timestomp / File Deletion)",
    "T1036": "Masquerading (Match Legitimate Name or Location)",
    "T1505": "Server Software Component (Web Shells / Extensions)",
    "T1505.003": "Web Shell",
    "T1059": "Command and Scripting Interpreter",
    "T1059.004": "Unix Shell",
    "T1543": "Create or Modify System Process",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1222": "File and Directory Permissions Modification",
    "T1083": "File and Directory Discovery",
    "T1027": "Obfuscated/Compressed Files and Information",
    "T1496": "Resource Hijacking (Crypto Mining)",
}

DEFAULT_CRITICAL_SYSTEM_PATHS = [
    "/etc",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/usr/local/bin",
    "/usr/local/sbin",
    "C:\\Windows\\System32",
    "C:\\Windows\\SysWOW64",
]

DEFAULT_EXECUTABLE_EXTENSIONS = [
    ".exe",
    ".dll",
    ".so",
    ".bin",
    ".sh",
    ".bash",
    ".py",
    ".ps1",
    ".vbs",
    ".bat",
    ".cmd",
    ".elf",
    ".js",
]

DEFAULT_WEB_EXTENSIONS = [".php", ".jsp", ".asp", ".aspx", ".html", ".phtml", ".cgi"]

DEFAULT_CONFIG_EXTENSIONS = [".conf", ".cfg", ".yaml", ".yml", ".json", ".ini", ".env", ".toml"]


class RuleEngine:
    """Evaluates file changes against config/rules.json and built-in MITRE ATT&CK mappings."""

    def __init__(self, rules_file: Optional[Union[str, Path, Any]] = None):
        if hasattr(rules_file, "get"):
            rules_path = rules_file.get("rules.custom_rules_file")
        else:
            rules_path = rules_file
        self.rules_file = self._resolve_rules_path(rules_path)
        self.critical_system_paths: List[str] = list(DEFAULT_CRITICAL_SYSTEM_PATHS)
        self.executable_extensions: List[str] = list(DEFAULT_EXECUTABLE_EXTENSIONS)
        self.web_extensions: List[str] = list(DEFAULT_WEB_EXTENSIONS)
        self.config_extensions: List[str] = list(DEFAULT_CONFIG_EXTENSIONS)
        self.custom_rules: List[Dict[str, Any]] = []
        self._load_rules()

    def _resolve_rules_path(self, custom_path: Optional[Union[str, Path]]) -> Optional[Path]:
        if custom_path:
            p = Path(custom_path).expanduser().resolve()
            if p.exists():
                return p
        candidates = [
            Path(__file__).resolve().parent.parent / "config" / "rules.json",
            Path("~/.fim/rules.json").expanduser().resolve(),
            Path("config/rules.json").resolve(),
        ]
        for c in candidates:
            if c.exists():
                return c
        return None

    def _load_rules(self) -> None:
        if not self.rules_file or not self.rules_file.exists():
            return
        try:
            data = json.loads(self.rules_file.read_text(encoding="utf-8")) or {}
            if "critical_system_paths" in data:
                self.critical_system_paths = data["critical_system_paths"]
            if "executable_extensions" in data:
                self.executable_extensions = data["executable_extensions"]
            if "web_extensions" in data:
                self.web_extensions = data["web_extensions"]
            if "config_extensions" in data:
                self.config_extensions = data["config_extensions"]
            if "custom_rules" in data:
                self.custom_rules = data["custom_rules"]
        except Exception as e:
            logger.warning(f"Could not load rules from {self.rules_file}: {e}")

    def classify_change(
        self,
        path_str: str,
        change_type: ChangeType,
        mode_diff: Optional[str] = None,
        is_executable: bool = False,
    ) -> Tuple[Severity, Optional[str], str]:
        p = Path(path_str)
        ext = p.suffix.lower()
        path_lower = path_str.lower()

        # 1. Custom JSON rules
        for crule in self.custom_rules:
            c_type = crule.get("change_type", "ANY")
            if c_type != "ANY" and c_type != change_type.value:
                continue
            for pat in crule.get("path_pattern", "").split("|"):
                pat = pat.strip()
                if pat and (
                    _glob_match(path_str, pat) or _glob_match(path_lower, pat.lower())
                ):
                    sev_str = str(crule.get("severity", "HIGH")).upper()
                    sev = Severity(sev_str) if sev_str in Severity.__members__ else Severity.HIGH
                    return (
                        sev,
                        crule.get("attack_id", "T1565"),
                        crule.get("description", f"Matched custom rule: {crule.get('name')}"),
                    )

        # 2. Built-in classification
        in_critical_sys = any(
            path_str.startswith(sys_p) or path_lower.startswith(sys_p.lower())
            for sys_p in self.critical_system_paths
        )

        if change_type == ChangeType.MODIFIED:
            if in_critical_sys or ext in self.executable_extensions:
                return (
                    Severity.CRITICAL,
                    "T1565",
                    f"Executable or critical system file modified: {p.name}",
                )
            if ext in self.web_extensions:
                return (
                    Severity.HIGH,
                    "T1505",
                    f"Web application component modified (possible web shell): {p.name}",
                )
            if ext in self.config_extensions:
                return Severity.MEDIUM, "T1565", f"Configuration file modified: {p.name}"
            return Severity.LOW, "T1565", f"Regular file content modified: {p.name}"

        if change_type == ChangeType.ADDED:
            if in_critical_sys or ext in self.executable_extensions:
                return (
                    Severity.HIGH,
                    "T1059",
                    f"New executable or script added in monitored scope: {p.name}",
                )
            if ext in self.web_extensions:
                return Severity.HIGH, "T1505", f"New web script added: {p.name}"
            return Severity.INFO, "T1083", f"New file created: {p.name}"

        if change_type == ChangeType.DELETED:
            if in_critical_sys:
                return Severity.HIGH, "T1070", f"Critical system file deleted: {p.name}"
            return Severity.LOW, "T1070", f"File removed from baseline: {p.name}"

        if change_type == ChangeType.PERMISSION_CHANGED:
            if is_executable or "777" in str(mode_diff) or "chmod" in str(mode_diff):
                return Severity.HIGH, "T1222", f"File permissions altered: {mode_diff}"
            return Severity.MEDIUM, "T1222", f"File permissions changed: {mode_diff}"

        if change_type == ChangeType.OWNER_CHANGED:
            return Severity.MEDIUM, "T1222", f"File owner/group changed: {mode_diff}"

        if change_type == ChangeType.RENAMED:
            return Severity.MEDIUM, "T1565", f"File was renamed / relocated: {path_str}"

        return Severity.INFO, "T1083", f"File integrity event on: {p.name}"


@dataclass
class Finding:
    path: str
    change_type: ChangeType
    severity: Severity
    description: str
    old_hash: Optional[str] = None
    new_hash: Optional[str] = None
    attack_id: Optional[str] = None
    old_mode: Optional[int] = None
    new_mode: Optional[int] = None
    details: Dict[str, Any] = field(default_factory=dict)
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "path": self.path,
            "change_type": self.change_type.value,
            "severity": self.severity.value,
            "description": self.description,
            "old_hash": self.old_hash,
            "new_hash": self.new_hash,
            "attack_id": self.attack_id,
            "details": self.details,
        }


@dataclass
class VerificationSummary:
    profile: str
    started_at: float
    finished_at: float
    total_baseline_files: int
    current_files_scanned: int
    findings: List[Finding]
    exit_code: int = 0
    run_id: Optional[int] = None

    @property
    def has_changes(self) -> bool:
        return len(self.findings) > 0

    @property
    def added_count(self) -> int:
        return sum(1 for f in self.findings if f.change_type == ChangeType.ADDED)

    @property
    def modified_count(self) -> int:
        return sum(1 for f in self.findings if f.change_type == ChangeType.MODIFIED)

    @property
    def deleted_count(self) -> int:
        return sum(1 for f in self.findings if f.change_type == ChangeType.DELETED)

    @property
    def renamed_count(self) -> int:
        return sum(1 for f in self.findings if f.change_type == ChangeType.RENAMED)

    @property
    def permission_count(self) -> int:
        return sum(
            1
            for f in self.findings
            if f.change_type in (ChangeType.PERMISSION_CHANGED, ChangeType.OWNER_CHANGED)
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "profile": self.profile,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.finished_at - self.started_at,
            "total_baseline_files": self.total_baseline_files,
            "current_files_scanned": self.current_files_scanned,
            "changes_found": len(self.findings),
            "exit_code": self.exit_code,
            "findings": [f.to_dict() for f in self.findings],
        }


class IntegrityComparator:
    """Compares live filesystem state against an HMAC-SHA256 signed baseline."""

    def __init__(
        self, config: Optional[ConfigManager] = None, db: Optional[DatabaseManager] = None
    ):
        self.config = config or ConfigManager()
        self.db = db or DatabaseManager(self.config.db_path)
        self.baseline_mgr = BaselineManager(self.config, self.db)
        self.rule_engine = RuleEngine(self.config)
        self.hasher = HashEngine(
            chunk_size=self.config.chunk_size_bytes,
            default_algo=self.config.get("hashing.default_algorithm", "sha256"),
            max_workers=int(self.config.get("hashing.max_workers", 4)),
        )

    def check_baseline(
        self,
        profile_name: str = "default",
        progress_callback: Optional[Any] = None,
        accept_migration: bool = False,
        old_key: Optional[str] = None,
    ) -> VerificationSummary:
        """
        Executes a full verification check against the named baseline.
        Exit code: 0 (clean), 1 (changes detected). Raises on tamper/missing (CLI exits 2).
        """
        started_at = time.time()
        run_id = self.db.start_scan_run(profile=profile_name)

        baseline = self.baseline_mgr.load_baseline(
            profile_name,
            verify=True,
            accept_migration=accept_migration,
            old_key=old_key,
        )
        if baseline.algo.lower() not in ALLOWED_BASELINE_ALGORITHMS:
            raise ValueError(
                f"Baseline profile '{profile_name}' uses unsupported algorithm '{baseline.algo}'."
            )
        baseline_files = baseline.files

        current_files_list = self.baseline_mgr.collect_files(baseline.root_paths)
        current_files_map: Dict[str, Path] = {str(fp): fp for fp in current_files_list}

        findings: List[Finding] = []
        current_hashes: Dict[str, str] = {}
        hash_to_curr_paths: Dict[str, List[str]] = {}
        total_live = len(current_files_list)
        follow_symlinks = bool(self.config.get("hashing.follow_symlinks", False))

        for idx, (path_str, fp) in enumerate(current_files_map.items(), 1):
            if progress_callback:
                progress_callback(idx, total_live, path_str)
            try:
                is_link = os.path.islink(fp)
                link_target = os.readlink(fp) if is_link else None

                if is_link and not follow_symlinks:
                    st = os.lstat(fp)
                    curr_hash = hashlib.sha256(f"SYMLINK:{link_target}".encode("utf-8")).hexdigest()
                else:
                    st = fp.stat()
                    h_dict = self.hasher.calculate_hashes(fp, algorithms=[baseline.algo])
                    curr_hash = h_dict.get(baseline.algo, "")

                current_hashes[path_str] = curr_hash
                hash_to_curr_paths.setdefault(curr_hash, []).append(path_str)

                if path_str in baseline_files:
                    b_entry = baseline_files[path_str]

                    if is_link != getattr(b_entry, "is_symlink", False):
                        desc = (
                            "File type changed to symlink (potential symlink swap / TOCTOU exploit)"
                            if is_link
                            else "Symlink replaced with regular file"
                        )
                        findings.append(
                            Finding(
                                path=path_str,
                                change_type=ChangeType.MODIFIED,
                                severity=Severity.CRITICAL,
                                description=desc,
                                old_hash=b_entry.hash,
                                new_hash=curr_hash,
                                attack_id="T1036",
                                old_mode=b_entry.mode,
                                new_mode=st.st_mode,
                                details={"symlink_swap": True, "target": link_target},
                            )
                        )
                    elif is_link and link_target != getattr(b_entry, "symlink_target", None):
                        desc = (
                            f"Symlink target redirected: "
                            f"'{getattr(b_entry, 'symlink_target', None)}' -> '{link_target}'"
                        )
                        findings.append(
                            Finding(
                                path=path_str,
                                change_type=ChangeType.MODIFIED,
                                severity=Severity.HIGH,
                                description=desc,
                                old_hash=b_entry.hash,
                                new_hash=curr_hash,
                                attack_id="T1036",
                                details={
                                    "old_target": getattr(b_entry, "symlink_target", None),
                                    "new_target": link_target,
                                },
                            )
                        )
                    elif curr_hash != b_entry.hash:
                        sev, attack_id, desc = self.rule_engine.classify_change(
                            path_str, ChangeType.MODIFIED, is_executable=bool(st.st_mode & 0o111)
                        )
                        findings.append(
                            Finding(
                                path=path_str,
                                change_type=ChangeType.MODIFIED,
                                severity=sev,
                                description=desc,
                                old_hash=b_entry.hash,
                                new_hash=curr_hash,
                                attack_id=attack_id,
                                old_mode=b_entry.mode,
                                new_mode=st.st_mode,
                            )
                        )
                    elif (st.st_mode & 0o777) != (b_entry.mode & 0o777):
                        mode_diff = f"{oct(b_entry.mode & 0o777)} -> {oct(st.st_mode & 0o777)}"
                        sev, attack_id, desc = self.rule_engine.classify_change(
                            path_str, ChangeType.PERMISSION_CHANGED, mode_diff=mode_diff
                        )
                        findings.append(
                            Finding(
                                path=path_str,
                                change_type=ChangeType.PERMISSION_CHANGED,
                                severity=sev,
                                description=desc,
                                old_hash=b_entry.hash,
                                new_hash=curr_hash,
                                attack_id=attack_id,
                                old_mode=b_entry.mode,
                                new_mode=st.st_mode,
                                details={"mode_diff": mode_diff},
                            )
                        )
                    elif hasattr(st, "st_uid") and (
                        st.st_uid != b_entry.uid or st.st_gid != b_entry.gid
                    ):
                        diff_str = f"uid:{b_entry.uid}->{st.st_uid}, gid:{b_entry.gid}->{st.st_gid}"
                        sev, attack_id, desc = self.rule_engine.classify_change(
                            path_str, ChangeType.OWNER_CHANGED, mode_diff=diff_str
                        )
                        findings.append(
                            Finding(
                                path=path_str,
                                change_type=ChangeType.OWNER_CHANGED,
                                severity=sev,
                                description=desc,
                                old_hash=b_entry.hash,
                                new_hash=curr_hash,
                                attack_id=attack_id,
                                details={"owner_diff": diff_str},
                            )
                        )
            except Exception as e:
                findings.append(
                    Finding(
                        path=path_str,
                        change_type=ChangeType.MODIFIED,
                        severity=Severity.HIGH,
                        description=f"Error accessing file during check: {e}",
                    )
                )

        # DELETED and RENAMED detection
        deleted_candidates: List[Tuple[str, BaselineEntry]] = [
            (b_path, b_entry)
            for b_path, b_entry in baseline_files.items()
            if b_path not in current_files_map
        ]

        for del_path, b_entry in deleted_candidates:
            matching_curr = [
                p for p in hash_to_curr_paths.get(b_entry.hash, []) if p not in baseline_files
            ]
            if matching_curr:
                new_p = matching_curr[0]
                findings.append(
                    Finding(
                        path=new_p,
                        change_type=ChangeType.RENAMED,
                        severity=Severity.MEDIUM,
                        description=f"File renamed/relocated from '{del_path}' to '{new_p}'",
                        old_hash=b_entry.hash,
                        new_hash=b_entry.hash,
                        attack_id="T1036",
                        details={"old_path": del_path, "new_path": new_p},
                    )
                )
            else:
                sev, attack_id, desc = self.rule_engine.classify_change(
                    del_path, ChangeType.DELETED
                )
                findings.append(
                    Finding(
                        path=del_path,
                        change_type=ChangeType.DELETED,
                        severity=sev,
                        description=desc,
                        old_hash=b_entry.hash,
                        attack_id=attack_id,
                    )
                )

        # ADDED detection (excluding renames)
        renamed_new_paths = {f.path for f in findings if f.change_type == ChangeType.RENAMED}
        for path_str, fp in current_files_map.items():
            if path_str not in baseline_files and path_str not in renamed_new_paths:
                is_link = os.path.islink(fp)
                curr_h = current_hashes.get(path_str, "")
                try:
                    st = os.lstat(fp) if is_link else fp.stat()
                    is_exec = bool(st.st_mode & 0o111)
                    mode_val = st.st_mode
                except Exception:
                    is_exec = False
                    mode_val = 0
                sev, attack_id, desc = self.rule_engine.classify_change(
                    path_str, ChangeType.ADDED, is_executable=is_exec
                )
                findings.append(
                    Finding(
                        path=path_str,
                        change_type=ChangeType.ADDED,
                        severity=sev,
                        description=desc,
                        new_hash=curr_h,
                        attack_id=attack_id,
                        new_mode=mode_val,
                    )
                )

        finished_at = time.time()
        exit_code = 1 if len(findings) > 0 else 0

        self.db.finish_scan_run(
            run_id=run_id,
            files_checked=total_live,
            changes_found=len(findings),
            exit_code=exit_code,
            findings_data=[f.to_dict() for f in findings],
        )

        return VerificationSummary(
            profile=profile_name,
            started_at=started_at,
            finished_at=finished_at,
            total_baseline_files=len(baseline_files),
            current_files_scanned=total_live,
            findings=findings,
            exit_code=exit_code,
            run_id=run_id,
        )


# ------------------ Stdlib Polling Monitor ------------------


class DebounceEventQueue:
    """Coalesces rapid-fire filesystem events on the same file path."""

    def __init__(self, debounce_seconds: float = 2.0):
        self.debounce_seconds = debounce_seconds
        self.events: Dict[str, float] = {}
        self.lock = threading.Lock()

    def add(self, path: str) -> None:
        with self.lock:
            self.events[path] = time.time()

    def pop_ready(self) -> List[str]:
        ready: List[str] = []
        now = time.time()
        with self.lock:
            for path, ts in list(self.events.items()):
                if now - ts >= self.debounce_seconds:
                    ready.append(path)
                    del self.events[path]
        return ready


class LiveMonitor:
    """Pure-stdlib polling monitor using os.scandir / os.walk (no watchdog dependency)."""

    def __init__(
        self,
        profile_name: str = "default",
        config: Optional[ConfigManager] = None,
        db: Optional[DatabaseManager] = None,
        alert_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.profile_name = profile_name
        self.config = config or ConfigManager()
        self.db = db or DatabaseManager(self.config.db_path)
        self.baseline_mgr = BaselineManager(self.config, self.db)
        self.hasher = HashEngine(chunk_size=self.config.chunk_size_bytes)
        self.rule_engine = RuleEngine(self.config)
        self.alert_callback = alert_callback
        self._cached_baseline: Optional[BaselineManifest] = None
        self._db_mtime: float = 0.0
        self._baseline_lock = threading.Lock()
        self.debounce_queue = DebounceEventQueue(
            debounce_seconds=float(self.config.get("monitor.debounce_seconds", 2.0))
        )
        self.running = False
        self._worker_thread: Optional[threading.Thread] = None
        self._polling_thread: Optional[threading.Thread] = None

    def _get_verified_baseline(self) -> BaselineManifest:
        db_file = Path(self.db.db_path)
        curr_mtime = db_file.stat().st_mtime if db_file.exists() else 0.0
        with self._baseline_lock:
            if self._cached_baseline is None or curr_mtime != self._db_mtime:
                verified = self.baseline_mgr.load_baseline(self.profile_name, verify=True)
                normalized: Dict[str, BaselineEntry] = {}
                for p_str, entry in verified.files.items():
                    norm_path = os.path.realpath(str(p_str))
                    entry.path = norm_path
                    normalized[norm_path] = entry
                verified.files = normalized
                self._cached_baseline = verified
                self._db_mtime = curr_mtime
            return self._cached_baseline

    def start(self, block: bool = True) -> None:
        baseline = self._get_verified_baseline()
        self.running = True
        self._worker_thread = threading.Thread(target=self._process_event_loop, daemon=True)
        self._worker_thread.start()
        self._polling_thread = threading.Thread(
            target=self._polling_loop, args=(baseline.root_paths,), daemon=True
        )
        self._polling_thread.start()

        if block:
            try:
                while self.running:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                self.stop()

    def stop(self) -> None:
        self.running = False

    def _polling_loop(self, paths: List[str]) -> None:
        interval = float(self.config.get("monitor.poll_interval_seconds", 3.0))
        known_mtimes: Dict[str, float] = {}
        while self.running:
            current_paths: Dict[str, float] = {}
            for fp in self.baseline_mgr.collect_files(paths):
                try:
                    mtime = fp.stat().st_mtime
                    path_str = os.path.realpath(str(fp))
                    current_paths[path_str] = mtime
                    if path_str not in known_mtimes and known_mtimes:
                        self.debounce_queue.add(path_str)
                    elif path_str in known_mtimes and known_mtimes[path_str] != mtime:
                        self.debounce_queue.add(path_str)
                except Exception:
                    pass
            for old_path in list(known_mtimes.keys()):
                if old_path not in current_paths:
                    self.debounce_queue.add(old_path)
            known_mtimes = current_paths
            time.sleep(interval)

    def _process_event_loop(self) -> None:
        while self.running:
            for path_str in self.debounce_queue.pop_ready():
                self._handle_path_change(path_str)
            time.sleep(0.5)

    def _dispatch(self, finding_data: Dict[str, Any]) -> None:
        from .alerts import AlertManager

        AlertManager(self.config, self.db).dispatch(finding_data)
        if self.alert_callback:
            self.alert_callback(finding_data)

    def _handle_path_change(self, path_str: str) -> None:
        path_str = os.path.realpath(str(path_str))
        p = Path(path_str)
        try:
            baseline = self._get_verified_baseline()
        except BaselineTamperedError as e:
            self._dispatch(
                {
                    "path": f"BASELINE:{self.profile_name}",
                    "change_type": "TAMPERED",
                    "severity": Severity.CRITICAL.value,
                    "description": f"Baseline integrity verification failed: {e}",
                    "attack_id": "T1565",
                }
            )
            return
        except Exception:
            return

        b_entry = baseline.files.get(path_str)
        if not p.exists():
            if b_entry:
                sev, attack_id, desc = self.rule_engine.classify_change(
                    path_str, ChangeType.DELETED
                )
                self._dispatch(
                    {
                        "path": path_str,
                        "change_type": "DELETED",
                        "severity": sev.value,
                        "description": desc,
                        "old_hash": b_entry.hash,
                        "attack_id": attack_id,
                    }
                )
            return

        try:
            h_dict = self.hasher.calculate_hashes(p, algorithms=[baseline.algo])
            new_hash = h_dict.get(baseline.algo, "")
        except Exception:
            return

        if not b_entry:
            sev, attack_id, desc = self.rule_engine.classify_change(path_str, ChangeType.ADDED)
            self._dispatch(
                {
                    "path": path_str,
                    "change_type": "ADDED",
                    "severity": sev.value,
                    "description": desc,
                    "new_hash": new_hash,
                    "attack_id": attack_id,
                }
            )
        elif new_hash != b_entry.hash:
            sev, attack_id, desc = self.rule_engine.classify_change(path_str, ChangeType.MODIFIED)
            self._dispatch(
                {
                    "path": path_str,
                    "change_type": "MODIFIED",
                    "severity": sev.value,
                    "description": desc,
                    "old_hash": b_entry.hash,
                    "new_hash": new_hash,
                    "attack_id": attack_id,
                }
            )
