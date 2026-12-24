"""
Append-only, SHA-256 hash-chained SQLite audit log and database persistence for FIM.
Ensures tamper evidence: each log record embeds the SHA-256 hash of the preceding record.
Stores baselines, scan runs, findings, 24h threat-intel cache, known hashes, and key registry.
"""

import hashlib
import json
import logging
import os
import secrets
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

logger = logging.getLogger("fim.ledger")

SCHEMA_VERSION = 2


class AuditChain:
    """Manages an append-only, tamper-evident hash-chained audit log with anchor verification."""

    GENESIS_HASH = "0" * 64

    def __init__(
        self,
        conn_or_path: Optional[Union[sqlite3.Connection, str, Path]] = None,
        anchor_path: Optional[Union[str, Path]] = None,
        jsonl_path: Optional[Union[str, Path]] = None,
        external_anchor_path: Optional[Union[str, Path]] = None,
    ):
        self._owned_conn = False
        self._lock = threading.Lock()

        if isinstance(conn_or_path, sqlite3.Connection):
            self.conn = conn_or_path
            self.db_path: Optional[Path] = None
        else:
            self.db_path = Path(conn_or_path or "~/.fim/audit.db").expanduser().resolve()
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self._owned_conn = True
            self._setup_connection()

        base_dir = self.db_path.parent if self.db_path else Path("~/.fim").expanduser()
        self.anchor_path = Path(anchor_path or base_dir / "chain_anchor").resolve()
        self.jsonl_path = Path(jsonl_path or base_dir / "audit.jsonl").resolve()

        ext_env = os.environ.get("FIM_EXTERNAL_ANCHOR_PATH")
        ext_target = external_anchor_path or (ext_env if ext_env else None)
        self.external_anchor_path = Path(ext_target).resolve() if ext_target else None

        self._init_table()
        self._set_secure_permissions()

    def _setup_connection(self) -> None:
        try:
            self.conn.isolation_level = None
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA busy_timeout=5000")
        except Exception:
            pass

    def _set_secure_permissions(self) -> None:
        try:
            if os.name != "nt" and self.db_path and self.db_path.exists():
                os.chmod(self.db_path, stat.S_IRUSR | stat.S_IWUSR)
        except Exception:
            pass

    def _init_table(self) -> None:
        with self._lock:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    event TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts)")

    @staticmethod
    def calculate_entry_hash(ts: float, event: str, details_json: str, prev_hash: str) -> str:
        """Calculates deterministic SHA-256 hash for an audit entry."""
        payload = f"{ts:.6f}|{event}|{details_json}|{prev_hash}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def get_latest_hash(self) -> str:
        cursor = self.conn.cursor()
        cursor.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        return row[0] if row else self.GENESIS_HASH

    def get_total_count(self) -> int:
        cursor = self.conn.cursor()
        cursor.execute("SELECT COUNT(id) FROM audit_log")
        row = cursor.fetchone()
        return row[0] if row else 0

    def append_event(self, event: str, details: Dict[str, Any]) -> int:
        """
        Appends a new event to the tamper-evident audit log inside a BEGIN IMMEDIATE
        transaction to prevent race conditions or chain forks.
        """
        ts = time.time()
        details_json = json.dumps(details, sort_keys=True)

        with self._lock:
            if self.conn.isolation_level is not None:
                self.conn.isolation_level = None

            cursor = self.conn.cursor()
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                cursor.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
                row = cursor.fetchone()
                prev_hash = row[0] if row else self.GENESIS_HASH

                entry_hash = self.calculate_entry_hash(ts, event, details_json, prev_hash)
                cursor.execute(
                    """
                    INSERT INTO audit_log (ts, event, details_json, prev_hash, entry_hash)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (ts, event, details_json, prev_hash, entry_hash),
                )
                entry_id = int(cursor.lastrowid or 0)

                cursor.execute("SELECT COUNT(id) FROM audit_log")
                count_row = cursor.fetchone()
                total_count = count_row[0] if count_row else 0

                self.conn.execute("COMMIT")
            except Exception:
                try:
                    self.conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise

            self._write_chain_anchor(entry_hash, total_count, ts)
            self._append_jsonl(entry_id, ts, event, details, entry_hash, prev_hash)
            return entry_id

    def _write_anchor_file(self, target_path: Path, payload_bytes: bytes) -> None:
        try:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            if os.name != "nt" and target_path.exists():
                try:
                    os.chmod(target_path, stat.S_IRUSR | stat.S_IWUSR)
                except Exception:
                    pass
            tmp_path = target_path.with_suffix(".tmp")
            with open(tmp_path, "wb") as f:
                f.write(payload_bytes)
                f.flush()
                os.fsync(f.fileno())
            tmp_path.replace(target_path)
            if os.name != "nt":
                os.chmod(target_path, stat.S_IRUSR)
        except Exception as e:
            logger.debug(f"Could not write chain anchor to {target_path}: {e}")

    def _write_chain_anchor(self, head_hash: str, total_count: int, ts: float) -> None:
        anchor_payload = {"head": head_hash, "count": total_count, "ts": ts}
        payload_bytes = json.dumps(anchor_payload, indent=2).encode("utf-8")
        self._write_anchor_file(self.anchor_path, payload_bytes)
        if self.external_anchor_path:
            self._write_anchor_file(self.external_anchor_path, payload_bytes)

    def export_chain_anchor(self, destination: Union[str, Path]) -> Path:
        """Exports the latest audit chain anchor to an external destination."""
        dest_path = Path(destination).resolve()
        payload = {
            "head": self.get_latest_hash(),
            "count": self.get_total_count(),
            "ts": time.time(),
        }
        self._write_anchor_file(dest_path, json.dumps(payload, indent=2).encode("utf-8"))
        return dest_path

    def _append_jsonl(
        self,
        entry_id: int,
        ts: float,
        event: str,
        details: Dict[str, Any],
        entry_hash: str,
        prev_hash: str,
    ) -> None:
        try:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            record = {
                "id": entry_id,
                "ts": ts,
                "event": event,
                "details": details,
                "entry_hash": entry_hash,
                "prev_hash": prev_hash,
            }
            with open(self.jsonl_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
            if os.name != "nt":
                os.chmod(self.jsonl_path, stat.S_IRUSR | stat.S_IWUSR)
        except Exception as e:
            logger.debug(f"Could not append to JSONL audit stream: {e}")

    def verify_integrity(
        self, external_anchor_path: Optional[Union[str, Path]] = None
    ) -> Tuple[bool, Optional[str], int]:
        """
        Verifies the full SHA-256 hash chain and validates against anchor files.
        Returns (is_valid, error_message, total_records_checked).
        """
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT id, ts, event, details_json, prev_hash, entry_hash FROM audit_log ORDER BY id ASC"
        )
        rows = cursor.fetchall()

        if not rows:
            return True, None, 0

        expected_prev = self.GENESIS_HASH
        for row in rows:
            entry_id, ts, event, details_json, prev_hash, entry_hash = row
            if prev_hash != expected_prev:
                return (
                    False,
                    f"Audit chain break at record ID {entry_id}: expected prev_hash {expected_prev}, found {prev_hash}",
                    len(rows),
                )

            recomputed = self.calculate_entry_hash(ts, event, details_json, prev_hash)
            if recomputed != entry_hash:
                return (
                    False,
                    f"Audit record tampering detected at ID {entry_id}: payload modified!",
                    len(rows),
                )

            expected_prev = entry_hash

        anchors_to_check: List[Tuple[str, Path]] = []
        if external_anchor_path:
            anchors_to_check.append(("External anchor", Path(external_anchor_path).resolve()))
        elif self.external_anchor_path and self.external_anchor_path.exists():
            anchors_to_check.append(("External anchor", self.external_anchor_path))

        if self.anchor_path.exists():
            anchors_to_check.append(("Local anchor", self.anchor_path))

        for label, a_path in anchors_to_check:
            try:
                anchor_data = json.loads(a_path.read_text(encoding="utf-8"))
                anchored_count = anchor_data.get("count", 0)
                anchored_head = anchor_data.get("head", "")

                if anchored_count > 0:
                    if len(rows) < anchored_count:
                        return (
                            False,
                            f"{label} recorded {anchored_count} entries, but audit log has {len(rows)} — possible truncation or record deletion!",
                            len(rows),
                        )

                    anchored_row = rows[anchored_count - 1]
                    anchored_entry_hash = (
                        anchored_row["entry_hash"]
                        if isinstance(anchored_row, sqlite3.Row)
                        else anchored_row[5]
                    )
                    if anchored_head and anchored_entry_hash != anchored_head:
                        return (
                            False,
                            f"AUDIT INTEGRITY VIOLATION: Record at anchored index {anchored_count} ({anchored_entry_hash[:16]}...) does not match {label.lower()} head ({anchored_head[:16]}...)!",
                            len(rows),
                        )
            except Exception as e:
                logger.debug(f"Could not verify against {label} at {a_path}: {e}")

        return True, None, len(rows)

    def get_recent_records(self, limit: int = 50) -> List[Dict[str, Any]]:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT id, ts, event, details_json, entry_hash FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [
            {
                "id": r[0],
                "timestamp": r[1],
                "event": r[2],
                "details": json.loads(r[3]),
                "entry_hash": r[4],
            }
            for r in cursor.fetchall()
        ]

    def get_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Alias for get_recent_records."""
        return self.get_recent_records(limit=limit)

    def close(self) -> None:
        if self._owned_conn and self.conn:
            try:
                self.conn.close()
            except Exception:
                pass


class _SQLiteConnContext:
    """Context manager wrapper for SQLite connections (stdlib only)."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.conn: Optional[sqlite3.Connection] = None

    def __enter__(self) -> sqlite3.Connection:
        self.conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
        except Exception:
            pass
        self.conn.__enter__()
        return self.conn

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        if self.conn is not None:
            try:
                return self.conn.__exit__(exc_type, exc_val, exc_tb)
            finally:
                self.conn.close()
        return False


class DatabaseManager:
    """Central SQLite persistence for baselines, findings, scan runs, and threat-intel cache."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        audit_db_path: Optional[Union[str, Path]] = None,
        external_anchor_path: Optional[Union[str, Path]] = None,
    ):
        self.db_path = Path(db_path or "~/.fim/fim_database.db").expanduser().resolve()
        self.audit_db_path = (
            Path(audit_db_path).expanduser().resolve()
            if audit_db_path
            else self.db_path.parent / "audit.db"
        )
        self.external_anchor_path = (
            Path(external_anchor_path).resolve() if external_anchor_path else None
        )

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.audit_db_path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_chain: Optional[AuditChain] = None

        self._init_db()
        self._set_secure_permissions()

    def get_connection(self) -> _SQLiteConnContext:
        return _SQLiteConnContext(self.db_path)

    def _set_secure_permissions(self) -> None:
        try:
            if os.name != "nt" and self.db_path.exists():
                os.chmod(self.db_path, stat.S_IRUSR | stat.S_IWUSR)
        except Exception:
            pass

    def _init_db(self) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS key_registry (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    rotated_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS baselines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL,
                    created_at REAL NOT NULL,
                    root_paths TEXT NOT NULL,
                    algo TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    key_fingerprint TEXT DEFAULT '',
                    version INTEGER DEFAULT 2
                )
                """
            )
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(baselines)")
            b_cols = [row["name"] for row in cursor.fetchall()]
            if b_cols and "key_fingerprint" not in b_cols:
                conn.execute("ALTER TABLE baselines ADD COLUMN key_fingerprint TEXT DEFAULT ''")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS baseline_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    baseline_id INTEGER NOT NULL,
                    path TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    hash TEXT NOT NULL,
                    mode INTEGER DEFAULT 0,
                    uid INTEGER DEFAULT 0,
                    gid INTEGER DEFAULT 0,
                    mtime REAL DEFAULT 0.0,
                    ctime REAL DEFAULT 0.0,
                    inode INTEGER DEFAULT 0,
                    symlink_target TEXT DEFAULT '',
                    FOREIGN KEY (baseline_id) REFERENCES baselines(id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_bf_base_path ON baseline_files(baseline_id, path)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_bf_hash ON baseline_files(hash)")

            cursor.execute("PRAGMA table_info(baseline_files)")
            bf_cols = [row["name"] for row in cursor.fetchall()]
            if bf_cols and "symlink_target" not in bf_cols:
                conn.execute("ALTER TABLE baseline_files ADD COLUMN symlink_target TEXT DEFAULT ''")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at REAL NOT NULL,
                    finished_at REAL DEFAULT 0.0,
                    profile TEXT NOT NULL,
                    status TEXT NOT NULL,
                    files_checked INTEGER DEFAULT 0,
                    changes_found INTEGER DEFAULT 0,
                    exit_code INTEGER DEFAULT 0,
                    host TEXT DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER NOT NULL,
                    path TEXT NOT NULL,
                    change_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    old_hash TEXT,
                    new_hash TEXT,
                    attack_id TEXT,
                    accepted_by TEXT,
                    accepted_at REAL,
                    FOREIGN KEY (run_id) REFERENCES scan_runs(id) ON DELETE CASCADE
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_accepted_at ON findings(accepted_at)"
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS intel_cache (
                    hash TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    detections INTEGER DEFAULT 0,
                    total_engines INTEGER DEFAULT 0,
                    fetched_at REAL NOT NULL,
                    ttl_seconds INTEGER DEFAULT 86400,
                    raw_json TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_intel_fetched ON intel_cache(fetched_at)")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id INTEGER,
                    channel TEXT NOT NULL,
                    sent_at REAL NOT NULL,
                    status TEXT NOT NULL,
                    details TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS known_hashes (
                    hash TEXT PRIMARY KEY,
                    file_name TEXT,
                    threat_type TEXT DEFAULT 'MALICIOUS',
                    source TEXT,
                    added_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )

    @property
    def audit(self) -> AuditChain:
        if self._audit_chain is None:
            self._audit_chain = AuditChain(
                conn_or_path=self.audit_db_path,
                external_anchor_path=self.external_anchor_path,
            )
        return self._audit_chain

    # ------------------ Key Registry ------------------

    def register_rotated_key(self, old_key: str) -> None:
        salt = secrets.token_hex(16)
        salted_hash = hashlib.sha256((salt + old_key).encode("utf-8")).hexdigest()
        fingerprint = hashlib.sha256(old_key.encode("utf-8")).hexdigest()[:8]
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO key_registry (key_hash, salt, fingerprint, rotated_at)
                VALUES (?, ?, ?, ?)
                """,
                (salted_hash, salt, fingerprint, time.time()),
            )

    def verify_registered_old_key(self, old_key: str) -> bool:
        fingerprint = hashlib.sha256(old_key.encode("utf-8")).hexdigest()[:8]
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT salt, key_hash FROM key_registry WHERE fingerprint = ?", (fingerprint,)
            )
            for r in cursor.fetchall():
                computed = hashlib.sha256((r["salt"] + old_key).encode("utf-8")).hexdigest()
                if computed == r["key_hash"]:
                    return True
        return False

    def remove_rotated_key(self, old_key: str) -> None:
        fingerprint = hashlib.sha256(old_key.encode("utf-8")).hexdigest()[:8]
        with self.get_connection() as conn:
            conn.execute("DELETE FROM key_registry WHERE fingerprint = ?", (fingerprint,))

    # ------------------ Database Integrity ------------------

    def verify_database_integrity(self) -> Tuple[bool, List[str]]:
        messages: List[str] = []
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("PRAGMA integrity_check")
                for r in cursor.fetchall():
                    if str(r[0]).lower() != "ok":
                        messages.append(f"Main DB corruption: {r[0]}")

            if self.audit_db_path.exists():
                audit_conn = sqlite3.connect(str(self.audit_db_path), timeout=10.0)
                try:
                    c = audit_conn.cursor()
                    c.execute("PRAGMA integrity_check")
                    for r in c.fetchall():
                        if str(r[0]).lower() != "ok":
                            messages.append(f"Audit DB corruption: {r[0]}")
                finally:
                    audit_conn.close()

            return len(messages) == 0, messages
        except Exception as e:
            return False, [f"Integrity check failed with error: {e}"]

    # ------------------ Baselines ------------------

    def save_baseline(
        self,
        name: str,
        root_paths: List[str],
        algo: str,
        signature: str,
        files_data: List[Dict[str, Any]],
        key_fingerprint: str = "",
        version: int = 2,
    ) -> int:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM baselines WHERE name = ?", (name,))
            existing = cursor.fetchone()
            if existing:
                cursor.execute("DELETE FROM baseline_files WHERE baseline_id = ?", (existing[0],))
                cursor.execute("DELETE FROM baselines WHERE id = ?", (existing[0],))

            created_at = time.time()
            cursor.execute(
                """
                INSERT INTO baselines (name, created_at, root_paths, algo, signature, key_fingerprint, version)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    created_at,
                    json.dumps(root_paths),
                    algo,
                    signature,
                    key_fingerprint,
                    version,
                ),
            )
            baseline_id = int(cursor.lastrowid or 0)

            records = [
                (
                    baseline_id,
                    f["path"],
                    f.get("size", 0),
                    f.get("hash", ""),
                    f.get("mode", 0),
                    f.get("uid", 0),
                    f.get("gid", 0),
                    f.get("mtime", 0.0),
                    f.get("ctime", 0.0),
                    f.get("inode", 0),
                    str(f.get("symlink_target") or ""),
                )
                for f in files_data
            ]
            cursor.executemany(
                """
                INSERT INTO baseline_files (
                    baseline_id, path, size, hash, mode, uid, gid, mtime, ctime, inode, symlink_target
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                records,
            )

        self.audit.append_event(
            "BASELINE_CREATED",
            {
                "name": name,
                "file_count": len(files_data),
                "algo": algo,
                "signature": signature,
                "fingerprint": key_fingerprint,
            },
        )
        return baseline_id

    def get_baseline(self, name: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM baselines WHERE name = ?", (name,))
            row = cursor.fetchone()
            if not row:
                return None
            b_id = row["id"]
            cursor.execute("SELECT * FROM baseline_files WHERE baseline_id = ?", (b_id,))
            files = [dict(f) for f in cursor.fetchall()]
            return {
                "id": b_id,
                "name": row["name"],
                "created_at": row["created_at"],
                "root_paths": json.loads(row["root_paths"]),
                "algo": row["algo"],
                "signature": row["signature"],
                "key_fingerprint": row["key_fingerprint"] if "key_fingerprint" in row.keys() else "",
                "version": row["version"],
                "files": files,
            }

    def list_baselines(self) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT b.id, b.name, b.created_at, b.root_paths, b.algo, b.version, b.key_fingerprint,
                       COUNT(f.id) as file_count
                FROM baselines b
                LEFT JOIN baseline_files f ON b.id = f.baseline_id
                GROUP BY b.id
                ORDER BY b.created_at DESC
                """
            )
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "created_at": r["created_at"],
                    "root_paths": json.loads(r["root_paths"]),
                    "algo": r["algo"],
                    "version": r["version"],
                    "key_fingerprint": r["key_fingerprint"] if "key_fingerprint" in r.keys() else "",
                    "file_count": r["file_count"],
                }
                for r in cursor.fetchall()
            ]

    def delete_baseline(self, name: str) -> bool:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM baselines WHERE name = ?", (name,))
            row = cursor.fetchone()
            if not row:
                return False
            b_id = row[0]
            cursor.execute("DELETE FROM baseline_files WHERE baseline_id = ?", (b_id,))
            cursor.execute("DELETE FROM baselines WHERE id = ?", (b_id,))
        self.audit.append_event("BASELINE_DELETED", {"name": name})
        return True

    # ------------------ Scan Runs & Findings ------------------

    def start_scan_run(self, profile: str, host: str = "") -> int:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO scan_runs (started_at, profile, status, host) VALUES (?, ?, 'RUNNING', ?)",
                (time.time(), profile, host),
            )
            return int(cursor.lastrowid or 0)

    def finish_scan_run(
        self,
        run_id: int,
        files_checked: int,
        changes_found: int,
        exit_code: int,
        findings_data: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        if findings_data:
            self.save_findings(run_id, findings_data)

        with self.get_connection() as conn:
            conn.execute(
                """
                UPDATE scan_runs
                SET finished_at = ?, status = 'COMPLETED', files_checked = ?, changes_found = ?, exit_code = ?
                WHERE id = ?
                """,
                (time.time(), files_checked, changes_found, exit_code, run_id),
            )

        self.audit.append_event(
            "SCAN_RUN_COMPLETED",
            {
                "run_id": run_id,
                "files_checked": files_checked,
                "changes_found": changes_found,
                "exit_code": exit_code,
            },
        )

    def save_findings(self, run_id: int, findings: List[Dict[str, Any]]) -> None:
        if not findings:
            return
        records = [
            (
                run_id,
                f["path"],
                f["change_type"],
                f["severity"],
                f.get("old_hash"),
                f.get("new_hash"),
                f.get("attack_id"),
            )
            for f in findings
        ]
        with self.get_connection() as conn:
            conn.executemany(
                """
                INSERT INTO findings (run_id, path, change_type, severity, old_hash, new_hash, attack_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                records,
            )

    def get_unresolved_findings(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT f.*, r.profile, r.started_at
                FROM findings f
                JOIN scan_runs r ON f.run_id = r.id
                WHERE f.accepted_at IS NULL
                ORDER BY f.id DESC
                LIMIT ?
                """,
                (limit,),
            )
            return [dict(row) for row in cursor.fetchall()]

    def accept_finding(self, finding_id: int, user: str = "operator") -> bool:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                UPDATE findings
                SET accepted_by = ?, accepted_at = ?
                WHERE id = ? AND accepted_at IS NULL
                """,
                (user, time.time(), finding_id),
            )
            updated = cursor.rowcount > 0
        if updated:
            self.audit.append_event("FINDING_ACCEPTED", {"finding_id": finding_id, "user": user})
        return updated

    # ------------------ Intel Cache (24h TTL default) ------------------

    def cache_intel(
        self,
        file_hash: Optional[str] = None,
        provider: str = "",
        verdict: str = "",
        detections: int = 0,
        total_engines: int = 0,
        raw_json: Optional[Dict[str, Any]] = None,
        ttl_seconds: int = 86400,
        hash_val: Optional[str] = None,
    ) -> None:
        target_hash = (file_hash or hash_val or "").strip().lower()
        if not target_hash:
            return
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO intel_cache (
                    hash, provider, verdict, detections, total_engines, fetched_at, ttl_seconds, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target_hash,
                    provider,
                    verdict,
                    detections,
                    total_engines,
                    time.time(),
                    ttl_seconds,
                    json.dumps(raw_json or {}),
                ),
            )

    def get_cached_intel(
        self,
        file_hash: Optional[str] = None,
        max_age_seconds: Optional[int] = None,
        hash_val: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        target_hash = (file_hash or hash_val or "").strip().lower()
        if not target_hash:
            return None
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM intel_cache WHERE hash = ?", (target_hash,))
            row = cursor.fetchone()
            if not row:
                return None

            age = time.time() - row["fetched_at"]
            max_ttl = max_age_seconds if max_age_seconds is not None else row["ttl_seconds"]
            if age > max_ttl:
                return None

            return {
                "hash": row["hash"],
                "provider": row["provider"],
                "verdict": row["verdict"],
                "detections": row["detections"],
                "total_engines": row["total_engines"],
                "fetched_at": row["fetched_at"],
                "raw_json": json.loads(row["raw_json"]) if row["raw_json"] else {},
            }

    # ------------------ Known Hashes ------------------

    def import_hash_file(self, file_path: Union[str, Path]) -> Tuple[int, int]:
        p = Path(file_path).expanduser().resolve()
        if not p.exists():
            return 0, 0
        now = time.time()
        rows: List[Tuple[str, str, float]] = []
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split()
                if not parts:
                    continue
                h = parts[0].strip().lower()
                fname = parts[1].strip() if len(parts) > 1 else ""
                rows.append((h, fname, now))
        if not rows:
            return 0, 0
        with self.get_connection() as conn:
            before = conn.execute("SELECT COUNT(*) FROM known_hashes").fetchone()[0]
            conn.executemany(
                "INSERT OR IGNORE INTO known_hashes (hash, file_name, added_at) VALUES (?, ?, ?)",
                rows,
            )
            after = conn.execute("SELECT COUNT(*) FROM known_hashes").fetchone()[0]
        imported = after - before
        return imported, len(rows) - imported

    def check_known_hash(self, file_hash: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM known_hashes WHERE hash = ?", (file_hash.lower(),))
            row = cursor.fetchone()
            return dict(row) if row else None
