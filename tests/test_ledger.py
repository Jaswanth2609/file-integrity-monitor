"""Unit tests for fim.ledger (append-only SHA-256 hash-chained SQLite audit log)."""

import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fim.ledger import AuditChain, DatabaseManager


class TestLedger(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.audit_db = Path(self.tmp) / "audit.db"
        self.chain = AuditChain(conn_or_path=self.audit_db)

    def tearDown(self):
        self.chain.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_append_and_verify_chain(self):
        id1 = self.chain.append_event("BASELINE_CREATED", {"name": "prod"})
        id2 = self.chain.append_event("SCAN_RUN_COMPLETED", {"changes": 0})
        self.assertGreater(id2, id1)

        valid, msg, count = self.chain.verify_integrity()
        self.assertTrue(valid)
        self.assertIsNone(msg)
        self.assertEqual(count, 2)

    def test_detects_tampered_record(self):
        self.chain.append_event("EVENT_A", {"k": "v1"})
        self.chain.append_event("EVENT_B", {"k": "v2"})

        conn = sqlite3.connect(str(self.audit_db))
        conn.execute("UPDATE audit_log SET details_json = '{\"k\": \"forged\"}' WHERE id = 1")
        conn.commit()
        conn.close()

        valid, msg, _ = self.chain.verify_integrity()
        self.assertFalse(valid)
        self.assertIn("tampering", msg.lower())

    def test_detects_truncation_via_anchor(self):
        self.chain.append_event("EVENT_1", {"i": 1})
        self.chain.append_event("EVENT_2", {"i": 2})

        conn = sqlite3.connect(str(self.audit_db))
        conn.execute("DELETE FROM audit_log WHERE id = 2")
        conn.commit()
        conn.close()

        valid, msg, _ = self.chain.verify_integrity()
        self.assertFalse(valid)
        self.assertIn("truncation", msg.lower())

    def test_database_manager_intel_cache_ttl(self):
        db = DatabaseManager(Path(self.tmp) / "main.db")
        db.cache_intel("d" * 64, "VirusTotal", "SAFE", 0, 70, {"ok": True}, ttl_seconds=86400)
        hit = db.get_cached_intel("d" * 64)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["verdict"], "SAFE")

        expired = db.get_cached_intel("d" * 64, max_age_seconds=-1)
        self.assertIsNone(expired)


if __name__ == "__main__":
    unittest.main()
