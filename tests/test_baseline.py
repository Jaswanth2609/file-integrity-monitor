"""Unit tests for fim.baseline (HMAC-SHA256 signing, hashing, config, diff, migration)."""

import hashlib
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from fim.baseline import (
    BaselineManager,
    BaselineTamperedError,
    ConfigManager,
    HashEngine,
    validate_secret_entropy,
)
from fim.ledger import DatabaseManager


class TestBaseline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.watch_dir = Path(self.tmp) / "watched"
        self.watch_dir.mkdir()
        (self.watch_dir / "a.txt").write_text("alpha content", encoding="utf-8")
        (self.watch_dir / "b.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")

        self.cfg = ConfigManager(str(Path(self.tmp) / "config.json"))
        self.cfg.set("database.path", str(Path(self.tmp) / "fim.db"))
        self.cfg.set("app.secret_key", "S3cur3!K9xP2mQ7rL4vW8zB1nD5fH0j")
        self.db = DatabaseManager(self.cfg.db_path)
        self.mgr = BaselineManager(self.cfg, self.db)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_create_and_load_signed_baseline(self):
        manifest = self.mgr.create_baseline("t1", [self.watch_dir])
        self.assertEqual(len(manifest.files), 2)
        self.assertEqual(len(manifest.signature), 64)  # HMAC-SHA256 hex

        loaded = self.mgr.load_baseline("t1", verify=True)
        self.assertEqual(loaded.name, "t1")
        self.assertEqual(loaded.signature, manifest.signature)

    def test_tampered_baseline_raises_error(self):
        self.mgr.create_baseline("t_tamper", [self.watch_dir])
        with self.db.get_connection() as conn:
            conn.execute("UPDATE baseline_files SET hash = 'deadbeef' WHERE path LIKE '%a.txt'")
        with self.assertRaises(BaselineTamperedError):
            self.mgr.load_baseline("t_tamper", verify=True)

    def test_hash_engine_sha256(self):
        p = self.watch_dir / "a.txt"
        res = HashEngine().hash_single_file(p)
        expected = hashlib.sha256(b"alpha content").hexdigest()
        self.assertEqual(res.sha256, expected)
        self.assertIsNone(res.error)

    def test_diff_baselines(self):
        self.mgr.create_baseline("v1", [self.watch_dir])
        (self.watch_dir / "a.txt").write_text("modified alpha", encoding="utf-8")
        (self.watch_dir / "c.txt").write_text("new file", encoding="utf-8")
        self.mgr.create_baseline("v2", [self.watch_dir])

        diff = self.mgr.diff_baselines("v1", "v2")
        self.assertEqual(diff["added_count"], 1)
        self.assertEqual(diff["modified_count"], 1)
        self.assertEqual(diff["deleted_count"], 0)

    def test_key_rotation_migration(self):
        old_key = "S3cur3!K9xP2mQ7rL4vW8zB1nD5fH0j"
        new_key = "N3wK3y!X7cV9bN2mQ4wE6rT8yU1iO3p"
        self.mgr.create_baseline("mig", [self.watch_dir])

        self.cfg.set("app.secret_key", new_key)
        with self.assertRaises(BaselineTamperedError):
            self.mgr.load_baseline("mig", verify=True)

        self.assertTrue(self.mgr.migrate_baseline("mig", old_key=old_key))
        loaded = self.mgr.load_baseline("mig", verify=True)
        self.assertEqual(loaded.key_fingerprint, self.mgr.calculate_key_fingerprint(new_key))

    def test_fimignore_excludes_matching_files(self):
        (self.watch_dir / "ignore.bak").write_text("skip me", encoding="utf-8")
        (self.watch_dir / ".fimignore").write_text("*.bak\n", encoding="utf-8")
        files = self.mgr.collect_files([self.watch_dir])
        names = {f.name for f in files}
        self.assertNotIn("ignore.bak", names)
        self.assertIn("a.txt", names)

    def test_entropy_validation(self):
        ok, _ = validate_secret_entropy("weak")
        self.assertFalse(ok)
        ok, _ = validate_secret_entropy("a" * 32)
        self.assertFalse(ok)
        ok, _ = validate_secret_entropy(os.urandom(24).hex())
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
