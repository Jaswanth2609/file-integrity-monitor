"""Unit tests for fim.checker (ADDED/MODIFIED/DELETED/PERMISSION/RENAMED + rules.json + MITRE)."""

import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from fim.baseline import BaselineManager, ConfigManager
from fim.checker import ChangeType, IntegrityComparator, RuleEngine, Severity
from fim.ledger import DatabaseManager


class TestChecker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.watch_dir = Path(self.tmp) / "watched"
        self.watch_dir.mkdir()
        self.f_txt = self.watch_dir / "notes.txt"
        self.f_sh = self.watch_dir / "deploy.sh"
        self.f_del = self.watch_dir / "remove_me.txt"
        self.f_txt.write_text("hello world", encoding="utf-8")
        self.f_sh.write_text("#!/bin/sh\necho deploy\n", encoding="utf-8")
        self.f_del.write_text("to be deleted", encoding="utf-8")

        self.cfg = ConfigManager(str(Path(self.tmp) / "config.json"))
        self.cfg.set("database.path", str(Path(self.tmp) / "fim.db"))
        self.cfg.set("app.secret_key", "S3cur3!K9xP2mQ7rL4vW8zB1nD5fH0j")
        self.db = DatabaseManager(self.cfg.db_path)
        self.bm = BaselineManager(self.cfg, self.db)
        self.comp = IntegrityComparator(self.cfg, self.db)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_clean_check_exit_0(self):
        self.bm.create_baseline("clean", [self.watch_dir])
        summary = self.comp.check_baseline("clean")
        self.assertEqual(summary.exit_code, 0)
        self.assertFalse(summary.has_changes)

    def test_detects_modified_added_deleted(self):
        self.bm.create_baseline("p1", [self.watch_dir])
        self.f_sh.write_text("#!/bin/sh\necho tampered\n", encoding="utf-8")
        self.f_del.unlink()
        (self.watch_dir / "new_file.txt").write_text("created later", encoding="utf-8")

        summary = self.comp.check_baseline("p1")
        self.assertEqual(summary.exit_code, 1)
        by_type = {f.change_type for f in summary.findings}
        self.assertIn(ChangeType.MODIFIED, by_type)
        self.assertIn(ChangeType.DELETED, by_type)
        self.assertIn(ChangeType.ADDED, by_type)

        mod_finding = next(f for f in summary.findings if f.change_type == ChangeType.MODIFIED)
        self.assertEqual(mod_finding.severity, Severity.CRITICAL)
        self.assertEqual(mod_finding.attack_id, "T1565")
        self.assertIsNotNone(mod_finding.old_hash)
        self.assertIsNotNone(mod_finding.new_hash)
        self.assertNotEqual(mod_finding.old_hash, mod_finding.new_hash)

    def test_detects_renamed(self):
        self.bm.create_baseline("ren", [self.watch_dir])
        self.f_txt.rename(self.watch_dir / "moved.txt")

        summary = self.comp.check_baseline("ren")
        self.assertEqual(summary.exit_code, 1)
        self.assertEqual(summary.renamed_count, 1)
        ren = next(f for f in summary.findings if f.change_type == ChangeType.RENAMED)
        self.assertEqual(ren.attack_id, "T1036")

    def test_detects_permission_changed(self):
        self.bm.create_baseline("perm", [self.watch_dir])
        os.chmod(self.f_txt, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)

        summary = self.comp.check_baseline("perm")
        self.assertEqual(summary.exit_code, 1)
        perm_findings = [f for f in summary.findings if f.change_type == ChangeType.PERMISSION_CHANGED]
        self.assertEqual(len(perm_findings), 1)
        self.assertEqual(perm_findings[0].attack_id, "T1222")

    def test_loads_rules_json(self):
        rules_path = Path(__file__).resolve().parent.parent / "config" / "rules.json"
        engine = RuleEngine(rules_path)
        self.assertGreater(len(engine.custom_rules), 0)
        sev, attack_id, _ = engine.classify_change("/etc/shadow", ChangeType.MODIFIED)
        self.assertEqual(sev, Severity.CRITICAL)
        self.assertEqual(attack_id, "T1565")


if __name__ == "__main__":
    unittest.main()
