"""Unit tests for fim.intel (mocked HTTP only — never hits real APIs)."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fim.baseline import ConfigManager
from fim.intel import (
    MalwareBazaarClient,
    TokenBucketRateLimiter,
    Verdict,
    VirusTotalClient,
)
from fim.ledger import DatabaseManager


def _mock_urlopen_response(payload: dict, status: int = 200):
    mock_resp = MagicMock()
    mock_resp.getcode.return_value = status
    mock_resp.status = status
    mock_resp.read.return_value = json.dumps(payload).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False
    return mock_resp


class TestIntel(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = ConfigManager(str(Path(self.tmp) / "config.json"))
        self.cfg.set("database.path", str(Path(self.tmp) / "fim.db"))
        self.db = DatabaseManager(self.cfg.db_path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_virustotal_lookup_and_24h_sqlite_cache(self):
        vt_payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 12,
                        "suspicious": 1,
                        "undetected": 50,
                        "harmless": 5,
                    },
                    "last_analysis_results": {
                        "EngineA": {"category": "malicious", "result": "Trojan.Test"}
                    },
                    "tags": ["trojan"],
                }
            }
        }
        client = VirusTotalClient(api_key="fake-test-key", config=self.cfg, db=self.db)
        test_hash = "a" * 64

        with patch("urllib.request.urlopen", return_value=_mock_urlopen_response(vt_payload)) as mock_open:
            first = client.query_hash(test_hash)
            self.assertEqual(first.verdict, Verdict.MALICIOUS)
            self.assertEqual(first.malicious_count, 12)
            self.assertFalse(first.cached)
            self.assertEqual(mock_open.call_count, 1)

            # Second query hits SQLite cache — no HTTP request
            second = client.query_hash(test_hash)
            self.assertEqual(second.verdict, Verdict.MALICIOUS)
            self.assertTrue(second.cached)
            self.assertEqual(mock_open.call_count, 1)

    def test_virustotal_no_api_key(self):
        client = VirusTotalClient(api_key="", config=self.cfg, db=self.db)
        rep = client.query_hash("b" * 64)
        self.assertEqual(rep.verdict, Verdict.UNKNOWN)
        self.assertEqual(rep.status, "NO_API_KEY")

    def test_malwarebazaar_malicious_lookup(self):
        mb_payload = {
            "query_status": "ok",
            "data": [{"signature": "AgentTesla", "tags": ["stealer"], "file_type": "exe"}],
        }
        client = MalwareBazaarClient(config=self.cfg, db=self.db)
        test_hash = "c" * 64

        with patch("urllib.request.urlopen", return_value=_mock_urlopen_response(mb_payload)) as mock_open:
            rep = client.query_hash(test_hash)
            self.assertEqual(rep.verdict, Verdict.MALICIOUS)
            self.assertEqual(rep.threat_names, ["AgentTesla"])
            self.assertEqual(mock_open.call_count, 1)

            cached_rep = client.query_hash(test_hash)
            self.assertTrue(cached_rep.cached)
            self.assertEqual(mock_open.call_count, 1)

    def test_token_bucket_rate_limiter(self):
        limiter = TokenBucketRateLimiter(requests_per_minute=60.0, burst=1.0)
        self.assertTrue(limiter.acquire(block=False))
        self.assertFalse(limiter.acquire(block=False))


if __name__ == "__main__":
    unittest.main()
