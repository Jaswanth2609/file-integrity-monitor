"""
Threat Intelligence Engine for FIM (stdlib-only).
Supports VirusTotal API v3, MalwareBazaar (abuse.ch), and CIRCL Hashlookup,
with 24-hour SQLite caching and thread-safe token-bucket rate limiting.
Never uploads file contents — only hashes are queried externally.
"""

import json
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from .baseline import ConfigManager
from .ledger import DatabaseManager

logger = logging.getLogger("fim.intel")


class Verdict(str, Enum):
    CLEAN = "CLEAN"
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"


@dataclass
class IntelReport:
    provider: str
    query_hash: str
    verdict: Verdict
    malicious_count: int = 0
    suspicious_count: int = 0
    total_engines: int = 0
    threat_names: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    cached: bool = False
    details: Dict[str, Any] = field(default_factory=dict)
    status: str = "SUCCESS"

    @property
    def detection_ratio(self) -> str:
        if self.total_engines > 0:
            return f"{self.malicious_count}/{self.total_engines}"
        return "0/0"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "query_hash": self.query_hash,
            "verdict": self.verdict.value,
            "malicious_count": self.malicious_count,
            "suspicious_count": self.suspicious_count,
            "total_engines": self.total_engines,
            "detection_ratio": self.detection_ratio,
            "threat_names": self.threat_names,
            "tags": self.tags,
            "cached": self.cached,
            "status": self.status,
            "details": self.details,
        }


class BaseIntelProvider(ABC):
    """Abstract interface for threat intelligence feeds."""

    def __init__(self, name: str):
        self.name = name

    @abstractmethod
    def query_hash(self, hash_val: str) -> IntelReport:
        """Queries the provider for reputation data on a given hash."""


class TokenBucketRateLimiter:
    """Thread-safe token-bucket rate limiter."""

    def __init__(self, requests_per_minute: float = 4.0, burst: float = 1.0):
        self.capacity = burst
        self.tokens = burst
        self.rate = max(requests_per_minute, 0.001) / 60.0
        self.last_update = time.time()
        self.lock = threading.Lock()

    def acquire(self, block: bool = True, timeout: Optional[float] = None) -> bool:
        start = time.time()
        while True:
            with self.lock:
                now = time.time()
                elapsed = now - self.last_update
                self.last_update = now
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)

                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return True
                if not block:
                    return False

                sleep_time = (1.0 - self.tokens) / self.rate

            if timeout is not None and (time.time() - start + sleep_time) > timeout:
                return False
            time.sleep(min(sleep_time, 0.5))


class QuotaTracker:
    """Tracks daily request quota to prevent API exhaustion."""

    def __init__(self, daily_limit: int = 500):
        self.daily_limit = daily_limit
        self.count = 0
        self.day_start = self._current_day()
        self.lock = threading.Lock()

    def _current_day(self) -> int:
        return int(time.time() // 86400)

    def can_request(self) -> bool:
        with self.lock:
            today = self._current_day()
            if today != self.day_start:
                self.day_start = today
                self.count = 0
            return self.count < self.daily_limit

    def record_request(self) -> None:
        with self.lock:
            today = self._current_day()
            if today != self.day_start:
                self.day_start = today
                self.count = 0
            self.count += 1

    @property
    def remaining(self) -> int:
        with self.lock:
            return max(0, self.daily_limit - self.count)


class VirusTotalClient(BaseIntelProvider):
    """VirusTotal API v3 client using stdlib urllib with 24h cache and rate limiting."""

    BASE_URL = "https://www.virustotal.com/api/v3/files/"

    def __init__(
        self,
        api_key: Optional[str] = None,
        config: Optional[ConfigManager] = None,
        db: Optional[DatabaseManager] = None,
    ):
        super().__init__("VirusTotal")
        self.config = config or ConfigManager()
        self.api_key = api_key if api_key is not None else self.config.vt_api_key
        self.db = db or DatabaseManager(self.config.db_path)

        rpm = float(self.config.get("virustotal.rate_limit_rpm", 4))
        self.rate_limiter = TokenBucketRateLimiter(requests_per_minute=rpm)
        self.quota_tracker = QuotaTracker(
            daily_limit=int(self.config.get("virustotal.max_daily_requests", 500))
        )
        self.timeout = int(self.config.get("virustotal.timeout_seconds", 15))
        self.max_retries = int(self.config.get("virustotal.max_retries", 3))
        self.cache_ttl = int(self.config.get("virustotal.cache_ttl_hours", 24)) * 3600

    def query_hash(self, hash_val: str, use_cache: bool = True) -> IntelReport:
        clean_hash = hash_val.strip().lower()

        if use_cache:
            cached = self.db.get_cached_intel(clean_hash, max_age_seconds=self.cache_ttl)
            if cached and cached.get("provider") == self.name:
                v_str = cached.get("verdict", "UNKNOWN")
                raw_j = cached.get("raw_json", {})
                return IntelReport(
                    provider=self.name,
                    query_hash=clean_hash,
                    verdict=(
                        Verdict(v_str) if v_str in Verdict._value2member_map_ else Verdict.UNKNOWN
                    ),
                    malicious_count=cached.get("detections", 0),
                    suspicious_count=(
                        raw_j.get("suspicious_count", 0) if isinstance(raw_j, dict) else 0
                    ),
                    total_engines=cached.get("total_engines", 0),
                    threat_names=raw_j.get("threat_names", []) if isinstance(raw_j, dict) else [],
                    tags=raw_j.get("tags", []) if isinstance(raw_j, dict) else [],
                    cached=True,
                    details=raw_j if isinstance(raw_j, dict) else {},
                    status="SUCCESS",
                )

        if not self.api_key:
            return IntelReport(
                provider=self.name,
                query_hash=clean_hash,
                verdict=Verdict.UNKNOWN,
                status="NO_API_KEY",
                details={"error": "VirusTotal API key not configured."},
            )

        if not self.quota_tracker.can_request():
            return IntelReport(
                provider=self.name,
                query_hash=clean_hash,
                verdict=Verdict.UNKNOWN,
                status="QUOTA_EXCEEDED",
                details={"error": "Daily VirusTotal request quota reached."},
            )

        self.rate_limiter.acquire(block=True)
        self.quota_tracker.record_request()

        url = f"{self.BASE_URL}{clean_hash}"
        headers = {"x-apikey": self.api_key, "User-Agent": "FIM-ZeroDep/3.0"}
        raw_data: Optional[Dict[str, Any]] = None

        for attempt in range(self.max_retries):
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    status_code = resp.getcode()
                    if status_code == 200:
                        raw_data = json.loads(resp.read().decode("utf-8"))
                        break
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    report = IntelReport(
                        provider=self.name,
                        query_hash=clean_hash,
                        verdict=Verdict.UNKNOWN,
                        status="NOT_FOUND",
                        details={"message": "Hash not found in VirusTotal database."},
                    )
                    self.db.cache_intel(
                        clean_hash, self.name, "UNKNOWN", 0, 0, report.details, self.cache_ttl
                    )
                    return report
                if e.code in (401, 403):
                    return IntelReport(
                        provider=self.name,
                        query_hash=clean_hash,
                        verdict=Verdict.UNKNOWN,
                        status="AUTH_ERROR",
                        details={"error": "Invalid API key or unauthorized access."},
                    )
                if e.code == 429:
                    time.sleep(2**attempt + 1)
                    continue
                return IntelReport(
                    provider=self.name,
                    query_hash=clean_hash,
                    verdict=Verdict.UNKNOWN,
                    status="HTTP_ERROR",
                    details={"error": f"HTTP {e.code}"},
                )
            except Exception as e:
                if attempt == self.max_retries - 1:
                    return IntelReport(
                        provider=self.name,
                        query_hash=clean_hash,
                        verdict=Verdict.UNKNOWN,
                        status="NETWORK_ERROR",
                        details={"error": str(e)},
                    )
                time.sleep(1.0)

        if not raw_data or "data" not in raw_data:
            return IntelReport(
                provider=self.name,
                query_hash=clean_hash,
                verdict=Verdict.UNKNOWN,
                status="NO_DATA",
            )

        attr = raw_data.get("data", {}).get("attributes", {})
        stats = attr.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        harmless = stats.get("harmless", 0)
        total_engines = malicious + suspicious + undetected + harmless

        results = attr.get("last_analysis_results", {})
        threat_names = [
            f"{eng}: {res.get('result')}"
            for eng, res in results.items()
            if res.get("category") == "malicious" and res.get("result")
        ]
        tags = attr.get("tags", [])

        if malicious >= 3:
            verdict = Verdict.MALICIOUS
        elif malicious >= 1 or suspicious >= 2:
            verdict = Verdict.SUSPICIOUS
        elif total_engines > 0 and malicious == 0 and suspicious == 0:
            verdict = Verdict.SAFE
        else:
            verdict = Verdict.UNKNOWN

        report = IntelReport(
            provider=self.name,
            query_hash=clean_hash,
            verdict=verdict,
            malicious_count=malicious,
            suspicious_count=suspicious,
            total_engines=total_engines,
            threat_names=threat_names[:10],
            tags=tags,
            details=stats,
            status="SUCCESS",
        )
        self.db.cache_intel(
            file_hash=clean_hash,
            provider=self.name,
            verdict=verdict.value,
            detections=malicious,
            total_engines=total_engines,
            raw_json=report.to_dict(),
            ttl_seconds=self.cache_ttl,
        )
        return report


class MalwareBazaarClient(BaseIntelProvider):
    """Client for abuse.ch MalwareBazaar hash lookup API using stdlib urllib."""

    API_URL = "https://mb-api.abuse.ch/api/v1/"

    def __init__(
        self, config: Optional[ConfigManager] = None, db: Optional[DatabaseManager] = None
    ):
        super().__init__("MalwareBazaar")
        self.config = config or ConfigManager()
        self.db = db or DatabaseManager(self.config.db_path)
        self.timeout = int(self.config.get("malwarebazaar.timeout_seconds", 10))
        self.cache_ttl = int(self.config.get("database.cache_ttl_hours", 24)) * 3600

    def query_hash(self, hash_val: str, use_cache: bool = True) -> IntelReport:
        clean_hash = hash_val.strip().lower()

        if use_cache:
            cached = self.db.get_cached_intel(clean_hash, max_age_seconds=self.cache_ttl)
            if cached and cached.get("provider") == self.name:
                v_str = cached.get("verdict", "UNKNOWN")
                return IntelReport(
                    provider=self.name,
                    query_hash=clean_hash,
                    verdict=(
                        Verdict(v_str) if v_str in Verdict._value2member_map_ else Verdict.UNKNOWN
                    ),
                    malicious_count=cached.get("detections", 0),
                    total_engines=cached.get("total_engines", 0),
                    cached=True,
                    details=cached.get("raw_json", {}),
                    status="SUCCESS",
                )

        try:
            data = urllib.parse.urlencode({"query": "get_info", "hash": clean_hash}).encode("utf-8")
            req = urllib.request.Request(
                self.API_URL,
                data=data,
                headers={"User-Agent": "FIM-ZeroDep/3.0"},
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))

            if body.get("query_status", "") == "ok":
                items = body.get("data", [])
                sig = items[0].get("signature", "Malware") if items else "Malware"
                tags = items[0].get("tags", []) if items else []
                report = IntelReport(
                    provider=self.name,
                    query_hash=clean_hash,
                    verdict=Verdict.MALICIOUS,
                    malicious_count=1,
                    total_engines=1,
                    threat_names=[sig],
                    tags=tags or [],
                    details={
                        "signature": sig,
                        "file_type": items[0].get("file_type") if items else "",
                    },
                    status="SUCCESS",
                )
                self.db.cache_intel(
                    clean_hash, self.name, "MALICIOUS", 1, 1, report.to_dict(), self.cache_ttl
                )
                return report

            return IntelReport(
                provider=self.name,
                query_hash=clean_hash,
                verdict=Verdict.UNKNOWN,
                status="NOT_FOUND",
            )
        except Exception as e:
            return IntelReport(
                provider=self.name,
                query_hash=clean_hash,
                verdict=Verdict.UNKNOWN,
                status="ERROR",
                details={"error": str(e)},
            )


class ThreatIntelAggregator:
    """Multi-source threat intelligence pipeline (Local DB + VirusTotal + MalwareBazaar + CIRCL)."""

    def __init__(
        self, config: Optional[ConfigManager] = None, db: Optional[DatabaseManager] = None
    ):
        self.config = config or ConfigManager()
        self.db = db or DatabaseManager(self.config.db_path)
        self.vt = VirusTotalClient(config=self.config, db=self.db)
        self.mb = MalwareBazaarClient(config=self.config, db=self.db)

    def query_hash(self, hash_val: str) -> IntelReport:
        clean_hash = hash_val.strip().lower()

        known = self.db.check_known_hash(clean_hash)
        if known:
            return IntelReport(
                provider="Local Threat Signature DB",
                query_hash=clean_hash,
                verdict=Verdict.MALICIOUS,
                malicious_count=1,
                total_engines=1,
                threat_names=[known.get("threat_type", "Malware")],
                details={
                    "file_name": known.get("file_name"),
                    "source": known.get("source", "Local DB"),
                },
                status="SUCCESS",
            )

        if self.vt.api_key:
            return self.vt.query_hash(clean_hash)

        if self.config.get("malwarebazaar.enabled", True):
            mb_report = self.mb.query_hash(clean_hash)
            if mb_report.verdict == Verdict.MALICIOUS:
                return mb_report

        try:
            algo = (
                "sha256" if len(clean_hash) == 64 else ("md5" if len(clean_hash) == 32 else "sha1")
            )
            url = f"https://hashlookup.circl.lu/lookup/{algo}/{clean_hash}"
            req = urllib.request.Request(url, headers={"User-Agent": "FIM-ZeroDep/3.0"})
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    return IntelReport(
                        provider="CIRCL Hashlookup (NSRL)",
                        query_hash=clean_hash,
                        verdict=Verdict.SAFE if "NSRL" in str(data) else Verdict.SUSPICIOUS,
                        malicious_count=0,
                        total_engines=1,
                        details=data,
                        status="SUCCESS",
                    )
        except Exception:
            pass

        return IntelReport(
            provider="Threat Intel Engine (Local DB + MalwareBazaar + CIRCL)",
            query_hash=clean_hash,
            verdict=Verdict.UNKNOWN,
            malicious_count=0,
            total_engines=0,
            status="NOT_INDEXED",
            details={
                "advisory": (
                    "Hash has not been previously submitted or analyzed in public feeds. "
                    "Configure VT_API_KEY for VirusTotal v3 analysis."
                )
            },
        )
