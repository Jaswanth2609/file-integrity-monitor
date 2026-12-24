"""File Integrity Monitor (FIM) — zero-dependency Python stdlib package."""

__version__ = "3.0.0"

from .alerts import AlertManager
from .baseline import (
    BaselineEntry,
    BaselineManager,
    BaselineManifest,
    BaselineTamperedError,
    ConfigManager,
    ConfigurationError,
    FIMError,
    FileNotFoundError_,
    HashEngine,
    HashResult,
    PermissionDeniedError,
)
from .checker import (
    ChangeType,
    Finding,
    IntegrityComparator,
    LiveMonitor,
    RuleEngine,
    Severity,
    VerificationSummary,
)
from .intel import MalwareBazaarClient, ThreatIntelAggregator, TokenBucketRateLimiter, VirusTotalClient
from .ledger import AuditChain, DatabaseManager
from .report import ReportGenerator

__all__ = [
    "__version__",
    "AlertManager",
    "AuditChain",
    "BaselineEntry",
    "BaselineManager",
    "BaselineManifest",
    "BaselineTamperedError",
    "ChangeType",
    "ConfigManager",
    "ConfigurationError",
    "DatabaseManager",
    "FIMError",
    "FileNotFoundError_",
    "Finding",
    "HashEngine",
    "HashResult",
    "IntegrityComparator",
    "LiveMonitor",
    "MalwareBazaarClient",
    "PermissionDeniedError",
    "ReportGenerator",
    "RuleEngine",
    "Severity",
    "ThreatIntelAggregator",
    "TokenBucketRateLimiter",
    "VerificationSummary",
    "VirusTotalClient",
]
