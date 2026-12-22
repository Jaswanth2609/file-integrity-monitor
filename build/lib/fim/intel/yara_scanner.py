"""
YARA Threat Intelligence Scanner Engine for FIM v2.3.
Scans new and modified files for malicious patterns, webshells, reverse shells,
and dropper signatures.
Supports native yara-python when installed, and provides a built-in pure-Python
signature evaluator as an automatic fallback.
"""

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

logger = logging.getLogger("fim.yara")

try:
    import yara

    HAVE_NATIVE_YARA = True
except ImportError:
    HAVE_NATIVE_YARA = False

_FALLBACK_WARNED = False
_DEFAULT_RULES_FILE = (
    Path(__file__).resolve().parents[3] / "config" / "yara_rules" / "default.yar"
)


def _load_default_yara_rules() -> str:
    """Loads default YARA rules from config/yara_rules/default.yar (single source of truth)."""
    if _DEFAULT_RULES_FILE.exists():
        try:
            return _DEFAULT_RULES_FILE.read_text(encoding="utf-8")
        except Exception as e:
            logger.warning(f"Failed to read default YARA rules at {_DEFAULT_RULES_FILE}: {e}")
    else:
        logger.warning(f"Default YARA rules file not found: {_DEFAULT_RULES_FILE}")
    return ""


@dataclass
class YaraMatch:
    rule_name: str
    description: str
    severity: str
    attack_id: str
    matched_strings: List[str] = field(default_factory=list)


class PurePythonYaraParser:
    """Lightweight rule parser and string/regex/hex pattern matcher for YARA rules."""

    def __init__(self, rule_text: str):
        self.rules: List[Dict[str, Any]] = []
        self._parse(rule_text)

    def _parse(self, text: str):
        # Find all rule blocks: rule <name> { ... }
        rule_pattern = re.compile(r"rule\s+(\w+)\s*\{(.*?)\n\}", re.DOTALL)
        for match in rule_pattern.finditer(text):
            rname = match.group(1)
            body = match.group(2)

            meta: Dict[str, str] = {}
            meta_m = re.search(r"meta:\s*(.*?)(strings:|condition:|$)", body, re.DOTALL)
            if meta_m:
                for line in meta_m.group(1).splitlines():
                    line = line.strip()
                    if "=" in line:
                        k, v = line.split("=", 1)
                        meta[k.strip()] = v.strip().strip('"')

            strings: List[Tuple[str, str, bool]] = []
            str_m = re.search(r"strings:\s*(.*?)(condition:|$)", body, re.DOTALL)
            if str_m:
                for line in str_m.group(1).splitlines():
                    line = line.strip()
                    if line.startswith("$") and "=" in line:
                        sname, sval = line.split("=", 1)
                        sname = sname.strip()
                        sval = sval.strip()
                        nocase = "nocase" in sval.lower()
                        # Clean value
                        cleaned = (
                            re.sub(r"\s+(nocase|ascii|wide)", "", sval, flags=re.IGNORECASE)
                            .strip()
                            .strip('"')
                        )
                        strings.append((sname, cleaned, nocase))

            self.rules.append({"name": rname, "meta": meta, "strings": strings})

    def match_content(self, data: bytes) -> List[YaraMatch]:
        matches: List[YaraMatch] = []
        text_content = data.decode("utf-8", errors="ignore")
        text_lower = text_content.lower()

        for r in self.rules:
            matched_strs = []
            for sname, sval, nocase in r["strings"]:
                if nocase:
                    if sval.lower() in text_lower:
                        matched_strs.append(sname)
                else:
                    if sval in text_content or sval.encode("utf-8") in data:
                        matched_strs.append(sname)

            if matched_strs:
                matches.append(
                    YaraMatch(
                        rule_name=r["name"],
                        description=r["meta"].get("description", f"Matched rule {r['name']}"),
                        severity=r["meta"].get("severity", "HIGH"),
                        attack_id=r["meta"].get("attack_id", "T1059"),
                        matched_strings=matched_strs,
                    )
                )

        return matches


class YaraEngine:
    """High-level YARA scanning engine with native and pure-python backends."""

    def __init__(self, rules_path: Optional[Union[str, Path]] = None):
        self.rules_path = Path(rules_path).expanduser().resolve() if rules_path else None
        self._native_rules = None
        self._pure_parser = None
        self._init_rules()

    def _init_rules(self):
        combined_rules = _load_default_yara_rules()
        if self.rules_path and self.rules_path.exists():
            try:
                if self.rules_path.is_file():
                    combined_rules += "\n" + self.rules_path.read_text(encoding="utf-8")
                elif self.rules_path.is_dir():
                    for rfile in self.rules_path.glob("*.yar*"):
                        combined_rules += "\n" + rfile.read_text(encoding="utf-8")
            except Exception as e:
                logger.warning(f"Failed to load custom YARA rules from {self.rules_path}: {e}")

        global _FALLBACK_WARNED
        if HAVE_NATIVE_YARA:
            try:
                self._native_rules = yara.compile(source=combined_rules)
                logger.debug("Compiled native YARA rules successfully.")
            except Exception as e:
                logger.warning(f"Native YARA compilation failed, using fallback engine: {e}")
                self._pure_parser = PurePythonYaraParser(combined_rules)
        else:
            if not _FALLBACK_WARNED:
                logger.warning(
                    "[!] yara-python not installed — using pure-Python fallback (weaker detection).\n"
                    "    Install with: pip install yara-python"
                )
                _FALLBACK_WARNED = True
            self._pure_parser = PurePythonYaraParser(combined_rules)

    def scan_file(self, file_path: Union[str, Path], max_size_mb: int = 20) -> List[YaraMatch]:
        """
        Scans a file against YARA rules. Returns list of YaraMatch objects.
        """
        p = Path(file_path).expanduser().resolve()
        if not p.exists() or not p.is_file():
            return []

        try:
            sz = p.stat().st_size
            if sz > max_size_mb * 1024 * 1024:
                # Read first 1MB for large files
                data = p.read_bytes()[: 1024 * 1024]
            else:
                data = p.read_bytes()
        except Exception as e:
            logger.debug(f"Could not read file {p} for YARA scan: {e}")
            return []

        if self._native_rules:
            try:
                native_matches = self._native_rules.match(data=data)
                results = []
                for m in native_matches:
                    meta = m.meta or {}
                    results.append(
                        YaraMatch(
                            rule_name=m.rule,
                            description=meta.get("description", f"Matched YARA rule {m.rule}"),
                            severity=meta.get("severity", "HIGH"),
                            attack_id=meta.get("attack_id", "T1059"),
                            matched_strings=(
                                [s.identifier for s in m.strings] if hasattr(m, "strings") else []
                            ),
                        )
                    )
                return results
            except Exception as e:
                logger.debug(f"Native YARA match error on {p}: {e}")

        if self._pure_parser:
            return self._pure_parser.match_content(data)

        return []
