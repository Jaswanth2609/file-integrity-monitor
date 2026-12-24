#!/usr/bin/env python3
"""
Entry point for File Integrity Monitor (FIM) — zero-dependency stdlib-only tool.
Provides CLI argument parsing and the interactive terminal menu.
"""

import argparse
import getpass
import json
import sys
import time
from pathlib import Path
from typing import List, Optional

from fim import (
    BaselineManager,
    BaselineTamperedError,
    ConfigManager,
    DatabaseManager,
    HashEngine,
    IntegrityComparator,
    LiveMonitor,
    ReportGenerator,
    ThreatIntelAggregator,
    VirusTotalClient,
    __version__,
)
from fim.server import run_server


class Colors:
    HEADER = "\033[95m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    WARNING = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


class InteractiveMenu:
    """Interactive terminal menu for FIM."""

    def __init__(self, config: Optional[ConfigManager] = None):
        self.config = config or ConfigManager()
        self.db = DatabaseManager(self.config.db_path)
        self.baseline_mgr = BaselineManager(self.config, self.db)
        self.comparator = IntegrityComparator(self.config, self.db)
        self.hasher = HashEngine(chunk_size=self.config.chunk_size_bytes)
        self.intel = ThreatIntelAggregator(self.config, self.db)

    def run(self) -> None:
        while True:
            print(f"\n{Colors.CYAN}{Colors.BOLD}=== File Integrity Monitor (FIM) v{__version__} ==={Colors.RESET}")
            print("  1. Create baseline snapshot")
            print("  2. Check integrity against baseline")
            print("  3. List baselines")
            print("  4. Hash a file")
            print("  5. Verify audit ledger integrity")
            print("  6. Threat intel hash lookup")
            print("  7. Export report (HTML/CSV/JSON)")
            print("  8. Start dashboard server (127.0.0.1:8000)")
            print("  0. Exit")
            try:
                choice = input("\nSelect an option: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nExiting.")
                return

            if choice == "0":
                print("Goodbye.")
                return
            elif choice == "1":
                target = input("Directory or file path to baseline: ").strip()
                name = input("Profile name [default]: ").strip() or "default"
                if target:
                    try:
                        m = self.baseline_mgr.create_baseline(name=name, paths=[target])
                        print(f"{Colors.GREEN}[OK] Created baseline '{name}' ({len(m.files)} files).{Colors.RESET}")
                    except Exception as e:
                        print(f"{Colors.RED}[ERROR] {e}{Colors.RESET}")
            elif choice == "2":
                name = input("Profile name [default]: ").strip() or "default"
                try:
                    summary = self.comparator.check_baseline(profile_name=name)
                    if not summary.has_changes:
                        print(f"{Colors.GREEN}[OK] No changes detected.{Colors.RESET}")
                    else:
                        print(f"{Colors.RED}[!] {len(summary.findings)} change(s) detected:{Colors.RESET}")
                        for f in summary.findings:
                            print(f"  [{f.severity.value}] {f.change_type.value}: {f.path} ({f.attack_id or 'N/A'})")
                except Exception as e:
                    print(f"{Colors.RED}[ERROR] {e}{Colors.RESET}")
            elif choice == "3":
                baselines = self.db.list_baselines()
                if not baselines:
                    print("No baselines registered.")
                for b in baselines:
                    print(f"  • {b['name']} ({b['file_count']} files, {b['algo']}) -> {b['root_paths']}")
            elif choice == "4":
                fp = input("File path: ").strip()
                if fp:
                    res = self.hasher.hash_single_file(fp)
                    if res.error:
                        print(f"{Colors.RED}[ERROR] {res.error}{Colors.RESET}")
                    else:
                        print(f"SHA-256: {res.sha256}")
            elif choice == "5":
                valid, msg, count = self.db.audit.verify_integrity()
                color = Colors.GREEN if valid else Colors.RED
                print(f"{color}Audit Chain: {'VERIFIED' if valid else 'TAMPERED'} ({count} records){Colors.RESET}")
                if msg:
                    print(f"  Details: {msg}")
            elif choice == "6":
                h = input("Enter SHA-256 / SHA-1 / MD5 hash: ").strip()
                if h:
                    rep = self.intel.query_hash(h)
                    print(f"Provider: {rep.provider} | Verdict: {rep.verdict.value} | Ratio: {rep.detection_ratio}")
            elif choice == "7":
                name = input("Profile name [default]: ").strip() or "default"
                fmt = (input("Format [html/csv/json]: ").strip() or "html").lower()
                out = input(f"Output path [reports/audit.{fmt}]: ").strip() or f"reports/audit.{fmt}"
                try:
                    summary = self.comparator.check_baseline(profile_name=name)
                    if fmt == "json":
                        ReportGenerator.export_to_json(summary, out)
                    elif fmt == "csv":
                        ReportGenerator.export_to_csv(summary, out)
                    else:
                        ReportGenerator.export_to_html(summary, out)
                    print(f"{Colors.GREEN}[OK] Exported to {out}{Colors.RESET}")
                except Exception as e:
                    print(f"{Colors.RED}[ERROR] {e}{Colors.RESET}")
            elif choice == "8":
                run_server(config=self.config)
            else:
                print("Invalid option.")


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="File Integrity Monitor (FIM) - zero-dependency stdlib-only integrity monitor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", "-c", help="Path to custom JSON configuration file")
    parser.add_argument("--version", "-v", action="version", version=f"FIM v{__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # baseline
    baseline_parser = subparsers.add_parser("baseline", help="Manage HMAC-SHA256 signed baselines")
    base_sub = baseline_parser.add_subparsers(dest="baseline_action")

    p_create = base_sub.add_parser("create", help="Create a new signed baseline")
    p_create.add_argument("paths", nargs="+", help="Directory or file paths to baseline")
    p_create.add_argument("--name", "-n", default="default", help="Profile name (default: default)")
    p_create.add_argument(
        "--algo", "-a", default="sha256", choices=["sha256", "sha512", "blake2b"], help="Hash algorithm"
    )

    base_sub.add_parser("list", help="List all recorded baselines")

    p_diff = base_sub.add_parser("diff", help="Diff two baseline versions")
    p_diff.add_argument("base_a", help="First baseline profile name")
    p_diff.add_argument("base_b", help="Second baseline profile name")

    p_migrate = base_sub.add_parser("migrate", help="Re-sign baseline with current master key")
    p_migrate.add_argument("name", nargs="?", default="default", help="Baseline profile name")
    p_migrate.add_argument("--old-key", help="Previous master secret key")

    # check
    check_parser = subparsers.add_parser("check", help="Verify filesystem integrity against baseline")
    check_parser.add_argument("--profile", "-p", default="default", help="Baseline profile name")
    check_parser.add_argument("--format", "-f", choices=["table", "json"], default="table")
    check_parser.add_argument("--accept-migration", action="store_true")
    check_parser.add_argument("--old-key", help="Previous master secret key")
    check_parser.add_argument("--interval", type=int, help="Scheduled check interval in seconds")
    check_parser.add_argument("--export-html", help="Export HTML report to file")
    check_parser.add_argument("--export-json", help="Export JSON report to file")
    check_parser.add_argument("--export-csv", help="Export CSV report to file")

    # watch
    watch_parser = subparsers.add_parser("watch", help="Start polling integrity watcher")
    watch_parser.add_argument("--profile", "-p", default="default", help="Baseline profile name")

    # audit
    audit_parser = subparsers.add_parser("audit", help="Inspect and verify SHA-256 audit ledger")
    audit_sub = audit_parser.add_subparsers(dest="audit_action")
    p_audit_ver = audit_sub.add_parser("verify", help="Verify hash-chained audit ledger integrity")
    p_audit_ver.add_argument("--anchor", "-a", help="Optional external anchor file path")
    audit_sub.add_parser("list", help="List recent audit log entries")

    # db
    db_parser = subparsers.add_parser("db", help="Inspect SQLite database health")
    db_sub = db_parser.add_subparsers(dest="db_action")
    db_sub.add_parser("verify", help="Run PRAGMA integrity_check and audit verification")

    # hash
    hash_parser = subparsers.add_parser("hash", help="Calculate cryptographic hash for a file")
    hash_parser.add_argument("file", help="Path to file")
    hash_parser.add_argument("--algo", "-a", choices=["sha256", "sha512", "blake2b"], default="sha256")

    # scan
    scan_parser = subparsers.add_parser("scan", help="Query threat intel for a file hash")
    scan_parser.add_argument("target", help="Path to file")
    scan_parser.add_argument("--no-vt", action="store_true", help="Skip VirusTotal lookup")

    # report
    rep_parser = subparsers.add_parser("report", help="Generate audit report")
    rep_parser.add_argument("--profile", "-p", default="default")
    rep_parser.add_argument("--format", "-f", choices=["html", "json", "csv", "txt"], default="html")
    rep_parser.add_argument("--output", "-o", default="reports/fim_audit_report.html")

    # config
    cfg_parser = subparsers.add_parser("config", help="Get or set configuration options")
    cfg_sub = cfg_parser.add_subparsers(dest="config_action")
    p_cfg_get = cfg_sub.add_parser("get", help="Get config value")
    p_cfg_get.add_argument("key", help="Dot-notation key path")
    p_cfg_set = cfg_sub.add_parser("set", help="Set config value")
    p_cfg_set.add_argument("key", help="Dot-notation key path")
    p_cfg_set.add_argument("value", help="Value to set")

    # serve
    serve_parser = subparsers.add_parser("serve", help="Launch loopback-only REST API & dashboard")
    serve_parser.add_argument("--host", default="127.0.0.1", help="Host (default: 127.0.0.1)")
    serve_parser.add_argument("--port", type=int, default=8000, help="Port (default: 8000)")
    serve_parser.add_argument("--allow-remote", action="store_true")

    # menu
    subparsers.add_parser("menu", help="Launch interactive terminal menu")
    return parser


def main_cli(args_list: Optional[List[str]] = None) -> int:
    parser = create_parser()
    args = parser.parse_args(args_list)
    config = ConfigManager(args.config)
    db = DatabaseManager(config.db_path)
    cmd = args.command

    if cmd == "baseline":
        b_mgr = BaselineManager(config, db)
        action = args.baseline_action
        if action == "create":
            print(f"Creating baseline '{args.name}' for: {args.paths}...")
            manifest = b_mgr.create_baseline(
                name=args.name,
                paths=args.paths,
                algo=args.algo,
                progress_callback=lambda idx, total, f: print(
                    f"\rProcessed {idx}/{total} files...", end="", flush=True
                ),
            )
            print(
                f"\n{Colors.GREEN}[OK] Baseline '{args.name}' created with {len(manifest.files)} files "
                f"(HMAC-SHA256: {manifest.signature[:16]}...){Colors.RESET}"
            )
            return 0
        if action == "list":
            baselines = db.list_baselines()
            print(f"\n{Colors.BOLD}Registered Baselines:{Colors.RESET}")
            for b in baselines:
                print(
                    f"  • {Colors.CYAN}{b['name']}{Colors.RESET} "
                    f"({b['file_count']} files, algo: {b['algo']}) - Paths: {b['root_paths']}"
                )
            return 0
        if action == "diff":
            print(json.dumps(b_mgr.diff_baselines(args.base_a, args.base_b), indent=2))
            return 0
        if action == "migrate":
            old_k = args.old_key
            if not old_k and sys.stdin.isatty():
                try:
                    old_k = getpass.getpass(f"Enter previous master key for '{args.name}': ")
                except Exception:
                    old_k = None
            try:
                b_mgr.migrate_baseline(args.name, old_key=old_k)
                print(f"{Colors.GREEN}[OK] Baseline '{args.name}' migrated.{Colors.RESET}")
                return 0
            except Exception as e:
                print(f"{Colors.RED}[!] Migration failed: {e}{Colors.RESET}", file=sys.stderr)
                return 2
        parser.print_help()
        return 0

    if cmd == "check":
        comp = IntegrityComparator(config, db)

        def _run_once() -> int:
            try:
                summary = comp.check_baseline(
                    profile_name=args.profile,
                    accept_migration=args.accept_migration,
                    old_key=args.old_key,
                )
            except BaselineTamperedError as e:
                print(f"{Colors.RED}[CRITICAL ERROR] {e}{Colors.RESET}", file=sys.stderr)
                return 2
            except Exception as e:
                print(f"{Colors.RED}[ERROR] Verification failed: {e}{Colors.RESET}", file=sys.stderr)
                return 2

            if args.format == "json":
                print(json.dumps(summary.to_dict(), indent=2))
            else:
                print(f"\n--- FIM Integrity Check: Profile '{args.profile}' ---")
                print(f"Files Checked : {summary.current_files_scanned} / {summary.total_baseline_files}")
                print(f"Changes Found : {len(summary.findings)}")
                if not summary.has_changes:
                    print(f"{Colors.GREEN}[OK] Baseline verified. No changes detected.{Colors.RESET}")
                else:
                    print(f"{Colors.RED}[!] ATTENTION: File changes detected:{Colors.RESET}")
                    for f in summary.findings:
                        col = Colors.RED if f.severity.value in ("CRITICAL", "HIGH") else Colors.WARNING
                        print(f"  {col}[{f.severity.value}] {f.change_type.value}: {f.path}{Colors.RESET}")
                        print(f"      {f.description} | MITRE: {f.attack_id or 'N/A'}")
                        if f.old_hash:
                            print(f"      Old Hash: {f.old_hash}")
                        if f.new_hash:
                            print(f"      New Hash: {f.new_hash}")

            if args.export_html:
                ReportGenerator.export_to_html(summary, args.export_html)
                print(f"Exported HTML report: {args.export_html}")
            if args.export_json:
                ReportGenerator.export_to_json(summary, args.export_json)
                print(f"Exported JSON report: {args.export_json}")
            if args.export_csv:
                ReportGenerator.export_to_csv(summary, args.export_csv)
                print(f"Exported CSV report: {args.export_csv}")
            return summary.exit_code

        if args.interval and args.interval > 0:
            try:
                while True:
                    _run_once()
                    time.sleep(args.interval)
            except KeyboardInterrupt:
                return 0
        return _run_once()

    if cmd == "audit":
        action = args.audit_action
        if action in ("verify", None):
            valid, msg, count = db.audit.verify_integrity(
                external_anchor_path=getattr(args, "anchor", None)
            )
            col = Colors.GREEN if valid else Colors.RED
            print(f"\n{col}Audit Chain Integrity: {'VERIFIED' if valid else 'TAMPERED'}{Colors.RESET}")
            print(f"Total Events Checked : {count}")
            if msg:
                print(f"Status Details       : {msg}")
            return 0 if valid else 2
        if action == "list":
            for ev in db.audit.get_events(limit=50):
                print(
                    f"  • #{ev['id']} [{time.ctime(ev['timestamp'])}] "
                    f"{Colors.CYAN}{ev['event']}{Colors.RESET} (Hash: {ev['entry_hash'][:16]}...)"
                )
            return 0

    if cmd == "db":
        db_ok, db_msgs = db.verify_database_integrity()
        chain_ok, chain_msg, count = db.audit.verify_integrity()
        print(f"SQLite Integrity : {'OK' if db_ok else 'FAIL'}")
        for m in db_msgs:
            print(f"  - {m}")
        print(f"Audit Ledger     : {'OK' if chain_ok else 'FAIL'} ({count} events)")
        if chain_msg:
            print(f"  - {chain_msg}")
        return 0 if (db_ok and chain_ok) else 2

    if cmd == "watch":
        print(f"Starting polling watcher on profile '{args.profile}' (Ctrl+C to stop)...")
        LiveMonitor(profile_name=args.profile, config=config, db=db).start(block=True)
        return 0

    if cmd == "hash":
        hasher = HashEngine(chunk_size=config.chunk_size_bytes)
        res = hasher.hash_single_file(args.file, algorithms=[args.algo])
        if res.error:
            print(f"{Colors.RED}Error: {res.error}{Colors.RESET}")
            return 1
        print(f"{args.algo.upper()}: {res.get_primary(args.algo)}")
        return 0

    if cmd == "scan":
        p = Path(args.target).expanduser().resolve()
        if not p.is_file():
            print(f"{Colors.RED}Error: File not found: {p}{Colors.RESET}")
            return 2
        res = HashEngine(chunk_size=config.chunk_size_bytes).hash_single_file(p)
        print(f"Target File : {p}")
        print(f"SHA-256     : {res.sha256}")
        if not args.no_vt:
            intel = ThreatIntelAggregator(config=config, db=db).query_hash(res.sha256)
            print(f"Threat Intel: {intel.provider} | {intel.verdict.value} ({intel.detection_ratio})")
        return 0

    if cmd == "report":
        comp = IntegrityComparator(config, db)
        try:
            summary = comp.check_baseline(profile_name=args.profile)
        except Exception as e:
            print(f"{Colors.RED}[ERROR] Report generation failed: {e}{Colors.RESET}", file=sys.stderr)
            return 2
        if args.format == "html":
            ReportGenerator.export_to_html(summary, args.output)
        elif args.format == "json":
            ReportGenerator.export_to_json(summary, args.output)
        elif args.format == "csv":
            ReportGenerator.export_to_csv(summary, args.output)
        else:
            ReportGenerator.export_to_txt(summary, args.output)
        print(f"Report exported to: {args.output}")
        return 0

    if cmd == "config":
        if args.config_action == "get":
            print(f"{args.key} = {config.get(args.key)}")
        elif args.config_action == "set":
            config.set(args.key, args.value)
            config.save()
            print(f"Updated {args.key} to: {args.value}")
        return 0

    if cmd == "serve":
        run_server(host=args.host, port=args.port, config=config, allow_remote=args.allow_remote)
        return 0

    if cmd in ("menu", None):
        InteractiveMenu(config).run()
        return 0

    return 0


def main() -> None:
    sys.exit(main_cli() or 0)


if __name__ == "__main__":
    main()
