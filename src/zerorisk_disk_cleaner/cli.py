"""Command-line interface for ZeroRisk Disk Cleaner (`zdc` / `zerorisk-disk-cleaner`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from . import __version__
from .cleaner import collect_safe_cache_candidates, execute_cleanup, restore_from_manifest
from .dedup import find_all_duplicates, find_suffix_copy_duplicates, verify_mirror_backup
from .diagnose import run_diagnostics
from .migrator import migrate_directory
from .scanner import scan_path


def _emit(markdown_text: str, payload: dict, *, as_json: bool, output_path: str | None) -> None:
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) if as_json else markdown_text
    if output_path:
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    print(rendered)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zdc",
        description="ZeroRisk Disk Cleaner: audit-first Windows disk analyzer, SHA-256 deduplicator, diagnostics & lossless migrator.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # 1. scan
    p_scan = sub.add_parser("scan", help="Read-only fast scan with CWE-59 reparse-point guards and corrupt-temp detection.")
    p_scan.add_argument("path", help="Target drive or directory to analyze (e.g., E:\\).")
    p_scan.add_argument("--exclude-name", action="append", default=[], help="Folder/file name to skip completely (repeatable).")
    p_scan.add_argument("--exclude-path", action="append", default=[], help="Full path to skip completely (repeatable).")
    p_scan.add_argument("--top-files", type=int, default=15, help="Number of largest files to list (default: 15).")
    p_scan.add_argument("--json", action="store_true", help="Output JSON instead of Markdown.")
    p_scan.add_argument("--output", help="Optional path to save the report.")

    # 2. dedup
    p_dedup = sub.add_parser("dedup", help="SHA-256 verified deduplication (default: read-only dry-run).")
    p_dedup.add_argument("path", help="Directory to scan for duplicates.")
    p_dedup.add_argument(
        "--mode",
        choices=("suffix-copies", "all-duplicates"),
        default="suffix-copies",
        help="suffix-copies: clean verified `name (1).ext` copies; all-duplicates: 3-stage funnel across tree.",
    )
    p_dedup.add_argument("--min-mb", type=float, default=0.0, help="Minimum file size in MB (default: 0 for suffix-copies, 1 for all).")
    p_dedup.add_argument("--full-hash", action="store_true", help="Use full-file SHA-256 instead of head+tail 16KB + length SHA-256.")
    p_dedup.add_argument("--ssd", action="store_true", help="Enable multi-threaded hashing for SSD/NVMe (default: HDD sequential).")
    p_dedup.add_argument("--workers", type=int, default=4, help="Worker count when --ssd is enabled.")
    p_dedup.add_argument("--exclude-name", action="append", default=[], help="Directory/file name to exclude.")
    p_dedup.add_argument("--exclude-path", action="append", default=[], help="Full path to exclude.")
    p_dedup.add_argument("--execute", action="store_true", help="Actually clean verified duplicates (default is read-only dry-run).")
    p_dedup.add_argument("--quarantine", help="Move duplicates to a reversible quarantine folder with manifest.json.")
    p_dedup.add_argument("--hard-delete", action="store_true", help="Permanently delete instead of Recycle Bin/quarantine.")
    p_dedup.add_argument("--yes-i-understand", action="store_true", help="Explicit confirmation flag required with --hard-delete.")
    p_dedup.add_argument("--json", action="store_true", help="Output JSON.")
    p_dedup.add_argument("--output", help="Optional path to save report.")

    # 3. mirror-check
    p_mirror = sub.add_parser("mirror-check", help="Verify if every file in source already exists identically in reference.")
    p_mirror.add_argument("source", help="Source directory to verify (e.g., external drive copy).")
    p_mirror.add_argument("reference", help="Reference directory to verify against (e.g., local backup).")
    p_mirror.add_argument("--full-hash", action="store_true", help="Use full-file SHA-256.")
    p_mirror.add_argument("--json", action="store_true", help="Output JSON.")
    p_mirror.add_argument("--output", help="Optional path to save report.")

    # 4. diagnose
    p_diag = sub.add_parser("diagnose", help="Read-only Windows health check (pagefile/CommitLimit, Event 2004, OneDrive logs).")
    p_diag.add_argument("--drive", default="C:\\", help="System drive root (default: C:\\).")
    p_diag.add_argument("--json", action="store_true", help="Output JSON.")
    p_diag.add_argument("--output", help="Optional path to save report.")

    # 5. clean
    p_clean = sub.add_parser("clean", help="Clean built-in safe caches (default: read-only dry-run; preserves login state).")
    p_clean.add_argument("--rule", action="append", default=[], help="Specific rule ID(s) to run (default: all built-in safe rules).")
    p_clean.add_argument("--exclude-name", action="append", default=[], help="Directory/file name to exclude.")
    p_clean.add_argument("--exclude-path", action="append", default=[], help="Full path to exclude.")
    p_clean.add_argument("--execute", action="store_true", help="Actually clean candidates (default is dry-run).")
    p_clean.add_argument("--quarantine", help="Move files to reversible quarantine directory with manifest.json.")
    p_clean.add_argument("--hard-delete", action="store_true", help="Permanently delete instead of Recycle Bin/quarantine.")
    p_clean.add_argument("--yes-i-understand", action="store_true", help="Required confirmation with --hard-delete.")
    p_clean.add_argument("--audit-log", help="Optional path to write JSON audit log.")
    p_clean.add_argument("--json", action="store_true", help="Output JSON.")
    p_clean.add_argument("--output", help="Optional path to save report.")

    # 6. migrate
    p_mig = sub.add_parser("migrate", help="Lossless cross-drive directory migration with 100%% byte-exact verification.")
    p_mig.add_argument("source", help="Source directory path.")
    p_mig.add_argument("destination", help="Destination directory path (must not already exist).")
    p_mig.add_argument("--execute", action="store_true", help="Perform copy and verification (default: dry-run pre-check).")
    p_mig.add_argument("--remove-source", action="store_true", help="Remove source directory only AFTER 100%% byte verification succeeds.")
    p_mig.add_argument("--create-shortcut", action="store_true", help="Create a Windows .lnk shortcut at the original path after source removal.")
    p_mig.add_argument("--json", action="store_true", help="Output JSON.")
    p_mig.add_argument("--output", help="Optional path to save report.")

    # 7. restore
    p_res = sub.add_parser("restore", help="Restore files moved to a quarantine directory via its manifest.json.")
    p_res.add_argument("manifest", help="Path to quarantine manifest.json.")
    p_res.add_argument("--json", action="store_true", help="Output JSON.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        report = scan_path(
            args.path,
            exclude_paths=args.exclude_path,
            exclude_names=args.exclude_name,
            top_n_files=args.top_files,
        )
        _emit(report.to_markdown(), report.to_dict(), as_json=args.json, output_path=args.output)
        return 0

    if args.command == "dedup":
        min_bytes = int(args.min_mb * 1024 * 1024) if args.min_mb > 0 else (1 if args.mode == "suffix-copies" else 1024 * 1024)
        hdd_mode = not args.ssd
        if args.mode == "suffix-copies":
            d_report = find_suffix_copy_duplicates(
                args.path,
                exclude_paths=args.exclude_path,
                exclude_names=args.exclude_name,
                min_size_bytes=min_bytes,
                full_hash=args.full_hash,
                hdd_mode=hdd_mode,
                workers=args.workers,
            )
        else:
            d_report = find_all_duplicates(
                args.path,
                exclude_paths=args.exclude_path,
                exclude_names=args.exclude_name,
                min_size_bytes=min_bytes,
                full_hash=args.full_hash,
                hdd_mode=hdd_mode,
                workers=args.workers,
            )

        if not args.execute:
            _emit(d_report.to_markdown(), d_report.to_dict(), as_json=args.json, output_path=args.output)
            return 0

        targets = [
            (dup_path, grp.file_size, f"dedup:{args.mode}", ())
            for grp in d_report.groups
            for dup_path in grp.duplicates
        ]
        c_report = execute_cleanup(
            targets,
            execute=True,
            quarantine_dir=args.quarantine,
            hard_delete=args.hard_delete,
            confirm_hard_delete=args.yes_i_understand,
            exclude_paths=args.exclude_path,
            exclude_names=args.exclude_name,
        )
        combined = {"dedup": d_report.to_dict(), "cleanup": c_report.to_dict()}
        _emit(d_report.to_markdown() + "\n\n" + c_report.to_markdown(), combined, as_json=args.json, output_path=args.output)
        return 0 if c_report.error_count == 0 else 1

    if args.command == "mirror-check":
        m_report = verify_mirror_backup(args.source, args.reference, full_hash=args.full_hash)
        _emit(m_report.to_markdown(), m_report.to_dict(), as_json=args.json, output_path=args.output)
        return 0

    if args.command == "diagnose":
        diag = run_diagnostics(args.drive)
        _emit(diag.to_markdown(), diag.to_dict(), as_json=args.json, output_path=args.output)
        return 0

    if args.command == "clean":
        candidates, pre_blocked = collect_safe_cache_candidates(
            rule_ids=args.rule or None,
            exclude_paths=args.exclude_path,
            exclude_names=args.exclude_name,
        )
        c_report = execute_cleanup(
            candidates,
            execute=args.execute,
            quarantine_dir=args.quarantine,
            hard_delete=args.hard_delete,
            confirm_hard_delete=args.yes_i_understand,
            exclude_paths=args.exclude_path,
            exclude_names=args.exclude_name,
            pre_blocked=pre_blocked,
            audit_log_path=args.audit_log,
        )
        _emit(c_report.to_markdown(), c_report.to_dict(), as_json=args.json, output_path=args.output)
        return 0 if c_report.error_count == 0 else 1

    if args.command == "migrate":
        mig = migrate_directory(
            args.source,
            args.destination,
            execute=args.execute,
            remove_source=args.remove_source,
            create_shortcut=args.create_shortcut,
        )
        _emit(mig.to_markdown(), mig.to_dict(), as_json=args.json, output_path=args.output)
        return 0 if mig.status in ("DRY_RUN_READY", "COMPLETED") else 1

    if args.command == "restore":
        res = restore_from_manifest(args.manifest)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"Restored: {res['restored']} | Skipped: {res['skipped']} | Errors: {len(res['errors'])}")
            for err in res["errors"]:
                print(f"  - {err}")
        return 0 if not res["errors"] else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
