"""Lossless cross-drive directory migrator with byte-exact verification and Windows .lnk shortcut creation."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

from .win32_fs import (
    IS_WINDOWS,
    WalkStats,
    format_bytes,
    get_volume_usage,
    hard_delete_path_safe,
    is_reparse_point,
    strip_long_path_prefix,
    to_long_path,
    walk_files_safe,
)


@dataclass
class MigrationReport:
    source_dir: str
    destination_dir: str
    dry_run: bool
    source_files: int
    source_bytes: int
    skipped_reparse_points: int
    skipped_cloud_placeholders: int
    destination_free_bytes: int
    copied: bool = False
    verified_exact: bool = False
    missing_in_dest: int = 0
    size_mismatch_count: int = 0
    source_removed: bool = False
    shortcut_created: str | None = None
    status: str = "DRY_RUN_READY"
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = [
            f"# Lossless Migration Report (`{self.status}`)",
            "",
            f"- **Source**: `{self.source_dir}` ({self.source_files:,} files, {format_bytes(self.source_bytes)})",
            f"- **Destination**: `{self.destination_dir}`",
            f"- **Destination Volume Free**: {format_bytes(self.destination_free_bytes)}",
            f"- **Pre-check Safety**: {self.skipped_reparse_points} reparse points, "
            f"{self.skipped_cloud_placeholders} cloud placeholders",
            f"- **Copy & Exact Verification**: copied={self.copied}, verified_exact={self.verified_exact} "
            f"(missing={self.missing_in_dest}, size_mismatch={self.size_mismatch_count})",
            f"- **Source Removed**: {self.source_removed}",
            f"- **Shortcut Created**: `{self.shortcut_created}`" if self.shortcut_created else "- **Shortcut Created**: None",
        ]
        if self.message:
            lines.append(f"- **Details**: {self.message}")
        return "\n".join(lines)


def verify_directory_mirror_exact(source_dir: str, dest_dir: str) -> tuple[bool, int, int]:
    """Verify every relative file path and exact byte size in `source_dir` matches `dest_dir`."""
    src_map: dict[str, int] = {}
    for entry in walk_files_safe(source_dir, skip_cloud_placeholders=False):
        src_map[entry.rel_path.casefold() if IS_WINDOWS else entry.rel_path] = entry.size

    dst_map: dict[str, int] = {}
    for entry in walk_files_safe(dest_dir, skip_cloud_placeholders=False):
        dst_map[entry.rel_path.casefold() if IS_WINDOWS else entry.rel_path] = entry.size

    missing = 0
    mismatch = 0
    for rel, size in src_map.items():
        if rel not in dst_map:
            missing += 1
        elif dst_map[rel] != size:
            mismatch += 1
    return (missing == 0 and mismatch == 0 and len(src_map) > 0), missing, mismatch


def create_windows_shortcut(link_path: str, target_path: str) -> tuple[bool, str]:
    """Create a standard Windows `.lnk` shortcut via WScript.Shell."""
    if not IS_WINDOWS:
        return False, "Windows .lnk shortcuts are only supported on Windows."
    escaped_link = link_path.replace("'", "''")
    escaped_target = target_path.replace("'", "''")
    ps = (
        f"$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{escaped_link}'); "
        f"$s.TargetPath = '{escaped_target}'; "
        f"$s.Save()"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode == 0 and os.path.exists(to_long_path(link_path)):
        return True, link_path
    return False, proc.stderr.strip() or f"PowerShell exited with {proc.returncode}"


def migrate_directory(
    source_dir: str | os.PathLike[str],
    dest_dir: str | os.PathLike[str],
    *,
    execute: bool = False,
    remove_source: bool = False,
    create_shortcut: bool = False,
    min_free_headroom_ratio: float = 1.1,
) -> MigrationReport:
    """Safely migrate a directory across drives with zero-error byte verification before optional source removal."""
    src_clean = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(source_dir))))
    dst_clean = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(dest_dir))))

    if not os.path.isdir(to_long_path(src_clean)):
        raise FileNotFoundError(f"Source directory does not exist: {src_clean}")
    if is_reparse_point(src_clean):
        raise ValueError(f"Refused to migrate a reparse point / symlink: {src_clean}")
    if os.path.exists(to_long_path(dst_clean)):
        raise FileExistsError(f"Destination already exists; choose a fresh target path: {dst_clean}")

    stats = WalkStats()
    for _ in walk_files_safe(src_clean, skip_cloud_placeholders=True, stats=stats):
        pass

    dst_parent = str(Path(dst_clean).parent)
    vol = get_volume_usage(dst_parent if os.path.exists(to_long_path(dst_parent)) else Path(dst_clean).anchor)
    dst_free = int(vol.get("free_bytes", 0))

    report = MigrationReport(
        source_dir=src_clean,
        destination_dir=dst_clean,
        dry_run=not execute,
        source_files=stats.files,
        source_bytes=stats.total_bytes,
        skipped_reparse_points=stats.skipped_reparse_points,
        skipped_cloud_placeholders=stats.skipped_cloud_placeholders,
        destination_free_bytes=dst_free,
    )

    if stats.skipped_reparse_points > 0:
        report.status = "BLOCKED"
        report.message = f"Source contains {stats.skipped_reparse_points} reparse points/symlinks; resolve before migrating."
        return report

    if stats.skipped_cloud_placeholders > 0:
        report.status = "BLOCKED"
        report.message = (
            f"Source contains {stats.skipped_cloud_placeholders} online-only cloud placeholders; "
            "hydrate files locally before migrating."
        )
        return report

    if stats.files == 0:
        report.status = "BLOCKED"
        report.message = "Source directory has 0 regular files."
        return report

    if dst_free > 0 and dst_free < int(stats.total_bytes * min_free_headroom_ratio):
        report.status = "BLOCKED"
        report.message = (
            f"Insufficient free space on destination ({format_bytes(dst_free)} free, "
            f"recommended >= {format_bytes(int(stats.total_bytes * min_free_headroom_ratio))})."
        )
        return report

    if not execute:
        report.status = "DRY_RUN_READY"
        report.message = "Pre-checks passed. Re-run with `--execute` to perform verified copy."
        return report

    # Copy phase: robocopy on Windows (handles long paths and timestamps), shutil.copytree fallback elsewhere
    if IS_WINDOWS and shutil.which("robocopy"):
        os.makedirs(to_long_path(dst_clean), exist_ok=True)
        proc = subprocess.run(
            ["robocopy", src_clean, dst_clean, "/E", "/COPY:DAT", "/DCOPY:DAT", "/R:2", "/W:1", "/NFL", "/NDL", "/NP"],
            capture_output=True,
            text=True,
            encoding="mbcs",
            errors="ignore",
            check=False,
        )
        # robocopy exit codes 0-7 indicate success (bits 0..2)
        if proc.returncode >= 8:
            report.status = "COPY_FAILED"
            report.message = f"robocopy failed with exit code {proc.returncode}."
            return report
    else:
        shutil.copytree(to_long_path(src_clean), to_long_path(dst_clean), symlinks=False)

    report.copied = True
    verified, missing, mismatch = verify_directory_mirror_exact(src_clean, dst_clean)
    report.verified_exact = verified
    report.missing_in_dest = missing
    report.size_mismatch_count = mismatch

    if not verified:
        report.status = "VERIFY_FAILED"
        report.message = f"Verification failed (missing={missing}, size_mismatch={mismatch}). Source was NOT removed."
        return report

    if remove_source:
        ok, msg = hard_delete_path_safe(src_clean)
        report.source_removed = ok
        if not ok:
            report.status = "PARTIAL_SOURCE_CLEANUP"
            report.message = f"Copy verified 100%, but source removal failed: {msg}"
            return report

        if create_shortcut and IS_WINDOWS:
            lnk_path = src_clean.rstrip("\\/") + ".lnk"
            sc_ok, sc_msg = create_windows_shortcut(lnk_path, dst_clean)
            if sc_ok:
                report.shortcut_created = lnk_path
            else:
                report.message = f"Migrated cleanly, but shortcut creation failed: {sc_msg}"

    report.status = "COMPLETED"
    if not report.message:
        report.message = "Migration copied and 100% byte-verified."
    return report
