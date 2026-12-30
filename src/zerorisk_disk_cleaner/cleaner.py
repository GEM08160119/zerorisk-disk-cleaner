"""Audit-first safe cleaner with mandatory dry-run default, Recycle Bin / Quarantine rollback, and JSON logs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import time
from typing import Any, Sequence

from .security import SecurityGuard, list_running_processes, load_builtin_rules
from .win32_fs import (
    WalkStats,
    format_bytes,
    hard_delete_path_safe,
    move_to_recycle_bin,
    strip_long_path_prefix,
    to_long_path,
    walk_files_safe,
)


@dataclass
class CleanItemResult:
    path: str
    size: int
    rule_id: str
    action: str  # DRY_RUN | RECYCLED | QUARANTINED | HARD_DELETED | BLOCKED | ERROR
    reason: str
    quarantine_path: str | None = None


@dataclass
class CleanReport:
    timestamp_utc: str
    mode: str  # dry-run | recycle-bin | quarantine | hard-delete
    total_candidates: int
    total_candidate_bytes: int
    acted_count: int
    reclaimed_bytes: int
    blocked_count: int
    error_count: int
    manifest_path: str | None = None
    items: list[CleanItemResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = [
            f"# Cleanup Execution Report (`{self.mode}`)",
            "",
            f"- **Timestamp (UTC)**: `{self.timestamp_utc}`",
            f"- **Candidates**: {self.total_candidates:,} ({format_bytes(self.total_candidate_bytes)})",
            f"- **Acted / Reclaimed**: {self.acted_count:,} items ({format_bytes(self.reclaimed_bytes)})",
            f"- **Blocked by Security Guard**: {self.blocked_count:,}",
            f"- **Errors**: {self.error_count:,}",
        ]
        if self.manifest_path:
            lines.append(f"- **Rollback / Audit Manifest**: `{self.manifest_path}`")
        if self.items:
            lines.append("")
            lines.append("## Itemized Summary (Top 30)")
            lines.append("")
            lines.append("| Action | Size | Rule | Path | Reason |")
            lines.append("| :--- | ---: | :--- | :--- | :--- |")
            for it in self.items[:30]:
                lines.append(
                    f"| `{it.action}` | {format_bytes(it.size)} | `{it.rule_id}` | `{it.path}` | {it.reason} |"
                )
        return "\n".join(lines)


def collect_safe_cache_candidates(
    *,
    rule_ids: Sequence[str] | None = None,
    exclude_paths: Sequence[str] = (),
    exclude_names: Sequence[str] = (),
) -> tuple[list[tuple[str, int, str, list[str]]], list[CleanItemResult]]:
    """Collect whitelisted safe-cache candidates based on built-in rules (read-only)."""
    rules_data = load_builtin_rules()
    guard = SecurityGuard(rules_data, exclude_paths=exclude_paths, exclude_names=exclude_names)
    running = list_running_processes()
    now = time.time()

    candidates: list[tuple[str, int, str, list[str]]] = []
    pre_blocked: list[CleanItemResult] = []

    selected = set(rule_ids) if rule_ids else None
    for target in rules_data.get("safe_cache_targets", []):
        rid = target["id"]
        if selected is not None and rid not in selected:
            continue
        env_root = os.environ.get(target["env_root"], "")
        if not env_root:
            continue
        base_dir = os.path.join(env_root, target["rel_path"])
        if not os.path.isdir(to_long_path(base_dir)):
            continue

        proc_guards = target.get("process_guards", [])
        verdict = guard.audit_delete_target(base_dir, running_processes=running, process_guards=proc_guards)
        if verdict.is_blocked:
            pre_blocked.append(
                CleanItemResult(
                    path=base_dir,
                    size=0,
                    rule_id=rid,
                    action="BLOCKED",
                    reason="; ".join(verdict.reasons),
                )
            )
            continue

        min_age_sec = float(target.get("min_age_hours", 0)) * 3600.0
        allowed_exts = {e.lower() for e in target.get("allowed_extensions", [])}
        stats = WalkStats()
        for entry in walk_files_safe(base_dir, exclude_paths=exclude_paths, exclude_names=exclude_names, stats=stats):
            if allowed_exts and entry.ext not in allowed_exts:
                continue
            if min_age_sec > 0 and (now - entry.mtime) < min_age_sec:
                continue
            candidates.append((entry.path, entry.size, rid, proc_guards))

    return candidates, pre_blocked


def execute_cleanup(
    targets: Sequence[tuple[str, int, str, Sequence[str]]],
    *,
    execute: bool = False,
    quarantine_dir: str | os.PathLike[str] | None = None,
    hard_delete: bool = False,
    confirm_hard_delete: bool = False,
    exclude_paths: Sequence[str] = (),
    exclude_names: Sequence[str] = (),
    pre_blocked: Sequence[CleanItemResult] = (),
    audit_log_path: str | os.PathLike[str] | None = None,
) -> CleanReport:
    """Audit every target through SecurityGuard and execute dry-run, recycle-bin, quarantine, or hard-delete."""
    if hard_delete and execute and not confirm_hard_delete:
        raise ValueError("Permanent hard deletion requires both `hard_delete=True` and `confirm_hard_delete=True`.")

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not execute:
        mode = "dry-run"
    elif quarantine_dir:
        mode = "quarantine"
    elif hard_delete:
        mode = "hard-delete"
    else:
        mode = "recycle-bin"

    guard = SecurityGuard(exclude_paths=exclude_paths, exclude_names=exclude_names)
    running = list_running_processes()

    q_root: str | None = None
    if mode == "quarantine" and quarantine_dir:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        q_root = os.path.join(strip_long_path_prefix(os.path.abspath(os.fspath(quarantine_dir))), f"run_{stamp}")
        os.makedirs(to_long_path(q_root), exist_ok=True)

    results: list[CleanItemResult] = list(pre_blocked)
    acted_count = 0
    reclaimed_bytes = 0
    blocked_count = len(pre_blocked)
    error_count = 0
    total_candidate_bytes = sum(sz for _, sz, _, _ in targets)

    for idx, (path, size, rule_id, proc_guards) in enumerate(targets):
        clean_path = os.path.normpath(strip_long_path_prefix(os.path.abspath(path)))
        verdict = guard.audit_delete_target(clean_path, running_processes=running, process_guards=proc_guards)
        if verdict.is_blocked:
            blocked_count += 1
            results.append(
                CleanItemResult(
                    path=clean_path,
                    size=size,
                    rule_id=rule_id,
                    action="BLOCKED",
                    reason="; ".join(verdict.reasons),
                )
            )
            continue

        if mode == "dry-run":
            results.append(
                CleanItemResult(
                    path=clean_path,
                    size=size,
                    rule_id=rule_id,
                    action="DRY_RUN",
                    reason="Verified safe; would clean on `--execute`.",
                )
            )
            continue

        if mode == "quarantine" and q_root:
            dest_name = f"{idx:06d}_{os.path.basename(clean_path)}"
            q_dest = os.path.join(q_root, dest_name)
            try:
                shutil.move(to_long_path(clean_path), to_long_path(q_dest))
                acted_count += 1
                reclaimed_bytes += size
                results.append(
                    CleanItemResult(
                        path=clean_path,
                        size=size,
                        rule_id=rule_id,
                        action="QUARANTINED",
                        reason="Moved safely to reversible quarantine.",
                        quarantine_path=q_dest,
                    )
                )
            except OSError as exc:
                error_count += 1
                results.append(
                    CleanItemResult(
                        path=clean_path,
                        size=size,
                        rule_id=rule_id,
                        action="ERROR",
                        reason=str(exc),
                    )
                )
        elif mode == "recycle-bin":
            ok, msg = move_to_recycle_bin(clean_path)
            if ok:
                acted_count += 1
                reclaimed_bytes += size
                results.append(
                    CleanItemResult(path=clean_path, size=size, rule_id=rule_id, action="RECYCLED", reason=msg)
                )
            else:
                error_count += 1
                results.append(
                    CleanItemResult(path=clean_path, size=size, rule_id=rule_id, action="ERROR", reason=msg)
                )
        else:
            ok, msg = hard_delete_path_safe(clean_path)
            if ok:
                acted_count += 1
                reclaimed_bytes += size
                results.append(
                    CleanItemResult(path=clean_path, size=size, rule_id=rule_id, action="HARD_DELETED", reason=msg)
                )
            else:
                error_count += 1
                results.append(
                    CleanItemResult(path=clean_path, size=size, rule_id=rule_id, action="ERROR", reason=msg)
                )

    manifest_file: str | None = None
    if q_root:
        manifest_file = os.path.join(q_root, "manifest.json")
    elif audit_log_path:
        manifest_file = os.path.abspath(os.fspath(audit_log_path))

    report = CleanReport(
        timestamp_utc=ts,
        mode=mode,
        total_candidates=len(targets),
        total_candidate_bytes=total_candidate_bytes,
        acted_count=acted_count,
        reclaimed_bytes=reclaimed_bytes,
        blocked_count=blocked_count,
        error_count=error_count,
        manifest_path=manifest_file,
        items=results,
    )

    if manifest_file:
        Path(manifest_file).parent.mkdir(parents=True, exist_ok=True)
        with open(to_long_path(manifest_file), "w", encoding="utf-8") as fh:
            json.dump(report.to_dict(), fh, ensure_ascii=False, indent=2)

    return report


def restore_from_manifest(manifest_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Restore files previously moved into a quarantine directory using its `manifest.json`."""
    with open(to_long_path(manifest_path), "r", encoding="utf-8") as fh:
        data = json.load(fh)

    restored = 0
    skipped = 0
    errors: list[str] = []

    for item in data.get("items", []):
        if item.get("action") != "QUARANTINED" or not item.get("quarantine_path"):
            continue
        q_path = item["quarantine_path"]
        orig_path = item["path"]
        if not os.path.exists(to_long_path(q_path)):
            skipped += 1
            continue
        if os.path.exists(to_long_path(orig_path)):
            skipped += 1
            errors.append(f"Destination already exists, refused to overwrite: {orig_path}")
            continue
        try:
            os.makedirs(to_long_path(os.path.dirname(orig_path)), exist_ok=True)
            shutil.move(to_long_path(q_path), to_long_path(orig_path))
            restored += 1
        except OSError as exc:
            errors.append(f"{orig_path}: {exc}")

    return {"restored": restored, "skipped": skipped, "errors": errors}
