"""Fast read-only disk analyzer with CWE-59 safety, exclusion lists, and corrupt-temp detection."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
from typing import Any, Sequence

from .security import detect_corrupt_signature, load_builtin_rules
from .win32_fs import (
    WalkStats,
    format_bytes,
    get_volume_usage,
    is_path_excluded,
    is_reparse_point,
    normalize_for_compare,
    strip_long_path_prefix,
    to_long_path,
    walk_files_safe,
)


@dataclass
class TopEntrySummary:
    name: str
    path: str
    entry_type: str  # Dir | File
    total_bytes: int
    file_count: int
    dir_count: int
    skipped_reparse_points: int = 0
    skipped_cloud_placeholders: int = 0


@dataclass
class CorruptTempFinding:
    path: str
    size: int
    signature_id: str
    signature_name: str
    description: str


@dataclass
class ScanReport:
    target_path: str
    volume: dict[str, Any]
    total_scanned_bytes: int
    total_files: int
    total_dirs: int
    skipped_reparse_points: int
    skipped_cloud_placeholders: int
    skipped_excluded: int
    access_errors: int
    excluded_items: list[str] = field(default_factory=list)
    top_entries: list[TopEntrySummary] = field(default_factory=list)
    top_extensions: list[dict[str, Any]] = field(default_factory=list)
    largest_files: list[dict[str, Any]] = field(default_factory=list)
    corrupt_temp_files: list[CorruptTempFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        lines: list[str] = []
        vol = self.volume
        lines.append(f"# Disk Scan Report: `{self.target_path}`")
        lines.append("")
        if vol.get("total_bytes"):
            lines.append(
                f"- **Volume (`{vol['drive']}`)**: Total {format_bytes(vol['total_bytes'])} | "
                f"Used {format_bytes(vol['used_bytes'])} | "
                f"Free {format_bytes(vol['free_bytes'])} ({vol['free_pct']}%)"
            )
        lines.append(
            f"- **Scanned**: {format_bytes(self.total_scanned_bytes)} "
            f"({self.total_files:,} files, {self.total_dirs:,} dirs)"
        )
        lines.append(
            f"- **Safety Guards**: skipped {self.skipped_reparse_points} reparse points, "
            f"{self.skipped_cloud_placeholders} cloud placeholders, "
            f"{self.skipped_excluded} excluded entries, {self.access_errors} access errors"
        )
        if self.excluded_items:
            lines.append(f"- **Explicitly Skipped**: {', '.join(f'`{x}`' for x in self.excluded_items)}")
        lines.append("")
        lines.append("## Top-Level Breakdown")
        lines.append("")
        lines.append("| Name | Type | Size | Files | Dirs |")
        lines.append("| :--- | :--- | ---: | ---: | ---: |")
        for item in self.top_entries[:30]:
            lines.append(
                f"| `{item.name}` | {item.entry_type} | {format_bytes(item.total_bytes)} | "
                f"{item.file_count:,} | {item.dir_count:,} |"
            )
        if self.top_extensions:
            lines.append("")
            lines.append("## Top Extensions by Size")
            lines.append("")
            lines.append("| Extension | Size | Count |")
            lines.append("| :--- | ---: | ---: |")
            for ext in self.top_extensions[:12]:
                lines.append(f"| `{ext['ext']}` | {format_bytes(ext['bytes'])} | {ext['count']:,} |")
        if self.corrupt_temp_files:
            lines.append("")
            lines.append("## Detected Corrupt Temporary Files (Magic Bytes Verified)")
            lines.append("")
            for finding in self.corrupt_temp_files:
                lines.append(
                    f"- `{finding.path}` ({format_bytes(finding.size)}) — "
                    f"**{finding.signature_name}**: {finding.description}"
                )
        if self.largest_files:
            lines.append("")
            lines.append("## Largest Files")
            lines.append("")
            for lf in self.largest_files[:15]:
                lines.append(f"- `{lf['path']}` ({format_bytes(lf['size'])})")
        return "\n".join(lines)


def scan_path(
    target: str | os.PathLike[str],
    *,
    exclude_paths: Sequence[str] = (),
    exclude_names: Sequence[str] = (),
    top_n_files: int = 15,
    detect_corrupt_temps: bool = True,
) -> ScanReport:
    """Perform a safe, read-only top-level and recursive analysis of `target`."""
    clean_root = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(target))))
    if not os.path.exists(to_long_path(clean_root)):
        raise FileNotFoundError(f"Target path does not exist: {clean_root}")

    rules = load_builtin_rules()
    excluded_prefixes = [normalize_for_compare(p) for p in exclude_paths]
    default_system_skip = {"system volume information"}
    excluded_name_list = list(exclude_names)

    top_entries: list[TopEntrySummary] = []
    excluded_items: list[str] = []
    ext_bytes: dict[str, int] = defaultdict(int)
    ext_counts: dict[str, int] = defaultdict(int)
    largest_heap: list[tuple[int, str]] = []
    corrupt_findings: list[CorruptTempFinding] = []

    total_scanned_bytes = 0
    total_files = 0
    total_dirs = 0
    total_reparse = 0
    total_cloud = 0
    total_excl = 0
    total_errs = 0

    with os.scandir(to_long_path(clean_root)) as it:
        root_children = list(it)

    for child in root_children:
        child_path = strip_long_path_prefix(child.path)
        name = child.name

        if name.casefold() in default_system_skip or is_path_excluded(child_path, excluded_prefixes, excluded_name_list):
            excluded_items.append(name)
            total_excl += 1
            continue

        if is_reparse_point(child_path):
            total_reparse += 1
            continue

        if child.is_dir(follow_symlinks=False):
            stats = WalkStats()
            for entry in walk_files_safe(
                child_path,
                exclude_paths=exclude_paths,
                exclude_names=excluded_name_list,
                stats=stats,
            ):
                ext_key = entry.ext or "(none)"
                ext_bytes[ext_key] += entry.size
                ext_counts[ext_key] += 1
                if len(largest_heap) < top_n_files or entry.size > largest_heap[-1][0]:
                    largest_heap.append((entry.size, entry.path))
                    largest_heap.sort(key=lambda x: x[0], reverse=True)
                    del largest_heap[top_n_files:]
                if detect_corrupt_temps and entry.ext == ".tmp" and entry.size >= 1024 * 1024:
                    sig = detect_corrupt_signature(entry.path, rules)
                    if sig:
                        corrupt_findings.append(
                            CorruptTempFinding(
                                path=entry.path,
                                size=entry.size,
                                signature_id=sig["id"],
                                signature_name=sig["name"],
                                description=sig["description"],
                            )
                        )
            top_entries.append(
                TopEntrySummary(
                    name=name,
                    path=child_path,
                    entry_type="Dir",
                    total_bytes=stats.total_bytes,
                    file_count=stats.files,
                    dir_count=stats.dirs,
                    skipped_reparse_points=stats.skipped_reparse_points,
                    skipped_cloud_placeholders=stats.skipped_cloud_placeholders,
                )
            )
            total_scanned_bytes += stats.total_bytes
            total_files += stats.files
            total_dirs += stats.dirs + 1
            total_reparse += stats.skipped_reparse_points
            total_cloud += stats.skipped_cloud_placeholders
            total_excl += stats.skipped_excluded
            total_errs += stats.access_errors
        else:
            try:
                st = child.stat(follow_symlinks=False)
                size = st.st_size
            except OSError:
                total_errs += 1
                continue
            ext_key = Path(name).suffix.lower() or "(none)"
            ext_bytes[ext_key] += size
            ext_counts[ext_key] += 1
            if len(largest_heap) < top_n_files or size > largest_heap[-1][0]:
                largest_heap.append((size, child_path))
                largest_heap.sort(key=lambda x: x[0], reverse=True)
                del largest_heap[top_n_files:]
            if detect_corrupt_temps and ext_key == ".tmp" and size >= 1024:
                sig = detect_corrupt_signature(child_path, rules)
                if sig:
                    corrupt_findings.append(
                        CorruptTempFinding(
                            path=child_path,
                            size=size,
                            signature_id=sig["id"],
                            signature_name=sig["name"],
                            description=sig["description"],
                        )
                    )
            top_entries.append(
                TopEntrySummary(
                    name=name,
                    path=child_path,
                    entry_type="File",
                    total_bytes=size,
                    file_count=1,
                    dir_count=0,
                )
            )
            total_scanned_bytes += size
            total_files += 1

    top_entries.sort(key=lambda e: e.total_bytes, reverse=True)
    top_extensions = [
        {"ext": ext, "bytes": b, "count": ext_counts[ext]}
        for ext, b in sorted(ext_bytes.items(), key=lambda kv: kv[1], reverse=True)[:15]
    ]
    largest_files = [{"path": p, "size": s} for s, p in largest_heap]

    return ScanReport(
        target_path=clean_root,
        volume=get_volume_usage(clean_root),
        total_scanned_bytes=total_scanned_bytes,
        total_files=total_files,
        total_dirs=total_dirs,
        skipped_reparse_points=total_reparse,
        skipped_cloud_placeholders=total_cloud,
        skipped_excluded=total_excl,
        access_errors=total_errs,
        excluded_items=excluded_items,
        top_entries=top_entries,
        top_extensions=top_extensions,
        largest_files=largest_files,
        corrupt_temp_files=corrupt_findings,
    )
