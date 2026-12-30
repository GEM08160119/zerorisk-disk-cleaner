"""Three-stage funnel SHA-256 deduplicator and cross-directory mirror verifier (HDD & SSD aware)."""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
import hashlib
import os
import re
from typing import Any, Sequence

from .win32_fs import FileEntry, WalkStats, format_bytes, strip_long_path_prefix, to_long_path, walk_files_safe

PAREN_COPY_RE = re.compile(r"^(.*) \(\d+\)$")
FAST_CHUNK_SIZE = 16384


def compute_fast_fingerprint(path: str | os.PathLike[str], expected_size: int | None = None) -> str:
    """Compute SHA-256 over head 16KB + tail 16KB + 8-byte exact file length (or full file if <= 32KB)."""
    lp = to_long_path(path)
    with open(lp, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        length = fh.tell()
        if expected_size is not None and length != expected_size:
            raise ValueError(f"File size changed during hash: expected {expected_size}, got {length}")
        h = hashlib.sha256()
        fh.seek(0)
        if length <= FAST_CHUNK_SIZE * 2:
            h.update(fh.read())
        else:
            h.update(fh.read(FAST_CHUNK_SIZE))
            fh.seek(-FAST_CHUNK_SIZE, os.SEEK_END)
            h.update(fh.read(FAST_CHUNK_SIZE))
        h.update(length.to_bytes(8, "little", signed=False))
        return h.hexdigest()


def compute_full_sha256(path: str | os.PathLike[str], chunk_size: int = 1024 * 1024) -> str:
    """Compute full-file SHA-256 digest."""
    lp = to_long_path(path)
    h = hashlib.sha256()
    with open(lp, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _hash_paths(
    paths_with_sizes: list[tuple[str, int]],
    *,
    full_hash: bool,
    workers: int,
) -> dict[str, str | None]:
    def _worker(item: tuple[str, int]) -> tuple[str, str | None]:
        p, sz = item
        try:
            digest = compute_full_sha256(p) if full_hash else compute_fast_fingerprint(p, expected_size=sz)
            return p, digest
        except OSError:
            return p, None

    if workers <= 1 or len(paths_with_sizes) <= 1:
        return dict(_worker(it) for it in paths_with_sizes)

    results: dict[str, str | None] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for p, digest in pool.map(_worker, paths_with_sizes):
            results[p] = digest
    return results


@dataclass
class DuplicateGroup:
    original: str
    duplicates: list[str]
    file_size: int
    wasted_bytes: int
    hash_algorithm: str
    digest: str


@dataclass
class DedupReport:
    target_path: str
    mode: str  # suffix-copies | all-duplicates
    min_size_bytes: int
    full_hash: bool
    hdd_mode: bool
    total_scanned_files: int
    duplicate_groups: int
    duplicate_files: int
    reclaimable_bytes: int
    skipped_unmatched_copies: int = 0
    skipped_hash_mismatch: int = 0
    groups: list[DuplicateGroup] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = [
            f"# Deduplication Report (`{self.mode}`): `{self.target_path}`",
            "",
            f"- **Scanned Files**: {self.total_scanned_files:,}",
            f"- **Verified Duplicate Groups**: {self.duplicate_groups:,} ({self.duplicate_files:,} redundant files)",
            f"- **Reclaimable Space**: **{format_bytes(self.reclaimable_bytes)}**",
            f"- **Verification Mode**: {'Full SHA-256' if self.full_hash else 'Head+Tail 16KB + Length SHA-256'} "
            f"({'HDD sequential' if self.hdd_mode else 'Multi-threaded'})",
            f"- **Protected / Skipped**: {self.skipped_unmatched_copies} unmatched suffix copies, "
            f"{self.skipped_hash_mismatch} hash mismatches",
        ]
        if self.groups:
            lines.append("")
            lines.append("## Top Duplicate Groups")
            lines.append("")
            for grp in self.groups[:25]:
                dup_preview = ", ".join(f"`{os.path.basename(d)}`" for d in grp.duplicates[:3])
                lines.append(
                    f"- Save **{format_bytes(grp.wasted_bytes)}** — Keep `{grp.original}` | Remove {dup_preview}"
                )
        return "\n".join(lines)


def find_suffix_copy_duplicates(
    target: str | os.PathLike[str],
    *,
    exclude_paths: Sequence[str] = (),
    exclude_names: Sequence[str] = (),
    min_size_bytes: int = 1,
    full_hash: bool = False,
    hdd_mode: bool = True,
    workers: int = 4,
) -> DedupReport:
    """Find same-directory `name (1).ext` copies whose original exists with identical size and SHA-256."""
    clean_root = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(target))))
    stats = WalkStats()
    by_dir: dict[str, dict[str, FileEntry]] = defaultdict(dict)
    total_files = 0

    for entry in walk_files_safe(
        clean_root,
        exclude_paths=exclude_paths,
        exclude_names=exclude_names,
        stats=stats,
    ):
        total_files += 1
        by_dir[os.path.dirname(entry.path)][entry.name.casefold()] = entry

    pairs_to_verify: list[tuple[FileEntry, FileEntry]] = []
    skipped_unmatched = 0
    for files_map in by_dir.values():
        for entry in files_map.values():
            base, ext = os.path.splitext(entry.name)
            m = PAREN_COPY_RE.match(base)
            if not m:
                continue
            if entry.size < min_size_bytes:
                continue
            orig_key = (m.group(1) + ext).casefold()
            orig_entry = files_map.get(orig_key)
            if orig_entry is None or orig_entry.size != entry.size:
                skipped_unmatched += 1
                continue
            pairs_to_verify.append((orig_entry, entry))

    unique_paths: dict[str, int] = {}
    for orig, copy in pairs_to_verify:
        unique_paths[orig.path] = orig.size
        unique_paths[copy.path] = copy.size

    effective_workers = 1 if hdd_mode else max(1, workers)
    digests = _hash_paths(list(unique_paths.items()), full_hash=full_hash, workers=effective_workers)

    grouped: dict[str, list[FileEntry]] = defaultdict(list)
    orig_by_path: dict[str, FileEntry] = {}
    skipped_hash_mismatch = 0

    for orig, copy in pairs_to_verify:
        h_orig = digests.get(orig.path)
        h_copy = digests.get(copy.path)
        if not h_orig or not h_copy or h_orig != h_copy:
            skipped_hash_mismatch += 1
            continue
        orig_by_path[orig.path] = orig
        grouped[orig.path].append(copy)

    groups: list[DuplicateGroup] = []
    for orig_path, copies in grouped.items():
        orig = orig_by_path[orig_path]
        copies_sorted = sorted(copies, key=lambda c: c.path)
        waste = orig.size * len(copies_sorted)
        groups.append(
            DuplicateGroup(
                original=orig.path,
                duplicates=[c.path for c in copies_sorted],
                file_size=orig.size,
                wasted_bytes=waste,
                hash_algorithm="sha256-full" if full_hash else "sha256-head-tail-16k",
                digest=digests[orig.path] or "",
            )
        )

    groups.sort(key=lambda g: g.wasted_bytes, reverse=True)
    return DedupReport(
        target_path=clean_root,
        mode="suffix-copies",
        min_size_bytes=min_size_bytes,
        full_hash=full_hash,
        hdd_mode=hdd_mode,
        total_scanned_files=total_files,
        duplicate_groups=len(groups),
        duplicate_files=sum(len(g.duplicates) for g in groups),
        reclaimable_bytes=sum(g.wasted_bytes for g in groups),
        skipped_unmatched_copies=skipped_unmatched,
        skipped_hash_mismatch=skipped_hash_mismatch,
        groups=groups,
    )


def find_all_duplicates(
    target: str | os.PathLike[str],
    *,
    exclude_paths: Sequence[str] = (),
    exclude_names: Sequence[str] = (),
    min_size_bytes: int = 1024 * 1024,
    full_hash: bool = False,
    hdd_mode: bool = True,
    workers: int = 4,
) -> DedupReport:
    """Three-stage funnel deduplication across an entire directory tree."""
    clean_root = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(target))))
    stats = WalkStats()
    by_size: dict[int, list[FileEntry]] = defaultdict(list)
    total_files = 0

    for entry in walk_files_safe(
        clean_root,
        exclude_paths=exclude_paths,
        exclude_names=exclude_names,
        stats=stats,
    ):
        total_files += 1
        if entry.size >= min_size_bytes:
            by_size[entry.size].append(entry)

    candidates = [e for entries in by_size.values() if len(entries) > 1 for e in entries]
    effective_workers = 1 if hdd_mode else max(1, workers)
    fast_hashes = _hash_paths([(e.path, e.size) for e in candidates], full_hash=False, workers=effective_workers)

    fast_buckets: dict[tuple[int, str], list[FileEntry]] = defaultdict(list)
    for e in candidates:
        h = fast_hashes.get(e.path)
        if h:
            fast_buckets[(e.size, h)].append(e)

    final_buckets: dict[tuple[int, str], list[FileEntry]] = {}
    if full_hash:
        stage3_candidates = [e for b in fast_buckets.values() if len(b) > 1 for e in b]
        full_hashes = _hash_paths([(e.path, e.size) for e in stage3_candidates], full_hash=True, workers=effective_workers)
        tmp: dict[tuple[int, str], list[FileEntry]] = defaultdict(list)
        for e in stage3_candidates:
            h = full_hashes.get(e.path)
            if h:
                tmp[(e.size, h)].append(e)
        final_buckets = {k: v for k, v in tmp.items() if len(v) > 1}
    else:
        final_buckets = {k: v for k, v in fast_buckets.items() if len(v) > 1}

    groups: list[DuplicateGroup] = []
    for (size, digest), entries in final_buckets.items():
        # Prefer keeping files without `(1)` suffix and with the shortest path
        entries.sort(key=lambda e: (bool(PAREN_COPY_RE.match(os.path.splitext(e.name)[0])), len(e.path), e.path))
        orig = entries[0]
        dups = entries[1:]
        groups.append(
            DuplicateGroup(
                original=orig.path,
                duplicates=[d.path for d in dups],
                file_size=size,
                wasted_bytes=size * len(dups),
                hash_algorithm="sha256-full" if full_hash else "sha256-head-tail-16k",
                digest=digest,
            )
        )

    groups.sort(key=lambda g: g.wasted_bytes, reverse=True)
    return DedupReport(
        target_path=clean_root,
        mode="all-duplicates",
        min_size_bytes=min_size_bytes,
        full_hash=full_hash,
        hdd_mode=hdd_mode,
        total_scanned_files=total_files,
        duplicate_groups=len(groups),
        duplicate_files=sum(len(g.duplicates) for g in groups),
        reclaimable_bytes=sum(g.wasted_bytes for g in groups),
        groups=groups,
    )


@dataclass
class MirrorCheckReport:
    source_dir: str
    reference_dir: str
    source_files: int
    matched_files: int
    matched_bytes: int
    only_in_source_files: int
    only_in_source_bytes: int
    only_in_source_samples: list[str] = field(default_factory=list)

    @property
    def fully_backed_up(self) -> bool:
        return self.source_files > 0 and self.only_in_source_files == 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["fully_backed_up"] = self.fully_backed_up
        return data

    def to_markdown(self) -> str:
        status = "100% VERIFIED IN REFERENCE" if self.fully_backed_up else "PARTIAL MATCH (HAS UNIQUE FILES)"
        lines = [
            f"# Cross-Directory Mirror Verification: {status}",
            "",
            f"- **Source**: `{self.source_dir}` ({self.source_files:,} files)",
            f"- **Reference**: `{self.reference_dir}`",
            f"- **Hash-Verified Matches**: {self.matched_files:,}/{self.source_files:,} ({format_bytes(self.matched_bytes)})",
            f"- **Unique to Source**: {self.only_in_source_files:,} ({format_bytes(self.only_in_source_bytes)})",
        ]
        if self.only_in_source_samples:
            lines.append("")
            lines.append("## Files Present Only in Source (Top Samples)")
            lines.append("")
            for sample in self.only_in_source_samples[:20]:
                lines.append(f"- `{sample}`")
        return "\n".join(lines)


def verify_mirror_backup(
    source_dir: str | os.PathLike[str],
    reference_dir: str | os.PathLike[str],
    *,
    full_hash: bool = False,
    hdd_mode: bool = True,
) -> MirrorCheckReport:
    """Verify whether every file in `source_dir` already exists with matching content in `reference_dir`."""
    src_clean = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(source_dir))))
    ref_clean = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(reference_dir))))

    src_files = list(walk_files_safe(src_clean))
    ref_by_key: dict[tuple[str, int], list[FileEntry]] = defaultdict(list)
    for rf in walk_files_safe(ref_clean):
        ref_by_key[(rf.name.casefold(), rf.size)].append(rf)

    matched_files = 0
    matched_bytes = 0
    only_in_src: list[FileEntry] = []
    hash_cache: dict[str, str | None] = {}

    def _get_hash(entry: FileEntry) -> str | None:
        if entry.path not in hash_cache:
            try:
                hash_cache[entry.path] = (
                    compute_full_sha256(entry.path)
                    if full_hash
                    else compute_fast_fingerprint(entry.path, expected_size=entry.size)
                )
            except OSError:
                hash_cache[entry.path] = None
        return hash_cache[entry.path]

    for sf in src_files:
        candidates = ref_by_key.get((sf.name.casefold(), sf.size))
        if not candidates:
            only_in_src.append(sf)
            continue
        src_h = _get_hash(sf)
        if not src_h:
            only_in_src.append(sf)
            continue
        if any(_get_hash(cand) == src_h for cand in candidates):
            matched_files += 1
            matched_bytes += sf.size
        else:
            only_in_src.append(sf)

    only_in_src.sort(key=lambda e: e.size, reverse=True)
    return MirrorCheckReport(
        source_dir=src_clean,
        reference_dir=ref_clean,
        source_files=len(src_files),
        matched_files=matched_files,
        matched_bytes=matched_bytes,
        only_in_source_files=len(only_in_src),
        only_in_source_bytes=sum(e.size for e in only_in_src),
        only_in_source_samples=[e.rel_path for e in only_in_src[:20]],
    )
