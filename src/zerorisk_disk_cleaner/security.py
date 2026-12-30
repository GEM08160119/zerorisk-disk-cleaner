"""Four-line Security Guardrail Engine: path safety, credential protection, CWE-59, and process locks."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Sequence

from .win32_fs import (
    IS_WINDOWS,
    is_cloud_placeholder,
    is_path_excluded,
    is_reparse_point,
    normalize_for_compare,
    strip_long_path_prefix,
    to_long_path,
)

RULES_FILE = Path(__file__).resolve().parent / "rules" / "builtin_rules.json"


@dataclass(frozen=True)
class AuditVerdict:
    """Deterministic security verdict for a candidate operation target."""

    path: str
    decision: str  # ALLOW | CONDITIONAL | BLOCK
    reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_blocked(self) -> bool:
        return self.decision == "BLOCK"


def load_builtin_rules(rules_path: Path | None = None) -> dict[str, Any]:
    """Load built-in safety rules JSON."""
    target = rules_path or RULES_FILE
    with target.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def list_running_processes() -> set[str]:
    """Return lowercase executable names currently running (read-only)."""
    if not IS_WINDOWS:
        return set()
    try:
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            encoding="mbcs",
            errors="ignore",
            timeout=10,
            check=False,
        )
        names: set[str] = set()
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line.startswith('"'):
                continue
            first_col = line.split('","', 1)[0].strip('"')
            if first_col:
                names.add(first_col.casefold())
        return names
    except Exception:
        return set()


def is_running_as_admin() -> bool:
    """Return True if the current process has elevated administrator privileges on Windows."""
    if not IS_WINDOWS:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def detect_corrupt_signature(path: str | os.PathLike[str], rules: dict[str, Any] | None = None) -> dict[str, str] | None:
    """Inspect leading magic bytes of a file against known corrupt-temp signatures (e.g., aborted 7z)."""
    rules_data = rules or load_builtin_rules()
    sigs = rules_data.get("corrupt_file_signatures", [])
    if not sigs:
        return None
    clean = strip_long_path_prefix(os.path.abspath(os.fspath(path)))
    ext = os.path.splitext(clean)[1].lower()
    matching_sigs = [s for s in sigs if not s.get("extensions") or ext in [e.lower() for e in s["extensions"]]]
    if not matching_sigs:
        return None
    try:
        max_len = max(len(bytes.fromhex(s["header_hex"])) for s in matching_sigs)
        with open(to_long_path(clean), "rb") as fh:
            head = fh.read(max_len)
    except OSError:
        return None

    for sig in matching_sigs:
        expected = bytes.fromhex(sig["header_hex"])
        if len(head) >= len(expected) and head[: len(expected)] == expected:
            return {
                "id": sig["id"],
                "name": sig["name"],
                "description": sig["description"],
            }
    return None


class SecurityGuard:
    """Deterministic runtime safety guardrails enforcing least-privilege, zero-destruction cleanup."""

    def __init__(
        self,
        rules: dict[str, Any] | None = None,
        exclude_paths: Sequence[str] = (),
        exclude_names: Sequence[str] = (),
    ) -> None:
        self.rules = rules or load_builtin_rules()
        self.exclude_prefixes = [normalize_for_compare(p) for p in exclude_paths]
        self.exclude_names = list(exclude_names)
        self._protected_roots = {r.casefold() for r in self.rules.get("protected_root_names", [])}
        self._protected_segments = [s.replace("/", os.sep).casefold() for s in self.rules.get("protected_segment_names", [])]
        self._protected_files = {f.casefold() for f in self.rules.get("protected_file_names", [])}

    def audit_delete_target(
        self,
        path: str | os.PathLike[str],
        *,
        running_processes: set[str] | None = None,
        process_guards: Sequence[str] = (),
        allow_root_children_only: bool = True,
    ) -> AuditVerdict:
        """Evaluate whether `path` is safe to delete under the four security defense lines."""
        raw = os.fspath(path)
        clean = os.path.normpath(strip_long_path_prefix(os.path.abspath(raw)))
        reasons: list[str] = []

        # 1. Path traversal / drive root block
        p_obj = Path(clean)
        if allow_root_children_only and clean.rstrip("\\/") == str(p_obj.anchor).rstrip("\\/"):
            return AuditVerdict(clean, "BLOCK", ("Refused to operate on a drive root directory.",))

        if is_path_excluded(clean, self.exclude_prefixes, self.exclude_names):
            return AuditVerdict(clean, "BLOCK", ("Path is protected by user exclusion rule.",))

        # 2. CWE-59 reparse point / symlink guard (check target and every parent)
        if is_reparse_point(clean):
            return AuditVerdict(clean, "BLOCK", ("CWE-59 guard: target is an NTFS reparse point / symlink.",))

        for parent in p_obj.parents:
            parent_str = str(parent)
            if parent_str.rstrip("\\/") == str(p_obj.anchor).rstrip("\\/"):
                break
            if is_reparse_point(parent_str):
                return AuditVerdict(
                    clean,
                    "BLOCK",
                    (f"CWE-59 guard: ancestor directory is a reparse point / symlink ({parent_str}).",),
                )

        # 3. Cloud placeholder guard
        if is_cloud_placeholder(clean):
            return AuditVerdict(clean, "BLOCK", ("Target is an online-only cloud placeholder; skipping.",))

        # 4. System root & credential/login-state protection
        parts = [part.casefold() for part in p_obj.parts if part not in (p_obj.anchor, "\\", "/")]
        if parts and parts[0] in self._protected_roots:
            return AuditVerdict(clean, "BLOCK", (f"Protected system root directory: {parts[0]}",))

        norm_lower = clean.casefold()
        for seg in self._protected_segments:
            token = os.sep + seg
            if norm_lower.endswith(token) or (token + os.sep) in norm_lower:
                return AuditVerdict(
                    clean,
                    "BLOCK",
                    (f"Protected credential / login-state / installer segment matched: {seg}",),
                )

        if p_obj.name.casefold() in self._protected_files:
            return AuditVerdict(clean, "BLOCK", (f"Protected critical or credential file: {p_obj.name}",))

        # 5. Active process guard
        if process_guards:
            procs = running_processes if running_processes is not None else list_running_processes()
            active = [pg for pg in process_guards if pg.casefold() in procs]
            if active:
                return AuditVerdict(
                    clean,
                    "BLOCK",
                    (f"Associated process is currently running ({', '.join(active)}); skipping to prevent corruption.",),
                )

        # 6. Elevation warning (never silently delete user-writable dirs as Admin without explicit warning)
        if is_running_as_admin():
            reasons.append("Running with elevated Administrator privileges; prefer standard user privileges when cleaning user directories.")
            return AuditVerdict(clean, "CONDITIONAL", tuple(reasons))

        return AuditVerdict(clean, "ALLOW", ("Passed all four security defense lines.",))
