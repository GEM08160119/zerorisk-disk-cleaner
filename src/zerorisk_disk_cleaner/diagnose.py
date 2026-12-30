"""Read-only Windows system health diagnostics (pagefile/CommitLimit, Event 2004 OOM, OneDrive log storms)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
import subprocess
from typing import Any

from .win32_fs import IS_WINDOWS, WalkStats, format_bytes, get_volume_usage, to_long_path, walk_files_safe


@dataclass
class DiagnosticFinding:
    severity: str  # OK | WARN | CRITICAL
    category: str
    title: str
    details: str
    recommendation: str


@dataclass
class DiagnoseReport:
    platform: str
    system_drive_usage: dict[str, Any]
    system_files: dict[str, int]
    memory_commit: dict[str, Any]
    oom_event_2004_last_7d: int
    onedrive_logs: dict[str, Any]
    findings: list[DiagnosticFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = ["# Windows Storage & Virtual Memory Health Diagnostics (Read-Only)", ""]
        vol = self.system_drive_usage
        if vol.get("total_bytes"):
            lines.append(
                f"- **System Drive (`{vol['drive']}`)**: Total {format_bytes(vol['total_bytes'])} | "
                f"Free {format_bytes(vol['free_bytes'])} ({vol['free_pct']}%)"
            )
        for name, sz in self.system_files.items():
            lines.append(f"- **System File `{name}`**: {format_bytes(sz)}")
        if self.memory_commit:
            mc = self.memory_commit
            lines.append(
                f"- **Virtual Memory**: RAM {mc.get('ram_gb', '?')} GB | "
                f"CommitLimit {mc.get('commit_limit_gb', '?')} GB | "
                f"Free Commit {mc.get('free_commit_gb', '?')} GB | "
                f"AutoManagedPagefile={mc.get('auto_managed_pagefile', '?')}"
            )
        lines.append(f"- **OOM Events (Event ID 2004, last 7 days)**: {self.oom_event_2004_last_7d}")
        if self.onedrive_logs.get("exists"):
            od = self.onedrive_logs
            lines.append(
                f"- **OneDrive Logs**: {format_bytes(od['total_bytes'])} across {od['file_count']:,} files "
                f"({od['odl_count']:,} `.odl/.odlgz/.aodl` files)"
            )
        lines.append("")
        lines.append("## Findings & Actionable Recommendations")
        lines.append("")
        for f in self.findings:
            lines.append(f"- **[{f.severity}] {f.title}** ({f.category}): {f.details}")
            lines.append(f"  - *Recommendation*: {f.recommendation}")
        return "\n".join(lines)


def _run_ps_json(script: str, timeout: int = 15) -> dict[str, Any]:
    if not IS_WINDOWS:
        return {}
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=timeout,
            check=False,
        )
        out = proc.stdout.strip()
        if not out:
            return {}
        return json.loads(out)
    except Exception:
        return {}


def run_diagnostics(system_drive: str = "C:\\") -> DiagnoseReport:
    """Collect read-only storage, virtual-memory, Event 2004, and OneDrive log storm diagnostics."""
    vol = get_volume_usage(system_drive)
    sys_files: dict[str, int] = {}
    for fname in ("pagefile.sys", "hiberfil.sys", "swapfile.sys"):
        fpath = os.path.join(system_drive, fname)
        try:
            st = os.stat(to_long_path(fpath))
            sys_files[fname] = st.st_size
        except OSError:
            pass

    memory_commit: dict[str, Any] = {}
    oom_count = 0
    if IS_WINDOWS:
        ps_mem = r"""
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$pf = @(Get-CimInstance Win32_PageFileUsage)
$ramGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
$commitLimitGB = [math]::Round($os.TotalVirtualMemorySize / 1MB, 2)
$freeCommitGB = [math]::Round($os.FreeVirtualMemory / 1MB, 2)
$oom = 0
try {
    $oom = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=2004; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue).Count
} catch { $oom = 0 }
[PSCustomObject]@{
    ram_gb = $ramGB
    commit_limit_gb = $commitLimitGB
    free_commit_gb = $freeCommitGB
    auto_managed_pagefile = [bool]$cs.AutomaticManagedPagefile
    active_pagefiles = @($pf | ForEach-Object { @{ name = $_.Name; allocated_mb = $_.AllocatedBaseSize; current_mb = $_.CurrentUsage } })
    oom_2004_7d = $oom
} | ConvertTo-Json -Depth 4 -Compress
"""
        data = _run_ps_json(ps_mem)
        if data:
            oom_count = int(data.pop("oom_2004_7d", 0) or 0)
            memory_commit = data

    # OneDrive log directory inspection (read-only)
    local_app = os.environ.get("LOCALAPPDATA", "")
    od_log_dir = os.path.join(local_app, "Microsoft", "OneDrive", "logs") if local_app else ""
    od_info: dict[str, Any] = {"exists": False, "total_bytes": 0, "file_count": 0, "odl_count": 0}
    if od_log_dir and os.path.isdir(to_long_path(od_log_dir)):
        stats = WalkStats()
        odl_count = 0
        for entry in walk_files_safe(od_log_dir, stats=stats):
            if entry.ext in (".odl", ".odlgz", ".aodl"):
                odl_count += 1
        od_info = {
            "exists": True,
            "path": od_log_dir,
            "total_bytes": stats.total_bytes,
            "file_count": stats.files,
            "odl_count": odl_count,
        }

    findings: list[DiagnosticFinding] = []

    free_pct = float(vol.get("free_pct", 100.0))
    if vol.get("total_bytes") and free_pct < 15.0:
        findings.append(
            DiagnosticFinding(
                severity="CRITICAL" if free_pct < 8.0 else "WARN",
                category="Disk Space",
                title=f"Low free space on {vol['drive']} ({free_pct}%)",
                details=f"Only {format_bytes(vol['free_bytes'])} remaining out of {format_bytes(vol['total_bytes'])}.",
                recommendation="Run `zdc scan` and `zdc clean --dry-run`, or migrate large personal folders off the system drive.",
            )
        )

    pagefile_bytes = sys_files.get("pagefile.sys", 0)
    ram_gb = float(memory_commit.get("ram_gb", 0) or 0)
    if ram_gb > 0 and pagefile_bytes > ram_gb * 2 * (1024**3):
        findings.append(
            DiagnosticFinding(
                severity="WARN",
                category="Virtual Memory",
                title=f"Unusually large pagefile.sys ({format_bytes(pagefile_bytes)})",
                details="Pagefile exceeds 2x physical RAM, which often signals a background memory leak (e.g., sync client or browser tab leak).",
                recommendation="Inspect top private-memory processes in Task Manager and restart leaking services before rebooting.",
            )
        )

    commit_limit = float(memory_commit.get("commit_limit_gb", 0) or 0)
    auto_pf = memory_commit.get("auto_managed_pagefile")
    if auto_pf is False and ram_gb > 0 and commit_limit < ram_gb * 1.6:
        findings.append(
            DiagnosticFinding(
                severity="CRITICAL",
                category="Virtual Memory",
                title=f"Manual pagefile cap causes tight CommitLimit ({commit_limit} GB vs {ram_gb} GB RAM)",
                details="Capping C: pagefile while expecting another drive to backstop can fail at runtime and trigger 0xc00001ad crashes.",
                recommendation="Re-enable 'Automatically manage paging file size for all drives' in System Properties and reboot.",
            )
        )

    if oom_count > 0:
        findings.append(
            DiagnosticFinding(
                severity="CRITICAL",
                category="Stability",
                title=f"Detected {oom_count} Windows virtual memory exhaustion events (Event 2004) in last 7 days",
                details="Applications may stutter or crash with STATUS_COMMITMENT_LIMIT (0xc00001ad).",
                recommendation="Keep automatic pagefile management enabled on a drive with >30 GB free space and stop leaking processes.",
            )
        )

    if od_info.get("exists") and (od_info["total_bytes"] >= 1024**3 or od_info["odl_count"] >= 2000):
        findings.append(
            DiagnosticFinding(
                severity="CRITICAL" if od_info["total_bytes"] >= 5 * (1024**3) else "WARN",
                category="Log Storm",
                title=f"OneDrive diagnostic log accumulation ({format_bytes(od_info['total_bytes'])}, {od_info['odl_count']:,} ODL files)",
                details="Large directories with 100k+ small files inside OneDrive often trigger infinite sync loops and gigabytes of .odl logs.",
                recommendation="Move massive small-file repositories outside OneDrive, pause/exit OneDrive, and clean only .odl/.odlgz/.aodl files.",
            )
        )

    if not findings:
        findings.append(
            DiagnosticFinding(
                severity="OK",
                category="Overall",
                title="No critical storage or virtual memory anomalies detected",
                details="System drive headroom, CommitLimit, Event 2004 count, and OneDrive logs look healthy.",
                recommendation="Run periodic `zdc scan` on data or external drives as needed.",
            )
        )

    return DiagnoseReport(
        platform="windows" if IS_WINDOWS else os.name,
        system_drive_usage=vol,
        system_files=sys_files,
        memory_commit=memory_commit,
        oom_event_2004_last_7d=oom_count,
        onedrive_logs=od_info,
        findings=findings,
    )
