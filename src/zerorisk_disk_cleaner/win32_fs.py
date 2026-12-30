"""Low-level Windows Win32 filesystem primitives with CWE-59 reparse-point and cloud-placeholder guards."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import sys
from typing import Iterator, Sequence

IS_WINDOWS = sys.platform == "win32"

# Win32 file attribute flags
FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_HIDDEN = 0x00000002
FILE_ATTRIBUTE_SYSTEM = 0x00000004
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

CLOUD_PLACEHOLDER_MASK = (
    FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)

INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF


@dataclass(frozen=True)
class FileEntry:
    """Lightweight metadata for a scanned file."""

    path: str
    rel_path: str
    name: str
    ext: str
    size: int
    mtime: float
    attributes: int


@dataclass
class WalkStats:
    """Safety counters collected during directory traversal."""

    files: int = 0
    dirs: int = 0
    total_bytes: int = 0
    skipped_reparse_points: int = 0
    skipped_cloud_placeholders: int = 0
    skipped_excluded: int = 0
    access_errors: int = 0


def to_long_path(path: str | os.PathLike[str]) -> str:
    """Normalize a path and apply the Win32 extended-length prefix (`\\\\?\\`) on Windows."""
    abs_path = os.path.abspath(os.fspath(path))
    if not IS_WINDOWS:
        return abs_path
    if abs_path.startswith("\\\\?\\"):
        return abs_path
    if abs_path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + abs_path[2:]
    return "\\\\?\\" + abs_path


def strip_long_path_prefix(path: str) -> str:
    """Return a clean human-readable path without `\\\\?\\` prefixes."""
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


def normalize_for_compare(path: str | os.PathLike[str]) -> str:
    """Normalize path for case-insensitive comparison on Windows."""
    clean = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(path))))
    return clean.casefold() if IS_WINDOWS else clean


def is_path_excluded(path: str, excluded_prefixes: Sequence[str], excluded_names: Sequence[str]) -> bool:
    """Check whether `path` or any of its ancestor segments matches an exclusion rule."""
    norm = normalize_for_compare(path)
    parts = [p.casefold() if IS_WINDOWS else p for p in Path(norm).parts]
    for name in excluded_names:
        target = name.casefold() if IS_WINDOWS else name
        if target in parts:
            return True
    for prefix in excluded_prefixes:
        if norm == prefix or norm.startswith(prefix + os.sep):
            return True
    return False


if IS_WINDOWS:
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class _WIN32_FIND_DATAW(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", _FILETIME),
            ("ftLastAccessTime", _FILETIME),
            ("ftLastWriteTime", _FILETIME),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("dwReserved0", wintypes.DWORD),
            ("dwReserved1", wintypes.DWORD),
            ("cFileName", wintypes.WCHAR * 260),
            ("cAlternateFileName", wintypes.WCHAR * 14),
        ]

    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    _FIND_EX_INFO_BASIC = 1
    _FIND_EX_SEARCH_NAME_MATCH = 0
    _FIND_FIRST_EX_LARGE_FETCH = 2

    _kernel32.FindFirstFileExW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        ctypes.POINTER(_WIN32_FIND_DATAW),
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _kernel32.FindFirstFileExW.restype = wintypes.HANDLE

    _kernel32.FindNextFileW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_WIN32_FIND_DATAW)]
    _kernel32.FindNextFileW.restype = wintypes.BOOL

    _kernel32.FindClose.argtypes = [wintypes.HANDLE]
    _kernel32.FindClose.restype = wintypes.BOOL

    _kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetFileAttributesW.restype = wintypes.DWORD

    _kernel32.SetFileAttributesW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    _kernel32.SetFileAttributesW.restype = wintypes.BOOL

    class _SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("wFunc", wintypes.UINT),
            ("pFrom", wintypes.LPCWSTR),
            ("pTo", wintypes.LPCWSTR),
            ("fFlags", wintypes.WORD),
            ("fAnyOperationsAborted", wintypes.BOOL),
            ("hNameMappings", wintypes.LPVOID),
            ("lpszProgressTitle", wintypes.LPCWSTR),
        ]

    _shell32.SHFileOperationW.argtypes = [ctypes.POINTER(_SHFILEOPSTRUCTW)]
    _shell32.SHFileOperationW.restype = ctypes.c_int

    _FO_DELETE = 3
    _FOF_SILENT = 0x0004
    _FOF_NOCONFIRMATION = 0x0010
    _FOF_ALLOWUNDO = 0x0040
    _FOF_NOERRORUI = 0x0400

    def _filetime_to_unix(ft: _FILETIME) -> float:
        ticks = (ft.dwHighDateTime << 32) | ft.dwLowDateTime
        if ticks <= 116444736000000000:
            return 0.0
        return (ticks - 116444736000000000) / 10_000_000.0


def get_win32_attributes(path: str | os.PathLike[str]) -> int:
    """Return Win32 file attributes (or 0 on non-Windows / missing path)."""
    if not IS_WINDOWS:
        try:
            st = os.lstat(path)
            attrs = 0
            if stat.S_ISLNK(st.st_mode):
                attrs |= FILE_ATTRIBUTE_REPARSE_POINT
            if stat.S_ISDIR(st.st_mode):
                attrs |= FILE_ATTRIBUTE_DIRECTORY
            return attrs
        except OSError:
            return 0
    attrs = _kernel32.GetFileAttributesW(to_long_path(path))
    return 0 if attrs == INVALID_FILE_ATTRIBUTES else int(attrs)


def is_reparse_point(path: str | os.PathLike[str]) -> bool:
    """Return True if path is an NTFS symlink, junction, or mount point (CWE-59 guard)."""
    attrs = get_win32_attributes(path)
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def is_cloud_placeholder(path: str | os.PathLike[str]) -> bool:
    """Return True if path is an online-only cloud placeholder (e.g., OneDrive Files On-Demand)."""
    if not IS_WINDOWS:
        return False
    attrs = get_win32_attributes(path)
    return bool(attrs & CLOUD_PLACEHOLDER_MASK)


def walk_files_safe(
    root: str | os.PathLike[str],
    *,
    exclude_paths: Sequence[str] = (),
    exclude_names: Sequence[str] = (),
    skip_cloud_placeholders: bool = True,
    stats: WalkStats | None = None,
) -> Iterator[FileEntry]:
    """Safely traverse `root`, never following NTFS reparse points/symlinks and honoring exclusions."""
    if stats is None:
        stats = WalkStats()

    root_clean = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(root))))
    excluded_prefixes = [normalize_for_compare(p) for p in exclude_paths]
    excluded_name_list = list(exclude_names)

    if is_reparse_point(root_clean):
        stats.skipped_reparse_points += 1
        return

    if not os.path.exists(to_long_path(root_clean)):
        stats.access_errors += 1
        return

    stack = [root_clean]
    root_prefix_len = len(root_clean) if root_clean.endswith(os.sep) else len(root_clean) + 1

    if IS_WINDOWS:
        while stack:
            cur_dir = stack.pop()
            search_pattern = to_long_path(cur_dir).rstrip("\\") + "\\*"
            find_data = _WIN32_FIND_DATAW()
            handle = _kernel32.FindFirstFileExW(
                search_pattern,
                _FIND_EX_INFO_BASIC,
                ctypes.byref(find_data),
                _FIND_EX_SEARCH_NAME_MATCH,
                None,
                _FIND_FIRST_EX_LARGE_FETCH,
            )
            if handle == _INVALID_HANDLE_VALUE:
                stats.access_errors += 1
                continue

            try:
                while True:
                    name = find_data.cFileName
                    if name not in (".", ".."):
                        attrs = int(find_data.dwFileAttributes)
                        full_path = os.path.join(cur_dir, name)
                        if is_path_excluded(full_path, excluded_prefixes, excluded_name_list):
                            stats.skipped_excluded += 1
                        elif attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                            stats.skipped_reparse_points += 1
                        elif skip_cloud_placeholders and (attrs & CLOUD_PLACEHOLDER_MASK):
                            stats.skipped_cloud_placeholders += 1
                        elif attrs & FILE_ATTRIBUTE_DIRECTORY:
                            stats.dirs += 1
                            stack.append(full_path)
                        else:
                            size = (int(find_data.nFileSizeHigh) << 32) | int(find_data.nFileSizeLow)
                            mtime = _filetime_to_unix(find_data.ftLastWriteTime)
                            rel = full_path[root_prefix_len:] if len(full_path) > root_prefix_len else name
                            stats.files += 1
                            stats.total_bytes += size
                            yield FileEntry(
                                path=full_path,
                                rel_path=rel,
                                name=name,
                                ext=os.path.splitext(name)[1].lower(),
                                size=size,
                                mtime=mtime,
                                attributes=attrs,
                            )
                    if not _kernel32.FindNextFileW(handle, ctypes.byref(find_data)):
                        break
            finally:
                _kernel32.FindClose(handle)
    else:
        while stack:
            cur_dir = stack.pop()
            try:
                entries = list(os.scandir(cur_dir))
            except OSError:
                stats.access_errors += 1
                continue
            for entry in entries:
                full_path = entry.path
                if is_path_excluded(full_path, excluded_prefixes, excluded_name_list):
                    stats.skipped_excluded += 1
                    continue
                try:
                    if entry.is_symlink():
                        stats.skipped_reparse_points += 1
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stats.dirs += 1
                        stack.append(full_path)
                    elif entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        rel = full_path[root_prefix_len:] if len(full_path) > root_prefix_len else entry.name
                        stats.files += 1
                        stats.total_bytes += st.st_size
                        yield FileEntry(
                            path=full_path,
                            rel_path=rel,
                            name=entry.name,
                            ext=os.path.splitext(entry.name)[1].lower(),
                            size=st.st_size,
                            mtime=st.st_mtime,
                            attributes=0,
                        )
                except OSError:
                    stats.access_errors += 1


def clear_readonly_attribute(path: str | os.PathLike[str]) -> None:
    """Clear read-only attribute on a single file (never following symlinks/reparse points)."""
    if is_reparse_point(path):
        return
    if IS_WINDOWS:
        lp = to_long_path(path)
        attrs = _kernel32.GetFileAttributesW(lp)
        if attrs != INVALID_FILE_ATTRIBUTES and (attrs & FILE_ATTRIBUTE_READONLY):
            _kernel32.SetFileAttributesW(lp, attrs & ~FILE_ATTRIBUTE_READONLY)
    else:
        try:
            st = os.lstat(path)
            os.chmod(path, st.st_mode | stat.S_IWUSR)
        except OSError:
            pass


def move_to_recycle_bin(path: str | os.PathLike[str]) -> tuple[bool, str]:
    """Send a file or directory to the Windows Recycle Bin using SHFileOperationW."""
    if not IS_WINDOWS:
        return False, "Windows Recycle Bin is only available on Windows."
    clean = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(path))))
    if is_reparse_point(clean):
        return False, f"Blocked reparse point: {clean}"
    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = _FO_DELETE
    op.pFrom = clean + "\0\0"
    op.pTo = None
    op.fFlags = _FOF_ALLOWUNDO | _FOF_NOCONFIRMATION | _FOF_SILENT | _FOF_NOERRORUI
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None
    ret = _shell32.SHFileOperationW(ctypes.byref(op))
    if ret == 0 and not op.fAnyOperationsAborted:
        return True, "Moved to Recycle Bin"
    return False, f"SHFileOperationW failed with code {ret} (aborted={bool(op.fAnyOperationsAborted)})"


def hard_delete_path_safe(path: str | os.PathLike[str]) -> tuple[bool, str]:
    """Permanently delete a regular file or directory tree without ever following reparse points."""
    clean = os.path.normpath(strip_long_path_prefix(os.path.abspath(os.fspath(path))))
    if is_reparse_point(clean):
        return False, f"Refused to delete reparse point (CWE-59 guard): {clean}"
    lp = to_long_path(clean)
    if not os.path.exists(lp):
        return True, "Already absent"

    if os.path.isfile(lp):
        try:
            clear_readonly_attribute(clean)
            os.unlink(lp)
            return True, "Deleted file"
        except OSError as exc:
            return False, str(exc)

    # Bottom-up manual directory deletion that refuses to traverse reparse points
    dirs_to_remove: list[str] = []
    stack = [clean]
    while stack:
        cur = stack.pop()
        if is_reparse_point(cur):
            return False, f"Encountered nested reparse point during deletion: {cur}"
        dirs_to_remove.append(cur)
        try:
            with os.scandir(to_long_path(cur)) as it:
                for entry in it:
                    child = strip_long_path_prefix(entry.path)
                    if is_reparse_point(child):
                        return False, f"Encountered nested reparse point during deletion: {child}"
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(child)
                    else:
                        clear_readonly_attribute(child)
                        os.unlink(to_long_path(child))
        except OSError as exc:
            return False, f"Failed inside {cur}: {exc}"

    for d in reversed(dirs_to_remove):
        try:
            clear_readonly_attribute(d)
            os.rmdir(to_long_path(d))
        except OSError as exc:
            return False, f"Failed to remove dir {d}: {exc}"

    return True, "Deleted directory tree"


def format_bytes(num_bytes: int) -> str:
    """Format byte size into human-readable units."""
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1024.0 or unit == "TB":
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def get_volume_usage(path: str | os.PathLike[str]) -> dict[str, float | int | str]:
    """Return total/used/free bytes for the volume hosting `path`."""
    clean = strip_long_path_prefix(os.path.abspath(os.fspath(path)))
    drive = Path(clean).anchor or clean
    if IS_WINDOWS:
        free_avail = ctypes.c_ulonglong(0)
        total = ctypes.c_ulonglong(0)
        total_free = ctypes.c_ulonglong(0)
        ok = ctypes.windll.kernel32.GetDiskFreeSpaceExW(
            ctypes.c_wchar_p(drive),
            ctypes.byref(free_avail),
            ctypes.byref(total),
            ctypes.byref(total_free),
        )
        if ok:
            used = total.value - total_free.value
            return {
                "drive": drive,
                "total_bytes": total.value,
                "used_bytes": used,
                "free_bytes": total_free.value,
                "free_pct": round((total_free.value / total.value) * 100, 2) if total.value else 0.0,
            }
    st = os.statvfs(drive) if hasattr(os, "statvfs") else None
    if st:
        total_b = st.f_blocks * st.f_frsize
        free_b = st.f_bavail * st.f_frsize
        used_b = total_b - free_b
        return {
            "drive": drive,
            "total_bytes": total_b,
            "used_bytes": used_b,
            "free_bytes": free_b,
            "free_pct": round((free_b / total_b) * 100, 2) if total_b else 0.0,
        }
    return {"drive": drive, "total_bytes": 0, "used_bytes": 0, "free_bytes": 0, "free_pct": 0.0}
