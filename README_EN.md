<div align="center">

# ZeroRisk Disk Cleaner (`zdc`)

**Audit-first, zero-risk Windows disk analyzer, SHA-256 deduplicator, system diagnostics engine, and lossless cross-drive migrator.**

[![Author: G.E.M.Tao](https://img.shields.io/badge/Author-G.E.M.Tao-orange.svg)](https://github.com/GEM08160119)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-brightgreen.svg)](pyproject.toml)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](https://www.microsoft.com/windows)

[简体中文文档](README.md) · [Security Policy](SECURITY.md) · [AI Agent Skill](skills/zerorisk-disk-cleaner/SKILL.md)

</div>

---

## Overview

Most disk cleaners delete files blindly, risk wiping application login sessions (`Local Storage`, `IndexedDB`, `Partitions`), ignore **CWE-59 NTFS reparse-point / junction hijacking**, and miss real root causes like sync-client `.odl` log storms or misconfigured `pagefile.sys` / `CommitLimit` exhaustion.

**ZeroRisk Disk Cleaner** is a **zero-dependency Python 3.10+ CLI toolkit** (backed directly by Windows Win32 APIs via `ctypes`) built around a strict 5-stage safety lifecycle:

1. **Read-Only Discovery & Diagnostics** (`scan`, `diagnose`)
2. **Four-Line Security Guardrails** (`SecurityGuard`: CWE-59 reparse-point blocking, credential/login-state blacklist, active process locks, explicit path exclusions)
3. **SHA-256 Verification** (`dedup`, `mirror-check`)
4. **Reversible Execution by Default** (`--dry-run` default, Recycle Bin soft delete, or `--quarantine` + `manifest.json` one-click `restore`)
5. **Byte-Exact Lossless Migration** (`migrate`: pre-checks → `robocopy` → 100% relative-path & byte-size verification → optional source cleanup & `.lnk` shortcut)

---

## Key Highlights

- **Zero External Runtime Dependencies**: Pure Python 3.10+ standard library + Win32 `FindFirstFileExW` (`\\?\` extended-length paths > 260 chars).
- **CWE-59 & Cloud-Placeholder Safe**: Explicitly skips `FILE_ATTRIBUTE_REPARSE_POINT (0x400)` and online-only cloud placeholders (`0x1000 / 0x40000 / 0x400000`) during traversal and deletion.
- **HDD-Friendly 3-Stage Funnel Deduplication**: Defaults to sequential hashing on external HDDs to avoid seek thrashing (`--ssd` enables multi-threading); `suffix-copies` mode safely removes verified `IMG_0001 (1).MOV` duplicates only when the same-directory original matches byte size and SHA-256.
- **Magic-Bytes Corrupt Temp Detection**: Flags broken archive temps such as aborted 7-Zip `.tmp` files with zeroed 24-byte headers.
- **Windows Virtual Memory & Log-Storm Diagnostics**: Read-only checks for `pagefile.sys`, `CommitLimit` headroom, `Event ID 2004` OOM events, and OneDrive `.odl` log blowups.
- **AI Agent Skill Included**: Drop [skills/zerorisk-disk-cleaner/SKILL.md](skills/zerorisk-disk-cleaner/SKILL.md) into Antigravity, Claude Code, or Codex to enforce audit-first, HITL disk maintenance.

---

## Quick Start

```powershell
git clone https://github.com/GEM08160119/zerorisk-disk-cleaner.git
cd zerorisk-disk-cleaner
python -m pip install --no-deps -e .
```

### Common Commands

```powershell
# 1. Read-only scan while completely skipping an archive folder
zdc scan E:\ --exclude-name "MyVideoArchive"

# 2. Read-only Windows virtual memory & log-storm diagnostics
zdc diagnose --drive C:\

# 3. Verify same-directory `(1)` duplicate copies (dry-run by default)
zdc dedup "E:\OldPhonePhotos" --mode suffix-copies

# 4. Move verified duplicates to a reversible quarantine folder
zdc dedup "E:\OldPhonePhotos" --mode suffix-copies --execute --quarantine "E:\_zdc_quarantine"

# 5. Restore quarantined files via manifest.json
zdc restore "E:\_zdc_quarantine\run_20261229T140000Z\manifest.json"

# 6. Verify if an external folder is 100% backed up on a local drive
zdc mirror-check "E:\ConcertVideos" "D:\MediaLibrary"

# 7. Preview & clean built-in safe caches (Recycle Bin by default)
zdc clean
zdc clean --execute

# 8. Lossless cross-drive migration with 100% byte-exact verification
zdc migrate "C:\Users\Demo\Desktop\LargeRepo" "D:\LargeRepo" --execute --remove-source --create-shortcut
```

---

## Testing

```powershell
python -m unittest discover -s tests -v
```

---

## Author

- **G.E.M.Tao** ([@GEM08160119](https://github.com/GEM08160119))

---

## License

MIT License — see [LICENSE](LICENSE).
