---
name: zerorisk-disk-cleaner
description: Zero-risk, audit-first Windows disk analysis, SHA-256 deduplication, system diagnostics, and lossless cross-drive migration workflow. Enforces CWE-59 reparse-point guards, credential/login-state protection, read-only planning before execution, and Human-in-the-Loop (HITL) approval.
---

# ZeroRisk Disk Cleaner — AI Agent Workflow Skill

Use this skill whenever the user asks to analyze, clean, deduplicate, diagnose, or migrate large folders on Windows internal or external drives.

## Core Ironclad Rules

1. **Read-Only First (Plan Before Execute)**: Never delete, move, or modify any file or system setting before completing a read-only audit and receiving explicit user approval.
2. **Human-in-the-Loop (HITL) Tiered Consent**: Present findings in four explicit tiers:
   - **Tier A (Zero-Risk Lossless)**: Verified corrupt temp files (Magic Bytes), safe whitelisted caches, and SHA-256 verified duplicate copies (`name (1).ext`).
   - **Tier B (Cross-Drive / Multi-Version Tradeoffs)**: Duplicate course versions or folders verified 100% present on another drive via `zdc mirror-check`.
   - **Tier C (User-Decided Archival Cleanup)**: Large user-owned archives or legacy installers.
   - **Protected List (Never Touch)**: Explicitly excluded folders, personal/family documents, login-state folders (`Local Storage`, `IndexedDB`, `Cookies`, `Partitions`), and active installer caches (`Autodesk\WI`).
3. **CWE-59 Reparse-Point Guard**: Never traverse or delete NTFS junctions or symlinks (`ReparsePoint 0x400`). Never escalate to Administrator/SYSTEM to clean user-writable directories.
4. **Virtual Memory Safety**: Never aggressively cap `C:\pagefile.sys` (e.g., to 4 GB) while relying on a secondary drive's pagefile to backstop it; Windows may leave the secondary pagefile inactive and trigger `0xc00001ad` (`STATUS_COMMITMENT_LIMIT`) crashes.

## Standard 5-Stage Procedure

### Stage 1: Read-Only Discovery & Root-Cause Diagnosis
```powershell
zdc diagnose --drive C:\
zdc scan E:\ --exclude-name "KeepThisFolder"
```
- Always honor user-requested exclusions (`--exclude-name` / `--exclude-path`) so excluded directories are never even entered.

### Stage 2: Precision Verification (Deduplication & Mirror Checks)
```powershell
# Verify same-directory `(1)` duplicate backups with SHA-256
zdc dedup "E:\OldPhonePhotos" --mode suffix-copies

# Verify if an external folder is 100% backed up locally
zdc mirror-check "E:\MediaBackup" "D:\MediaMaster"
```

### Stage 3: Present Tiered Plan & Wait for User Approval
- Show exact GB numbers, verification counts, and the explicit Protected List.
- Ask the user to reply with their approved tier codes (e.g., `A1+A2+B1`).

### Stage 4: Guarded Execution (Prefer Reversible Quarantine / Recycle Bin)
```powershell
# Reversible quarantine with manifest.json for one-click restore
zdc dedup "E:\OldPhonePhotos" --mode suffix-copies --execute --quarantine "E:\_zdc_quarantine"

# Lossless cross-drive migration with 100% byte-exact verification + .lnk shortcut
zdc migrate "C:\Users\Me\Desktop\LargeRepo" "D:\LargeRepo" --execute --remove-source --create-shortcut
```

### Stage 5: Post-Execution Verification
- Confirm deleted targets return `Exists=False`.
- Confirm every item on the Protected List returns `Exists=True`.
- Report exact before/after free space and net GB reclaimed.
