"""Comprehensive sandbox tests for ZeroRisk Disk Cleaner security guardrails and core modules."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zerorisk_disk_cleaner.cleaner import execute_cleanup, restore_from_manifest
from zerorisk_disk_cleaner.dedup import find_all_duplicates, find_suffix_copy_duplicates, verify_mirror_backup
from zerorisk_disk_cleaner.migrator import migrate_directory
from zerorisk_disk_cleaner.scanner import scan_path
from zerorisk_disk_cleaner.security import SecurityGuard, detect_corrupt_signature
from zerorisk_disk_cleaner.win32_fs import IS_WINDOWS, is_reparse_point


class TestSecurityGuard(unittest.TestCase):
    def test_blocks_credential_and_system_segments(self) -> None:
        guard = SecurityGuard()
        with tempfile.TemporaryDirectory() as tmp:
            login_dir = Path(tmp) / "SomeApp" / "Local Storage" / "leveldb"
            login_dir.mkdir(parents=True)
            target_file = login_dir / "000001.ldb"
            target_file.write_bytes(b"session-token")

            verdict = guard.audit_delete_target(target_file)
            self.assertTrue(verdict.is_blocked)
            self.assertIn("local storage", " ".join(verdict.reasons).lower())

            env_file = Path(tmp) / ".env"
            env_file.write_text("API_KEY=demo", encoding="utf-8")
            self.assertTrue(guard.audit_delete_target(env_file).is_blocked)

    def test_blocks_excluded_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            protected = Path(tmp) / "KeepMe"
            protected.mkdir()
            f = protected / "video.mp4"
            f.write_bytes(b"1234")
            guard = SecurityGuard(exclude_names=("KeepMe",))
            self.assertTrue(guard.audit_delete_target(protected).is_blocked)
            self.assertTrue(guard.audit_delete_target(f).is_blocked)

    def test_blocks_active_process_guard(self) -> None:
        guard = SecurityGuard()
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "cache.bin"
            cache_file.write_bytes(b"abc")
            verdict = guard.audit_delete_target(
                cache_file,
                running_processes={"demoapp.exe"},
                process_guards=("DemoApp.exe",),
            )
            self.assertTrue(verdict.is_blocked)

    def test_detects_corrupt_7z_temp_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_7z = Path(tmp) / "nzp1234.tmp"
            bad_7z.write_bytes(bytes.fromhex("377ABCAF271C0004" + "00" * 24) + b"\x01" * 1024)
            sig = detect_corrupt_signature(bad_7z)
            self.assertIsNotNone(sig)
            assert sig is not None
            self.assertEqual(sig["id"], "corrupt_7z_temp")

            good_7z = Path(tmp) / "valid.tmp"
            good_7z.write_bytes(bytes.fromhex("377ABCAF271C0004AABBCCDD" + "11" * 20))
            self.assertIsNone(detect_corrupt_signature(good_7z))

    @unittest.skipUnless(IS_WINDOWS, "NTFS Junction test runs on Windows")
    def test_blocks_ntfs_junction_cwe59(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real_target"
            real_dir.mkdir()
            secret = real_dir / "important.txt"
            secret.write_text("do not delete", encoding="utf-8")

            junction = Path(tmp) / "evil_junction"
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction), str(real_dir)],
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                self.skipTest("Unable to create NTFS junction in this environment")

            self.assertTrue(is_reparse_point(junction))
            guard = SecurityGuard()
            self.assertTrue(guard.audit_delete_target(junction).is_blocked)
            self.assertTrue(guard.audit_delete_target(junction / "important.txt").is_blocked)

            report = scan_path(tmp)
            self.assertGreaterEqual(report.skipped_reparse_points, 1)
            self.assertTrue(secret.exists())


class TestScanDedupCleanMigrate(unittest.TestCase):
    def test_scan_honors_exclusions_and_finds_corrupt_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skip_dir = Path(tmp) / "VideosArchive"
            skip_dir.mkdir()
            (skip_dir / "huge.bin").write_bytes(b"X" * 5000)

            work_dir = Path(tmp) / "Docs"
            work_dir.mkdir()
            (work_dir / "notes.txt").write_bytes(b"A" * 200)

            bad_tmp = Path(tmp) / "broken.tmp"
            bad_tmp.write_bytes(bytes.fromhex("377ABCAF271C0004" + "00" * 24) + b"\x00" * 2000)

            report = scan_path(tmp, exclude_names=("VideosArchive",))
            self.assertIn("VideosArchive", report.excluded_items)
            names = [e.name for e in report.top_entries]
            self.assertNotIn("VideosArchive", names)
            self.assertIn("Docs", names)
            self.assertEqual(len(report.corrupt_temp_files), 1)

    def test_suffix_dedup_verifies_hash_and_protects_unmatched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "Photos"
            folder.mkdir()
            payload = b"PHOTO_HEADER_" + os.urandom(40_000)
            (folder / "IMG_0001.JPG").write_bytes(payload)
            (folder / "IMG_0001 (1).JPG").write_bytes(payload)

            # Same size, different tail bytes -> MUST NOT be marked duplicate!
            (folder / "IMG_0002.JPG").write_bytes(b"A" * 40_000)
            (folder / "IMG_0002 (1).JPG").write_bytes(b"A" * 39_999 + b"B")

            # No original file -> MUST be protected!
            (folder / "IMG_0003 (1).JPG").write_bytes(b"orphan-copy")

            report = find_suffix_copy_duplicates(tmp)
            self.assertEqual(report.duplicate_groups, 1)
            self.assertEqual(report.duplicate_files, 1)
            self.assertEqual(report.skipped_unmatched_copies, 1)
            self.assertEqual(report.skipped_hash_mismatch, 1)
            self.assertTrue(report.groups[0].duplicates[0].endswith("IMG_0001 (1).JPG"))

    def test_all_duplicates_and_mirror_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "ExternalCopy"
            ref = Path(tmp) / "LocalMaster"
            src.mkdir()
            ref.mkdir()
            blob = b"MEDIA_DATA_" * 5000
            (src / "clip1.mov").write_bytes(blob)
            (src / "clip1_copy.mov").write_bytes(blob)
            (ref / "clip1.mov").write_bytes(blob)

            dup_rep = find_all_duplicates(src, min_size_bytes=1024, full_hash=True)
            self.assertEqual(dup_rep.duplicate_groups, 1)
            self.assertEqual(dup_rep.duplicate_files, 1)

            # Mirror check: clip1.mov exists in ref, clip1_copy.mov does not match by name
            m_rep = verify_mirror_backup(src, ref, full_hash=True)
            self.assertEqual(m_rep.matched_files, 1)
            self.assertEqual(m_rep.only_in_source_files, 1)
            self.assertFalse(m_rep.fully_backed_up)

            (ref / "clip1_copy.mov").write_bytes(blob)
            m_rep2 = verify_mirror_backup(src, ref, full_hash=True)
            self.assertTrue(m_rep2.fully_backed_up)

    def test_quarantine_and_restore_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            quar = Path(tmp) / "quarantine"
            work.mkdir()
            f1 = work / "temp1.log"
            f1.write_text("hello log", encoding="utf-8")

            # Dry run must never remove file
            dry = execute_cleanup([(str(f1), f1.stat().st_size, "test", ())], execute=False)
            self.assertEqual(dry.mode, "dry-run")
            self.assertTrue(f1.exists())

            # Hard delete without explicit confirmation must raise
            with self.assertRaises(ValueError):
                execute_cleanup([(str(f1), f1.stat().st_size, "test", ())], execute=True, hard_delete=True)

            # Quarantine move + manifest restore
            q_rep = execute_cleanup(
                [(str(f1), f1.stat().st_size, "test", ())],
                execute=True,
                quarantine_dir=quar,
            )
            self.assertEqual(q_rep.acted_count, 1)
            self.assertFalse(f1.exists())
            assert q_rep.manifest_path is not None
            self.assertTrue(Path(q_rep.manifest_path).exists())

            restored = restore_from_manifest(q_rep.manifest_path)
            self.assertEqual(restored["restored"], 1)
            self.assertTrue(f1.exists())
            self.assertEqual(f1.read_text(encoding="utf-8"), "hello log")

    def test_lossless_migration_dry_run_and_execute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "SourceFolder"
            nested = src / "sub" / "deep"
            nested.mkdir(parents=True)
            (src / "a.bin").write_bytes(b"123456")
            (nested / "b.txt").write_text("lossless check", encoding="utf-8")

            dst = Path(tmp) / "DestFolder"
            dry = migrate_directory(src, dst, execute=False)
            self.assertEqual(dry.status, "DRY_RUN_READY")
            self.assertFalse(dst.exists())

            done = migrate_directory(src, dst, execute=True, remove_source=True, create_shortcut=False)
            self.assertEqual(done.status, "COMPLETED")
            self.assertTrue(done.verified_exact)
            self.assertTrue(done.source_removed)
            self.assertFalse(src.exists())
            self.assertEqual((dst / "sub" / "deep" / "b.txt").read_text(encoding="utf-8"), "lossless check")


if __name__ == "__main__":
    unittest.main()
