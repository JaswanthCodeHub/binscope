"""Phase 2 tests: streaming hashing, content-addressed cache, deduplication, cancellation, and profiles."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from binscope.cache import ScanCache
from binscope.cli import main as cli_main
from binscope.engine import analyze_file, scan_directory
from binscope.perf import ScanController, get_resource_profile, stream_file_hashes
from tests.fixtures import build_elf64_fixture, build_pe64_fixture


class Phase2PerformanceTests(unittest.TestCase):
    def test_streaming_hashes_and_resource_profiles(self) -> None:
        raw = build_pe64_fixture(aslr=True, dep=True, cfg=True)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.exe"
            p.write_bytes(raw)
            sha, md5, sz = stream_file_hashes(p)
            self.assertEqual(sz, len(raw))
            self.assertEqual(len(sha), 64)
            self.assertEqual(len(md5), 32)

        low = get_resource_profile("low")
        fast = get_resource_profile("fast")
        self.assertEqual(low.max_workers, 1)
        self.assertGreaterEqual(fast.max_workers, low.max_workers)
        with self.assertRaises(ValueError):
            get_resource_profile("nonexistent")

    def test_cache_hit_and_extension_mismatch_isolation(self) -> None:
        raw = build_pe64_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cdir = tdir / "cache"
            exe_p = tdir / "legit.exe"
            pdf_p = tdir / "spoofed.pdf"
            exe_p.write_bytes(raw)
            pdf_p.write_bytes(raw)

            r1 = analyze_file(exe_p, use_cache=True, cache_dir=cdir)
            self.assertIsNone(r1.format_mismatch)
            # Second call hits cache
            r2 = analyze_file(exe_p, use_cache=True, cache_dir=cdir)
            self.assertEqual(r2.sha256, r1.sha256)
            self.assertIsNone(r2.format_mismatch)

            # Same SHA-256 with spoofed .pdf extension MUST NOT reuse .exe's clean mismatch result
            r_spoof = analyze_file(pdf_p, use_cache=True, cache_dir=cdir)
            self.assertIsNotNone(r_spoof.format_mismatch)
            self.assertIn("FORMAT-EXTENSION-MISMATCH", {f.rule_id for f in r_spoof.findings})

            cleared = ScanCache(cache_dir=cdir).clear()
            self.assertGreaterEqual(cleared, 2)

    def test_parallel_directory_scan_dedup_progress_and_cancellation(self) -> None:
        pe_bytes = build_pe64_fixture()
        elf_bytes = build_elf64_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            d = tdir / "release"
            cdir = tdir / "cache"
            d.mkdir()
            (d / "a.exe").write_bytes(pe_bytes)
            (d / "a_copy.exe").write_bytes(pe_bytes)  # duplicate SHA-256
            (d / "b.so").write_bytes(elf_bytes)

            progress_events: list[tuple[int, int, str]] = []
            reps = scan_directory(
                d,
                profile_name="fast",
                cache_dir=cdir,
                progress_cb=lambda done, tot, nm: progress_events.append((done, tot, nm)),
            )
            self.assertEqual(len(reps), 3)
            self.assertEqual({r.target_name for r in reps}, {"a.exe", "a_copy.exe", "b.so"})
            # Deduplicated work: only 2 unique hashes scanned
            self.assertEqual(len(progress_events), 2)

            # Cancellation prevents scanning remaining work
            ctrl = ScanController()
            ctrl.cancel()
            cancelled_reps = scan_directory(d, controller=ctrl, use_cache=False)
            self.assertEqual(cancelled_reps, [])

            # `binscope scan ./release` directory form works transparently
            self.assertEqual(cli_main(["scan", str(d), "--format", "sarif", "--cache-dir", str(cdir)]), 0)


if __name__ == "__main__":
    unittest.main()
