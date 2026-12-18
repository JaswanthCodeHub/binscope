"""Measured performance benchmark script for BinScope Phase 2."""

from __future__ import annotations

import os
import platform
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

try:
    import psutil  # type: ignore[import-not-found]
except ImportError:
    psutil = None

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from binscope.engine import scan_directory
from binscope.reporters.html_report import render_scan_html
from binscope.reporters.sarif import render_scan_sarif
from tests.fixtures import build_apk_fixture, build_asar_fixture, build_elf64_fixture, build_pe64_fixture


def run_benchmark() -> str:
    pe_data = build_pe64_fixture(signed=True, high_entropy_section=True)
    elf_data = build_elf64_fixture()
    apk_data = build_apk_fixture(native_so=elf_data)
    asar_data = build_asar_fixture({"package.json": b'{"name":"demo","version":"1.0.0"}', "index.js": b"fetch('https://example.org')"})

    proc = psutil.Process(os.getpid()) if psutil else None

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        corpus = root / "corpus"
        cache_dir = root / "cache"
        corpus.mkdir()

        total_bytes = 0
        # 24 mixed artifacts (~real release bundle mix)
        for idx in range(6):
            for name, blob in ((f"app_{idx}.exe", pe_data), (f"lib_{idx}.so", elf_data), (f"mobile_{idx}.apk", apk_data), (f"desk_{idx}.asar", asar_data)):
                p = corpus / name
                p.write_bytes(blob)
                total_bytes += len(blob)

        # 1. Cold scan (low profile, 1 worker, no cache)
        tracemalloc.start()
        t0 = time.perf_counter()
        cpu0 = proc.cpu_times() if proc else None
        reps_low = scan_directory(corpus, profile_name="low", use_cache=False)
        low_wall = time.perf_counter() - t0
        cpu1 = proc.cpu_times() if proc else None
        _cur, low_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        low_cpu = ((cpu1.user - cpu0.user) + (cpu1.system - cpu0.system)) if (cpu0 and cpu1) else time.process_time()

        # 2. Cold scan (balanced/fast parallel, populates cache)
        tracemalloc.start()
        t0 = time.perf_counter()
        cpu0 = proc.cpu_times() if proc else None
        reps_fast = scan_directory(corpus, profile_name="fast", use_cache=True, cache_dir=cache_dir)
        fast_wall = time.perf_counter() - t0
        cpu1 = proc.cpu_times() if proc else None
        _cur, fast_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        fast_cpu = ((cpu1.user - cpu0.user) + (cpu1.system - cpu0.system)) if (cpu0 and cpu1) else time.process_time()

        # 3. Warm incremental scan (cache hit)
        t0 = time.perf_counter()
        reps_warm = scan_directory(corpus, profile_name="balanced", use_cache=True, cache_dir=cache_dir)
        warm_wall = time.perf_counter() - t0

        # 4. Report generation latency (SARIF + HTML across 24 reports)
        t0 = time.perf_counter()
        for r in reps_warm:
            render_scan_sarif(r)
            render_scan_html(r)
        rep_wall = time.perf_counter() - t0

        rss_mb = (proc.memory_info().rss / (1024 * 1024)) if proc else 0.0
        mb = total_bytes / (1024 * 1024)

        lines = [
            "# BinScope Performance Benchmarks",
            "",
            f"**Measured On:** {platform.platform()} | Python {platform.python_version()} | CPU count={os.cpu_count()}",
            f"**Corpus:** {len(reps_low)} mixed artifacts (`PE`, `ELF`, `APK`, `ASAR` across 6 copies each; total `{total_bytes:,}` bytes / `{mb:.3f} MiB`)",
            f"**Process RSS at completion:** `{rss_mb:.2f} MiB`",
            "",
            "> Note: Corpus contains 4 unique SHA-256 artifacts replicated 6x each, exercising SHA-256 directory deduplication on cold scans and content-addressed disk caching on warm scans.",
            "",
            "| Scenario | Wall Time (s) | CPU Time (s) | Throughput (files/s) | Peak Traced Python Heap (KiB) |",
            "|---|---|---|---|---|",
            f"| Cold Scan (`low`, 1 worker, no cache) | {low_wall:.4f} | {low_cpu:.4f} | {len(reps_low)/max(low_wall, 1e-6):.1f} | {low_peak/1024:.1f} |",
            f"| Cold Scan (`fast`, parallel + dedup, cache write) | {fast_wall:.4f} | {fast_cpu:.4f} | {len(reps_fast)/max(fast_wall, 1e-6):.1f} | {fast_peak/1024:.1f} |",
            f"| Warm Incremental Scan (`balanced`, cache hit) | {warm_wall:.4f} | - | {len(reps_warm)/max(warm_wall, 1e-6):.1f} | - |",
            f"| SARIF + HTML Report Generation (24 reports) | {rep_wall:.4f} | - | {len(reps_warm)/max(rep_wall, 1e-6):.1f} | - |",
            "",
        ]
        return "\n".join(lines)


if __name__ == "__main__":
    md = run_benchmark()
    out = Path(__file__).resolve().parents[1] / "docs" / "BENCHMARKS.md"
    out.write_text(md, encoding="utf-8")
    print(md)
