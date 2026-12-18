# BinScope Performance Benchmarks

**Measured On:** Windows-11-10.0.26300-SP0 | Python 3.12.10 | CPU count=8
**Corpus:** 24 mixed artifacts (`PE`, `ELF`, `APK`, `ASAR` across 6 copies each; total `71,736` bytes / `0.068 MiB`)
**Process RSS at completion:** `42.17 MiB`

> Note: Corpus contains 4 unique SHA-256 artifacts replicated 6x each, exercising SHA-256 directory deduplication on cold scans and content-addressed disk caching on warm scans.

| Scenario | Wall Time (s) | CPU Time (s) | Throughput (files/s) | Peak Traced Python Heap (KiB) |
|---|---|---|---|---|
| Cold Scan (`low`, 1 worker, no cache) | 0.1088 | 0.1094 | 220.5 | 615.2 |
| Cold Scan (`fast`, parallel + dedup, cache write) | 0.0755 | 0.0938 | 318.1 | 264.9 |
| Warm Incremental Scan (`balanced`, cache hit) | 0.0210 | - | 1141.1 | - |
| SARIF + HTML Report Generation (24 reports) | 0.0063 | - | 3819.6 | - |
