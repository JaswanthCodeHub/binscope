# BinScope Performance Benchmarks (`v1.2.0`)

**Measured On:** `Windows-11-10.0.26300-SP0` | Python `3.12.10` | CPU count=`8`
**Corpus Sizes:** 100 unique files (`292.7 KiB`), 1,000 mixed artifacts (`2.86 MiB`), and an 8.0 MiB PE binary
**Process RSS at Completion:** `59.31 MiB` | **100-File Disk Cache Footprint:** `483.1 KiB` | **Failures:** `0`

> Fresh uncached throughput is measured strictly via unique-hash files (`c100_unique`), separately from deduplicated mixed-corpus throughput (`c1000_mix`) and warm cache hits.

| Scenario | Wall Time (s) | CPU Time (s) | Throughput (files/s) | Peak Traced Python Heap (KiB) |
|---|---|---|---|---|
| 100 Unique Files (`low`, cold, no cache) | 1.2644 | 1.2344 | 79.1 | 1677.7 |
| 100 Unique Files (`balanced`, cold, no cache) | 1.5999 | 1.8438 | 62.5 | 1495.0 |
| 100 Unique Files (`fast`, cold + cache write) | 1.5636 | 2.1875 | 64.0 | 1673.0 |
| 100 Unique Files (`balanced`, warm cache hit) | 0.2367 | - | 422.5 | - |
| 1,000 Mixed Files (`fast`, cold dedup + cache write) | 3.7403 | 3.6562 | 267.4 | 7769.0 |
| 1,000 Mixed Files (`balanced`, warm cache hit) | 1.9501 | - | 512.8 | - |
| Single Large Binary (8.0 MiB PE, cold, no cache) | 2.4605 | - | 0.4 | 16384.4 |
| SARIF + HTML Report Generation (100 artifacts) | 0.0202 | - | 4943.2 | - |

