# BinScope Detection & Vulnerability Matching Evaluation (`v1.2.0`)

Executed deterministically against legally constructed synthetic positive/negative controls (`scripts/eval_corpus.py`).

- **Environment:** `Windows-11-10.0.26300-SP0` (Python `3.12.10`)
- **Total Evaluated Controls:** `17` (5 hardened/clean negative binary controls + 5 positive defect controls + 7 versioned/missing-version CVE controls)

| Metric | Measured Value |
|---|---|
| **True Positives (TP)** | 8 |
| **True Negatives (TN)** | 9 |
| **False Positives (FP)** | 0 |
| **False Negatives (FN)** | 0 |
| **Precision** | **100.00%** |
| **Recall** | **100.00%** |
| **F1 Score** | **1.0000** |
| **False-Positive Rate (FPR)** | **0.00%** |
| **False-Negative Rate (FNR)** | **0.00%** |

> **Methodology Note:** Evaluation uses synthetic fixtures constructed in-repo to avoid redistributing live malware. Real-world binaries may exhibit higher heuristic FPR on custom obfuscators/packers.
