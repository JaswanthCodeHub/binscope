# Contributing to BinScope

Contributions are welcome! BinScope keeps its core parsers portable, deterministic, and offline-first.

## Development Setup

```bash
git clone https://github.com/JaswanthCodeHub/binscope.git
cd binscope
pip install -e ".[dev]"
python -m unittest discover -s tests -v
```

## Good First Issues

Looking to make your first contribution? Great starter areas include:

1. **CVE Database Expansion:** Add curated, version-verified open-source advisories to `src/binscope/vuln/data/offline_cves.json` with regression tests in `tests/test_phase1_security.py`.
2. **Additional Capability Signatures:** Add well-documented import or Android/Electron capability patterns in `src/binscope/rules/capabilities.py` with evidence provenance.
3. **Format Metadata Enhancements:** Extend Mach-O `LC_BUILD_VERSION` SDK extraction or ELF `.note.gnu.build-id` parsing.
4. **Benchmark & Corpus Coverage:** Add synthetic benign fixtures in `tests/fixtures.py` for new edge cases (e.g., PE32 32-bit, ELF32 big-endian, universal fat Mach-O).

## Engineering Standards

- **Evidence-first:** Every finding must attach grounded `EvidenceItem` pointers (offset, section, import, or manifest entry).
- **Bounded binary parsing:** Always validate offsets, lengths, and archive decompression ratios against buffer/budget limits.
- **No stored XSS:** Escape dynamic binary strings via `html.escape(..., quote=True)` in static HTML and use `textContent` in dashboard DOM updates.
- **Cross-platform CI:** Keep tests self-contained so Ubuntu, Windows, and macOS all pass deterministically.
