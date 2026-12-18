# Contributing to BinScope

Contributions are welcome! BinScope aims to keep its core binary parsers fast, portable, and dependency-light.

## Development Setup

```bash
python -m venv .venv
# Activate your venv, then:
pip install -e ".[dev]"
python -m unittest discover -s tests -v
```

## Guidelines

- **Evidence-first:** Every finding must attach grounded `EvidenceItem` references (offset, section, import, or manifest entry).
- **Bounded binary parsing:** Always validate offsets and sizes against buffer length when parsing untrusted binary headers.
- **No stored XSS in HTML reports:** Escape every extracted binary string or path via `_esc(...)` before rendering HTML.
- **Cross-platform CI:** Keep tests self-contained using deterministic binary fixture builders in `tests/fixtures.py`.
