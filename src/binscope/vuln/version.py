"""SemVer and PEP-440 compatible version parser and affected-range evaluator."""

from __future__ import annotations

import re

VERSION_TOKEN_RE = re.compile(r"(\d+|[A-Za-z]+)")


def parse_version_tuple(raw: str) -> tuple[tuple[int, int | str], ...]:
    """Convert a version string into comparable normalized segments."""
    cleaned = raw.strip().lstrip("vV")
    if not cleaned:
        return ()
    tokens = VERSION_TOKEN_RE.findall(cleaned)
    out: list[tuple[int, int | str]] = []
    for tok in tokens:
        if tok.isdigit():
            out.append((1, int(tok)))
        else:
            # Pre-release tags (alpha, beta, rc) sort below numeric releases.
            out.append((0, tok.lower()))
    return tuple(out)


def compare_versions(a: str, b: str) -> int:
    """Return -1 if a < b, 0 if a == b, 1 if a > b."""
    ta = list(parse_version_tuple(a))
    tb = list(parse_version_tuple(b))
    max_len = max(len(ta), len(tb))
    while len(ta) < max_len:
        ta.append((1, 0))
    while len(tb) < max_len:
        tb.append((1, 0))
    for left, right in zip(ta, tb):
        if left != right:
            if left[0] != right[0]:
                return -1 if left[0] < right[0] else 1
            return -1 if left[1] < right[1] else 1
    return 0


def version_in_range(version: str, spec: str) -> bool:
    """Evaluate compound constraints such as '>=2.0.0,<2.15.0' or '<1.6.0'."""
    ver = version.strip()
    if not ver or not parse_version_tuple(ver):
        return False

    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    if not clauses:
        return False

    for clause in clauses:
        m = re.match(r"^(>=|<=|!=|==|>|<)\s*(.+)$", clause)
        if not m:
            if compare_versions(ver, clause) != 0:
                return False
            continue
        op, target = m.group(1), m.group(2).strip()
        cmp_val = compare_versions(ver, target)
        if op == ">=" and cmp_val < 0:
            return False
        if op == ">" and cmp_val <= 0:
            return False
        if op == "<=" and cmp_val > 0:
            return False
        if op == "<" and cmp_val >= 0:
            return False
        if op == "==" and cmp_val != 0:
            return False
        if op == "!=" and cmp_val == 0:
            return False
    return True
