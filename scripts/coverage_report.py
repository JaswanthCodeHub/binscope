"""Measure statement line coverage across BinScope modules using Python stdlib trace + ast."""

from __future__ import annotations

import ast
import sys
import threading
import trace
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src" / "binscope"
TESTS_DIR = ROOT / "tests"


def _executable_lines(py_file: Path) -> set[int]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    lines: set[int] = set()

    def visit_block(stmts: list[ast.stmt], is_class_body: bool = False) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                visit_block(stmt.body, is_class_body=True)
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visit_block(stmt.body, is_class_body=False)
                continue
            if is_class_body and isinstance(stmt, ast.AnnAssign):
                continue
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            lines.add(stmt.lineno)
            for field_name in ("body", "orelse", "finalbody", "handlers"):
                sub = getattr(stmt, field_name, None)
                if isinstance(sub, list):
                    for item in sub:
                        if isinstance(item, ast.ExceptHandler):
                            visit_block(item.body)
                        elif isinstance(item, ast.stmt):
                            visit_block([item])

    visit_block(tree.body)
    return lines


def _run_suite(suite: unittest.TestSuite) -> unittest.TestResult:
    runner = unittest.TextTestRunner(verbosity=1)
    return runner.run(suite)


def main() -> int:
    sys.path.insert(0, str(ROOT / "src"))
    sys.path.insert(0, str(ROOT))

    tracer = trace.Trace(count=1, trace=0, ignoredirs=[sys.prefix, sys.exec_prefix])
    loader = unittest.TestLoader()
    suite = loader.discover(str(TESTS_DIR))

    def _traced_run() -> unittest.TestResult:
        threading.settrace(tracer.globaltrace)
        try:
            return _run_suite(suite)
        finally:
            threading.settrace(None)

    result = tracer.runfunc(_traced_run)
    if not result.wasSuccessful():
        return 1

    counts = tracer.results().counts
    executed_by_file: dict[Path, set[int]] = {}
    for (fname, lineno), cnt in counts.items():
        if cnt > 0:
            try:
                p = Path(fname).resolve()
            except OSError:
                continue
            executed_by_file.setdefault(p, set()).add(lineno)

    total_exec = 0
    total_stmts = 0
    print("\nModule Coverage Summary:")
    print(f"{'Module':<42} {'Covered':>8} {'Stmts':>8} {'Pct':>7}")
    print("-" * 70)

    for py_file in sorted(SRC_DIR.rglob("*.py")):
        rel = str(py_file.relative_to(ROOT / "src")).replace("\\", "/")
        stmts = _executable_lines(py_file)
        if not stmts:
            continue
        hit = len(stmts & executed_by_file.get(py_file.resolve(), set()))
        total_exec += hit
        total_stmts += len(stmts)
        pct = (hit / len(stmts)) * 100.0
        print(f"{rel:<42} {hit:>8} {len(stmts):>8} {pct:>6.1f}%")

    overall = (total_exec / max(1, total_stmts)) * 100.0
    print("-" * 70)
    print(f"{'TOTAL':<42} {total_exec:>8} {total_stmts:>8} {overall:>6.1f}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
