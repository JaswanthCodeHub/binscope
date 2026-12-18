"""Optional YARA scanner with pure-Python offline fallback, rule validation, and safe budgets."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from binscope.models import YaraMatch

try:
    import yara as _yara_lib  # type: ignore[import-not-found]
except ImportError:
    _yara_lib = None

MAX_YARA_SCAN_BYTES = 16 * 1024 * 1024

RULE_BLOCK_RE = re.compile(
    r"rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Za-z0-9_ \t]+))?\s*\{(.*?)\}",
    re.DOTALL,
)
META_KV_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]*)"|(\d+)|(true|false))', re.IGNORECASE)
STR_TEXT_RE = re.compile(r'(\$[A-Za-z0-9_]*)\s*=\s*"((?:\\.|[^"\\])*)"([^\n$]*)')
STR_HEX_RE = re.compile(r'(\$[A-Za-z0-9_]*)\s*=\s*\{([0-9A-Fa-f?\s]+)\}')
STR_REGEX_RE = re.compile(r'(\$[A-Za-z0-9_]*)\s*=\s*/((?:\\.|[^/\\])*)/([a-z]*)')


@dataclass
class ParsedYaraRule:
    name: str
    namespace: str
    tags: list[str]
    meta: dict[str, Any]
    patterns: dict[str, list[re.Pattern[bytes]]]
    condition: str


def yara_backend_name() -> str:
    return "yara-python" if _yara_lib is not None else "builtin-offline-yara"


def _extract_section(body: str, name: str, next_names: tuple[str, ...]) -> str:
    m = re.search(rf"(?:^|\s){name}\s*:", body)
    if not m:
        return ""
    start = m.end()
    end = len(body)
    for nxt in next_names:
        nm = re.search(rf"(?:^|\s){nxt}\s*:", body[start:])
        if nm:
            end = min(end, start + nm.start())
    return body[start:end]


def _hex_pattern_to_regex(hex_expr: str) -> re.Pattern[bytes]:
    tokens = hex_expr.strip().split()
    parts: list[str] = []
    for tok in tokens:
        if tok == "??":
            parts.append(".")
        elif len(tok) == 2 and all(c in "0123456789abcdefABCDEF" for c in tok):
            parts.append(rf"\x{tok.lower()}")
        else:
            raise ValueError(f"Unsupported hex token '{tok}' in YARA hex pattern")
    return re.compile(b"".join(p.encode("latin-1") for p in parts), re.DOTALL)


def _compile_text_patterns(literal: str, modifiers: str) -> list[re.Pattern[bytes]]:
    unescaped = literal.encode("utf-8").decode("unicode_escape")
    mods = set(modifiers.lower().split())
    flags = re.IGNORECASE if "nocase" in mods else 0
    compiled: list[re.Pattern[bytes]] = []
    want_wide = "wide" in mods
    want_ascii = "ascii" in mods or not want_wide
    if want_ascii:
        compiled.append(re.compile(re.escape(unescaped.encode("utf-8", errors="ignore")), flags))
    if want_wide:
        compiled.append(re.compile(re.escape(unescaped.encode("utf-16-le", errors="ignore")), flags))
    return compiled


def parse_yara_source(source: str, namespace: str = "default") -> list[ParsedYaraRule]:
    """Parse and validate offline YARA rules into executable pattern matchers."""
    # Note: rule blocks with hex strings inside `{ ... }` use inner braces; match up to closing `\n}` or trailing `}`.
    rules: list[ParsedYaraRule] = []
    pos = 0
    header_re = re.compile(r"rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Za-z0-9_ \t]+))?\s*\{", re.DOTALL)
    while True:
        hm_hdr = header_re.search(source, pos)
        if not hm_hdr:
            break
        rule_name = hm_hdr.group(1)
        tags = hm_hdr.group(2).split() if hm_hdr.group(2) else []
        depth = 1
        idx = hm_hdr.end()
        in_str = False
        while idx < len(source) and depth > 0:
            ch = source[idx]
            if ch == '"' and (idx == 0 or source[idx - 1] != "\\"):
                in_str = not in_str
            elif not in_str:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            idx += 1
        if depth != 0:
            raise ValueError(f"Unclosed braces in YARA rule '{rule_name}'")
        body = source[hm_hdr.end() : idx - 1]
        pos = idx

        meta_sec = _extract_section(body, "meta", ("strings", "condition"))
        str_sec = _extract_section(body, "strings", ("condition",))
        cond_sec = _extract_section(body, "condition", ()).strip()
        if not cond_sec:
            raise ValueError(f"YARA rule '{rule_name}' is missing a 'condition:' block")

        meta: dict[str, Any] = {}
        for km in META_KV_RE.finditer(meta_sec):
            k = km.group(1)
            if km.group(2) is not None:
                meta[k] = km.group(2)
            elif km.group(3) is not None:
                meta[k] = int(km.group(3))
            elif km.group(4) is not None:
                meta[k] = km.group(4).lower() == "true"

        patterns: dict[str, list[re.Pattern[bytes]]] = {}
        for line in str_sec.splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            tm = STR_TEXT_RE.match(line)
            if tm:
                sid, lit, mods = tm.group(1), tm.group(2), tm.group(3)
                patterns[sid] = _compile_text_patterns(lit, mods)
                continue
            hm = STR_HEX_RE.match(line)
            if hm:
                patterns[hm.group(1)] = [_hex_pattern_to_regex(hm.group(2))]
                continue
            rm = STR_REGEX_RE.match(line)
            if rm:
                flags = re.IGNORECASE if "i" in rm.group(3) else 0
                patterns[rm.group(1)] = [re.compile(rm.group(2).encode("utf-8"), flags)]
                continue
            raise ValueError(f"Unrecognized string definition in YARA rule '{rule_name}': {line}")

        rules.append(
            ParsedYaraRule(
                name=rule_name,
                namespace=namespace,
                tags=tags,
                meta=meta,
                patterns=patterns,
                condition=cond_sec,
            )
        )

    if not rules:
        raise ValueError("No valid 'rule <Name> { ... }' blocks found in YARA source")
    return rules


def _eval_condition(cond: str, matched_ids: set[str], all_ids: list[str], file_size: int) -> bool:
    c = " ".join(cond.split())
    if c == "true":
        return True
    if c == "false":
        return False
    if c == "all of them":
        return bool(all_ids) and all(sid in matched_ids for sid in all_ids)
    if c == "any of them":
        return any(sid in matched_ids for sid in all_ids)

    m_nof = re.fullmatch(r"(\d+)\s+of\s+them", c)
    if m_nof:
        return len(matched_ids) >= int(m_nof.group(1))

    m_prefix = re.fullmatch(r"(all|any|\d+)\s+of\s+\(\s*(\$[A-Za-z0-9_]*)\*\s*\)", c)
    if m_prefix:
        quant, prefix = m_prefix.group(1), m_prefix.group(2)
        subset = [sid for sid in all_ids if sid.startswith(prefix)]
        if not subset:
            return False
        hits = sum(1 for sid in subset if sid in matched_ids)
        if quant == "all":
            return hits == len(subset)
        if quant == "any":
            return hits >= 1
        return hits >= int(quant)

    # Boolean expression of $var and filesize < N
    expr = c
    expr = re.sub(r"\bfilesize\b", str(file_size), expr)
    for sid in sorted(all_ids, key=len, reverse=True):
        expr = re.sub(rf"{re.escape(sid)}\b", "True" if sid in matched_ids else "False", expr)
    expr = re.sub(r"\bnot\b", " not ", expr)
    expr = re.sub(r"\band\b", " and ", expr)
    expr = re.sub(r"\bor\b", " or ", expr)

    # Evaluate strictly restricted boolean expression
    allowed_names = {"True": True, "False": False}
    if re.search(r"[A-Za-z_]+", expr.replace("True", "").replace("False", "").replace("and", "").replace("or", "").replace("not", "")):
        return False
    try:
        return bool(eval(expr, {"__builtins__": {}}, allowed_names))  # noqa: S307 - strictly validated boolean tokens only
    except Exception:
        return False


def collect_yara_files(target: str | Path) -> list[Path]:
    p = Path(target)
    if p.is_file():
        return [p]
    if p.is_dir():
        return sorted([f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in {".yar", ".yara"}])
    raise FileNotFoundError(f"YARA rule path not found: {p}")


def validate_yara_rules(target: str | Path) -> tuple[bool, int, list[str]]:
    """Validate YARA rules at a file or directory path and return (ok, rule_count, errors)."""
    files = collect_yara_files(target)
    if not files:
        return False, 0, [f"No .yar or .yara files found in '{target}'"]
    errors: list[str] = []
    count = 0
    for f in files:
        src = f.read_text(encoding="utf-8", errors="replace")
        if _yara_lib is not None:
            try:
                _yara_lib.compile(source=src)
                count += len(RULE_BLOCK_RE.findall(src)) or 1
            except Exception as exc:
                errors.append(f"{f.name}: {exc}")
        else:
            try:
                parsed = parse_yara_source(src, namespace=f.stem)
                count += len(parsed)
            except Exception as exc:
                errors.append(f"{f.name}: {exc}")
    return (len(errors) == 0), count, errors


def scan_with_yara(
    data: bytes,
    rules_target: str | Path,
    *,
    timeout_seconds: float = 10.0,
    max_scan_bytes: int = MAX_YARA_SCAN_BYTES,
) -> list[YaraMatch]:
    """Scan binary buffer using yara-python if installed, else pure-Python offline YARA fallback."""
    window = data[:max_scan_bytes]
    files = collect_yara_files(rules_target)
    matches: list[YaraMatch] = []

    if _yara_lib is not None:
        filepaths = {f.stem: str(f) for f in files}
        compiled = _yara_lib.compile(filepaths=filepaths)
        raw_matches = compiled.match(data=window, timeout=int(max(1, timeout_seconds)))
        for rm in raw_matches:
            str_hits: list[dict[str, Any]] = []
            for sm in getattr(rm, "strings", [])[:12]:
                ident = getattr(sm, "identifier", str(sm))
                for inst in getattr(sm, "instances", [])[:4]:
                    str_hits.append(
                        {
                            "identifier": ident,
                            "offset": getattr(inst, "offset", 0),
                            "preview": repr(getattr(inst, "matched_data", b"")[:32]),
                        }
                    )
            meta = dict(getattr(rm, "meta", {}) or {})
            matches.append(
                YaraMatch(
                    rule=rm.rule,
                    namespace=getattr(rm, "namespace", "default"),
                    tags=list(getattr(rm, "tags", [])),
                    meta=meta,
                    confidence=str(meta.get("confidence", "high")),
                    strings=str_hits,
                )
            )
        return matches

    deadline = time.monotonic() + timeout_seconds
    for f in files:
        parsed_rules = parse_yara_source(f.read_text(encoding="utf-8", errors="replace"), namespace=f.stem)
        for rule in parsed_rules:
            if time.monotonic() > deadline:
                raise TimeoutError(f"YARA scan exceeded timeout of {timeout_seconds}s")
            matched_ids: set[str] = set()
            str_hits = []
            for sid, pat_list in rule.patterns.items():
                for pat in pat_list:
                    m = pat.search(window)
                    if m:
                        matched_ids.add(sid)
                        str_hits.append(
                            {
                                "identifier": sid,
                                "offset": m.start(),
                                "preview": m.group(0)[:32].decode("latin-1", errors="replace"),
                            }
                        )
                        break
            if _eval_condition(rule.condition, matched_ids, list(rule.patterns.keys()), len(data)):
                matches.append(
                    YaraMatch(
                        rule=rule.name,
                        namespace=rule.namespace,
                        tags=rule.tags,
                        meta=rule.meta,
                        confidence=str(rule.meta.get("confidence", "medium")),
                        strings=str_hits[:12],
                    )
                )
    return matches
