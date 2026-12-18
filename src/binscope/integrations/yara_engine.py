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
MAX_YARA_RULES_PER_FILE = 500
MAX_YARA_COND_TOKENS = 512
MAX_YARA_COND_DEPTH = 32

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
        if len(rules) >= MAX_YARA_RULES_PER_FILE:
            break

    if not rules:
        raise ValueError("No valid 'rule <Name> { ... }' blocks found in YARA source")
    return rules


_COND_TOKEN_RE = re.compile(
    r"\s*(<=|>=|==|!=|<|>|\(|\)|\*|0x[0-9A-Fa-f]+|\d+|\$[A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*)"
)


class _YaraConditionParser:
    """Pure-Python recursive-descent YARA boolean expression parser (no eval)."""

    def __init__(self, tokens: list[str], matched_ids: set[str], all_ids: list[str], file_size: int) -> None:
        self.tokens = tokens
        self.pos = 0
        self.matched_ids = matched_ids
        self.all_ids = all_ids
        self.file_size = file_size

    def _peek(self, offset: int = 0) -> str | None:
        idx = self.pos + offset
        return self.tokens[idx] if 0 <= idx < len(self.tokens) else None

    def _consume(self, expected: str | None = None) -> str:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of YARA condition")
        if expected is not None and tok.lower() != expected.lower():
            raise ValueError(f"Expected '{expected}', got '{tok}'")
        self.pos += 1
        return tok

    def parse(self) -> bool:
        val = bool(self._parse_or(0))
        if self.pos != len(self.tokens):
            raise ValueError(f"Unexpected trailing token '{self.tokens[self.pos]}'")
        return val

    def _parse_or(self, depth: int) -> Any:
        if depth > MAX_YARA_COND_DEPTH:
            raise ValueError("Exceeded maximum YARA condition nesting depth")
        left = self._parse_and(depth + 1)
        while (tok := self._peek()) is not None and tok.lower() == "or":
            self._consume()
            right = self._parse_and(depth + 1)
            left = bool(left) or bool(right)
        return left

    def _parse_and(self, depth: int) -> Any:
        if depth > MAX_YARA_COND_DEPTH:
            raise ValueError("Exceeded maximum YARA condition nesting depth")
        left = self._parse_not(depth + 1)
        while (tok := self._peek()) is not None and tok.lower() == "and":
            self._consume()
            right = self._parse_not(depth + 1)
            left = bool(left) and bool(right)
        return left

    def _parse_not(self, depth: int) -> Any:
        if depth > MAX_YARA_COND_DEPTH:
            raise ValueError("Exceeded maximum YARA condition nesting depth")
        if (tok := self._peek()) is not None and tok.lower() == "not":
            self._consume()
            return not bool(self._parse_not(depth + 1))
        return self._parse_cmp(depth + 1)

    def _parse_cmp(self, depth: int) -> Any:
        left = self._parse_primary(depth + 1)
        op = self._peek()
        if op in {"<", "<=", ">", ">=", "==", "!="}:
            self._consume()
            right = self._parse_primary(depth + 1)
            if not isinstance(left, (int, bool)) or not isinstance(right, (int, bool)):
                raise ValueError("Invalid comparison operands")
            if op == "<":
                return left < right
            if op == "<=":
                return left <= right
            if op == ">":
                return left > right
            if op == ">=":
                return left >= right
            if op == "==":
                return left == right
            return left != right
        return left

    def _parse_quantified(self, quant_tok: str) -> bool:
        self._consume("of")
        nxt = self._peek()
        if nxt is not None and nxt.lower() == "them":
            self._consume()
            subset = self.all_ids
        elif nxt == "(":
            self._consume("(")
            prefix = self._consume()
            if not prefix.startswith("$"):
                raise ValueError(f"Expected '$prefix' in quantified set, got '{prefix}'")
            if self._peek() == "*":
                self._consume("*")
                subset = [sid for sid in self.all_ids if sid.startswith(prefix)]
            else:
                subset = [sid for sid in self.all_ids if sid == prefix]
            self._consume(")")
        else:
            raise ValueError(f"Unsupported quantified target '{nxt}'")

        if not subset:
            return False
        hits = sum(1 for sid in subset if sid in self.matched_ids)
        qlow = quant_tok.lower()
        if qlow == "all":
            return hits == len(subset)
        if qlow == "any":
            return hits >= 1
        return hits >= int(quant_tok, 0)

    def _parse_primary(self, depth: int) -> Any:
        if depth > MAX_YARA_COND_DEPTH:
            raise ValueError("Exceeded maximum YARA condition nesting depth")
        tok = self._peek()
        if tok is None:
            raise ValueError("Empty YARA condition expression")
        low = tok.lower()
        if tok == "(":
            self._consume("(")
            val = self._parse_or(depth + 1)
            self._consume(")")
            return val
        if low in {"all", "any"} or (re.fullmatch(r"\d+", tok) and (self._peek(1) or "").lower() == "of"):
            q = self._consume()
            return self._parse_quantified(q)
        if low == "true":
            self._consume()
            return True
        if low == "false":
            self._consume()
            return False
        if low == "filesize":
            self._consume()
            return self.file_size
        if tok.startswith("$"):
            self._consume()
            return tok in self.matched_ids
        if re.fullmatch(r"(?:0x[0-9A-Fa-f]+|\d+)", tok):
            self._consume()
            return int(tok, 0)
        raise ValueError(f"Unsupported token '{tok}' in YARA condition")


def _tokenize_condition(cond: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    while pos < len(cond):
        m = _COND_TOKEN_RE.match(cond, pos)
        if not m:
            if cond[pos:].strip() == "":
                break
            raise ValueError(f"Invalid syntax near '{cond[pos:pos + 24]}'")
        tokens.append(m.group(1))
        pos = m.end()
        if len(tokens) > MAX_YARA_COND_TOKENS:
            raise ValueError(f"YARA condition exceeds {MAX_YARA_COND_TOKENS} tokens")
    if not tokens:
        raise ValueError("Empty YARA condition")
    return tokens


def _eval_condition(cond: str, matched_ids: set[str], all_ids: list[str], file_size: int) -> bool:
    try:
        tokens = _tokenize_condition(cond)
        return _YaraConditionParser(tokens, matched_ids, all_ids, file_size).parse()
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
