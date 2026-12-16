"""Static Rust wiring checks shared by the module, replay and VEF gates."""

from functools import lru_cache
import re

from scripts.check_placeholder_surface_inventory import (
    _RUST_TOKEN_START,
    _advance_rust_non_code,
    _rust_test_items,
)

RAW_OUTPUT = re.compile(r"\b(?:e?print(?:ln)?|dbg)\s*!")
_ESCAPE = re.compile(r"(?<!\\)(?:\\\\)*\\(?:x1b|u001b|u\{(?:0_*)*1_*b_*\})", re.IGNORECASE)


@lru_cache(maxsize=8)
def _rust_tokens(source: str, literal: str, *, tests: bool = False) -> tuple[str, tuple[str, ...]]:
    # A production item can share a line with a test. Skip only the item's span.
    spans = iter(()) if tests else iter(_rust_test_items(source))
    test = next(spans, None)
    parts = []
    strings = []
    start = pos = 0
    while match := _RUST_TOKEN_START.search(source, pos):
        pos = match.start()
        if test is not None and pos == test[0]:
            parts.extend((source[start:pos], " "))
            start = pos = test[1]
            test = next(spans, None)
            continue
        end = _advance_rust_non_code(source, pos)
        if end is None:
            pos += 1
            continue
        fragment = source[pos:end]
        parts.append(source[start:pos])
        if fragment.startswith(('"', 'r', 'br', 'cr')):
            strings.append(fragment)
        if fragment == literal:
            parts.append(literal)
        else:
            parts.append((" " if fragment.startswith("/") else "?") + "\n" * fragment.count("\n"))
        start = pos = end
    parts.append(source[start:])
    return "".join(parts), tuple(strings)


def production_code(source: str, literal: str = "") -> str:
    """Keep only the requested string token, never comments or cfg(test) items."""
    return _rust_tokens(source, literal)[0]


def code_with_tests(source: str, literal: str = "") -> str:
    """Keep test declarations and the requested literal, masking other non-code."""
    return _rust_tokens(source, literal, tests=True)[0]


def production_string_literals(source: str) -> tuple[str, ...]:
    """Return string tokens in production order, including their Rust delimiters."""
    return _rust_tokens(source, "")[1]


def has_ansi_literal(source: str) -> bool:
    """Find ESC in emitted Rust strings, including split escape sequences."""
    if "\x1b" not in source and not _ESCAPE.search(source):
        return False
    for token in production_string_literals(source):
        if "\x1b" in token or (token.startswith('"') and _ESCAPE.search(token)):
            return True
    return False


def _root_match(code: str, pattern: str) -> re.Match[str] | None:
    """The pattern must include any expected cfg guard on the declaration."""
    for match in re.finditer(pattern, code, re.MULTILINE):
        prefix = code[:match.start()].rstrip()
        if prefix.count("{") != prefix.count("}"):
            continue
        while prefix.endswith("]"):
            pos = prefix.rfind("#")
            if pos < 0 or re.match(r"#\s*\[\s*cfg(?:_attr)?\b", prefix[pos:]):
                break
            prefix = prefix[:pos].rstrip()
        if not prefix.endswith("]"):
            return match
    return None


def has_root_item(source: str, pattern: str, literal: str = "") -> bool:
    """Match a declaration at module scope, excluding nested items."""
    return _root_match(production_code(source, literal), pattern) is not None


def root_body(source: str, declaration: str) -> str:
    """Return a top-level function or impl body after masking non-code tokens."""
    code = production_code(source)
    match = _root_match(code, declaration + r"\s*\{")
    if not match:
        return ""
    depth = 1
    for brace in re.finditer(r"[{}]", code[match.end():]):
        depth += 1 if brace[0] == "{" else -1
        if depth == 0:
            return code[match.end():match.end() + brace.start()]
    return ""


def exports_module(source: str, name: str, feature: str = "") -> bool:
    literal = f'"{feature}"' if feature else ""
    guard = (
        rf'#\s*\[\s*cfg\s*\(\s*feature\s*=\s*{re.escape(literal)}\s*\)\s*\]\s*'
        if feature else ""
    )
    return has_root_item(source, rf"^\s*{guard}pub\s+mod\s+{re.escape(name)}\s*;", literal)


def bounded_event_sites(
    source: str, owners: tuple[str, ...], method: str, event: str, limit: str,
    *, deferred: str = "",
) -> int:
    """Count concrete emissions only when each owner forwards into its bounded log."""
    code = production_code(source)
    if not _root_match(code, r"\buse\s+crate::push_bounded\s*;"):
        return 0
    capacity = (
        r"\buse\s+crate::capacity_defaults::aliases::MAX_EVENTS\s*;"
        if limit == "MAX_EVENTS" else
        rf"\bconst\s+{limit}\s*:\s*usize\s*=\s*[1-9][0-9_]*\s*;"
    )
    if not _root_match(code, capacity):
        return 0
    total = 0
    for owner in owners:
        body = root_body(source, rf"\bimpl\s+{owner}")
        sink = (
            rf"\bfn\s+{method}\s*\(\s*&mut\s+self\s*,\s*event\s*:\s*{event}\s*\)\s*\{{"
            rf"\s*push_bounded\s*\(\s*&mut\s+self\.events\s*,\s*event\s*,\s*{limit}\s*,?\s*\)\s*;\s*\}}"
        )
        if not _root_match(body, sink):
            return 0
        if deferred and not (
            re.search(rf"\b{deferred}\.push\s*\(\s*{event}\s*\{{", body)
            and re.search(
                rf"\bfor\s+event\s+in\s+{deferred}\s*\{{\s*self\.{method}\s*\(\s*event\s*\)\s*;\s*\}}",
                body,
            )
        ):
            return 0
        sites = re.findall(rf"\bself\.{method}\s*\(\s*{event}\s*\{{", body)
        if not sites:
            return 0
        total += len(sites)
    return total
