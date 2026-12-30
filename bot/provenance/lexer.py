"""Language-aware state-machine lexers and token-level Rust test excision (`fp_version = 1`).

Handles:
- Rust raw strings (`r#"..."#`, `br#"..."#`), lifetimes (`'a`) vs char literals (`'"'`, `'{'`, `'\''`),
  nested block comments (`/* /* ... */ */`), and token-level `#[cfg(test)]` / `#[test]` block excision.
- C/C++/C#/TS/JS/Go/Zig/Swift/ObjC/Slint (`c_like`) including C++ raw strings `R"d(...)d"`.
- Python (`#` comments, triple-quoted strings `'''...'''`, `\"\"\"...\"\"\"`).
- Lua (`--`, `--[[...]]`, `[[...]]`).

Returns `list[Token]` with `(kind, text, line_no)` so downstream fingerprinting can compute both
exact `[start_token, end_token)` k-gram spans and target-side line-to-token mappings for legacy v1
`line_multiset` snapshots.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_EXT_TO_LANG: dict[str, str] = {
    ".rs": "rust",
    ".c": "c_cpp", ".cc": "c_cpp", ".cpp": "c_cpp", ".cxx": "c_cpp",
    ".h": "c_cpp", ".hh": "c_cpp", ".hpp": "c_cpp", ".hxx": "c_cpp", ".inl": "c_cpp",
    ".cs": "csharp",
    ".py": "python",
    ".ts": "ts_js", ".tsx": "ts_js", ".js": "ts_js", ".jsx": "ts_js",
    ".slint": "slint",
    ".go": "go",
    ".zig": "zig",
    ".swift": "swift",
    ".m": "objc", ".mm": "objc",
    ".lua": "lua",
}

_TWO_THREE_OPS = frozenset({
    "::", "->", "=>", "<<=", ">>=", "..=", "...", "==", "!=", "<=", ">=",
    "&&", "||", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "??", "?.",
})


@dataclass(frozen=True, slots=True)
class Token:
    """One meaningful lexed source token (comments and whitespace already stripped)."""

    kind: str    # 'ident' | 'num' | 'str' | 'op'
    text: str
    line: int    # 1-based line number in original file


def detect_lang(path: str) -> str:
    """Map file extension to canonical `blobs.lang` tag."""
    low = (path or "").lower()
    base = low.rsplit("/", 1)[-1]
    dot = base.rfind(".")
    ext = base[dot:] if dot >= 0 else ""
    return _EXT_TO_LANG.get(ext, "other")


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_"


def _is_ident_cont(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _lex_rust_or_clike(text: str, *, is_rust: bool) -> list[Token]:
    tokens: list[Token] = []
    n = len(text)
    i = 0
    line = 1

    while i < n:
        ch = text[i]

        # Whitespace
        if ch in " \t\r\n\f\v":
            if ch == "\n":
                line += 1
            i += 1
            continue

        # Line comment `//`
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            if nl < 0:
                break
            line += 1
            i = nl + 1
            continue

        # Block comment `/* ... */` (nested in Rust)
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "\n":
                    line += 1
                    i += 1
                elif is_rust and text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue

        # Rust raw strings: `r#"..."#`, `br#"..."#`, `cr#"..."#`
        if is_rust and (
            ch == "r"
            or (ch in ("b", "c") and i + 1 < n and text[i + 1] == "r")
        ):
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                start_line = line
                j += 1
                start_content = j
                closer = '"' + ("#" * hashes)
                end = text.find(closer, j)
                if end < 0:
                    content = text[start_content:]
                    line += content.count("\n")
                    tokens.append(Token("str", content, start_line))
                    break
                content = text[start_content:end]
                line += content.count("\n")
                tokens.append(Token("str", content, start_line))
                i = end + len(closer)
                continue

        # C++ raw strings: `R"delim(...)delim"`
        if not is_rust and ch == "R" and i + 1 < n and text[i + 1] == '"':
            paren = text.find("(", i + 2, min(n, i + 20))
            if paren >= 0:
                delim = text[i + 2 : paren]
                if "\n" not in delim and " " not in delim and ")" not in delim:
                    closer = f"){delim}\""
                    end = text.find(closer, paren + 1)
                    start_line = line
                    if end < 0:
                        content = text[paren + 1 :]
                        line += content.count("\n")
                        tokens.append(Token("str", content, start_line))
                        break
                    content = text[paren + 1 : end]
                    line += content.count("\n")
                    tokens.append(Token("str", content, start_line))
                    i = end + len(closer)
                    continue

        # Double-quoted string literal
        if ch == '"':
            start_line = line
            i += 1
            start_c = i
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if c == '"':
                    break
                if c == "\n":
                    line += 1
                i += 1
            tokens.append(Token("str", text[start_c:i], start_line))
            if i < n and text[i] == '"':
                i += 1
            continue

        # Single-quoted char literal vs Rust lifetime (`'a`, `'static`)
        if ch == "'":
            if is_rust:
                # Char literal: `'x'`, `'\''`, `'\n'`, `'\x7f'`, `'\u{...}'`
                if i + 2 < n and text[i + 1] != "\\" and text[i + 2] == "'":
                    tokens.append(Token("str", text[i + 1], line))
                    i += 3
                    continue
                if i + 2 < n and text[i + 1] == "\\":
                    # Skip the escaped char at `i + 2` (so `'\''` finds the closing quote at `i + 3`).
                    end_q = text.find("'", i + 3, min(n, i + 16))
                    if end_q > i + 2 and "\n" not in text[i + 1 : end_q]:
                        tokens.append(Token("str", text[i + 1 : end_q], line))
                        i = end_q + 1
                        continue
                # Lifetime token (`'a`, `'static`) -> skip leading `'` and lex ident normally or emit op
                if i + 1 < n and _is_ident_start(text[i + 1]):
                    j = i + 2
                    while j < n and _is_ident_cont(text[j]):
                        j += 1
                    tokens.append(Token("ident", text[i:j], line))
                    i = j
                    continue
            else:
                start_line = line
                i += 1
                start_c = i
                while i < n:
                    c = text[i]
                    if c == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if c == "'" or c == "\n":
                        break
                    i += 1
                tokens.append(Token("str", text[start_c:i], start_line))
                if i < n and text[i] == "'":
                    i += 1
                continue

        # Numeric literal (decimal, hex, binary, float, with `_` separators)
        if ch.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in ("_", ".")):
                if text[j] == "." and j + 1 < n and text[j + 1] == ".":
                    break  # Rust range `0..10`
                j += 1
            tokens.append(Token("num", text[i:j], line))
            i = j
            continue

        # Identifier
        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_cont(text[j]):
                j += 1
            tokens.append(Token("ident", text[i:j], line))
            i = j
            continue

        # Multi-character operators
        if i + 3 <= n and text[i : i + 3] in _TWO_THREE_OPS:
            tokens.append(Token("op", text[i : i + 3], line))
            i += 3
            continue
        if i + 2 <= n and text[i : i + 2] in _TWO_THREE_OPS:
            tokens.append(Token("op", text[i : i + 2], line))
            i += 2
            continue

        tokens.append(Token("op", ch, line))
        i += 1

    return tokens


def _lex_python(text: str) -> list[Token]:
    tokens: list[Token] = []
    n = len(text)
    i = 0
    line = 1
    while i < n:
        ch = text[i]
        if ch in " \t\r\n\f\v":
            if ch == "\n":
                line += 1
            i += 1
            continue
        if ch == "#":
            nl = text.find("\n", i + 1)
            if nl < 0:
                break
            line += 1
            i = nl + 1
            continue
        if ch in ('"', "'"):
            start_line = line
            triple = text[i : i + 3] if text[i : i + 3] == ch * 3 else ""
            if triple:
                end = text.find(triple, i + 3)
                if end < 0:
                    content = text[i + 3 :]
                    line += content.count("\n")
                    tokens.append(Token("str", content, start_line))
                    break
                content = text[i + 3 : end]
                line += content.count("\n")
                tokens.append(Token("str", content, start_line))
                i = end + 3
                continue
            i += 1
            start_c = i
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if c == ch or c == "\n":
                    break
                i += 1
            tokens.append(Token("str", text[start_c:i], start_line))
            if i < n and text[i] == ch:
                i += 1
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in ("_", ".")):
                j += 1
            tokens.append(Token("num", text[i:j], line))
            i = j
            continue
        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_cont(text[j]):
                j += 1
            tokens.append(Token("ident", text[i:j], line))
            i = j
            continue
        if i + 2 <= n and text[i : i + 2] in _TWO_THREE_OPS:
            tokens.append(Token("op", text[i : i + 2], line))
            i += 2
            continue
        tokens.append(Token("op", ch, line))
        i += 1
    return tokens


def _lex_lua(text: str) -> list[Token]:
    tokens: list[Token] = []
    n = len(text)
    i = 0
    line = 1
    while i < n:
        ch = text[i]
        if ch in " \t\r\n\f\v":
            if ch == "\n":
                line += 1
            i += 1
            continue
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            if text[i + 2 : i + 4] == "[[":
                end = text.find("]]", i + 4)
                if end < 0:
                    break
                line += text[i + 4 : end].count("\n")
                i = end + 2
                continue
            nl = text.find("\n", i + 2)
            if nl < 0:
                break
            line += 1
            i = nl + 1
            continue
        if ch in ('"', "'"):
            start_line = line
            i += 1
            start_c = i
            while i < n and text[i] != ch and text[i] != "\n":
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            tokens.append(Token("str", text[start_c:i], start_line))
            if i < n and text[i] == ch:
                i += 1
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in ("_", ".")):
                j += 1
            tokens.append(Token("num", text[i:j], line))
            i = j
            continue
        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_cont(text[j]):
                j += 1
            tokens.append(Token("ident", text[i:j], line))
            i = j
            continue
        tokens.append(Token("op", ch, line))
        i += 1
    return tokens


def strip_rust_test_tokens(tokens: list[Token]) -> list[Token]:
    """Excise `#[cfg(test)]` / `#[cfg(all(test, ...))]` / `#[test]` items on the lexed Rust token stream.

    // INVARIANT (token-level-test-excision): operates strictly on balanced `{`/`}` tokens so
    // char literals (`'{'`, `'"'`) and raw strings can never desync block stripping.
    """
    out: list[Token] = []
    n = len(tokens)
    i = 0
    while i < n:
        if (
            tokens[i].kind == "op"
            and tokens[i].text == "#"
            and i + 1 < n
            and tokens[i + 1].kind == "op"
            and tokens[i + 1].text == "["
        ):
            # Scan attribute `[...]`
            j = i + 2
            bracket_depth = 1
            attr_tokens: list[Token] = []
            while j < n and bracket_depth > 0:
                t = tokens[j]
                if t.kind == "op" and t.text == "[":
                    bracket_depth += 1
                elif t.kind == "op" and t.text == "]":
                    bracket_depth -= 1
                else:
                    attr_tokens.append(t)
                j += 1
            attr_idents = [t.text for t in attr_tokens if t.kind == "ident"]
            # INVARIANT (no-cfg-not-test-excision): `#[cfg(not(test))]` is PRODUCTION code!
            # Only excise `#[cfg(test)]`, `#[cfg(all(..., test))]` without `not(test)`, `#[test]`, or `#[tokio::test]`.
            has_not_test = any(
                attr_tokens[idx].text == "not"
                and idx + 2 < len(attr_tokens)
                and attr_tokens[idx + 1].text == "("
                and attr_tokens[idx + 2].text == "test"
                for idx in range(len(attr_tokens))
            )
            is_test_attr = (
                (len(attr_idents) >= 2 and attr_idents[0] == "cfg" and "test" in attr_idents[1:] and not has_not_test)
                or (len(attr_idents) >= 1 and attr_idents[-1] == "test" and attr_idents[0] != "cfg")
            )
            if is_test_attr:
                # Skip any chained attributes `#[...]` on the same item
                k = j
                while k + 1 < n and tokens[k].kind == "op" and tokens[k].text == "#" and tokens[k + 1].kind == "op" and tokens[k + 1].text == "[":
                    k += 2
                    bd = 1
                    while k < n and bd > 0:
                        if tokens[k].kind == "op" and tokens[k].text == "[":
                            bd += 1
                        elif tokens[k].kind == "op" and tokens[k].text == "]":
                            bd -= 1
                        k += 1
                # Skip forward to opening `{` or terminating `;` operator of the annotated item
                while k < n and not (tokens[k].kind == "op" and tokens[k].text in ("{", ";")):
                    k += 1
                if k < n and tokens[k].kind == "op" and tokens[k].text == ";":
                    i = k + 1
                    continue
                if k < n and tokens[k].kind == "op" and tokens[k].text == "{":
                    brace_depth = 1
                    k += 1
                    while k < n and brace_depth > 0:
                        if tokens[k].kind == "op" and tokens[k].text == "{":
                            brace_depth += 1
                        elif tokens[k].kind == "op" and tokens[k].text == "}":
                            brace_depth -= 1
                        k += 1
                    i = k
                    continue
        out.append(tokens[i])
        i += 1
    return out


def lex_source(text: str, path: str) -> tuple[str, list[Token]]:
    """Lex `text` according to `path`'s language and return `(lang, meaningful_tokens)`."""
    lang = detect_lang(path)
    if lang == "rust":
        raw_tokens = _lex_rust_or_clike(text, is_rust=True)
        return lang, strip_rust_test_tokens(raw_tokens)
    if lang == "python":
        return lang, _lex_python(text)
    if lang == "lua":
        return lang, _lex_lua(text)
    return lang, _lex_rust_or_clike(text, is_rust=False)
