"""Dual-channel (`raw` + `norm`) winnowing fingerprinting, binary span packing, and interval-union math.

Implements SPEC §2.2, §2.3, and §4.1 (`fp_version = 4`):
- Channel 0 (`raw`): preserves identifiers, magic constants, register maps, opcode tables, short strings.
- Channel 1 (`norm`): selective normalization — preserves keywords, primitive types, `ALL_CAPS`,
  `PascalCase` types/COM interfaces, SDK/API prefixes, ABI strings, hex constants `0x...` (>=3 hex digits),
  while normalizing project prefixes (`<pkg>_`) and local variables/functions (`$VAR`, `$FN`).
- Winnowing: `K = 13` tokens, `W = 16` robust winnowing (28-token single-span / ~40-60-token M=3 floor;
  keeps prior window minimum while in range unless strictly `<`, preventing periodic-table tie bloat).
- Binary packing: `AXW<k>` (`<QI`, 12B/span) + `AXZ\0` (`<QII`, 16B/span) zlib-compressed BLOBs.
- Coverage math: merged `[start_token, end_token)` interval union with strict `primary > horizontal > novel`
  precedence and Largest-Remainder 0.1% display rounding (exact 100.0%, zero dust-dumping).
"""

from __future__ import annotations

import hashlib
import re
import struct
import zlib
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Sequence

from .constants import (
    KGRAM_K,
    KNOWN_ECOSYSTEM_PREFIXES,
    MAX_RUN_GAP_TOKENS,
    MIN_CONTIGUOUS_RUN_M,
    MIN_MATCH_SPAN_TOKENS,
    SMALL_FILE_MIN_TOKENS,
    WINNOW_W,
)
from .lexer import Token, lex_source

_SPAN_STRUCT = struct.Struct("<QII")

_KEYWORDS_AND_PRIMITIVES: frozenset[str] = frozenset({
    # Rust / C / C++ / Python / TS / Go / Zig / C# / Lua common keywords & primitive types
    "fn", "pub", "unsafe", "async", "await", "struct", "enum", "trait", "impl", "for", "while",
    "loop", "if", "else", "match", "return", "break", "continue", "let", "mut", "const", "static",
    "ref", "move", "use", "mod", "crate", "super", "self", "Self", "where", "type", "as", "in",
    "extern", "dyn", "true", "false", "None", "Some", "Ok", "Err", "Result", "Option", "Vec", "Box",
    "Arc", "Rc", "String", "str", "bool", "char", "i8", "i16", "i32", "i64", "i128", "isize",
    "u8", "u16", "u32", "u64", "u128", "usize", "f32", "f64",
    "void", "int", "short", "long", "float", "double", "signed", "unsigned", "auto", "class",
    "namespace", "template", "typename", "virtual", "override", "final", "constexpr", "inline",
    "switch", "case", "default", "do", "try", "catch", "throw", "new", "delete", "nullptr", "NULL",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t",
    "size_t", "uintptr_t", "HRESULT", "BOOL", "DWORD", "UINT", "UINT32", "UINT64", "HANDLE",
    "def", "lambda", "with", "yield", "import", "from", "pass", "raise", "except", "finally",
    "function", "var", "export", "interface", "extends", "implements", "local", "then", "end",
})

_ALL_CAPS_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
_PASCAL_CASE_RE = re.compile(r"^[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*$")
_SDK_PREFIX_RE = re.compile(r"^(?:vk|Vk|VK_|d3d|D3D|DXGI|Xam|Nt|Rtl|wgpu|MTL|objc_|pthread_|epoll_|ioctl)")
_HEX_CONST_RE = re.compile(r"^0[xX][0-9a-fA-F]{3,}[uUlLfF]*$")
_KEEP_SMALL_NUMS = frozenset({"0", "1", "2", "4", "8", "16", "32", "64"})
_ABI_STRINGS = frozenset({"C", "system", "stdcall", "fastcall", "cdecl", "win64", "sysv64"})


@dataclass(frozen=True, slots=True)
class WinnowSpan:
    """One winnowed k-gram fingerprint with its exact `[start_token, end_token)` range."""

    hash64: int       # unsigned 64-bit integer
    start_token: int
    end_token: int


@dataclass(frozen=True)
class BlobFingerprint:
    """Complete `fp_version = 1` fingerprint payload for one source blob."""

    lang: str
    token_count: int
    raw_spans: tuple[WinnowSpan, ...]
    norm_spans: tuple[WinnowSpan, ...]
    line_spans: tuple[WinnowSpan, ...]  # (blake2b8_line_u64, line_start_token, line_end_token)


def u64_to_i64(val: int) -> int:
    """Convert unsigned 64-bit int to signed SQLite int64."""
    return val - (1 << 64) if val >= (1 << 63) else val


def i64_to_u64(val: int) -> int:
    """Convert signed SQLite int64 back to unsigned 64-bit int."""
    return val + (1 << 64) if val < 0 else val


_ZLIB_MAGIC = b"AXZ\x00"
_WINNOW_COMPACT_MAGIC = b"AXW"  # followed by 1 byte encoding `k_val` (1..255)
_WINNOW_STRUCT = struct.Struct("<QI")


def pack_spans(spans: Sequence[WinnowSpan], *, fixed_k: int | None = None) -> bytes:
    """Pack `WinnowSpan` list into zlib-compressed binary BLOB.

    When `fixed_k` is explicitly passed (for winnowed k-gram spans where every span has
    `end_token - start_token == fixed_k`), writes `b"AXW" + bytes([fixed_k]) + zlib(<QI>)`
    (12 bytes/span). Otherwise writes `b"AXZ\\x00" + zlib(<QII>)` (16 bytes/span).
    """
    if not spans:
        return b""
    ordered = sorted(spans, key=lambda s: (s.start_token, s.end_token, s.hash64))
    if fixed_k is not None and 1 <= fixed_k <= 255 and all((s.end_token - s.start_token) == fixed_k for s in ordered):
        buf = bytearray(len(ordered) * _WINNOW_STRUCT.size)
        offset = 0
        for s in ordered:
            _WINNOW_STRUCT.pack_into(buf, offset, s.hash64, s.start_token)
            offset += _WINNOW_STRUCT.size
        return _WINNOW_COMPACT_MAGIC + bytes([fixed_k]) + zlib.compress(bytes(buf), level=6)
    buf = bytearray(len(ordered) * _SPAN_STRUCT.size)
    offset = 0
    for s in ordered:
        _SPAN_STRUCT.pack_into(buf, offset, s.hash64, s.start_token, s.end_token)
        offset += _SPAN_STRUCT.size
    return _ZLIB_MAGIC + zlib.compress(bytes(buf), level=6)


def unpack_spans(blob: bytes | memoryview) -> list[WinnowSpan]:
    """Unpack `AXW<k>` (`<QI`), `AXZ\\0` (`<QII`), or legacy `<QII` BLOB back into `WinnowSpan` list."""
    if not blob:
        return []
    raw = bytes(blob)
    if len(raw) >= 4 and raw[:3] == _WINNOW_COMPACT_MAGIC:
        k_val = raw[3]
        try:
            unpacked = zlib.decompress(raw[4:])
            return [WinnowSpan(h64, st, st + k_val) for h64, st in _WINNOW_STRUCT.iter_unpack(unpacked)]
        except zlib.error:
            if len(raw) % _SPAN_STRUCT.size != 0:
                raise
    elif len(raw) >= 4 and raw[:4] == _ZLIB_MAGIC:
        try:
            raw = zlib.decompress(raw[4:])
        except zlib.error:
            if len(raw) % _SPAN_STRUCT.size != 0:
                raise
    out: list[WinnowSpan] = []
    for h64, st, en in _SPAN_STRUCT.iter_unpack(raw):
        out.append(WinnowSpan(h64, st, en))
    return out


def _blake2b_u64(data: bytes) -> int:
    return int.from_bytes(hashlib.blake2b(data, digest_size=8).digest(), "little")


def _raw_token_str(tok: Token) -> str:
    if tok.kind == "num":
        return tok.text.replace("_", "")
    if tok.kind == "str":
        if len(tok.text) <= 32:
            return f'"{tok.text}"'
        digest = hashlib.blake2b(tok.text.encode("utf-8", "replace"), digest_size=6).hexdigest()
        return f'"STR:{digest}"'
    return tok.text


def _norm_token_str(
    tokens: Sequence[Token],
    idx: int,
    prefixes: frozenset[str],
) -> str:
    tok = tokens[idx]
    if tok.kind == "op":
        return tok.text
    if tok.kind == "str":
        # Preserve `extern "C"` / `extern "system"` ABI strings verbatim.
        if idx > 0 and tokens[idx - 1].text == "extern" and tok.text in _ABI_STRINGS:
            return f'"{tok.text}"'
        return "$STR"
    if tok.kind == "num":
        cleaned = tok.text.replace("_", "")
        if cleaned in _KEEP_SMALL_NUMS or _HEX_CONST_RE.match(cleaned):
            return cleaned
        return "$NUM"

    # Identifier selective normalization (pure function of content — uses fixed global prefixes only!)
    ident = tok.text
    if ident in _KEYWORDS_AND_PRIMITIVES:
        return ident
    low = ident.lower()
    if "_" in low:
        head, tail = low.split("_", 1)
        if head in prefixes and len(tail) >= 3:
            # Emit normalized `<pkg>_<remainder>` directly so renamed fork identifiers match!
            remainder = ident[len(head) + 1 :]
            if _ALL_CAPS_RE.match(remainder):
                return f"<pkg>_{remainder}"
            return f"<pkg>_{remainder.lower()}"
    if _ALL_CAPS_RE.match(ident):
        return ident
    if _PASCAL_CASE_RE.match(ident) or _SDK_PREFIX_RE.match(ident):
        return ident
    # Check if immediately followed by `(` or `!(` -> function/macro call
    nxt = tokens[idx + 1].text if idx + 1 < len(tokens) else ""
    nxt2 = tokens[idx + 2].text if idx + 2 < len(tokens) else ""
    if nxt == "(" or (nxt == "!" and nxt2 == "("):
        return "$FN"
    return "$VAR"


def _winnow_kgrams(
    token_strs: Sequence[str],
    *,
    k: int = KGRAM_K,
    w: int = WINNOW_W,
) -> tuple[WinnowSpan, ...]:
    """Compute rightmost-minimum winnowed k-grams over `token_strs`."""
    n = len(token_strs)
    if n < SMALL_FILE_MIN_TOKENS or n < k:
        return ()

    num_kgrams = n - k + 1
    hashes: list[int] = [
        _blake2b_u64("\x00".join(token_strs[i : i + k]).encode("utf-8", "replace"))
        for i in range(num_kgrams)
    ]

    if num_kgrams <= w:
        # Small file (13..28 tokens for K=13, W=16): emit single rightmost global minimum.
        min_idx = 0
        min_h = hashes[0]
        for idx in range(1, num_kgrams):
            if hashes[idx] <= min_h:
                min_h = hashes[idx]
                min_idx = idx
        return (WinnowSpan(min_h, min_idx, min_idx + k),)

    # Robust winnowing (Schleimer/MOSS): keep the previously selected minimum while it remains
    # inside `[win_start, win_end)` unless a strictly smaller hash enters, preventing tie-breaking
    # bloat on periodic lookup/register/string tables while preserving the `K + W - 1` guarantee.
    selected: list[WinnowSpan] = []
    min_idx = -1
    min_h = 0
    for win_start in range(0, num_kgrams - w + 1):
        win_end = win_start + w
        if min_idx < win_start:
            # Previous minimum fell out of the window: pick rightmost minimum in `[win_start, win_end)`.
            min_idx = win_start
            min_h = hashes[win_start]
            for idx in range(win_start + 1, win_end):
                if hashes[idx] <= min_h:
                    min_h = hashes[idx]
                    min_idx = idx
            selected.append(WinnowSpan(min_h, min_idx, min_idx + k))
        else:
            # Previous minimum is still inside the window: only replace on strictly smaller new element.
            new_idx = win_end - 1
            if hashes[new_idx] < min_h:
                min_idx = new_idx
                min_h = hashes[new_idx]
                selected.append(WinnowSpan(min_h, min_idx, min_idx + k))
    return tuple(selected)


_LINE_PREFIX_RE = re.compile(
    r"\b(?:" + "|".join(sorted(KNOWN_ECOSYSTEM_PREFIXES, key=len, reverse=True)) + r")_",
    re.IGNORECASE,
)


def _build_line_token_spans(text: str, tokens: Sequence[Token]) -> tuple[WinnowSpan, ...]:
    """Map each meaningful cleaned line's legacy v1 `blake2b8` digest to its `[start_token, end_token)` span.

    // INVARIANT (no-import-cycle): self-contained (zero import from `repo_validator.py`),
    // and uses `text.split("\\n")` so line numbers stay 1:1 aligned with `lexer.py`'s `\\n` counter.
    """
    if not tokens:
        return ()

    # Map 1-based line number -> (min_tok_idx, max_tok_idx + 1)
    line_bounds: dict[int, list[int]] = {}
    for idx, tok in enumerate(tokens):
        slot = line_bounds.get(tok.line)
        if slot is None:
            line_bounds[tok.line] = [idx, idx + 1]
        else:
            slot[1] = idx + 1

    spans: list[WinnowSpan] = []
    for line_no, raw_line in enumerate(text.split("\n"), start=1):
        bounds = line_bounds.get(line_no)
        if bounds is None:
            continue
        s = raw_line.strip()
        if not s or len(s) < 6 or s.startswith(("//", "#", "*", "*/", "/*")):
            continue
        norm_line = _LINE_PREFIX_RE.sub("<pkg>_", s)
        digest_u64 = int.from_bytes(
            hashlib.blake2b(norm_line.encode("utf-8", "replace"), digest_size=8).digest(),
            "big",
        )
        spans.append(WinnowSpan(digest_u64, bounds[0], bounds[1]))
    return tuple(spans)


def fingerprint_source(
    text: str,
    path: str,
) -> BlobFingerprint:
    """Lex and compute pure content-addressed dual-channel (`raw` + `norm`) winnowed spans + line spans."""
    lang, tokens = lex_source(text, path)
    token_count = len(tokens)
    if token_count == 0:
        return BlobFingerprint(lang=lang, token_count=0, raw_spans=(), norm_spans=(), line_spans=())

    raw_strs = [_raw_token_str(t) for t in tokens]
    norm_strs = [_norm_token_str(tokens, i, KNOWN_ECOSYSTEM_PREFIXES) for i in range(token_count)]

    raw_spans = _winnow_kgrams(raw_strs)
    norm_spans = _winnow_kgrams(norm_strs)
    line_spans = _build_line_token_spans(text, tokens)
    return BlobFingerprint(
        lang=lang,
        token_count=token_count,
        raw_spans=raw_spans,
        norm_spans=norm_spans,
        line_spans=line_spans,
    )


def match_colinear_spans(
    target_spans: Sequence[WinnowSpan],
    ref_spans: Sequence[WinnowSpan],
    *,
    stoplist: frozenset[int] = frozenset(),
    min_run: int = MIN_CONTIGUOUS_RUN_M,
    max_gap: int = MAX_RUN_GAP_TOKENS,
    min_span_tokens: int = MIN_MATCH_SPAN_TOKENS,
) -> list[tuple[int, int]]:
    """Find colinear contiguous runs of >= `min_run` non-stoplisted fingerprints and return merged target `[start, end)` intervals."""
    if not target_spans or not ref_spans:
        return []
    ref_pos: dict[int, list[int]] = {}
    for rs in ref_spans:
        if rs.hash64 in stoplist:
            continue
        ref_pos.setdefault(rs.hash64, []).append(rs.start_token)
    if not ref_pos:
        return []

    # Collect matching `(target_start, target_end, ref_start)` anchors.
    hits: list[tuple[int, int, int]] = []
    for ts in target_spans:
        if ts.hash64 in stoplist:
            continue
        r_starts = ref_pos.get(ts.hash64)
        if not r_starts:
            continue
        # Cap degenerate repeated-hash fan-out per single target position.
        for r_st in r_starts[:8]:
            hits.append((ts.start_token, ts.end_token, r_st))
    if len(hits) < min_run:
        return []

    # Chain colinear runs where both target and ref advance monotonically within `max_gap`.
    hits.sort(key=lambda x: (x[0], x[2]))
    used: set[int] = set()
    intervals: list[tuple[int, int]] = []
    for i, (t_st, t_en, r_st) in enumerate(hits):
        if i in used:
            continue
        run_t_st = t_st
        run_t_en = t_en
        last_t_st = t_st
        last_t_en = t_en
        last_r_st = r_st
        run_count = 1
        used.add(i)
        for j in range(i + 1, len(hits)):
            if j in used:
                continue
            nt_st, nt_en, nr_st = hits[j]
            if nt_st <= last_t_st:
                continue
            if nt_st > last_t_en + max_gap:
                break
            r_delta = nr_st - last_r_st
            if 0 < r_delta <= (nt_en - last_t_st) + max_gap:
                run_t_en = max(run_t_en, nt_en)
                last_t_st = nt_st
                last_t_en = nt_en
                last_r_st = nr_st
                run_count += 1
                used.add(j)
        if run_count >= min_run and (run_t_en - run_t_st) >= min_span_tokens:
            intervals.append((run_t_st, run_t_en))

    return merge_intervals(intervals)


def match_v1_line_multiset_spans(
    target_line_spans: Sequence[WinnowSpan],
    snapshot_line_counts: Counter[int],
) -> list[tuple[int, int]]:
    """Map legacy v1 `line_multiset` matches onto target `[start_token, end_token)` spans.

    // INVARIANT (longest-contiguous-runs-first): when a snapshot's line multiplicity is lower
    // than the number of matching target occurrences, credit the longest contiguous line runs first.
    """
    if not target_line_spans or not snapshot_line_counts:
        return []

    # Group contiguous target indices that exist in `snapshot_line_counts`.
    runs: list[list[int]] = []
    cur: list[int] = []
    for idx, ls in enumerate(target_line_spans):
        if snapshot_line_counts.get(ls.hash64, 0) > 0:
            cur.append(idx)
        else:
            if cur:
                runs.append(cur)
                cur = []
    if cur:
        runs.append(cur)

    # Credit longest contiguous runs first while respecting snapshot Counter multiplicity.
    remaining = Counter(snapshot_line_counts)
    credited: list[tuple[int, int]] = []
    for run in sorted(runs, key=lambda r: (-len(r), r[0])):
        for idx in run:
            ls = target_line_spans[idx]
            if remaining.get(ls.hash64, 0) > 0:
                remaining[ls.hash64] -= 1
                credited.append((ls.start_token, ls.end_token))
    return merge_intervals(credited)


def merge_intervals(intervals: Iterable[tuple[int, int]], *, max_len: int | None = None) -> list[tuple[int, int]]:
    """Merge overlapping or adjacent `[start, end)` intervals into sorted disjoint intervals."""
    clean: list[tuple[int, int]] = []
    for st, en in intervals:
        s = max(0, int(st))
        e = int(en) if max_len is None else min(max_len, int(en))
        if e > s:
            clean.append((s, e))
    if not clean:
        return []
    clean.sort()
    merged = [clean[0]]
    for st, en in clean[1:]:
        prev_st, prev_en = merged[-1]
        if st <= prev_en:
            merged[-1] = (prev_st, max(prev_en, en))
        else:
            merged.append((st, en))
    return merged


def interval_length(intervals: Sequence[tuple[int, int]]) -> int:
    """Total token count covered by disjoint `[start, end)` intervals."""
    return sum(en - st for st, en in intervals)


def subtract_intervals(
    base: Sequence[tuple[int, int]],
    covered: Sequence[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Return `base \\ covered` for sorted disjoint `[start, end)` intervals."""
    if not base or not covered:
        return list(base)
    out: list[tuple[int, int]] = []
    j = 0
    m = len(covered)
    for b_st, b_en in base:
        cur = b_st
        while j < m and covered[j][1] <= cur:
            j += 1
        k = j
        while k < m and covered[k][0] < b_en:
            c_st, c_en = covered[k]
            if c_st > cur:
                out.append((cur, min(c_st, b_en)))
            cur = max(cur, c_en)
            if cur >= b_en:
                break
            k += 1
        if cur < b_en:
            out.append((cur, b_en))
    return out


def largest_remainder_pcts(token_counts: dict[str, int], total_tokens: int) -> dict[str, float]:
    """Round per-bucket token shares to 0.1% using Largest-Remainder so display percentages sum to 100.0%."""
    if total_tokens <= 0 or not token_counts:
        return {}
    # Work in integer tenths-of-a-percent (sum == 1000).
    raw_tenths: dict[str, float] = {k: (1000.0 * v) / total_tokens for k, v in token_counts.items() if v > 0}
    floors: dict[str, int] = {k: int(val) for k, val in raw_tenths.items()}
    remainder = 1000 - sum(floors.values())
    order = sorted(raw_tenths.keys(), key=lambda k: (-(raw_tenths[k] - floors[k]), -token_counts[k], k))
    for k in order[: max(0, remainder)]:
        floors[k] += 1
    return {k: round(v / 10.0, 1) for k, v in floors.items()}
