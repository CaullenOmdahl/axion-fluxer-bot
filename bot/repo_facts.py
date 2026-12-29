"""Persistent raw per-commit repository facts for instant, zero-network rule recomputation.

Stores the immutable facts extracted during a single Git checkout of a commit:
  - Full `tree_paths` (every committed file path in the repo)
  - Per-source-file `(blob_sha, size_bytes, joined_blake2b_line_hashes)`

With raw facts persisted on the persistent volume (next to `memory.db`), changes to
fidelity weights, license rules, replacement-asset rules, anchor snapshots, or lineage
attribution can be recomputed across the entire ledger in seconds with zero Git clones,
zero GitHub API calls, and zero LLM calls.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import struct
import threading
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import anchor_snapshot
from . import lineage as _lineage

logger = logging.getLogger("axion.repo_facts")

FACTS_SCHEMA_VERSION = 3
_RF3_MAGIC = b"RF03"
MIN_FREE_DISK_BYTES = 64 * 1024 * 1024
_MAX_FINGERPRINT_CHARS = 8_388_608  # Match anchor_snapshot.py & repo_validator.py 8 MiB ceiling.

# Process-local index of `<facts_dir>/line_dict.bin` (digest8 -> line_id, file_len_bytes).
_DICT_LOCK = threading.Lock()
_WRITER_DICTS: dict[Path, tuple[dict[bytes, int], int]] = {}

# Generic basenames excluded from moved-file basename fallback (matches repo_validator.py).
_GENERIC_BASENAMES: frozenset[str] = frozenset({
    "mod.rs", "lib.rs", "main.rs", "build.rs", "config.rs", "settings.rs",
    "types.rs", "utils.rs", "util.rs", "error.rs", "errors.rs", "tests.rs",
    "index.ts", "index.js", "app.rs", "state.rs", "init.py", "__init__.py",
})

_REP_DIR_RE = re.compile(
    r"(?:^|/)(?:shader[-_]?replace(?:ments?)?|asset[-_]?replace(?:ments?)?|texture[-_]?replace(?:ments?)|"
    r"replacement[-_]?assets?|replacements|override[-_]?assets?|custom[-_]?shaders?)/",
    re.IGNORECASE,
)
_REP_EXTS: tuple[str, ...] = (
    ".dxil", ".spv", ".cso", ".dxbc", ".dds", ".ktx", ".ktx2", ".png", ".tga", ".bin",
)


@dataclass
class RepoFacts:
    """Immutable raw facts for one audited repository commit."""

    repo_key: str
    head_sha: str
    tree_paths: list[str]
    # path -> [blob_sha, size_bytes, encoded_rf3_bytes | joined_16char_line_hashes]
    source_files: dict[str, list[Any]]
    _dict_bytes: bytes = b""

    def line_counts(self, path: str) -> Counter[str]:
        entry = self.source_files.get(path)
        if not entry or len(entry) < 3 or not entry[2]:
            return Counter()
        raw = entry[2]
        if isinstance(raw, (bytes, bytearray, memoryview)):
            return _decode_counts(raw, self._dict_bytes)
        joined = str(raw)
        return Counter(joined[i : i + 16] for i in range(0, len(joined), 16))

    @property
    def shas(self) -> set[str]:
        return {str(v[0]) for v in self.source_files.values() if v and v[0]}

    @property
    def source_paths(self) -> list[str]:
        return list(self.source_files.keys())


def _safe_filename(repo_key: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]+", "__", repo_key.strip().lower()).strip("_")
    digest = hashlib.sha1(repo_key.strip().lower().encode("utf-8")).hexdigest()[:8]
    return f"{slug[:90]}__{digest}.rf3"


def _dict_path(facts_dir: Path) -> Path:
    return facts_dir / "line_dict.bin"


def facts_dir_for_db(db_path: str | None) -> Path | None:
    if not db_path or db_path == ":memory:":
        return None
    return Path(db_path).resolve().parent / "repo_facts"


def prune_legacy_facts(facts_dir: Path | None) -> int:
    """Delete legacy v1/v2 `*.json.gz` and leftover `*.tmp` files to reclaim volume space."""
    if facts_dir is None or not facts_dir.is_dir():
        return 0
    removed = 0
    freed = 0
    for pattern in ("*.json.gz", "*.tmp"):
        for path in facts_dir.glob(pattern):
            try:
                sz = path.stat().st_size
                path.unlink()
                removed += 1
                freed += sz
            except OSError as exc:
                logger.warning("Failed to prune legacy RepoFacts file %s: %s", path.name, exc)
    if removed:
        logger.info(
            "Pruned %d legacy RepoFacts file(s), freed %.1f MiB from %s",
            removed,
            freed / (1024 * 1024),
            facts_dir,
        )
    return removed


def clear_writer_index(facts_dir: Path | None = None) -> None:
    """Release in-memory writer dictionary cache after bulk backfill to bound RAM."""
    with _DICT_LOCK:
        if facts_dir is None:
            _WRITER_DICTS.clear()
        else:
            _WRITER_DICTS.pop(facts_dir.resolve(), None)


def read_dict_bytes(facts_dir: Path | None) -> bytes:
    """Read the shared append-only 8-byte digest table once for batch recomputation."""
    if facts_dir is None:
        return b""
    dp = _dict_path(facts_dir)
    if not dp.is_file():
        return b""
    try:
        return dp.read_bytes()
    except OSError as exc:
        logger.warning("Failed to read %s: %s", dp, exc)
        return b""


def _has_free_space(facts_dir: Path) -> bool:
    """Refuse new writes when free disk falls below `MIN_FREE_DISK_BYTES` so SQLite stays healthy."""
    probe = facts_dir
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    try:
        free = shutil.disk_usage(probe).free
    except OSError:
        return True
    if free < MIN_FREE_DISK_BYTES:
        logger.warning(
            "Skipping RepoFacts write in %s: free space %.1f MiB < %.1f MiB reserve",
            facts_dir,
            free / (1024 * 1024),
            MIN_FREE_DISK_BYTES / (1024 * 1024),
        )
        return False
    return True


def _load_or_init_writer_dict(facts_dir: Path) -> tuple[dict[bytes, int], int]:
    """Load or reuse the in-memory `digest8 -> line_id` map for `facts_dir` (caller holds `_DICT_LOCK`)."""
    key = facts_dir.resolve()
    dp = _dict_path(facts_dir)
    disk_size = dp.stat().st_size if dp.is_file() else 0
    cached = _WRITER_DICTS.get(key)
    if cached is not None and cached[1] == disk_size:
        return cached

    index: dict[bytes, int] = {}
    valid_len = 0
    if dp.is_file():
        raw = dp.read_bytes()
        valid_len = (len(raw) // 8) * 8
        # Guard against a torn trailing fragment from an abrupt exit so IDs stay 8-byte aligned.
        if valid_len != len(raw):
            with open(dp, "r+b") as handle:
                handle.truncate(valid_len)
        for off in range(0, valid_len, 8):
            index[raw[off : off + 8]] = off // 8
    _WRITER_DICTS[key] = (index, valid_len)
    return index, valid_len


def _put_uvarint(buf: bytearray, val: int) -> None:
    while val >= 0x80:
        buf.append((val & 0x7F) | 0x80)
        val >>= 7
    buf.append(val)


def _decode_counts(blob: bytes | bytearray | memoryview, dict_bytes: bytes) -> Counter[str]:
    """Decode delta-varint RF03 line counts back into `Counter[hex16_digest]`."""
    mv = memoryview(blob)
    n = len(mv)
    pos = 0
    lid = 0
    dlen = len(dict_bytes)
    out: Counter[str] = Counter()
    while pos < n:
        val = 0
        shift = 0
        while True:
            b = mv[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        lid += val >> 1
        if val & 1:
            cnt = 0
            shift = 0
            while True:
                b = mv[pos]
                pos += 1
                cnt |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
        else:
            cnt = 1
        off = lid * 8
        if off + 8 <= dlen:
            out[dict_bytes[off : off + 8].hex()] += cnt
    return out


def _hash_cleaned_text(text: str, line_digest_cache: dict[str, bytes]) -> Counter[bytes]:
    """Hash cleaned lines to 8-byte digests matching `anchor_snapshot.line_key`."""
    from .repo_validator import clean_line_counts

    if not text:
        return Counter()
    counts = clean_line_counts(text[:_MAX_FINGERPRINT_CHARS])
    out: Counter[bytes] = Counter()
    for line, cnt in counts.items():
        d = line_digest_cache.get(line)
        if d is None:
            # Matches `anchor_snapshot.line_key(line)` (blake2b, digest_size=8).
            d = hashlib.blake2b(line.encode("utf-8", "replace"), digest_size=8).digest()
            if len(line_digest_cache) < 200_000:
                line_digest_cache[line] = d
        out[d] += cnt
    return out


def _write_rf3(
    facts_dir: Path,
    *,
    repo_key: str,
    head_sha: str,
    tree_paths: list[str],
    entries: list[tuple[str, str, int, Counter[bytes] | None]],
) -> Path | None:
    """Intern 8-byte digests into `line_dict.bin` and atomically write `<slug>.rf3`."""
    if not _has_free_space(facts_dir):
        return None
    facts_dir.mkdir(parents=True, exist_ok=True)
    key = facts_dir.resolve()
    dp = _dict_path(facts_dir)

    blob_pack = bytearray()
    files_meta: list[list[Any]] = []
    with _DICT_LOCK:
        index, file_len = _load_or_init_writer_dict(facts_dir)
        new_bytes = bytearray()
        next_lid = file_len // 8
        # Stage new IDs separately so a disk write failure cannot corrupt the cached index.
        staged_ids: dict[bytes, int] = {}

        def _lookup_or_stage(digest: bytes) -> int:
            nonlocal next_lid
            lid = index.get(digest)
            if lid is not None:
                return lid
            lid = staged_ids.get(digest)
            if lid is not None:
                return lid
            lid = next_lid
            next_lid += 1
            staged_ids[digest] = lid
            new_bytes.extend(digest)
            return lid

        for path, sha, sz, counts in entries:
            if not counts:
                files_meta.append([path, sha, int(sz), 0, 0])
                continue
            pairs = sorted((_lookup_or_stage(d), c) for d, c in counts.items() if c > 0)
            if not pairs:
                files_meta.append([path, sha, int(sz), 0, 0])
                continue
            buf = bytearray()
            prev = 0
            for lid, cnt in pairs:
                delta = lid - prev
                prev = lid
                if cnt == 1:
                    _put_uvarint(buf, delta << 1)
                else:
                    _put_uvarint(buf, (delta << 1) | 1)
                    _put_uvarint(buf, cnt)
            off = len(blob_pack)
            blob_pack.extend(buf)
            files_meta.append([path, sha, int(sz), off, len(buf)])

        if new_bytes:
            if not _has_free_space(facts_dir):
                return None
            try:
                with open(dp, "ab") as handle:
                    handle.write(new_bytes)
                    handle.flush()
            except Exception:
                _WRITER_DICTS.pop(key, None)
                raise
            index.update(staged_ids)
            _WRITER_DICTS[key] = (index, file_len + len(new_bytes))

    header = {
        "version": FACTS_SCHEMA_VERSION,
        "repo_key": repo_key.strip().lower(),
        "head_sha": head_sha.strip(),
        "tree_paths": list(tree_paths),
        "files": files_meta,
    }
    hdr_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    framed = _RF3_MAGIC + struct.pack(">I", len(hdr_bytes)) + hdr_bytes + bytes(blob_pack)
    compressed = zlib.compress(framed, 6)
    target = facts_dir / _safe_filename(repo_key)
    tmp = target.with_suffix(".tmp")
    try:
        tmp.write_bytes(compressed)
        os.replace(tmp, target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target


def save_facts(
    facts_dir: Path | None,
    *,
    repo_key: str,
    head_sha: str,
    tree_paths: list[str],
    source_blobs: list[tuple[str, str, int]],
    repo_files: Any = None,
    fallback_texts: dict[str, str] | None = None,
) -> Path | None:
    """Persist compact RF03 raw facts for `repo_key@head_sha` (atomic rename, non-fatal)."""
    if facts_dir is None or not repo_key or not head_sha:
        return None
    from .repo_validator import _is_vendored_path

    try:
        if not _has_free_space(facts_dir):
            return None
        has_non_vendored = any(not _is_vendored_path(p) for p, _, _ in source_blobs)
        line_digest_cache: dict[str, bytes] = {}
        entries: list[tuple[str, str, int, Counter[bytes] | None]] = []
        for path, sha, sz in source_blobs:
            if has_non_vendored and _is_vendored_path(path):
                entries.append((path, sha, int(sz), None))
                continue
            text = None
            if repo_files is not None and hasattr(repo_files, "text"):
                text = repo_files.text(path)
            if text is None and fallback_texts:
                text = fallback_texts.get(path)
            counts = _hash_cleaned_text(text, line_digest_cache) if isinstance(text, str) and text else None
            entries.append((path, sha, int(sz), counts))
        return _write_rf3(
            facts_dir,
            repo_key=repo_key,
            head_sha=head_sha,
            tree_paths=tree_paths,
            entries=entries,
        )
    except Exception as exc:
        logger.warning("Failed to persist RepoFacts for %s: %s", repo_key, exc)
        return None


def save_facts_from_source(
    facts_dir: Path | None,
    *,
    repo_key: str,
    head_sha: str,
    tree_paths: list[str],
    source_files: list[Any],
    source_reader: Any,
) -> Path | None:
    """Stream source blobs directly from `GitRepo`/`ArchiveSource.read_many` into compact RF03 facts."""
    if facts_dir is None or not repo_key or not head_sha:
        return None
    from .repo_validator import _is_vendored_path

    try:
        if not _has_free_space(facts_dir):
            return None
        has_non_vendored = any(not _is_vendored_path(rf.path) for rf in source_files)
        line_digest_cache: dict[str, bytes] = {}
        by_path: dict[str, Counter[bytes]] = {}
        readable = [
            rf
            for rf in source_files
            if (not has_non_vendored or not _is_vendored_path(rf.path))
            and 0 < int(rf.size) <= 32 * 1024 * 1024
        ]
        for rf, data in source_reader.read_many(readable):
            if b"\0" in data:
                continue
            text = data[:_MAX_FINGERPRINT_CHARS].decode("utf-8", "replace")
            counts = _hash_cleaned_text(text, line_digest_cache)
            if counts:
                by_path[rf.path] = counts
        entries = [(rf.path, rf.sha, int(rf.size), by_path.get(rf.path)) for rf in source_files]
        return _write_rf3(
            facts_dir,
            repo_key=repo_key,
            head_sha=head_sha,
            tree_paths=tree_paths,
            entries=entries,
        )
    except Exception as exc:
        logger.warning("Failed to stream RepoFacts for %s: %s", repo_key, exc)
        return None


def load_facts(
    facts_dir: Path | None,
    repo_key: str,
    *,
    expected_sha: str = "",
    dict_bytes: bytes | None = None,
) -> RepoFacts | None:
    """Load persisted RF03 raw facts for `repo_key`, optionally requiring `expected_sha`."""
    if facts_dir is None or not repo_key:
        return None
    path = facts_dir / _safe_filename(repo_key)
    if not path.is_file():
        return None
    try:
        framed = zlib.decompress(path.read_bytes())
        if len(framed) < 8 or framed[:4] != _RF3_MAGIC:
            return None
        (hdr_len,) = struct.unpack(">I", framed[4:8])
        blob_start = 8 + hdr_len
        if blob_start > len(framed):
            return None
        data = json.loads(framed[8:blob_start].decode("utf-8"))
        if not isinstance(data, dict) or data.get("version") != FACTS_SCHEMA_VERSION:
            return None
        sha = str(data.get("head_sha") or "")
        if expected_sha and sha and sha.lower() != expected_sha.strip().lower():
            return None
        files_meta = data.get("files") or []
        has_blobs = False
        src_map: dict[str, list[Any]] = {}
        for row in files_meta:
            if not isinstance(row, list) or len(row) < 5:
                continue
            fpath, fsha, fsz, off, blen = row[0], row[1], row[2], int(row[3]), int(row[4])
            if blen > 0 and off >= 0 and blob_start + off + blen <= len(framed):
                blob = framed[blob_start + off : blob_start + off + blen]
                has_blobs = True
            else:
                blob = b""
            src_map[str(fpath)] = [fsha, int(fsz), blob]
        loaded_dict = dict_bytes if dict_bytes is not None else (read_dict_bytes(facts_dir) if has_blobs else b"")
        if has_blobs and not loaded_dict:
            return None
        return RepoFacts(
            repo_key=str(data.get("repo_key") or repo_key),
            head_sha=sha,
            tree_paths=list(data.get("tree_paths") or []),
            source_files=src_map,
            _dict_bytes=loaded_dict,
        )
    except Exception as exc:
        logger.warning("Unreadable RepoFacts %s: %s", path.name, exc)
        return None


def recompute_tree_rules_from_facts(report: Any, facts: RepoFacts) -> bool:
    """Re-apply deterministic tree-level rules (LICENSE & replacement assets) from `facts.tree_paths`."""
    from .repo_validator import Finding

    changed = False
    tree_paths = facts.tree_paths
    if not tree_paths:
        return False

    # 1. Root LICENSE / custom NOASSERTION rule
    spdx_upper = str(getattr(report, "license_spdx", "") or "").strip().upper()
    has_root_license = any(
        "/" not in p and p.lower().split(".", 1)[0] in ("license", "licence", "copying")
        for p in tree_paths
    )
    should_warn_license = (not spdx_upper or spdx_upper in ("NONE", "UNKNOWN")) and not has_root_license
    old_findings = list(report.findings)
    filtered = [
        f for f in old_findings
        if not (
            f.category == "license"
            and f.severity == "WARN"
            and (
                "No standard SPDX license detected" in f.detail
                or "No LICENSE file detected" in f.detail
            )
        )
    ]
    if should_warn_license:
        filtered.append(
            Finding(
                category="license",
                severity="WARN",
                location="LICENSE",
                detail="No LICENSE file detected on the repository.",
            )
        )
    if len(filtered) != len(old_findings) or any(a.detail != b.detail for a, b in zip(filtered, old_findings)):
        report.findings = filtered
        changed = True

    # 2. Deterministic replacement shaders/assets rule (non-mod repos only)
    if not getattr(report, "is_mod", False):
        rep_assets: list[tuple[str, str]] = []
        for path in tree_paths:
            if _REP_DIR_RE.search(path):
                low = path.lower()
                for ext in _REP_EXTS:
                    if low.endswith(ext):
                        rep_assets.append((path, ext))
                        break
        before_rep = [f for f in report.findings if f.category == "parity" and "replacement shader/asset file(s)" in f.detail]
        other_findings = [f for f in report.findings if not (f.category == "parity" and "replacement shader/asset file(s)" in f.detail)]
        new_rep: list[Any] = []
        if rep_assets:
            n_rep = len(rep_assets)
            pts = 25 if n_rep > 150 else (20 if n_rep > 50 else (15 if n_rep > 10 else 5))
            rep_exts = sorted({ext for _, ext in rep_assets})
            rep_sample = ", ".join(p for p, _ in rep_assets[:2])
            new_rep.append(
                Finding(
                    category="parity",
                    severity="FAIL" if pts >= 15 else "WARN",
                    points=pts,
                    location=rep_assets[0][0],
                    detail=(
                        f"Ships {n_rep} replacement shader/asset file(s) "
                        f"({', '.join(rep_exts)}; e.g. {rep_sample}); "
                        "substituting prebuilt replacement assets diverges from hardware-accurate translation."
                    ),
                )
            )
        if len(before_rep) != len(new_rep) or (before_rep and new_rep and before_rep[0].points != new_rep[0].points):
            report.findings = other_findings + new_rep
            changed = True

    return changed


def compute_overlap_from_facts(
    facts: RepoFacts,
    anchors: list[tuple[str, str, Any]],
    *,
    target_slug: str,
    min_pct: float = 5.0,
) -> tuple[list[tuple[str, str, int, int, float]], float | None, list[dict[str, Any]]]:
    """Recompute exact line-verified overlap, `novel_pct`, and `family_breakdown` with zero network I/O.

    `anchors` is a list of `(label, slug, source)` where `source` is either an `AnchorSnapshot`
    or another `RepoFacts` (both expose `.shas`, `.line_counts(path)`, and source paths).
    """
    from .repo_validator import _is_source_file, _is_vendored_path, _normalize_path, _shared_line_ratio

    all_src: list[tuple[str, str, int]] = [
        (p, str(v[0]), max(1, int(v[1])))
        for p, v in facts.source_files.items()
        if isinstance(v, list) and len(v) >= 2 and _is_source_file(p)
    ]
    if not all_src:
        return [], None, []
    non_vendored = [row for row in all_src if not _is_vendored_path(row[0])]
    src_blobs = non_vendored or all_src
    total_bytes = sum(sz for _, _, sz in src_blobs)
    total_files = len(src_blobs)
    if total_bytes <= 0 or total_files <= 0:
        return [], None, []

    target_nid = _lineage.anchor_to_node("", target_slug)
    matches: list[tuple[str, str, int, int, float]] = []
    anchor_contributions: list[tuple[str, dict[str, float]]] = []
    target_line_cache: dict[str, Counter[str]] = {}

    for label, ref_slug, src in anchors:
        if target_slug.lower() == ref_slug.lower():
            continue
        anc_nid = _lineage.anchor_to_node(label, ref_slug)
        if target_nid and anc_nid and (anc_nid == target_nid or _lineage.is_descendant_of(anc_nid, target_nid)):
            continue
        fam_id = anc_nid or _lineage.anchor_to_family(label, ref_slug)

        if isinstance(src, RepoFacts):
            ref_pairs = [
                (p, str(v[0]))
                for p, v in src.source_files.items()
                if isinstance(v, list) and v and v[0] and not _is_vendored_path(p)
            ]
        else:
            ref_pairs = [(p, sha) for p, sha in src.file_shas() if not _is_vendored_path(p)]
        ref_shas = {sha for _, sha in ref_pairs}
        ref_norm_map: dict[str, str] = {}
        for rp, _ in ref_pairs:
            ref_norm_map.setdefault(_normalize_path(rp), rp)
        base_counts: Counter[str] = Counter()
        base_first: dict[str, str] = {}
        for orig in ref_norm_map.values():
            base = orig.rsplit("/", 1)[-1].lower()
            if base in _GENERIC_BASENAMES or not _is_source_file(base):
                continue
            base_counts[base] += 1
            base_first.setdefault(base, orig)
        uniq_base = {b: p for b, p in base_first.items() if base_counts[b] == 1}

        exact_bytes = 0
        exact_files = 0
        shared_mod_bytes = 0.0
        shared_mod_files = 0
        anchor_file_ratios: dict[str, float] = {}

        for path, sha, sz in src_blobs:
            if sha in ref_shas:
                exact_bytes += sz
                exact_files += 1
                anchor_file_ratios[path] = 1.0
                continue
            ref_orig = ref_norm_map.get(_normalize_path(path))
            is_base = False
            if not ref_orig:
                ref_orig = uniq_base.get(path.rsplit("/", 1)[-1].lower())
                is_base = True
            if not ref_orig:
                continue
            t_counts = target_line_cache.get(path)
            if t_counts is None:
                t_counts = facts.line_counts(path)
                target_line_cache[path] = t_counts
            if not t_counts:
                continue
            r_counts = src.line_counts(ref_orig)
            if not r_counts:
                continue
            raw_ratio = _shared_line_ratio(t_counts, r_counts)
            min_ratio = 0.25 if is_base else 0.15
            if raw_ratio >= min_ratio:
                shared_mod_files += 1
                shared_mod_bytes += sz * raw_ratio
                if raw_ratio > anchor_file_ratios.get(path, 0.0):
                    anchor_file_ratios[path] = raw_ratio

        total_shared_bytes = exact_bytes + shared_mod_bytes
        pct = (100.0 * total_shared_bytes) / total_bytes
        if pct >= min_pct:
            matches.append((label, ref_slug, exact_files + shared_mod_files, total_files, pct))
        if anchor_file_ratios:
            anchor_contributions.append((fam_id, anchor_file_ratios))

    # Drop families with < min_pct repo-wide raw share (mirrors repo_validator.py)
    fam_per_file: dict[str, dict[str, float]] = {}
    for fam_id, file_ratios in anchor_contributions:
        core_fid = _lineage.NODE_BY_ID[fam_id]["family"] if fam_id in _lineage.NODE_BY_ID else fam_id
        fmap = fam_per_file.setdefault(core_fid, {})
        for t_path, ratio in file_ratios.items():
            if ratio > fmap.get(t_path, 0.0):
                fmap[t_path] = ratio

    active_fams = {
        core_fid
        for core_fid, fmap in fam_per_file.items()
        if (100.0 * sum(sz * fmap.get(p, 0.0) for p, _, sz in src_blobs) / total_bytes) >= min_pct
    }

    best_file_shared: dict[str, float] = {}
    per_file_family: dict[str, dict[str, float]] = {}
    for fam_id, file_ratios in anchor_contributions:
        core_fid = _lineage.NODE_BY_ID[fam_id]["family"] if fam_id in _lineage.NODE_BY_ID else fam_id
        if core_fid not in active_fams:
            continue
        for t_path, ratio in file_ratios.items():
            if ratio > best_file_shared.get(t_path, 0.0):
                best_file_shared[t_path] = ratio
            pf = per_file_family.setdefault(t_path, {})
            if ratio > pf.get(fam_id, 0.0):
                pf[fam_id] = ratio

    matches.sort(key=lambda item: (-item[4], item[0]))
    union_shared_bytes = sum(sz * best_file_shared.get(p, 0.0) for p, _, sz in src_blobs)
    novel_pct = max(0.0, min(100.0, 100.0 * (1.0 - (union_shared_bytes / total_bytes))))
    breakdown = _lineage.build_exclusive_family_breakdown(src_blobs, best_file_shared, per_file_family)
    return matches, novel_pct, breakdown
