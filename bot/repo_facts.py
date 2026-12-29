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

import gzip
import hashlib
import json
import logging
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import anchor_snapshot
from . import lineage as _lineage

logger = logging.getLogger("axion.repo_facts")

FACTS_SCHEMA_VERSION = 2
_MAX_FINGERPRINT_CHARS = 8_388_608  # Match anchor_snapshot.py & repo_validator.py 8 MiB ceiling.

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
    # path -> [blob_sha, size_bytes, joined_16char_line_hashes]
    source_files: dict[str, list[Any]]

    def line_counts(self, path: str) -> Counter[str]:
        entry = self.source_files.get(path)
        if not entry or len(entry) < 3 or not entry[2]:
            return Counter()
        joined = str(entry[2])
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
    return f"{slug[:90]}__{digest}.json.gz"


def facts_dir_for_db(db_path: str | None) -> Path | None:
    if not db_path or db_path == ":memory:":
        return None
    return Path(db_path).resolve().parent / "repo_facts"


def _hash_cleaned_text(text: str, line_hash_cache: dict[str, str]) -> str:
    """Hash cleaned lines once per unique line and expand counts (order-invariant for Counter)."""
    from .repo_validator import clean_line_counts

    if not text:
        return ""
    counts = clean_line_counts(text[:_MAX_FINGERPRINT_CHARS])
    parts: list[str] = []
    for line, cnt in counts.items():
        h = line_hash_cache.get(line)
        if h is None:
            h = anchor_snapshot.line_key(line)
            if len(line_hash_cache) < 200_000:
                line_hash_cache[line] = h
        parts.append(h * cnt if cnt > 1 else h)
    return "".join(parts)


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
    """Persist gzipped raw facts for `repo_key@head_sha` (atomic rename, non-fatal)."""
    if facts_dir is None or not repo_key or not head_sha:
        return None
    try:
        facts_dir.mkdir(parents=True, exist_ok=True)
        line_hash_cache: dict[str, str] = {}
        src_map: dict[str, list[Any]] = {}
        for path, sha, sz in source_blobs:
            text = None
            if repo_files is not None and hasattr(repo_files, "text"):
                text = repo_files.text(path)
            if text is None and fallback_texts:
                text = fallback_texts.get(path)
            keys = _hash_cleaned_text(text, line_hash_cache) if isinstance(text, str) and text else ""
            src_map[path] = [sha, int(sz), keys]

        payload = {
            "version": FACTS_SCHEMA_VERSION,
            "repo_key": repo_key.strip().lower(),
            "head_sha": head_sha.strip(),
            "tree_paths": list(tree_paths),
            "source_files": src_map,
        }
        target = facts_dir / _safe_filename(repo_key)
        tmp = target.with_suffix(".tmp")
        with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=1) as handle:
            json.dump(payload, handle, separators=(",", ":"))
        os.replace(tmp, target)
        return target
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
    """Stream source blobs directly from `GitRepo`/`ArchiveSource.read_many` into `RepoFacts` (zero zlib)."""
    if facts_dir is None or not repo_key or not head_sha:
        return None
    try:
        facts_dir.mkdir(parents=True, exist_ok=True)
        line_hash_cache: dict[str, str] = {}
        src_map: dict[str, list[Any]] = {rf.path: [rf.sha, int(rf.size), ""] for rf in source_files}
        readable = [rf for rf in source_files if 0 < int(rf.size) <= 32 * 1024 * 1024]
        for rf, data in source_reader.read_many(readable):
            if b"\0" in data:
                continue
            text = data[:_MAX_FINGERPRINT_CHARS].decode("utf-8", "replace")
            src_map[rf.path] = [rf.sha, int(rf.size), _hash_cleaned_text(text, line_hash_cache)]
        payload = {
            "version": FACTS_SCHEMA_VERSION,
            "repo_key": repo_key.strip().lower(),
            "head_sha": head_sha.strip(),
            "tree_paths": list(tree_paths),
            "source_files": src_map,
        }
        target = facts_dir / _safe_filename(repo_key)
        tmp = target.with_suffix(".tmp")
        with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=1) as handle:
            json.dump(payload, handle, separators=(",", ":"))
        os.replace(tmp, target)
        return target
    except Exception as exc:
        logger.warning("Failed to stream RepoFacts for %s: %s", repo_key, exc)
        return None


def load_facts(
    facts_dir: Path | None,
    repo_key: str,
    *,
    expected_sha: str = "",
) -> RepoFacts | None:
    """Load persisted raw facts for `repo_key`, optionally requiring `expected_sha`."""
    if facts_dir is None or not repo_key:
        return None
    path = facts_dir / _safe_filename(repo_key)
    if not path.is_file():
        return None
    try:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict) or data.get("version") != FACTS_SCHEMA_VERSION:
            return None
        sha = str(data.get("head_sha") or "")
        if expected_sha and sha and sha.lower() != expected_sha.strip().lower():
            return None
        return RepoFacts(
            repo_key=str(data.get("repo_key") or repo_key),
            head_sha=sha,
            tree_paths=list(data.get("tree_paths") or []),
            source_files=dict(data.get("source_files") or {}),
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
