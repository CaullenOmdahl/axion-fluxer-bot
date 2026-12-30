"""Saved fingerprints of comparison repositories that can no longer be fetched.

A snapshot holds, per file, its path, Git blob SHA and one 8-byte hash per meaningful source
line. That is enough for the same line-by-line overlap figure as live source, and it contains
none of the project's code. Files live in `bot/anchor_snapshots/`, are ignored by git, and
reach production through `railway up --no-gitignore` (see `.railwayignore`). Build one with
`python -m bot.anchor_snapshot <clone> <owner/repo>`.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import subprocess
import sys
from collections import Counter
from pathlib import Path

logger = logging.getLogger("axion.anchor_snapshot")

SNAPSHOT_DIR = Path(__file__).with_name("anchor_snapshots")
# Marks a reference tree whose text comes from a snapshot instead of a host.
SNAPSHOT_HOST = "snapshot"
_VERSION = 1
_SLUG_FALLBACKS: dict[str, str] = {
    "larp-more-better/larp-more-better": "larpcity/larp",
    "xcl-dev/xcl": "ivall/xcl",
}


def line_key(line: str) -> str:
    """Hash of one cleaned source line."""
    return hashlib.blake2b(line.encode("utf-8", "replace"), digest_size=8).hexdigest()


def _norm_snapshot_slug(slug: str) -> str:
    s = (slug or "").strip().rstrip("/").removesuffix(".git")
    for prefix in ("https://", "http://", "radicle://"):
        if s.lower().startswith(prefix):
            s = s[len(prefix) :]
            if "/" in s:
                s = s.split("/", 1)[1]
            break
    return s.strip("/")


def _file_for(slug: str) -> Path:
    norm = _norm_snapshot_slug(slug).lower().replace("/", "__").replace(":", "__")
    return SNAPSHOT_DIR / (norm + ".json.gz")


class AnchorSnapshot:
    """One loaded snapshot. Read-only after construction."""

    def __init__(self, data: dict) -> None:
        if data.get("version") != _VERSION:
            raise ValueError("unknown anchor snapshot version")
        self.slug: str = data["slug"]
        self.commit: str = data["commit"]
        self._files: dict[str, list] = data["files"]  # path -> [blob sha, joined line hashes]
        self._distinctive_cache: frozenset[str] | None = None

    @property
    def shas(self) -> set[str]:
        return {sha for sha, _ in self._files.values()}

    @property
    def paths(self) -> list[str]:
        return list(self._files)

    def file_shas(self) -> list[tuple[str, str]]:
        """Return `(path, blob_sha)` pairs so callers can filter paths before collecting SHAs."""
        return [(path, entry[0]) for path, entry in self._files.items()]

    def line_counts(self, path: str) -> Counter[str]:
        joined = self._files.get(path, ["", ""])[1]
        return Counter(joined[i : i + 16] for i in range(0, len(joined), 16))

    def distinctive_lines(self, *, max_doc_freq: int = 3, min_files: int = 10) -> frozenset[str]:
        """Return 16-hex-char line digests appearing in `<= max_doc_freq` non-excluded source files.

        INVARIANT (corpus-distinctiveness-gate): requires at least `min_files` non-excluded source
        files in the snapshot so document frequency `<= max_doc_freq` filters out common language
        imports/boilerplate while catching renamed, split, or merged modules across arbitrary paths.
        """
        if self._distinctive_cache is not None:
            return self._distinctive_cache
        from .repo_validator import _is_overlap_excluded_path, _is_source_file

        doc_freq: Counter[str] = Counter()
        counted_files = 0
        for path, entry in self._files.items():
            if not _is_source_file(path) or _is_overlap_excluded_path(path):
                continue
            joined = entry[1] if len(entry) > 1 else ""
            if not joined:
                continue
            counted_files += 1
            for digest in {joined[i : i + 16] for i in range(0, len(joined), 16)}:
                doc_freq[digest] += 1
        if counted_files < min_files:
            self._distinctive_cache = frozenset()
        else:
            self._distinctive_cache = frozenset(h for h, df in doc_freq.items() if df <= max_doc_freq)
        return self._distinctive_cache


def load(slug: str) -> AnchorSnapshot | None:
    """Return the snapshot for `owner/repo`, or None when there is none or it is unreadable."""
    path = _file_for(slug)
    if not path.is_file():
        alt = _SLUG_FALLBACKS.get(slug.strip().lower())
        if not alt:
            return None
        path = _file_for(alt)
        if not path.is_file():
            return None
    try:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            return AnchorSnapshot(json.load(handle))
    except (OSError, ValueError, KeyError) as exc:
        logger.warning("Anchor snapshot %s is unreadable: %s", path.name, exc)
        return None


def build(clone: str, slug: str) -> Path:
    """Fingerprint the committed runnable source files of a local clone."""
    from .repo_validator import _is_overlap_excluded_path, _is_source_file, clean_line_counts

    git = ["git", "-C", clone]
    commit = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    listing = subprocess.check_output([*git, "ls-tree", "-r", "-z", "HEAD"]).decode()
    files: dict[str, list] = {}
    for entry in filter(None, listing.split("\0")):
        meta, path = entry.split("\t", 1)
        kind, sha = meta.split()[1:3]
        if kind != "blob":
            continue
        keys = ""
        if _is_source_file(path) and not _is_overlap_excluded_path(path):
            text = subprocess.check_output([*git, "cat-file", "blob", sha]).decode("utf-8", "replace")
            keys = "".join(line_key(line) for line in clean_line_counts(text[:8_388_608]).elements())
        files[path] = [sha, keys]
    SNAPSHOT_DIR.mkdir(exist_ok=True)
    target = _file_for(slug)
    with gzip.open(target, "wt", encoding="utf-8") as handle:
        json.dump({"version": _VERSION, "slug": slug, "commit": commit, "files": files}, handle, separators=(",", ":"))
    return target


if __name__ == "__main__":
    print(build(sys.argv[1], sys.argv[2]))
