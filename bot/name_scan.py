"""Whole-repository check for mentions of one commercial game's name.

Why the whole repository: published takedown notices cite a single source line that names the
game, and the validator's normal sample (8-20 files) would usually miss it.

Ownership/threading: stateless. The files come from a bare git copy and are read on a worker
thread so the bot's event loop is not blocked. No repository code is run.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from typing import Iterable

from .default_settings import RepoFiles
from .git_source import GitRepo, RepoFile

logger = logging.getLogger("axion.name_scan")

# The initials are written as character classes so that this public file does not itself contain
# the name it looks for (the validator would otherwise score its own repository 100/100).
# INVARIANT: the name must stand alone or be followed by a version/edition, so identifiers such
# as `gtag` or a longer word do not match, in any alphabet (`[^\W_]` is a Unicode letter or
# digit). `_` counts as a separator (`<name>_vi_build`), but `<name>_` followed by nothing is the
# token prefix Forgejo and Gitea use for OAuth, not the game. Odd casing (`gtA`) only occurs in
# random text such as signatures, so it does not count.
GAME_NAME_RE = re.compile(
    r"(?<![^\W_])(?-i:[g]ta|[G]ta|[G]TA)(?:[\s_.-]*(?:vi|iv|v|[1-6]|online))?(?![^\W_])(?!_(?![^\W_]))"
    r"|[g]rand[\s_-]*theft[\s_-]*auto",
    re.IGNORECASE,
)

MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024  # unpacked; bounds the work for one repository
MAX_TEXT_BYTES = 32 * 1024 * 1024  # per file; above every real source file
# Lockfiles are long lists of random base64, where three letters can match by chance.
_SKIP_NAMES = frozenset({"cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock"})


@dataclass
class NameScan:
    """Where the name was found, and whether every file could be checked."""

    locations: list[str] = field(default_factory=list)  # `path:line`, or `path` for a file name
    complete: bool = True
    # The same single pass keeps the text for the AI that reads the launch settings.
    files: RepoFiles = field(default_factory=RepoFiles)

    def add_text(self, path: str, text: str) -> None:
        if path.rsplit("/", 1)[-1].lower() in _SKIP_NAMES:
            return
        self.files.add_text(path, text)
        # A whole-text search first: nearly every file has no match, and this skips the line loop.
        if not GAME_NAME_RE.search(text):
            return
        for number, line in enumerate(text.splitlines(), start=1):
            if GAME_NAME_RE.search(line):
                self.locations.append(f"{path}:{number}")

    def add_names(self, names: Iterable[str]) -> None:
        self.locations.extend(name for name in names if name and GAME_NAME_RE.search(name))


_MANIFEST_AND_CONFIG_EXTS = frozenset({
    ".toml", ".json", ".ini", ".cfg", ".yaml", ".yml", ".sh", ".ps1", ".bat", ".cmd", ".cmake",
})
_RUNTIME_SOURCE_EXTS = frozenset({
    ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl",
    ".cs", ".py", ".ts", ".tsx", ".js", ".jsx", ".slint", ".go", ".zig", ".swift", ".m", ".mm", ".lua",
})


def _priority_key(file: RepoFile) -> tuple[int, int, str]:
    """Order manifests/configs (P0) and runtime source (P1) before docs/assets/data (P2).

    // INVARIANT (priority-blob-reading): prevents lexicographically early bloat (e.g. `00_data/`)
    // from exhausting `RepoFiles`' 80 MiB cap and evicting `crates/` or `src/` from security,
    // compatibility, default-settings, and `RepoFacts` scans.
    """
    low = file.path.lower()
    base = low.rsplit("/", 1)[-1]
    dot = base.rfind(".")
    ext = base[dot:] if dot >= 0 else ""
    if ext in _MANIFEST_AND_CONFIG_EXTS or base in ("cmakelists.txt", "makefile"):
        return (0, low.count("/"), low)
    if ext in _RUNTIME_SOURCE_EXTS:
        in_core = 0 if low.startswith(("crates/", "src/", "apps/")) else 1
        return (1 + in_core, low.count("/"), low)
    return (3, low.count("/"), low)


def _read_files(repo: GitRepo, files: list[RepoFile], scan: NameScan) -> None:
    wanted: list[RepoFile] = []
    total = 0
    for file in sorted(files, key=_priority_key):
        total += file.size
        if file.size > MAX_TEXT_BYTES or total > MAX_TOTAL_BYTES:
            scan.complete = False
            continue
        wanted.append(file)
    for file, data in repo.read_many(wanted):
        # The whole file, not just its start: fonts can begin with pages of readable text.
        if b"\0" not in data:
            scan.add_text(file.path, data.decode("utf-8", "replace"))


async def scan_repository(repo: GitRepo, files: list[RepoFile], extra_names: Iterable[str] = ()) -> NameScan:
    """Search file names and contents of a downloaded repository.

    `complete` is False when anything was left unread, so a report never calls a partly read
    repository clean.
    """
    scan = NameScan()
    try:
        await asyncio.to_thread(_read_files, repo, files, scan)
    except Exception as exc:
        logger.warning("Name scan of %s stopped early: %r", repo.url, exc)
        scan.complete = False
    scan.add_names(file.path for file in files)
    scan.add_names(extra_names)
    return scan
