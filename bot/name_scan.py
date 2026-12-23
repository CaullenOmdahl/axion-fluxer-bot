"""Whole-repository check for mentions of one commercial game's name.

Why the whole repository: published takedown notices cite a single source line that names the
game, and the validator's normal sample (8-20 files) would usually miss it.

Ownership/threading: stateless. The archive is streamed to a temporary file, then read on a
worker thread so the bot's event loop is not blocked. Nothing is ever extracted to disk and no
repository code is run.
"""

from __future__ import annotations

import asyncio
import logging
import re
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Callable, Iterable

from .default_settings import RepoFiles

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

MAX_ARCHIVE_BYTES = 300 * 1024 * 1024  # compressed download
MAX_UNPACKED_BYTES = 2 * 1024 * 1024 * 1024  # stops decompression bombs
MAX_TEXT_BYTES = 32 * 1024 * 1024  # per file; above every real source file
MAX_ARCHIVE_SECONDS = 90.0
MAX_FALLBACK_FILES = 600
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


def scan_archive(archive: BinaryIO, scan: NameScan) -> None:
    """Search every text file of a `.tar.gz` without extracting it."""
    unpacked = 0
    with tarfile.open(fileobj=archive, mode="r|gz") as tar:
        for member in tar:
            if not member.isfile():
                continue
            unpacked += member.size
            if unpacked > MAX_UNPACKED_BYTES:
                scan.complete = False
                return
            handle = tar.extractfile(member)
            if handle is None:
                continue
            data = handle.read(MAX_TEXT_BYTES)
            # The whole file, not just its start: fonts can begin with pages of readable text.
            if b"\0" in data:
                continue  # binary
            if member.size > MAX_TEXT_BYTES:
                scan.complete = False
            # Archives put everything under one top folder; drop it to get the repository path.
            path = member.name.split("/", 1)[-1]
            scan.add_text(path, data.decode("utf-8", "replace"))


async def _download(client: Any, url: str, out: BinaryIO) -> bool:
    started = time.monotonic()
    size = 0
    async with client.stream("GET", url, follow_redirects=True) as response:
        if response.status_code != 200:
            return False
        async for chunk in response.aiter_bytes():
            size += len(chunk)
            if size > MAX_ARCHIVE_BYTES or time.monotonic() - started > MAX_ARCHIVE_SECONDS:
                return False
            out.write(chunk)
    return size > 0


async def scan_repository(
    client: Any,
    *,
    archive_url: str,
    raw_url: Callable[[str], str],
    tree_paths: list[str],
    text_exts: Iterable[str],
    extra_names: Iterable[str] = (),
) -> NameScan:
    """Search a public repository's file names and contents.

    Tries `archive_url` first (one request). Without a usable archive it fetches text files one
    by one, up to `MAX_FALLBACK_FILES`; `complete` is False when anything was left unread, so a
    report never calls a partly read repository clean.
    """
    # Two tries: hosts build archives on demand, and the first request sometimes fails.
    for attempt in range(2 if archive_url else 0):
        scan = NameScan()
        try:
            with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024) as tmp:
                if await _download(client, archive_url, tmp):
                    tmp.seek(0)
                    await asyncio.to_thread(scan_archive, tmp, scan)
                    scan.add_names(tree_paths)
                    scan.add_names(extra_names)
                    return scan
            logger.warning("Archive for the name scan was unusable (try %d): %s", attempt + 1, archive_url)
        except Exception as exc:  # any host or archive fault falls back to single files
            logger.warning("Archive name scan failed (try %d) for %s: %r", attempt + 1, archive_url, exc)

    scan = NameScan()
    exts = tuple(text_exts)
    wanted = [p for p in tree_paths if p.lower().endswith(exts)]
    # An empty tree means the listing failed, so nothing was really checked.
    scan.complete = bool(tree_paths) and len(wanted) <= MAX_FALLBACK_FILES
    gate = asyncio.Semaphore(16)

    async def _one(path: str) -> None:
        async with gate:
            try:
                response = await client.get(raw_url(path))
                if response.status_code == 200:
                    if len(response.text) > MAX_TEXT_BYTES:
                        scan.complete = False
                    scan.add_text(path, response.text[:MAX_TEXT_BYTES])
                    return
            except Exception as exc:
                logger.debug("Name scan skipped %s: %s", path, exc)
        scan.complete = False

    await asyncio.gather(*(_one(p) for p in wanted[:MAX_FALLBACK_FILES]))
    scan.add_names(tree_paths)
    scan.add_names(extra_names)
    return scan
