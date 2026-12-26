"""Automatic fallback source resolution for docs/releases-only mirrors and release source archives.

Some public projects host a docs/releases-only mirror on GitLab or GitHub while keeping their real
source code either:
1. Inside a named release asset archive (e.g. `Absidian-0.3.6-source-c7376ac.zip`), where the git
   tree is empty or stale relative to the latest release; or
2. On a linked mirror repository (GitHub / GitLab / Gitea / Forgejo) referenced from `README.md`
   or the project description (capped strictly at 1 hop).

Ownership/threading: stateless helpers plus `ArchiveSource`, an in-memory duck-typed drop-in for
`GitRepo` (`files`, `text`, `read_many`, `close`) so the entire validation, name-scan, and
line-verified overlap pipeline runs unchanged on release archives.

// INVARIANT (untrusted-archives-and-ssrf):
// - Archives are NEVER extracted to disk; they are parsed strictly in memory with hard compressed,
//   uncompressed, per-file, and entry-count caps, rejecting path traversal (`..`) and symlinks.
// - Every external host (especially self-hosted Gitea/Forgejo or bare IP mirrors) passes an SSRF
//   public-IP check before any HTTP or git request is issued.
// - All API calls are unauthenticated so private repositories can never be probed.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import ipaddress
import logging
import posixpath
import re
import socket
import tarfile
import zipfile
from dataclasses import dataclass
from typing import Any, Iterable, Iterator
from urllib.parse import quote, urljoin, urlparse

import httpx

from .git_source import GitError, RepoFile

logger = logging.getLogger("axion.source_resolver")

# Hard safety caps for untrusted release archives (prevents zip bombs & OOM).
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024       # 100 MiB compressed download cap
MAX_UNCOMPRESSED_BYTES = 256 * 1024 * 1024  # 256 MiB total unpacked cap
MAX_ARCHIVE_FILES = 25_000                  # max regular files inside one archive
MAX_SINGLE_FILE_BYTES = 32 * 1024 * 1024    # 32 MiB per file (matches name_scan.MAX_TEXT_BYTES)
_HTTP_TIMEOUT = 20.0
_DOWNLOAD_TIMEOUT = 60.0
_USER_AGENT = "axion-fluxer-bot-validator/1.0"

_GITLAB_HOSTS: frozenset[str] = frozenset({
    "gitlab.com",
    "salsa.debian.org",
    "framagit.org",
})

# Filename must explicitly signal source code and use a supported archive container.
_SOURCE_ARCHIVE_NAME_RE = re.compile(
    r"(?:^|[-_.])(?:source|sources|src)(?:[-_.]|$)",
    re.IGNORECASE,
)
_ARCHIVE_EXT_RE = re.compile(r"\.(?:zip|tar\.gz|tgz)$", re.IGNORECASE)
# Reject prebuilt/debug/audit archives even if "src" appears somewhere in a release name.
_NON_SOURCE_ARCHIVE_RE = re.compile(
    r"(?:^|[-_.])(?:debug|symbols|pdb|audit|logs?|binary|binaries|win32|win64|x64|x86_64|arm64|"
    r"linux|macos|darwin|portable|installer|setup|release[-_]?bin)(?:[-_.]|$)",
    re.IGNORECASE,
)

# Candidate repository URLs embedded in READMEs or project descriptions.
_REPO_URL_RE = re.compile(
    r"(https?)://([A-Za-z0-9.-]+(?::\d{1,5})?)/([A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,100}(?:/[A-Za-z0-9_.-]{1,100})?)",
    re.IGNORECASE,
)
# Context words near a link indicating a mirror or source host (English + Russian).
_MIRROR_CONTEXT_RE = re.compile(
    r"\b(?:mirror|source|sources|src|code|repo|repository|github|gitlab|gitea|forgejo|"
    r"main\s+(?:repo|server|host)|official|releases?|upstream)\b"
    r"|(?:зеркал|исходн|основн|репозитор|релиз)",
    re.IGNORECASE,
)
# Hosts that are never mirror repositories.
_IGNORED_LINK_HOSTS: frozenset[str] = frozenset({
    "shields.io",
    "img.shields.io",
    "badge.fury.io",
    "badgen.net",
    "gist.github.com",
    "raw.githubusercontent.com",
    "user-images.githubusercontent.com",
    "avatars.githubusercontent.com",
    "camo.githubusercontent.com",
    "objects.githubusercontent.com",
    "api.github.com",
    "docs.github.com",
    "discord.gg",
    "discord.com",
    "t.me",
    "youtube.com",
    "www.youtube.com",
    "youtu.be",
    "twitter.com",
    "x.com",
    "reddit.com",
    "www.reddit.com",
    "en.wikipedia.org",
    "creativecommons.org",
    "opensource.org",
    "www.gnu.org",
    "gnu.org",
    "spdx.org",
})
# Previously DMCA-removed repos must never be auto-followed as mirrors (they are flagged separately).
_DMCA_BLOCKED_SLUGS: frozenset[str] = frozenset({
    "itsnotrexed/leonida",
    "marvisak/victory",
    "fxceless/victory-fork",
    "larpcity/larp",
    "skuza-oss/vodka",
})
# Trailing web-page path segments that should be stripped from a repo URL.
_WEB_SUBPATH_SEGMENTS: frozenset[str] = frozenset({
    "releases", "issues", "pulls", "pull", "merge_requests", "actions", "commits", "commit",
    "wiki", "tags", "branches", "packages", "blob", "raw", "tree", "src", "archive", "uploads", "-",
})
_SLUG_STOPWORDS: frozenset[str] = frozenset({
    "the", "and", "for", "with", "from", "repo", "mirror", "main", "dev", "app", "emu", "xbox",
})


@dataclass(frozen=True)
class ReleaseAsset:
    """A candidate source archive attached to a public release."""

    host: str
    repo: str
    tag: str
    name: str
    download_url: str
    size: int = 0
    scheme: str = "https"

    @property
    def label(self) -> str:
        tag_part = f"@{self.tag}" if self.tag else ""
        return f"{self.host}/{self.repo}{tag_part} ({self.name})"


@dataclass(frozen=True)
class MirrorCandidate:
    """A candidate mirror/upstream repository extracted from README or description."""

    scheme: str
    host: str
    slug: str
    score: int
    reason: str

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host}/{self.slug}"

    @property
    def git_url(self) -> str:
        return f"{self.scheme}://{self.host}/{self.slug}.git"


def is_gitlab_host(host: str) -> bool:
    """True for gitlab.com, `gitlab.*` subdomains, and known public GitLab instances."""
    h = host.lower().split(":", 1)[0]
    return h in _GITLAB_HOSTS or h.startswith("gitlab.")


def _ip_is_public(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for globally routable public IPs (rejects loopback, RFC1918, link-local, metadata)."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def is_safe_public_host(host: str) -> bool:
    """Verify `host` resolves exclusively to public IPs before issuing any outbound request.

    // INVARIANT (ssrf-guard): blocks localhost, `.local`/`.internal`, RFC1918, link-local
    // (`169.254.169.254`), loopback, and unresolvable hosts so untrusted README links or
    // release redirect URLs can never probe internal Railway/host services.
    """
    raw = (host or "").strip().lower()
    if not raw:
        return False
    # Handle `[::1]:8080` or `host:port`
    if raw.startswith("["):
        hostname = raw.split("]", 1)[0].lstrip("[")
    else:
        hostname = raw.split(":", 1)[0]
    if not hostname or hostname in ("localhost", "localhost.localdomain") or hostname.endswith((".local", ".internal")):
        return False
    # Direct IP literal check first (no DNS needed).
    try:
        return _ip_is_public(ipaddress.ip_address(hostname))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            return False
        try:
            if not _ip_is_public(ipaddress.ip_address(sockaddr[0])):
                return False
        except ValueError:
            return False
    return True


def is_safe_public_url(url: str) -> bool:
    """Verify `url` uses http/https and targets a safe public host."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return is_safe_public_host(parsed.netloc)


def is_source_archive_name(name: str) -> bool:
    """True when an asset filename explicitly identifies a source archive (`.zip`/`.tar.gz`/`.tgz`)."""
    base = (name or "").strip().rsplit("/", 1)[-1]
    if not base or not _ARCHIVE_EXT_RE.search(base):
        return False
    if _NON_SOURCE_ARCHIVE_RE.search(base):
        return False
    return bool(_SOURCE_ARCHIVE_NAME_RE.search(base))


def _git_blob_sha(data: bytes) -> str:
    """Compute the exact Git blob SHA-1 (`blob <len>\\0<data>`) for exact anchor overlap matching."""
    h = hashlib.sha1()
    h.update(f"blob {len(data)}\0".encode("ascii"))
    h.update(data)
    return h.hexdigest()


def _sanitize_archive_member(name: str) -> str:
    """Normalize an archive member path and reject absolute paths or `..` traversal."""
    cleaned = name.replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or "\x00" in cleaned:
        return ""
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned.startswith("/"):
        return ""
    norm = posixpath.normpath(cleaned)
    if norm in ("", ".") or norm == ".." or norm.startswith("../") or "/../" in norm:
        return ""
    return norm


def _strip_common_root(entries: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    """Strip a single shared top-level folder (e.g. `Absidian-0.3.6/src/a.cpp` -> `src/a.cpp`)."""
    if not entries:
        return entries
    first_parts = [p.split("/", 1) for p, _ in entries]
    if all(len(parts) == 2 for parts in first_parts):
        roots = {parts[0] for parts in first_parts}
        if len(roots) == 1:
            return [(parts[1], data) for parts, (_, data) in zip(first_parts, entries)]
    return entries


class ArchiveSource:
    """In-memory duck-typed replacement for `GitRepo` backed by a `.zip` or `.tar.gz` release archive.

    Implements the exact read surface used by `repo_validator.py` and `name_scan.py`:
    `url`, `files()`, `text()`, `read_many()`, and `close()`.
    """

    def __init__(self, url: str, entries: list[tuple[str, bytes]], archive_sha256: str) -> None:
        self.url = url
        self.archive_sha256 = archive_sha256
        stripped = _strip_common_root(entries)
        self._files: list[RepoFile] = []
        self._by_sha: dict[str, bytes] = {}
        self._by_path: dict[str, bytes] = {}
        for path, data in stripped:
            sha = _git_blob_sha(data)
            self._files.append(RepoFile(path=path, sha=sha, size=len(data)))
            self._by_sha[sha] = data
            self._by_path[path] = data

    @classmethod
    def from_bytes(cls, url: str, filename: str, raw: bytes) -> "ArchiveSource":
        """Parse an untrusted `.zip` or `.tar.gz`/`.tgz` payload in memory with strict safety caps."""
        if len(raw) > MAX_ARCHIVE_BYTES:
            raise GitError(f"Release archive exceeds {MAX_ARCHIVE_BYTES // (1024 * 1024)} MiB limit.")
        digest = hashlib.sha256(raw).hexdigest()
        low = filename.lower()
        entries: list[tuple[str, bytes]] = []
        total_unpacked = 0

        if low.endswith(".zip"):
            try:
                zf = zipfile.ZipFile(io.BytesIO(raw))
            except zipfile.BadZipFile as exc:
                raise GitError(f"Invalid zip archive {filename}: {exc}") from exc
            with zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    # Reject symlinks (Unix mode 0o120000 in upper 16 bits of external_attr).
                    unix_mode = (info.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        continue
                    safe_path = _sanitize_archive_member(info.filename)
                    if not safe_path:
                        continue
                    if info.file_size > MAX_SINGLE_FILE_BYTES:
                        continue
                    if len(entries) >= MAX_ARCHIVE_FILES:
                        raise GitError(f"Release archive exceeds {MAX_ARCHIVE_FILES} file cap.")
                    # Read bounded to avoid trusting forged zip headers.
                    with zf.open(info, "r") as member:
                        data = member.read(MAX_SINGLE_FILE_BYTES + 1)
                    if len(data) > MAX_SINGLE_FILE_BYTES:
                        continue
                    total_unpacked += len(data)
                    if total_unpacked > MAX_UNCOMPRESSED_BYTES:
                        raise GitError(f"Release archive exceeds {MAX_UNCOMPRESSED_BYTES // (1024 * 1024)} MiB unpacked cap.")
                    entries.append((safe_path, data))
        elif low.endswith((".tar.gz", ".tgz")):
            try:
                tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
            except (tarfile.TarError, OSError) as exc:
                raise GitError(f"Invalid tar.gz archive {filename}: {exc}") from exc
            with tf:
                for member in tf.getmembers():
                    if not member.isfile():  # skips dirs, symlinks, hardlinks, fifos, devices
                        continue
                    safe_path = _sanitize_archive_member(member.name)
                    if not safe_path:
                        continue
                    if member.size > MAX_SINGLE_FILE_BYTES:
                        continue
                    if len(entries) >= MAX_ARCHIVE_FILES:
                        raise GitError(f"Release archive exceeds {MAX_ARCHIVE_FILES} file cap.")
                    stream = tf.extractfile(member)
                    if stream is None:
                        continue
                    data = stream.read(MAX_SINGLE_FILE_BYTES + 1)
                    if len(data) > MAX_SINGLE_FILE_BYTES:
                        continue
                    total_unpacked += len(data)
                    if total_unpacked > MAX_UNCOMPRESSED_BYTES:
                        raise GitError(f"Release archive exceeds {MAX_UNCOMPRESSED_BYTES // (1024 * 1024)} MiB unpacked cap.")
                    entries.append((safe_path, data))
        else:
            raise GitError(f"Unsupported archive format: {filename}")

        return cls(url=url, entries=entries, archive_sha256=digest)

    def close(self) -> None:
        self._by_sha.clear()
        self._by_path.clear()

    async def files(self, commit: str = "") -> list[RepoFile]:
        del commit
        return list(self._files)

    async def text(self, name: str, limit: int) -> str:
        """Read the start of one file by blob SHA, `commit:path`, or `path`."""
        data = self._by_sha.get(name)
        if data is None and ":" in name:
            _, path = name.split(":", 1)
            data = self._by_path.get(path)
        if data is None:
            data = self._by_path.get(name)
        if data is None:
            raise GitError(f"archive member not found: {name}")
        return data[:limit].decode("utf-8", "replace")

    def read_many(self, files: Iterable[RepoFile]) -> Iterator[tuple[RepoFile, bytes]]:
        """Yield `(file, bytes)` for all requested files in memory."""
        for file in files:
            data = self._by_sha.get(file.sha)
            if data is not None:
                yield file, data


def _slug_tokens(slug: str) -> set[str]:
    """Extract normalized meaningful tokens from `owner/repo` (e.g. `absidian`, `aurora`)."""
    repo_part = slug.rstrip("/").rsplit("/", 1)[-1].lower()
    raw = re.split(r"[^a-z0-9]+", repo_part)
    return {tok for tok in raw if len(tok) >= 3 and tok not in _SLUG_STOPWORDS}


def extract_mirror_candidates(
    origin_host: str,
    origin_slug: str,
    readme_texts: Iterable[str],
    description: str = "",
    *,
    max_candidates: int = 3,
) -> list[MirrorCandidate]:
    """Extract ranked mirror/upstream repository URLs from README(s) and project description.

    Only returns candidates that either share a meaningful repo-name token with `origin_slug`
    OR sit next to explicit mirror/source wording, preventing random dependency/badge links
    from being followed.
    """
    origin_host_l = origin_host.lower()
    origin_slug_l = origin_slug.strip("/").lower()
    origin_tokens = _slug_tokens(origin_slug_l)
    corpus = "\n\n".join([description or "", *(t for t in readme_texts if t)])
    if not corpus.strip():
        return []

    best_by_key: dict[tuple[str, str], MirrorCandidate] = {}
    for m in _REPO_URL_RE.finditer(corpus):
        scheme = m.group(1).lower()
        host = m.group(2).lower()
        raw_path = m.group(3).rstrip("/").rstrip(".,);:]>`\"'")
        host_no_port = host.split(":", 1)[0]
        if host_no_port in _IGNORED_LINK_HOSTS:
            continue

        parts = [p for p in raw_path.split("/") if p]
        if len(parts) < 2:
            continue
        # Trim trailing web-view segments like `/releases`, `/issues`, `/-/releases`, `/src`.
        if len(parts) >= 3 and parts[2].lower() in _WEB_SUBPATH_SEGMENTS:
            parts = parts[:2]
        elif len(parts) >= 3 and not is_gitlab_host(host):
            # Non-GitLab hosts use `owner/repo` (2 segments).
            parts = parts[:2]
        if any(p.lower() in _WEB_SUBPATH_SEGMENTS for p in parts[:2]):
            continue
        slug = "/".join(parts).removesuffix(".git")
        slug_l = slug.lower()
        if (host, slug_l) == (origin_host_l, origin_slug_l):
            continue
        if slug_l in _DMCA_BLOCKED_SLUGS:
            continue

        # Score relevance: repo-name token overlap + same-line mirror/source context.
        cand_tokens = _slug_tokens(slug_l)
        shared_tokens = origin_tokens & cand_tokens
        line_start = corpus.rfind("\n", 0, m.start()) + 1
        line_end = corpus.find("\n", m.end())
        if line_end == -1:
            line_end = len(corpus)
        # Strip the matched URL itself so hostnames like `github.com` don't self-trigger context.
        ctx = corpus[line_start:m.start()] + " " + corpus[m.end():line_end]
        has_context = bool(_MIRROR_CONTEXT_RE.search(ctx))

        if not shared_tokens and not has_context:
            continue

        score = 0
        reasons: list[str] = []
        if shared_tokens:
            score += 50 + 15 * len(shared_tokens)
            reasons.append(f"name match ({', '.join(sorted(shared_tokens))})")
        if has_context:
            score += 30
            reasons.append("mirror/source context")
        if host_no_port == "github.com":
            score += 10
        elif is_gitlab_host(host_no_port):
            score += 6
        if scheme == "https":
            score += 5

        cand = MirrorCandidate(
            scheme=scheme,
            host=host,
            slug=slug,
            score=score,
            reason=", ".join(reasons),
        )
        key = (host, slug_l)
        prev = best_by_key.get(key)
        if prev is None or cand.score > prev.score:
            best_by_key[key] = cand

    ranked = sorted(best_by_key.values(), key=lambda c: (-c.score, c.host, c.slug))
    return ranked[:max_candidates]


async def find_release_source_asset(
    host: str,
    slug: str,
    *,
    scheme: str = "https",
    gitlab: bool | None = None,
    client: httpx.AsyncClient | None = None,
) -> ReleaseAsset | None:
    """Query a public host's Releases API for a named source archive asset (unauthenticated).

    Supports GitHub (`/repos/{slug}/releases`), GitLab (`/api/v4/projects/{slug}/releases`),
    and Gitea/Forgejo (`/api/v1/repos/{slug}/releases`).
    """
    host_l = host.lower()
    if not is_safe_public_host(host_l):
        return None
    is_gh = host_l == "github.com"
    is_gl = is_gitlab_host(host_l) if gitlab is None else gitlab

    if is_gh:
        api_url = f"https://api.github.com/repos/{slug}/releases"
        params: dict[str, Any] = {"per_page": 5}
        headers = {"Accept": "application/vnd.github+json", "User-Agent": _USER_AGENT}
    elif is_gl:
        encoded = quote(slug, safe="")
        api_url = f"{scheme}://{host_l}/api/v4/projects/{encoded}/releases"
        params = {"per_page": 5}
        headers = {"Accept": "application/json", "User-Agent": _USER_AGENT}
    else:
        api_url = f"{scheme}://{host_l}/api/v1/repos/{slug}/releases"
        params = {"limit": 5}
        headers = {"Accept": "application/json", "User-Agent": _USER_AGENT}

    owns_client = client is None
    if client is None:
        client = httpx.AsyncClient(timeout=_HTTP_TIMEOUT, headers=headers, follow_redirects=True)
    try:
        resp = await client.get(api_url, params=params, headers=headers)
        if resp.status_code != 200:
            return None
        try:
            releases = resp.json()
        except ValueError:
            return None
        if not isinstance(releases, list):
            return None

        for rel in releases:
            if not isinstance(rel, dict) or rel.get("draft"):
                continue
            tag = str(rel.get("tag_name") or rel.get("name") or "").strip()

            # GitHub & Gitea/Forgejo: `assets` is a list of `{name, browser_download_url, size}`
            raw_assets = rel.get("assets")
            if isinstance(raw_assets, list):
                for asset in raw_assets:
                    if not isinstance(asset, dict):
                        continue
                    name = str(asset.get("name") or "").strip()
                    dl_url = str(asset.get("browser_download_url") or asset.get("url") or "").strip()
                    size = int(asset.get("size") or 0)
                    if is_source_archive_name(name) and dl_url and is_safe_public_url(dl_url):
                        if size and size > MAX_ARCHIVE_BYTES:
                            continue
                        return ReleaseAsset(
                            host=host_l, repo=slug, tag=tag, name=name,
                            download_url=dl_url, size=size, scheme=scheme,
                        )

            # GitLab: `assets` is a dict `{links: [{name, direct_asset_url, url}]}` + description uploads
            if isinstance(raw_assets, dict):
                links = raw_assets.get("links") or []
                for link in links:
                    if not isinstance(link, dict):
                        continue
                    name = str(link.get("name") or "").strip()
                    dl_url = str(link.get("direct_asset_url") or link.get("url") or "").strip()
                    candidate_name = name if _ARCHIVE_EXT_RE.search(name) else dl_url.rsplit("/", 1)[-1]
                    if is_source_archive_name(candidate_name) and dl_url and is_safe_public_url(dl_url):
                        return ReleaseAsset(
                            host=host_l, repo=slug, tag=tag, name=candidate_name,
                            download_url=dl_url, scheme=scheme,
                        )
                # GitLab release markdown often links uploaded zips as `(/uploads/<hash>/Foo-source.zip)`
                desc = str(rel.get("description") or "")
                for up in re.finditer(r"\((/uploads/[A-Za-z0-9_./-]+\.(?:zip|tar\.gz|tgz))\)", desc, re.IGNORECASE):
                    rel_path = up.group(1)
                    candidate_name = rel_path.rsplit("/", 1)[-1]
                    full_url = urljoin(f"{scheme}://{host_l}/{slug}/", rel_path.lstrip("/"))
                    if is_source_archive_name(candidate_name) and is_safe_public_url(full_url):
                        return ReleaseAsset(
                            host=host_l, repo=slug, tag=tag, name=candidate_name,
                            download_url=full_url, scheme=scheme,
                        )
    except Exception as exc:
        logger.debug("Release lookup failed for %s/%s: %r", host_l, slug, exc)
    finally:
        if owns_client:
            await client.aclose()
    return None


async def download_release_archive(
    asset: ReleaseAsset,
    *,
    client: httpx.AsyncClient | None = None,
) -> ArchiveSource:
    """Stream-download a release source archive with SSRF and size-cap enforcement."""
    if not is_safe_public_url(asset.download_url):
        raise GitError(f"Refused non-public archive URL for {asset.label}")

    owns_client = client is None
    headers = {"User-Agent": _USER_AGENT}
    if client is None:
        client = httpx.AsyncClient(timeout=_DOWNLOAD_TIMEOUT, headers=headers, follow_redirects=True)
    try:
        buf = bytearray()
        async with client.stream("GET", asset.download_url, headers=headers) as resp:
            # Verify final redirected URL is also a safe public host.
            final_url = str(resp.url)
            if not is_safe_public_url(final_url):
                raise GitError(f"Refused redirect to non-public host for {asset.label}")
            if resp.status_code != 200:
                raise GitError(f"Archive download returned HTTP {resp.status_code} for {asset.label}")
            content_len = resp.headers.get("content-length")
            if content_len and content_len.isdigit() and int(content_len) > MAX_ARCHIVE_BYTES:
                raise GitError(f"Archive {asset.name} exceeds {MAX_ARCHIVE_BYTES // (1024 * 1024)} MiB limit.")
            async for chunk in resp.aiter_bytes(chunk_size=65_536):
                buf.extend(chunk)
                if len(buf) > MAX_ARCHIVE_BYTES:
                    raise GitError(f"Archive {asset.name} exceeded {MAX_ARCHIVE_BYTES // (1024 * 1024)} MiB during download.")
        return await asyncio.to_thread(ArchiveSource.from_bytes, asset.download_url, asset.name, bytes(buf))
    finally:
        if owns_client:
            await client.aclose()
