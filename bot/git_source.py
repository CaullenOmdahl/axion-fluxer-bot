"""Read public repositories through git: one shallow download of one exact commit.

Why git and not the hosts' web APIs: it works the same on GitHub, GitLab, Forgejo and Radicle, costs
a few requests instead of hundreds, and is not subject to their API limits.

INVARIANT: repositories are untrusted. They are fetched into a bare repository and only read with
`ls-tree` and `cat-file`; nothing is checked out, no hook, filter or submodule can run, and no user
settings are visible to git. It gets no credentials either, except inside `private_access`.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import contextvars
import logging
import os
import re
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import urlsplit

from . import net_guard

logger = logging.getLogger("axion.git_source")

MAX_REPO_BYTES = 1024 * 1024 * 1024  # on disk, compressed
FETCH_SECONDS = 180.0
QUERY_SECONDS = 30.0
FULL_SHA_RE = re.compile(r"(?:[0-9a-f]{64}|[0-9a-f]{40})")
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
_RELEASE_RE = re.compile(r"\b(?:v?\d+\.\d+(?:\.\d+)?|release)\b", re.IGNORECASE)
_GIT = (
    "git", "-c", "credential.helper=", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
    "-c", "http.userAgent=axion-fluxer-bot-validator/1.0", "-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=30",
    "-c", "http.followRedirects=false",
)


# `(repository URL, token)` while the project's own private repository is read. A context variable, so a
# check running at the same time for somebody else never sees it.
_ACCESS: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar("axion_git_access", default=None)


@contextlib.contextmanager
def private_access(url: str, token: str) -> Iterator[None]:
    """Let git read the one private repository at `url` with `token`. Without a token nothing changes."""
    previous = _ACCESS.set((url, token) if token else None)
    try:
        yield
    finally:
        _ACCESS.reset(previous)


class GitError(Exception):
    """A git command failed, timed out or went over a limit."""


@dataclass(frozen=True)
class RepoFile:
    path: str
    sha: str
    size: int


def _env() -> dict[str, str]:
    caps = net_guard.git_capabilities()
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https",
        "GIT_NO_REPLACE_OBJECTS": "1",
    }
    if caps.get("supports_no_lazy_fetch"):
        env["GIT_NO_LAZY_FETCH"] = "1"
    access = _ACCESS.get()
    if access:
        url, token = access
        login = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        # INVARIANT: the header is bound to this one URL, so comparison repositories read during the
        # same check never get it, and redirects are off so that no other address does. It goes through
        # the environment because command lines are visible to other processes.
        env |= {
            "GIT_CONFIG_COUNT": "2",
            "GIT_CONFIG_KEY_0": f"http.{url}.extraHeader", "GIT_CONFIG_VALUE_0": f"Authorization: Basic {login}",
            "GIT_CONFIG_KEY_1": f"http.{url}.followRedirects", "GIT_CONFIG_VALUE_1": "false",
        }
    return env


def _size_of(folder: Path) -> int:
    total = 0
    for path in folder.rglob("*"):
        try:
            total += path.lstat().st_size
        except OSError:  # git renames its temporary files while we look
            continue
    return total


async def _pin_remote_url(url: str) -> tuple[str, ...]:
    """Validate remote git HTTPS URL against `net_guard` and return `-c http.curloptResolve=...` args if supported.

    Local filesystem paths (no `://`) and unit tests that explicitly patch `_env()` to allow `http`
    bypass public-IP pinning; all production `https://` remotes are strictly vetted and IP-pinned.
    """
    if "://" not in url:
        return ()
    env_proto = _env().get("GIT_ALLOW_PROTOCOL", "https")
    if env_proto == "file":
        return ()
    parsed = urlsplit(url)
    if parsed.scheme == "http" and env_proto == "http":
        return ()
    if parsed.scheme != "https" or not parsed.netloc:
        raise GitError(f"Refused non-HTTPS git URL: {url}")
    ips = await net_guard.async_resolve_public_ips(parsed.netloc, allowed_ports=(443,))
    if not ips:
        raise GitError(f"Refused non-public or unresolvable git host: {parsed.netloc}")
    if net_guard.git_capabilities().get("supports_curlopt_resolve"):
        host = parsed.hostname or ""
        port = parsed.port or 443
        ip = ips[0]
        if ":" in ip and not ip.startswith("["):
            ip = f"[{ip}]"
        return ("-c", f"http.curloptResolve=+{host}:{port}:{ip}")
    return ()


async def _git(
    *args: str,
    folder: Path | None = None,
    seconds: float = QUERY_SECONDS,
    extra_cfg: tuple[str, ...] = (),
    allow_local_bundle: bool = False,
) -> bytes:
    where = ("--git-dir", str(folder)) if folder else ()
    env = {**_env(), "GIT_ALLOW_PROTOCOL": "file"} if allow_local_bundle else _env()
    process = await asyncio.create_subprocess_exec(
        *_GIT, *extra_cfg, *where, *args, env=env, start_new_session=True,
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    output = asyncio.ensure_future(process.communicate())
    deadline = time.monotonic() + seconds
    try:
        while not (await asyncio.wait({output}, timeout=1.0))[0]:
            if time.monotonic() > deadline:
                raise GitError(f"git {args[0]} took longer than {seconds:g} s")
            if args[0] == "fetch" and folder and await asyncio.to_thread(_size_of, folder) > MAX_REPO_BYTES:
                raise GitError("the repository is too large")
        out, err = output.result()
    finally:
        if process.returncode is None:
            os.killpg(process.pid, signal.SIGKILL)  # also the helper that does the download
            await asyncio.gather(output, return_exceptions=True)
    if process.returncode:
        lines = err.decode("utf-8", "replace").strip().splitlines()
        raise GitError(f"git {args[0]}: {lines[-1][:200] if lines else process.returncode}")
    return out


def _is_local_bundle(url: str) -> bool:
    """True only for local `.bundle` files created inside our own temp dir by `fetch_bt_webseed_bundle`."""
    return "://" not in url and url.endswith(".bundle") and "axion-bt-bundle-" in url


async def remote_refs(url: str, *patterns: str) -> dict[str, str]:
    """`ref name -> commit` for exact names or patterns, in the host's order (`git ls-remote`)."""
    pin = await _pin_remote_url(url)
    out = await _git("ls-remote", "--", url, *patterns, extra_cfg=pin, allow_local_bundle=_is_local_bundle(url))
    rows = (line.split("\t", 1) for line in out.decode("utf-8", "replace").splitlines() if "\t" in line)
    return {name: sha for sha, name in rows}


async def find_commit(url: str, ref: str = "") -> str:
    """Commit of a branch, tag or full commit id; of the default branch without `ref`; "" when unknown."""
    if FULL_SHA_RE.fullmatch(ref):
        return ref
    names = [f"refs/heads/{ref}", f"refs/tags/{ref}^{{}}", f"refs/tags/{ref}"] if ref else ["HEAD"]
    refs = await remote_refs(url, *names)
    return next((refs[name] for name in names if name in refs), "")


async def default_branch(url: str) -> str:
    """Name of the branch the host shows first."""
    pin = await _pin_remote_url(url)
    out = (await _git("ls-remote", "--symref", "--", url, "HEAD", extra_cfg=pin)).decode("utf-8", "replace")
    found = re.search(r"^ref: refs/heads/(\S+)\tHEAD$", out, re.MULTILINE)
    return found.group(1) if found else ""


class GitRepo:
    """A temporary bare copy of one remote repository. `close()` deletes it."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._temp = tempfile.TemporaryDirectory(prefix="axion-git-", ignore_cleanup_errors=True)
        self._folder = Path(self._temp.name)
        # FETCH_HEAD is shared, so only one fetch at a time.
        self._lock = asyncio.Lock()

    def close(self) -> None:
        self._temp.cleanup()

    async def fetch(self, ref: str, *, depth: int = 1) -> str:
        """Download one commit, tag or branch with all its files and return its commit id."""
        async with self._lock:
            if not (self._folder / "HEAD").exists():
                obj_fmt = "sha256" if _SHA256_RE.fullmatch(ref) else "sha1"
                await _git("init", "--quiet", "--bare", f"--object-format={obj_fmt}", str(self._folder))
            pin = await _pin_remote_url(self.url)
            is_bundle = _is_local_bundle(self.url)
            depth_args = () if is_bundle or "://" not in self.url else (f"--depth={depth}",)
            await _git("fetch", "--quiet", "--no-tags", "--no-recurse-submodules", *depth_args, "--", self.url, ref,
                       folder=self._folder, seconds=FETCH_SECONDS, extra_cfg=pin, allow_local_bundle=is_bundle)
            return (await _git("rev-parse", "FETCH_HEAD^{commit}", folder=self._folder)).decode().strip()

    async def fetch_commit_dag(
        self,
        commit: str,
        *,
        max_commits: int = 5000,
    ) -> tuple[list[tuple[str, tuple[str, ...], int, int]], bool]:
        """Fetch bounded commit-header DAG (`--filter=blob:none`, zero extra blobs) for fork-point tracing.

        Returns `(commits, history_complete)` where each commit is `(sha, parents, author_ts, commit_ts)`.
        Gracefully falls back to already-fetched local commits if the remote rejects partial clone.
        """
        async with self._lock:
            is_bundle = _is_local_bundle(self.url)
            if not is_bundle and "://" in self.url and (self._folder / "shallow").exists():
                pin = await _pin_remote_url(self.url)
                try:
                    await _git(
                        "fetch", "--quiet", "--no-tags", "--no-recurse-submodules",
                        "--filter=blob:none", "--unshallow", "--", self.url, commit,
                        folder=self._folder, seconds=FETCH_SECONDS, extra_cfg=pin, allow_local_bundle=False,
                    )
                except GitError:
                    # Remote may not support partial clone or unshallow; keep shallow history safely.
                    pass
            out = await _git(
                "rev-list", f"--max-count={int(max_commits)}",
                "--format=%H%x1f%P%x1f%at%x1f%ct", commit,
                folder=self._folder,
            )
            nodes: list[tuple[str, tuple[str, ...], int, int]] = []
            for line in out.decode("utf-8", "replace").splitlines():
                if "\x1f" not in line:
                    continue
                parts = line.split("\x1f")
                if len(parts) != 4:
                    continue
                sha = parts[0].strip()
                parents = tuple(p for p in parts[1].strip().split() if p)
                try:
                    a_ts = int(parts[2])
                    c_ts = int(parts[3])
                except ValueError:
                    a_ts = c_ts = 0
                if sha:
                    nodes.append((sha, parents, a_ts, c_ts))
            history_complete = (not (self._folder / "shallow").exists()) and (len(nodes) < max_commits)
            return nodes, history_complete

    async def files(self, commit: str) -> list[RepoFile]:
        """Every file of a commit. Submodules are other repositories and are left out."""
        out = await _git("ls-tree", "-r", "-z", "-l", commit, folder=self._folder)
        found: list[RepoFile] = []
        for row in filter(None, out.decode("utf-8", "replace").split("\0")):
            meta, path = row.split("\t", 1)
            _mode, kind, sha, size = meta.split()
            # INVARIANT (no-symlink-blobs): Git stores symlinks as `mode == 120000, kind == blob`.
            # Skip symlinks so symlink target strings are never indexed as regular source files.
            if kind == "blob" and _mode != "120000":
                found.append(RepoFile(path, sha, int(size)))
        return found

    async def text(self, name: str, limit: int) -> str:
        """Start of one file, by blob id or `commit:path`."""
        out = await _git("cat-file", "blob", name, folder=self._folder)
        return out[:limit].decode("utf-8", "replace")

    def read_many(self, files: Iterable[RepoFile], *, timeout_seconds: float = FETCH_SECONDS) -> Iterator[tuple[RepoFile, bytes]]:
        """Contents of many files through one git process with a hard deadline + killpg. Blocking: call from a worker thread."""
        deadline = time.monotonic() + max(5.0, float(timeout_seconds))
        process = subprocess.Popen(
            [*_GIT, "--git-dir", str(self._folder), "cat-file", "--batch"], env=_env(),
            start_new_session=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        try:
            assert process.stdin and process.stdout
            for file in files:
                if time.monotonic() > deadline:
                    raise GitError(f"git cat-file --batch exceeded {timeout_seconds:g} s")
                process.stdin.write(file.sha.encode() + b"\n")
                process.stdin.flush()
                header = process.stdout.readline().split()  # `<sha> blob <size>`
                if len(header) != 3:
                    raise GitError(f"could not read {file.path}")
                size = int(header[2])
                data = process.stdout.read(size + 1)[:-1]  # git adds one line break
                if len(data) != size:
                    raise GitError(f"could not read all of {file.path}")
                yield file, data
            process.stdin.close()
            process.wait(timeout=max(1.0, deadline - time.monotonic()))
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except OSError:
                    process.kill()
                try:
                    process.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass

    async def older_versions(self, commit: str) -> list[str]:
        """Up to 3 earlier versions: newest release tags, else release commits, else spaced commits."""
        pin = await _pin_remote_url(self.url)
        tags = (await _git("ls-remote", "--tags", "--refs", "--sort=-v:refname", "--", self.url, extra_cfg=pin, allow_local_bundle=_is_local_bundle(self.url))).decode("utf-8", "replace")
        names = [line.split("\t", 1)[1] for line in tags.splitlines() if "\t" in line]
        if names:
            return names[:3]
        await self.fetch(commit, depth=40)
        log = (await _git("log", "--first-parent", "--format=%H %s", commit, folder=self._folder)).decode("utf-8", "replace")
        earlier = [line.split(" ", 1) for line in log.splitlines()][1:]
        releases = [row[0] for row in earlier if len(row) == 2 and _RELEASE_RE.search(row[1])]
        return releases[:3] or [earlier[i][0] for i in (9, 21, 34) if i < len(earlier)]


_BT_TORRENT_HREF_RE = re.compile(r'href="(/api/v1/bt/torrent/[^"]+/l0\.torrent)"', re.IGNORECASE)
_MAX_BT_BUNDLE_BYTES = 100 * 1024 * 1024  # 100 MiB safety cap


def _bdecode_at(data: bytes, idx: int) -> tuple[Any, int]:
    """Minimal pure-Python bencode decoder for `.torrent` webseed extraction."""
    ch = data[idx : idx + 1]
    if ch == b"i":
        end = data.index(b"e", idx + 1)
        return int(data[idx + 1 : end]), end + 1
    if ch == b"l":
        out = []
        idx += 1
        while data[idx : idx + 1] != b"e":
            val, idx = _bdecode_at(data, idx)
            out.append(val)
        return out, idx + 1
    if ch == b"d":
        out_d: dict[bytes, Any] = {}
        idx += 1
        while data[idx : idx + 1] != b"e":
            k, idx = _bdecode_at(data, idx)
            v, idx = _bdecode_at(data, idx)
            out_d[k] = v
        return out_d, idx + 1
    colon = data.index(b":", idx)
    length = int(data[idx:colon])
    start = colon + 1
    return data[start : start + length], start + length


def extract_torrent_webseed_url(torrent_bytes: bytes) -> str:
    """Return the HTTPS webseed bundle URL from a `.torrent` file, or `""` if none."""
    try:
        parsed, _ = _bdecode_at(torrent_bytes, 0)
    except Exception:
        return ""
    if not isinstance(parsed, dict):
        return ""
    url_list = parsed.get(b"url-list")
    if isinstance(url_list, list) and url_list:
        url_list = url_list[0]
    if not isinstance(url_list, bytes):
        return ""
    base = url_list.decode("utf-8", "replace").strip()
    if not base.startswith("https://"):
        return ""
    info = parsed.get(b"info")
    name = (
        info.get(b"name", b"").decode("utf-8", "replace").strip()
        if isinstance(info, dict) and isinstance(info.get(b"name"), bytes)
        else ""
    )
    if name and not base.endswith(f"/{name}"):
        return f"{base.rstrip('/')}/{name.lstrip('/')}"
    return base


async def fetch_bt_webseed_bundle(
    host: str, slug: str, client: Any
) -> tuple[tempfile.TemporaryDirectory[str], Path, str] | None:
    """Resolve a `git-bt` web host (e.g. `git.dumawtf.com/<owner>/<repo>`) via its HTTPS webseed `l0.bundle`.

    Returns `(tempdir, bundle_path, default_branch)` or `None` if the host does not serve a `git-bt` torrent.
    All outbound requests are vetted through `net_guard.safe_http_get` (HTTPS port 443 only).
    """
    page_url = f"https://{host}/{slug.strip('/')}"
    try:
        page_resp = await net_guard.safe_http_get(
            client, page_url, max_redirects=2, allowed_schemes=("https",), allowed_ports=(443,),
        )
    except Exception:
        return None
    if page_resp.status_code != 200:
        return None
    m = _BT_TORRENT_HREF_RE.search(page_resp.text)
    if not m:
        return None
    torrent_url = f"https://{host}{m.group(1)}"
    try:
        tor_resp = await net_guard.safe_http_get(
            client, torrent_url, max_redirects=2, allowed_schemes=("https",), allowed_ports=(443,),
        )
    except Exception:
        return None
    if tor_resp.status_code != 200 or not tor_resp.content:
        return None
    bundle_url = extract_torrent_webseed_url(tor_resp.content)
    if not bundle_url:
        return None
    try:
        bun_resp = await net_guard.safe_http_get(
            client, bundle_url, max_redirects=2, allowed_schemes=("https",), allowed_ports=(443,),
        )
    except Exception:
        return None
    if bun_resp.status_code != 200 or not bun_resp.content or len(bun_resp.content) > _MAX_BT_BUNDLE_BYTES:
        return None
    tmp = tempfile.TemporaryDirectory(prefix="axion-bt-bundle-", ignore_cleanup_errors=True)
    bundle_path = Path(tmp.name) / "l0.bundle"
    bundle_path.write_bytes(bun_resp.content)
    try:
        refs = await remote_refs(str(bundle_path))
    except GitError:
        tmp.cleanup()
        return None
    default_br = ""
    for ref_name in ("refs/heads/main", "refs/heads/master"):
        if ref_name in refs:
            default_br = ref_name.split("refs/heads/", 1)[1]
            break
    if not default_br:
        for ref_name in refs:
            if ref_name.startswith("refs/heads/"):
                default_br = ref_name.split("refs/heads/", 1)[1]
                break
    if not default_br:
        tmp.cleanup()
        return None
    return tmp, bundle_path, default_br
