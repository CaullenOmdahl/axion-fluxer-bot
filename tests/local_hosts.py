"""Serve `https://<host>/<path>.git` from local folders, so tests use real git without a network."""

import subprocess
import tempfile
from pathlib import Path
from unittest import mock

from bot import git_source


class LocalHosts:
    def __init__(self, test) -> None:
        temp = tempfile.TemporaryDirectory()
        test.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        env = git_source._env
        for patch in (
            mock.patch.object(git_source, "_GIT", (*git_source._GIT, "-c", f"url.file://{self.root}/.insteadOf=https://")),
            mock.patch.object(git_source, "_env", lambda: {**env(), "GIT_ALLOW_PROTOCOL": "file"}),
        ):
            patch.start()
            test.addCleanup(patch.stop)

    def git(self, address: str, *args: str) -> str:
        folder = self.root / f"{address}.git"
        folder.mkdir(parents=True, exist_ok=True)
        return subprocess.run(
            ["git", "-C", str(folder), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
            check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, address: str, files: dict[str, str | bytes], message: str = "x", branch: str = "main") -> str:
        """Make `files` the whole content of a new commit and return its id."""
        folder = self.root / f"{address}.git"
        if not (folder / ".git").exists():
            self.git(address, "init", "-q", "-b", branch)
        for old in self.git(address, "ls-files").splitlines():
            (folder / old).unlink()
        for path, data in files.items():
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_bytes(data if isinstance(data, bytes) else data.encode())
        self.git(address, "add", "-A")
        self.git(address, "commit", "-q", "--allow-empty", "-m", message)
        return self.git(address, "rev-parse", "HEAD")
