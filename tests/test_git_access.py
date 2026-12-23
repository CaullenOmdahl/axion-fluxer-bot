"""Which address gets the token: checked with real git against a local web server."""

import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from bot import git_source


class GitAccessTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.seen: list[tuple[str, bool]] = []
        seen = self.seen

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path.split("/info/")[0], bool(self.headers.get("Authorization"))))
                if self.path.startswith("/o/moved.git"):
                    self.send_response(302)
                    self.send_header("Location", self.path.replace("moved", "elsewhere"))
                else:
                    self.send_response(404)
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}/o"
        env = git_source._env
        patch = mock.patch.object(git_source, "_env", lambda: {**env(), "GIT_ALLOW_PROTOCOL": "http"})
        patch.start()
        self.addCleanup(patch.stop)

    async def _ask(self, name: str) -> None:
        with self.assertRaises(git_source.GitError):
            await git_source.remote_refs(f"{self.base}/{name}.git", "HEAD")

    async def test_only_the_named_repository_gets_it(self) -> None:
        with git_source.private_access(f"{self.base}/mine.git", "secret"):
            await asyncio.gather(self._ask("mine"), self._ask("other"))
        await self._ask("mine")
        self.assertEqual(sorted(set(self.seen)), [("/o/mine.git", False), ("/o/mine.git", True), ("/o/other.git", False)])
        self.assertEqual(self.seen[-1], ("/o/mine.git", False))  # gone after the check

    async def test_redirects_are_not_followed(self) -> None:
        with git_source.private_access(f"{self.base}/moved.git", "secret"):
            await self._ask("moved")
        self.assertEqual(set(self.seen), {("/o/moved.git", True)})


if __name__ == "__main__":
    unittest.main()
