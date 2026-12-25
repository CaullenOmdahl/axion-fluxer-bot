"""Unit tests for the read-only validated-builds web dashboard (`bot/web_dashboard.py`)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from bot.memory import MemoryStore
from bot.web_dashboard import build_dashboard_payload, handle_request


class WebDashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.memory = MemoryStore(os.path.join(self._tmp.name, "test.db"))
        self.memory.record_ledger_validation(
            repo_key="github.com/example/clean-build",
            display_repo="example/clean-build",
            host="github.com",
            url="https://github.com/example/clean-build",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=94.2,
            license_spdx="MIT",
            branch="main",
            head_sha="abcdef1234567890",
            validated_at=1766600000,
        )
        self.memory.record_ledger_validation(
            repo_key="github.com/example/warn-build",
            display_repo="example/warn-build",
            host="github.com",
            url="https://github.com/example/warn-build",
            verdict="WARN",
            fidelity=75,
            dmca_risk=15,
            novel_pct=42.5,
            license_spdx="Apache-2.0",
            branch="dev",
            head_sha="1122334455667788",
            validated_at=1766601000,
        )

        self.memory.put_validation_cache(
            cache_key="github.com/example/warn-build@dev:1122334455667788",
            scope_key="github.com/example/warn-build@dev",
            host="github.com",
            repo="example/warn-build",
            branch="dev",
            head_sha="1122334455667788",
            payload=json.dumps({
                "report": {
                    "repo": "example/warn-build",
                    "default_branch": "dev",
                    "license_spdx": "Apache-2.0",
                    "files_scanned": 12,
                    "tree_entries": 20,
                    "host": "github.com",
                    "url": "https://github.com/example/warn-build",
                    "source_files": 10,
                    "findings": [
                        {
                            "category": "parity",
                            "severity": "WARN",
                            "location": "src/config.rs:42",
                            "detail": "Default render scale 0.50",
                            "max_risk": False,
                            "points": 20,
                        }
                    ],
                }
            }),
            max_entries=100,
        )

    def tearDown(self) -> None:
        self.memory.close()
        self._tmp.cleanup()

    def test_healthz_and_index(self) -> None:
        resp = handle_request(self.memory, "GET", "/healthz")
        self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK"))
        self.assertIn(b'{"ok":true}', resp)

        html_resp = handle_request(self.memory, "GET", "/")
        self.assertTrue(html_resp.startswith(b"HTTP/1.1 200 OK"))
        self.assertIn(b"Axion Validator", html_resp)
        self.assertIn(b"/api/builds", html_resp)

    def test_api_builds_and_detail(self) -> None:
        payload = build_dashboard_payload(self.memory)
        self.assertEqual(payload["stats"]["total"], 2)
        self.assertEqual(payload["stats"]["pass"], 1)
        self.assertEqual(payload["stats"]["warn"], 1)
        self.assertEqual(payload["stats"]["clean_room"], 1)
        self.assertEqual(payload["stats"]["avg_fidelity"], 87.5)

        resp = handle_request(self.memory, "GET", "/api/builds")
        self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK"))
        body = json.loads(resp.split(b"\r\n\r\n", 1)[1])
        self.assertEqual(len(body["entries"]), 2)

        detail_resp = handle_request(
            self.memory, "GET", "/api/builds/detail?key=github.com%2Fexample%2Fclean-build"
        )
        self.assertTrue(detail_resp.startswith(b"HTTP/1.1 200 OK"))
        detail = json.loads(detail_resp.split(b"\r\n\r\n", 1)[1])
        self.assertEqual(detail["display_repo"], "example/clean-build")
        self.assertEqual(detail["verdict"], "PASS")

    def test_report_direct_page_and_url(self) -> None:
        from bot.web_dashboard import build_report_url

        url = build_report_url("https://builds.dumawtf.com/", "github.com/example/warn-build")
        self.assertEqual(url, "https://builds.dumawtf.com/report/github.com/example/warn-build")

        page_resp = handle_request(self.memory, "GET", "/report/github.com/example/warn-build")
        self.assertTrue(page_resp.startswith(b"HTTP/1.1 200 OK"))
        self.assertIn(b"example/warn-build (WARN)", page_resp)
        self.assertIn(b'name="axion-initial-build" content="github.com/example/warn-build"', page_resp)

        missing_page = handle_request(self.memory, "GET", "/report/github.com/no/such-repo")
        self.assertTrue(missing_page.startswith(b"HTTP/1.1 404 Not Found"))

    def test_read_only_and_404(self) -> None:
        post_resp = handle_request(self.memory, "POST", "/api/builds")
        self.assertTrue(post_resp.startswith(b"HTTP/1.1 405 Method Not Allowed"))

        missing = handle_request(self.memory, "GET", "/does-not-exist")
        self.assertTrue(missing.startswith(b"HTTP/1.1 404 Not Found"))


if __name__ == "__main__":
    unittest.main()
