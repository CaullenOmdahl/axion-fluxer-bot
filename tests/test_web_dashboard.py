"""Unit tests for the read-only validated-builds web dashboard (`bot/web_dashboard.py`)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from bot.memory import MemoryStore
from bot.web_dashboard import SubmissionManager, build_dashboard_payload, handle_request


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
        self.assertIn(b'href="/lineage"', html_resp)
        self.assertIn(b"Submit a Repository to Validate", html_resp)
        self.assertIn(b'id="typeFilter"', html_resp)
        self.assertIn(b'id="osFilter"', html_resp)
        self.assertIn(b'id="gpuFilter"', html_resp)
        self.assertIn(b'value="wave32"', html_resp)
        self.assertIn(b'value="wave64"', html_resp)
        self.assertIn(b'value="vulkan"', html_resp)
        self.assertIn(b'value="d3d12"', html_resp)
        self.assertIn(b'id="themeBtn"', html_resp)
        self.assertIn(b'id="filterToggleBtn"', html_resp)
        self.assertIn(b'id="filterTray"', html_resp)
        self.assertIn(b'id="submitDrawer"', html_resp)
        self.assertIn(b'id="guideDrawer"', html_resp)
        self.assertIn(b"toastStack", html_resp)
        self.assertIn(b'value="emulator"', html_resp)
        self.assertIn(b'value="mod"', html_resp)
        self.assertIn(b'value="core_root"', html_resp)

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
        self.assertIn(b"All Validated Builds", page_resp)
        self.assertIn(b'id="reportData"', page_resp)

        missing_page = handle_request(self.memory, "GET", "/report/github.com/no/such-repo")
        self.assertTrue(missing_page.startswith(b"HTTP/1.1 404 Not Found"))

    def test_read_only_and_404(self) -> None:
        post_resp = handle_request(self.memory, "POST", "/api/builds")
        self.assertTrue(post_resp.startswith(b"HTTP/1.1 405 Method Not Allowed"))

        missing = handle_request(self.memory, "GET", "/does-not-exist")
        self.assertTrue(missing.startswith(b"HTTP/1.1 404 Not Found"))

        for method in ("GET", "HEAD"):
            self.assertTrue(handle_request(self.memory, method, "//[").startswith(b"HTTP/1.1 400 "))

    def _split(self, target: str, method: str = "GET", **kwargs: str) -> tuple[str, dict[str, str], bytes]:
        """Return (status line, lower-cased headers, body) for one request."""
        head, body = handle_request(self.memory, method, target, **kwargs).split(b"\r\n\r\n", 1)
        status, *lines = head.decode("ascii").split("\r\n")
        return status, {k.lower(): v for k, v in (line.split(": ", 1) for line in lines)}, body

    def _add(self, name: str, **overrides: str) -> str:
        key = f"github.com/example/{name}"
        fields = dict(
            repo_key=key, display_repo=f"example/{name}", host="github.com", url=f"https://github.com/example/{name}",
            verdict="PASS", fidelity=90, dmca_risk=0, novel_pct=50.0, license_spdx="MIT", branch="main",
            head_sha="ff" * 8, validated_at=1766602000,
        )
        self.memory.record_ledger_validation(**{**fields, **overrides})
        return key

    def test_missing_pages_are_html_with_a_way_back(self) -> None:
        for target in ("/report/github.com/no/%3Cscript%3Ealert(1)%3C/script%3E", "/report/", "/nope"):
            status, headers, body = self._split(target)
            self.assertTrue(status.startswith("HTTP/1.1 404"), target)
            self.assertEqual(headers["content-type"], "text/html; charset=utf-8")
            self.assertEqual(headers["cache-control"], "no-store")
            self.assertIn(b'href="/"', body)
            self.assertNotIn(b"<script>alert", body)
        self.assertEqual(self._split("/api/nope")[1]["content-type"], "application/json; charset=utf-8")

    def test_csp_allows_exactly_the_inline_scripts_served(self) -> None:
        for target in ("/", "/lineage", "/compare", "/report/github.com/example/warn-build", "/nope"):
            _, headers, body = self._split(target)
            csp = headers["content-security-policy"]
            for directive in ("object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'"):
                self.assertIn(directive, csp)
            script_src = csp.split("script-src ")[1].split(";")[0]
            self.assertNotIn("unsafe-inline", script_src)
            blocks = re.findall(rb"<script>(.*?)</script>", body, re.S)
            for block in blocks:
                self.assertIn(base64.b64encode(hashlib.sha256(block).digest()).decode(), script_src)
            self.assertEqual(script_src.count("sha256-"), len(blocks))
            # Hashes never cover inline handlers, so one would silently stop working.
            self.assertIsNone(re.search(rb"<[a-z][^>]* on[a-z]+=", body))
            self.assertIsNone(re.search(rb"__[A-Z]+(_[A-Z]+)*__|[A-Z]+_SHARED", body), "unfilled placeholder")

    def test_revalidation_and_head(self) -> None:
        target = "/report/github.com/example/warn-build"
        _, headers, body = self._split(target)
        self.assertEqual(headers["cache-control"], "public, no-cache")
        self.assertIn("vary", headers)

        status, cached, cached_body = self._split(target, if_none_match=f'"other", {headers["etag"]}')
        self.assertEqual((status, cached_body), ("HTTP/1.1 304 Not Modified", b""))
        self.assertEqual(cached["etag"], headers["etag"])

        for path in (target, "/", "/nope", "/healthz"):
            _, get_headers, get_body = self._split(path)
            _, head_headers, head_body = self._split(path, "HEAD")
            self.assertEqual(head_body, b"")
            self.assertEqual(head_headers["content-length"], str(len(get_body)))
            self.assertEqual(head_headers, get_headers)

    def test_report_embeds_untrusted_names_safely(self) -> None:
        # A placeholder is a legal repository name and must not be expanded a second time.
        key = self._add("__REPORT_JSON__")
        _, _, body = self._split(f"/report/{key}")
        self.assertIn(b"<title>AXION Validator \xe2\x80\x94 example/__REPORT_JSON__ (PASS)</title>", body)

        nasty = "</script><!--<script>&\"'"
        key = self._add("nasty", display_repo=nasty)
        page = self._split(f"/report/{key}")[2].decode("utf-8")
        embedded = re.search(r'<script id="reportData" type="application/json">(.*?)</script>', page, re.S).group(1)
        self.assertNotRegex(embedded, "[<>&]")
        self.assertEqual(json.loads(embedded)["display_repo"], nasty)
        self.assertEqual(page.count("<!--<script>"), 0)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_markdown_rendering_and_script_syntax(self) -> None:
        from bot import web_dashboard

        for page in (web_dashboard._INDEX_HTML, web_dashboard._REPORT_HTML, web_dashboard._LINEAGE_HTML, web_dashboard._COMPARE_HTML):
            for code in re.findall(r"<script>(.*?)</script>", page, re.S):
                subprocess.run(["node", "--check", "-"], input=code, text=True, check=True, capture_output=True)

        # Everything before CATEGORIES is pure (no DOM), so it runs as is under node.
        code = re.search(r"<script>(.*?)const CATEGORIES", web_dashboard._REPORT_HTML, re.S).group(1)
        link = '<a class="" href="{0}" target="_blank" rel="noopener nofollow">{1}<span class="sr"> (opens in a new tab)</span></a>'
        cases = [
            ("a **bold** *it* _it_ `c*d*`", "<p>a <strong>bold</strong> <em>it</em> <em>it</em> <code>c*d*</code></p>"),
            ("***both***", "<p><strong><em>both</em></strong></p>"),
            ("snake_case_name __init__.py 2*3*4", "<p>snake_case_name __init__.py 2*3*4</p>"),
            ("# One #\n### Two\nrest\nmore", "<h3>One</h3><h4>Two</h4><p>rest\nmore</p>"),
            ("• **A:** x\n\n• B", "<ul><li><strong>A:</strong> x</li><li>B</li></ul>"),
            ("3. a\n   - b\n4. c", '<ol start="3"><li>a<ul><li>b</li></ul></li><li>c</li></ol>'),
            ("```rust\nlet <a> = **b**;\n\n# x\n```\nend",
             '<pre class="quote-box"><code>let &lt;a&gt; = **b**;\n\n# x</code></pre><p>end</p>'),
            ("> quote\n\n---", "<blockquote><p>quote</p></blockquote><hr>"),
            ("[t](https://e.com/a_(b)) x", "<p>" + link.format("https://e.com/a_(b)", "t") + " x</p>"),
            ("see https://e.com/a_b_c.", "<p>see " + link.format("https://e.com/a_b_c", "https://e.com/a_b_c") + ".</p>"),
            ("[x](javascript:alert(1)) [y](data:text/html,z)", "<p>x y</p>"),
            ("[q](https://e.com/\"onclick=1)", "<p>" + link.format("https://e.com/%22onclick=1", "q") + "</p>"),
            ("<img src=x onerror=alert(1)> **<b>**",
             "<p>&lt;img src=x onerror=alert(1)&gt; <strong>&lt;b&gt;</strong></p>"),
        ]
        script = code + """
            const out = JSON.parse(process.argv[1]).map((t) => mdToHtml(t).slice(16, -6));
            const plain = inlineMd("glob **/*.dll and *.exe in `a_b`", { prose: false });
            // Unbalanced and deeply nested input must stay cheap and must not overflow the stack.
            const started = Date.now();
            for (const t of ["**a", "`a", "[a](", "_a ", "> ", "- ", "```\\n", "(a"]) mdToHtml(t.repeat(5000));
            console.log(JSON.stringify({ out, plain, ms: Date.now() - started }));
        """
        done = subprocess.run(
            ["node", "-e", script, json.dumps([c[0] for c in cases])], text=True, check=True, capture_output=True
        )
        result = json.loads(done.stdout)
        for (source, expected), actual in zip(cases, result["out"]):
            self.assertEqual(actual, expected, source)
        self.assertEqual(result["plain"], "glob **/*.dll and *.exe in <code>a_b</code>")
        self.assertLess(result["ms"], 5000)


    def test_submit_endpoint_validation_dedup_ratelimit_and_status(self) -> None:
        class _FakeValidator:
            async def validate(self, *args, **kwargs):
                raise AssertionError("not awaited in synchronous submit unit test")

        submitter = SubmissionManager(self.memory, _FakeValidator(), rate_limit_secs=60.0)

        # Invalid JSON / empty / invalid repo URL -> 400
        r_bad_json = handle_request(self.memory, "POST", "/api/submit", body=b"{not-json", client_ip="1.2.3.4", submitter=submitter)
        self.assertTrue(r_bad_json.startswith(b"HTTP/1.1 400 Bad Request"))

        r_empty = handle_request(self.memory, "POST", "/api/submit", body=b'{"repo":""}', client_ip="1.2.3.4", submitter=submitter)
        self.assertTrue(r_empty.startswith(b"HTTP/1.1 400 Bad Request"))

        r_invalid = handle_request(self.memory, "POST", "/api/submit", body=b'{"repo":"not a valid repo"}', client_ip="1.2.3.4", submitter=submitter)
        self.assertTrue(r_invalid.startswith(b"HTTP/1.1 400 Bad Request"))

        # Valid submission -> 202 Accepted
        r_ok = handle_request(
            self.memory,
            "POST",
            "/api/submit",
            body=b'{"repo":"https://codefloe.com/owner/project"}',
            client_ip="1.2.3.4",
            submitter=submitter,
        )
        self.assertTrue(r_ok.startswith(b"HTTP/1.1 202 Accepted"))
        job = json.loads(r_ok.split(b"\r\n\r\n", 1)[1])
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["repo"], "https://codefloe.com/owner/project")

        # Single-flight dedup returns same job_id without hitting rate limit
        r_dup = handle_request(
            self.memory,
            "POST",
            "/api/submit",
            body=b'{"repo":"codefloe.com/owner/project"}',
            client_ip="1.2.3.4",
            submitter=submitter,
        )
        self.assertTrue(r_dup.startswith(b"HTTP/1.1 202 Accepted"))
        job2 = json.loads(r_dup.split(b"\r\n\r\n", 1)[1])
        self.assertEqual(job2["id"], job["id"])

        # Different repo from same IP within 60s -> 429 Too Many Requests with Retry-After
        r_429 = handle_request(
            self.memory,
            "POST",
            "/api/submit",
            body=b'{"repo":"AxionRuntime/Axion"}',
            client_ip="1.2.3.4",
            submitter=submitter,
        )
        self.assertTrue(r_429.startswith(b"HTTP/1.1 429 Too Many Requests"))
        self.assertIn(b"Retry-After:", r_429)

        # Status polling via GET /api/submit/status?id=<job_id>
        r_st = handle_request(self.memory, "GET", f"/api/submit/status?id={job['id']}", submitter=submitter)
        self.assertTrue(r_st.startswith(b"HTTP/1.1 200 OK"))
        st = json.loads(r_st.split(b"\r\n\r\n", 1)[1])
        self.assertEqual(st["id"], job["id"])
        self.assertEqual(st["status"], "queued")

        # Unsupported method DELETE -> 405
        r_405 = handle_request(self.memory, "DELETE", "/api/submit", submitter=submitter)
        self.assertTrue(r_405.startswith(b"HTTP/1.1 405 Method Not Allowed"))

        # Browser-copied URL-encoded Radicle link (`rad%3A...` on `radicle.network`) -> 202 Accepted
        r_rad = handle_request(
            self.memory,
            "POST",
            "/api/submit",
            body=b'{"repo":"https://radicle.network/nodes/oak.radicle.garden/rad%3Az3LpR11DDTA6XyYrPfBAXGt4DGCho"}',
            client_ip="5.6.7.8",
            submitter=submitter,
        )
        self.assertTrue(r_rad.startswith(b"HTTP/1.1 202 Accepted"))
        rad_job = json.loads(r_rad.split(b"\r\n\r\n", 1)[1])
        self.assertEqual(rad_job["repo"], "radicle://oak.radicle.garden/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho")

    def test_relocated_repo_collapses_into_target(self) -> None:
        self._add("old-widget")
        self._add("new-widget")
        self.memory.link_repo_relocation(
            from_key="github.com/example/old-widget",
            from_display="example/old-widget",
            from_host="github.com",
            from_url="https://github.com/example/old-widget",
            to_key="github.com/example/new-widget",
            to_display="example/new-widget",
            to_host="github.com",
            to_url="https://github.com/example/new-widget",
            reason="GitHub org transfer / rename",
            added_by="validator",
        )
        collapsed = build_dashboard_payload(self.memory, collapse_mirrors=True)
        keys = [e["repo_key"] for e in collapsed["entries"]]
        self.assertIn("github.com/example/new-widget", keys)
        self.assertNotIn("github.com/example/old-widget", keys)
        # Direct report page for the relocated key still resolves.
        detail_resp = handle_request(self.memory, "GET", "/report/github.com/example/old-widget")
        self.assertTrue(detail_resp.startswith(b"HTTP/1.1 200 OK"))

    def test_same_owner_repo_cross_host_active_duplicates_collapse_into_mirrors(self) -> None:
        self.memory.record_ledger_validation(
            repo_key="codefloe.com/alice/myfork",
            display_repo="Alice/myfork",
            host="codefloe.com",
            url="https://codefloe.com/Alice/myfork",
            verdict="FAIL",
            fidelity=90,
            dmca_risk=100,
            novel_pct=12.0,
            license_spdx="GPL-3.0-or-later",
            branch="main",
            head_sha="a" * 40,
            validated_at=2000,
        )
        self.memory.record_ledger_validation(
            repo_key="git.gtahub.st/alice/myfork",
            display_repo="Alice/myfork",
            host="git.gtahub.st",
            url="https://git.gtahub.st/Alice/myfork",
            verdict="FAIL",
            fidelity=90,
            dmca_risk=100,
            novel_pct=12.0,
            license_spdx="GPL-3.0-or-later",
            branch="main",
            head_sha="b" * 40,
            validated_at=1000,
        )
        collapsed = build_dashboard_payload(self.memory, collapse_mirrors=True)
        keys = [e["repo_key"] for e in collapsed["entries"]]
        self.assertIn("codefloe.com/alice/myfork", keys)
        self.assertNotIn("git.gtahub.st/alice/myfork", keys)
        canonical = next(e for e in collapsed["entries"] if e["repo_key"] == "codefloe.com/alice/myfork")
        self.assertEqual([m["repo_key"] for m in canonical["mirrors"]], ["git.gtahub.st/alice/myfork"])
        # Secondary mirror direct report URL still resolves cleanly.
        detail_resp = handle_request(self.memory, "GET", "/report/git.gtahub.st/alice/myfork")
        self.assertTrue(detail_resp.startswith(b"HTTP/1.1 200 OK"))

    def test_gpu_filter_has_no_duplicate_metal_apple_option(self) -> None:
        html_resp = handle_request(self.memory, "GET", "/")
        self.assertIn(b'value="metal"', html_resp)
        self.assertNotIn(b'value="apple"', html_resp)
        self.assertIn(b'<optgroup label="Graphics Backend">', html_resp)
        self.assertIn(b'<optgroup label="GPU Vendor">', html_resp)
        self.assertIn(b'<optgroup label="Shader Pipeline">', html_resp)

    def test_sort_options_include_both_ascending_and_descending_for_every_column(self) -> None:
        html_resp = handle_request(self.memory, "GET", "/")
        for opt in (
            b'value="validated"', b'value="validated_asc"',
            b'value="fidelity"', b'value="fidelity_asc"',
            b'value="dmca"', b'value="dmca_desc"',
            b'value="novel"', b'value="novel_asc"',
        ):
            self.assertIn(opt, html_resp)

    def test_refresh_endpoint_cooldown_and_dmca_guard(self) -> None:
        import time

        class _FakeValidator:
            async def validate(self, *args, **kwargs):
                raise AssertionError("not awaited in synchronous refresh unit test")

        submitter = SubmissionManager(self.memory, _FakeValidator(), rate_limit_secs=60.0)
        now = int(time.time())

        # Recently validated (< 12h ago) -> 429 with Retry-After and retry_after_seconds
        self._add("fresh-repo", validated_at=now - 3600)
        r_429 = handle_request(
            self.memory,
            "POST",
            "/api/refresh",
            body=b'{"repo_key":"github.com/example/fresh-repo"}',
            client_ip="10.0.0.1",
            submitter=submitter,
        )
        self.assertTrue(r_429.startswith(b"HTTP/1.1 429 Too Many Requests"))
        self.assertIn(b"Retry-After:", r_429)
        body_429 = json.loads(r_429.split(b"\r\n\r\n", 1)[1])
        self.assertEqual(body_429["error"], "Refresh cooldown active")
        self.assertGreater(body_429["retry_after_seconds"], 39000)

        # Older than 12h (>= 43200s) -> 202 Accepted with job id
        self._add("stale-repo", validated_at=now - 50000)
        r_202 = handle_request(
            self.memory,
            "POST",
            "/api/refresh",
            body=b'{"repo_key":"github.com/example/stale-repo"}',
            client_ip="10.0.0.2",
            submitter=submitter,
        )
        self.assertTrue(r_202.startswith(b"HTTP/1.1 202 Accepted"))
        body_202 = json.loads(r_202.split(b"\r\n\r\n", 1)[1])
        self.assertEqual(body_202["status"], "queued")
        self.assertTrue(body_202["id"])

        # DMCA-removed repo -> 400 Bad Request
        self._add("dmca-repo", validated_at=now - 50000)
        self.memory.set_ledger_status(
            repo_key="github.com/example/dmca-repo",
            display_repo="example/dmca-repo",
            host="github.com",
            url="https://github.com/example/dmca-repo",
            status="dmca_removed",
            notes="Taken down",
        )
        r_400 = handle_request(
            self.memory,
            "POST",
            "/api/refresh",
            body=b'{"repo_key":"github.com/example/dmca-repo"}',
            client_ip="10.0.0.3",
            submitter=submitter,
        )
        self.assertTrue(r_400.startswith(b"HTTP/1.1 400 Bad Request"))

        # Report page renders Request refresh button hook
        page = handle_request(self.memory, "GET", "/report/github.com/example/stale-repo")
        self.assertIn(b"Request refresh", page)

    def test_lineage_radicle_rid_wrap_css_and_novel_donut_parity(self) -> None:
        """Long Radicle RIDs wrap inside DIRECT LINEAGE and table novel_pct matches donut original_pct."""
        repo_key = "oak.radicle.garden/pengvin (rad:z2k8fticzsezb5pf9ydfk2ghy3v3b)"
        display_repo = "PengVIn (rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b)"
        self.memory.record_ledger_validation(
            repo_key=repo_key,
            display_repo=display_repo,
            host="oak.radicle.garden",
            url="https://app.radicle.xyz/nodes/oak.radicle.garden/rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=97.2,
            license_spdx="MIT",
            branch="main",
            head_sha="a" * 40,
            validated_at=1766603000,
        )
        self.memory.put_validation_cache(
            cache_key=f"{repo_key}@main:{'a' * 40}",
            scope_key=f"{repo_key}@main",
            host="oak.radicle.garden",
            repo="pengvin (rad:z2k8fticzsezb5pf9ydfk2ghy3v3b)",
            branch="main",
            head_sha="a" * 40,
            payload=json.dumps({
                "report": {
                    "repo": display_repo,
                    "default_branch": "main",
                    "license_spdx": "MIT",
                    "files_scanned": 12,
                    "tree_entries": 40,
                    "host": "oak.radicle.garden",
                    "url": "https://app.radicle.xyz/nodes/oak.radicle.garden/rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b",
                    "source_files": 25,
                    "novel_code_pct": 97.2,
                    "overlap_matches": [],
                    "family_breakdown": [
                        {"id": "victory", "label": "VIctory", "pct": 1.3, "role": "horizontal", "color": "#2563eb", "v": 2},
                        {"id": "larp", "label": "Larp", "pct": 0.7, "role": "horizontal", "color": "#6366f1", "v": 2},
                        {"id": "original", "label": "Original code", "pct": 98.0, "role": "original", "color": "#22c55e", "v": 2},
                    ],
                    "findings": [],
                }
            }),
            max_entries=100,
        )
        payload = build_dashboard_payload(self.memory)
        entry = next(e for e in payload["entries"] if e["repo_key"] == repo_key)
        comp = entry["lineage"]["composition"]
        orig_slice = next(s for s in comp if s["id"] == "original")
        self.assertEqual(orig_slice["pct"], 100.0)
        self.assertEqual(entry["novel_pct"], orig_slice["pct"])

        page = handle_request(
            self.memory,
            "GET",
            "/report/oak.radicle.garden/pengvin%20(rad%3Az2k8fticzsezb5pf9ydfk2ghy3v3b)",
        )
        self.assertTrue(page.startswith(b"HTTP/1.1 200 OK"))
        self.assertIn(b".ped-step { position: relative; padding: 0 0 12px 22px; min-width: 0; overflow-wrap: anywhere; word-break: break-word; }", page)
        self.assertIn(b".ped-name { font-size: 0.86rem; font-weight: 600; color: var(--ink); overflow-wrap: anywhere; word-break: break-word; }", page)

    def test_seed_local_reports_upgrades_dmca_removed_zero_run_row(self) -> None:
        """`_seed_local_reports` upgrades existing `dmca_removed` rows with 0 runs and stays frozen."""
        from pathlib import Path
        from unittest.mock import patch
        from bot.main import AxionBot

        repo_key = "github.com/example/archived-dmca"
        self.memory.set_ledger_status(
            repo_key=repo_key,
            display_repo="example/archived-dmca",
            host="github.com",
            url="https://github.com/example/archived-dmca",
            status="dmca_removed",
            notes="Removed via DMCA",
        )
        before = self.memory.get_ledger_entry(repo_key)
        self.assertEqual(before.validation_count, 0)

        seed_dir = Path(self._tmp.name) / "seed_reports"
        seed_dir.mkdir()
        seed_file = seed_dir / "github.com__example__archived-dmca.json"
        seed_file.write_text(
            json.dumps({
                "cache_key": "[\"github.com\",\"example/archived-dmca\",\"main\",false,\"auto\",\"\",\"deadbeef\"]",
                "scope_key": "[\"github.com\",\"example/archived-dmca\",\"main\",false,\"auto\",\"\"]",
                "host": "github.com",
                "repo": "example/archived-dmca",
                "branch": "main",
                "head_sha": "deadbeef" * 5,
                "payload": json.dumps({"report": {"repo": "example/archived-dmca", "default_branch": "main", "license_spdx": "MIT", "files_scanned": 5, "tree_entries": 10, "findings": [], "source_files": 5, "novel_code_pct": 100.0}}),
                "ledger": {
                    "repo_key": repo_key,
                    "display_repo": "example/archived-dmca",
                    "host": "github.com",
                    "url": "https://github.com/example/archived-dmca",
                    "status": "dmca_removed",
                    "notes": "Audited from archived snapshot.",
                    "verdict": "FAIL",
                    "fidelity": 100,
                    "dmca_risk": 100,
                    "novel_pct": 100.0,
                    "license_spdx": "MIT",
                    "branch": "main",
                    "head_sha": "deadbeef" * 5,
                    "validated_at": 1798350000,
                },
            }),
            encoding="utf-8",
        )

        # Simulate a previously claimed key to prove the dmca_removed + 0-run upgrade still fires.
        self.memory.claim_resumed_once(f"seed-report:{seed_file.name}:deadbeefdead")

        bot_stub = object.__new__(AxionBot)
        bot_stub.memory = self.memory
        with patch("bot.main.Path") as mock_path_cls:
            mock_path_cls.return_value.with_name.return_value = seed_dir
            bot_stub._seed_local_reports()

        after = self.memory.get_ledger_entry(repo_key)
        self.assertEqual(after.status, "dmca_removed")
        self.assertEqual(after.validation_count, 1)
        self.assertEqual(after.last_fidelity, 100)
        self.assertEqual(after.last_novel_pct, 100.0)
        self.assertEqual(after.last_license, "MIT")

        # Second invocation must NOT re-import or bump validation_count again.
        with patch("bot.main.Path") as mock_path_cls:
            mock_path_cls.return_value.with_name.return_value = seed_dir
            bot_stub._seed_local_reports()
        self.assertEqual(self.memory.get_ledger_entry(repo_key).validation_count, 1)

    def test_compare_page_serves_html_and_csp(self) -> None:
        resp = handle_request(self.memory, "GET", "/compare?a=github.com/a/b&b=github.com/c/d")
        head, body = resp.split(b"\r\n\r\n", 1)
        self.assertIn(b"200 OK", head)
        self.assertIn(b"Content-Security-Policy:", head)
        html = body.decode("utf-8")
        self.assertIn("Compare Projects", html)
        self.assertIn('id="selA"', html)
        self.assertIn('id="selB"', html)
        self.assertIn('id="onlyDiff"', html)

    def test_custom_license_noassertion_does_not_warn(self) -> None:
        from bot.repo_validator import scan_tree_and_files

        rep_custom = scan_tree_and_files(
            "example/custom-lic",
            "main",
            "NOASSERTION",
            ["LICENSE", "src/main.rs"],
            {"src/main.rs": "fn main() {}\n"},
        )
        self.assertEqual(rep_custom.overall_status, "PASS")
        self.assertFalse(any(f.category == "license" for f in rep_custom.findings))

        rep_missing = scan_tree_and_files(
            "example/no-lic",
            "main",
            "NONE",
            ["src/main.rs"],
            {"src/main.rs": "fn main() {}\n"},
        )
        self.assertEqual(rep_missing.overall_status, "WARN")
        self.assertTrue(any(f.category == "license" and f.severity == "WARN" for f in rep_missing.findings))

    def test_dmca_removed_forces_fail_and_unverified_fidelity_is_none(self) -> None:
        key = self._add(
            "archived-dmca-warn",
            verdict="WARN",
            fidelity=100,
            dmca_risk=95,
        )
        self.memory.set_ledger_status(
            repo_key=key,
            display_repo="example/archived-dmca-warn",
            host="github.com",
            url="https://github.com/example/archived-dmca-warn",
            status="dmca_removed",
            notes="Archived",
        )
        self.memory.put_validation_cache(
            cache_key=f"{key}@main:ff",
            scope_key=f"{key}@main",
            host="github.com",
            repo="example/archived-dmca-warn",
            branch="main",
            head_sha="ff" * 8,
            payload=json.dumps({
                "report": {
                    "repo": "example/archived-dmca-warn",
                    "default_branch": "main",
                    "license_spdx": "MIT",
                    "files_scanned": 10,
                    "tree_entries": 10,
                    "host": "github.com",
                    "url": "https://github.com/example/archived-dmca-warn",
                    "source_files": 5,
                    "settings_attempted": True,
                    "default_settings": [],
                    "findings": [],
                }
            }),
            max_entries=100,
        )
        payload = build_dashboard_payload(self.memory)
        entry = next(e for e in payload["entries"] if e["repo_key"] == key)
        self.assertEqual(entry["verdict"], "FAIL")
        self.assertIsNone(entry["fidelity"])
        self.assertEqual(entry["dmca_risk"], 100)
        self.assertTrue(entry["fidelity_unverified"])

    def test_queue_api_idle_active_stages_and_chat_jobs(self) -> None:
        import time
        from bot.web_dashboard import SubmissionManager

        # 1. Idle queue when submitter is None still returns valid schema.
        resp_none = handle_request(self.memory, "GET", "/api/queue")
        head_none, body_none = resp_none.split(b"\r\n\r\n", 1)
        self.assertIn(b"200 OK", head_none)
        self.assertIn(b"Cache-Control: no-store", head_none)
        idle_none = json.loads(body_none.decode("utf-8"))
        self.assertEqual(idle_none["active_count"], 0)
        self.assertEqual(idle_none["queued_count"], 0)
        self.assertEqual(idle_none["running"], [])
        self.assertEqual(idle_none["queued"], [])
        self.assertEqual(idle_none["recent"], [])

        class _FakeValidator:
            async def validate(self, *args, **kwargs):
                raise AssertionError("not awaited in synchronous queue unit test")

        submitter = SubmissionManager(self.memory, _FakeValidator(), rate_limit_secs=60.0)
        now = int(time.time())

        # 2. Enqueue two web jobs from distinct IPs and verify FIFO queue positions & sanitized display_repo.
        st1, _, d1, _ = submitter.submit("https://codefloe.com/alice/alpha-runner", "10.0.0.1", now=now)
        self.assertEqual(st1, 202)
        st2, _, d2, _ = submitter.submit("https://github.com/bob/beta-runner", "10.0.0.2", now=now + 5)
        self.assertEqual(st2, 202)
        self.assertEqual(d1["display_repo"], "alice/alpha-runner")
        self.assertEqual(d2["queue_position"], 2)

        # 3. Register a chat-triggered external scan and update its live stage progress.
        chat_id, cb = submitter.begin_external_job("https://github.com/carol/gamma-runner", source="chat", now=now + 10)
        cb("Running deep AI audit", 84)

        resp = handle_request(self.memory, "GET", "/api/queue", submitter=submitter)
        head, body = resp.split(b"\r\n\r\n", 1)
        self.assertIn(b"200 OK", head)
        snap = json.loads(body.decode("utf-8"))
        self.assertEqual(snap["active_count"], 1)
        self.assertEqual(snap["worker_active_count"], 0)
        self.assertEqual(snap["external_active_count"], 1)
        self.assertEqual(snap["stage_total"], 8)
        self.assertEqual(snap["queued_count"], 2)
        self.assertEqual(snap["running"][0]["display_repo"], "carol/gamma-runner")
        self.assertEqual(snap["running"][0]["source"], "chat")
        self.assertEqual(snap["running"][0]["stage"], "Running deep AI audit")
        self.assertEqual(snap["running"][0]["stage_index"], 7)
        self.assertEqual(snap["running"][0]["progress_pct"], 84)
        self.assertFalse(snap["running"][0]["uses_worker_slot"])
        # Ensure raw host URLs and client IPs never leak into /api/queue.
        raw_json = body.decode("utf-8")
        self.assertNotIn("10.0.0.1", raw_json)
        self.assertNotIn("codefloe.com", raw_json)
        self.assertEqual([q["queue_position"] for q in snap["queued"]], [1, 2])
        self.assertEqual([q["display_repo"] for q in snap["queued"]], ["alice/alpha-runner", "bob/beta-runner"])

        # 3b. Following any public id from `/api/queue` into `/api/submit/status` MUST return 404
        # so observers cannot bypass queue sanitization to read raw URLs or raw error strings.
        pub_q1_id = snap["queued"][0]["id"]
        self.assertEqual(pub_q1_id, d1["queue_id"])
        self.assertNotEqual(pub_q1_id, d1["id"])
        probe_resp = handle_request(self.memory, "GET", f"/api/submit/status?id={pub_q1_id}", submitter=submitter)
        self.assertIn(b"404 Not Found", probe_resp.split(b"\r\n\r\n", 1)[0])
        # Submitter's own private id still works on `/api/submit/status`.
        priv_resp = handle_request(self.memory, "GET", f"/api/submit/status?id={d1['id']}", submitter=submitter)
        self.assertIn(b"200 OK", priv_resp.split(b"\r\n\r\n", 1)[0])

        # 4. Finish chat job with a host-leaking error and verify `/api/queue` sanitizes it completely.
        err_id, _ = submitter.begin_external_job("https://codefloe.com/dave/broken-runner", source="chat", now=now + 12)
        submitter.finish_external_job(
            err_id,
            error="codefloe.com API returned HTTP 503 (seed.radicle.xyz ConnectionError)",
            now=now + 15,
        )
        # 4b. Word-boundary sanitization: "451 MB" must NOT be misclassified as DMCA, and "capital" must NOT match API.
        from bot.web_dashboard import _sanitize_public_queue_error
        self.assertEqual(_sanitize_public_queue_error("Repository too large: 451 MB"), "Scan failed")
        self.assertEqual(_sanitize_public_queue_error("Unexpected capital token"), "Scan failed")
        self.assertEqual(_sanitize_public_queue_error("Repository unavailable (HTTP 451)"), "Repository unavailable (DMCA takedown)")

        # 5. Finish first chat job cleanly and confirm it moves into `recent` with report link.
        submitter.finish_external_job(
            chat_id,
            repo_key="github.com/carol/gamma-runner",
            verdict="PASS",
            now=now + 35,
        )
        snap2 = submitter.queue_snapshot(now=now + 40)
        self.assertEqual(snap2["active_count"], 0)
        self.assertEqual(len(snap2["recent"]), 2)
        by_repo = {r["display_repo"]: r for r in snap2["recent"]}
        self.assertEqual(by_repo["carol/gamma-runner"]["status"], "done")
        self.assertEqual(by_repo["carol/gamma-runner"]["verdict"], "PASS")
        self.assertEqual(by_repo["carol/gamma-runner"]["duration_seconds"], 25)
        self.assertTrue(by_repo["carol/gamma-runner"]["report_url"].startswith("/report/"))
        self.assertEqual(by_repo["dave/broken-runner"]["status"], "error")
        self.assertEqual(by_repo["dave/broken-runner"]["error"], "Source host unavailable")
        raw_snap2 = json.dumps(snap2)
        self.assertNotIn("codefloe.com", raw_snap2)
        self.assertNotIn("seed.radicle.xyz", raw_snap2)
        self.assertNotIn("ConnectionError", raw_snap2)
        # Probing the errored job's public queue id on `/api/submit/status` MUST 404 (no leak).
        err_pub_id = by_repo["dave/broken-runner"]["id"]
        err_probe = handle_request(self.memory, "GET", f"/api/submit/status?id={err_pub_id}", submitter=submitter)
        self.assertIn(b"404 Not Found", err_probe.split(b"\r\n\r\n", 1)[0])

        # 6. Orphaned external running job expires automatically after 30 minutes and frees `_active_by_repo`.
        submitter.begin_external_job("https://github.com/eve/stuck-runner", source="chat", now=now + 50)
        snap_before = submitter.queue_snapshot(now=now + 100)
        self.assertEqual(snap_before["external_active_count"], 1)
        snap_expired = submitter.queue_snapshot(now=now + 50 + 1900)
        self.assertEqual(snap_expired["external_active_count"], 0)
        self.assertNotIn("github.com/eve/stuck-runner", submitter._active_by_repo)
        expired_recent = [r for r in snap_expired["recent"] if r["display_repo"] == "eve/stuck-runner"]
        self.assertEqual(len(expired_recent), 1)
        self.assertEqual(expired_recent[0]["status"], "error")
        self.assertEqual(expired_recent[0]["error"], "Scan timed out")

        # 7. Index HTML exposes the accessible queue panel (inert collapsed body, dedicated live region).
        idx_resp = handle_request(self.memory, "GET", "/")
        self.assertIn(b'id="queuePanel"', idx_resp)
        self.assertIn(b'id="queueToggleBtn"', idx_resp)
        self.assertIn(b'id="queueBodyWrap" inert', idx_resp)
        self.assertIn(b'id="queueAnnounce"', idx_resp)
        self.assertIn(b'role="img"', idx_resp)


if __name__ == "__main__":
    unittest.main()
