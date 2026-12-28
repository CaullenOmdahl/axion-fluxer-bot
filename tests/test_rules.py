"""Unit tests for Layer 1 deterministic rules and StrikeStore escalation."""

import os
import tempfile
import unittest

from bot.rules import (
    ACTION_ALLOW,
    ACTION_CHECK_AI,
    ACTION_DELETE_SEVERE,
    ACTION_DELETE_STRIKE,
    evaluate_message,
)
from bot.strikes import StrikeStore


class TestRulesFilter(unittest.TestCase):
    def test_magnet_link_blocked_severely(self):
        res = evaluate_message(
            "grab it here magnet:?xt=urn:btih:0123456789abcdef",
            [],
            is_staff=False,
            is_contributor=False,
        )
        self.assertEqual(res.action, ACTION_DELETE_SEVERE)

    def test_explicit_warez_request_blocked_severely(self):
        res = evaluate_message(
            "where can I download the roms and prod.keys?",
            [],
            is_staff=False,
            is_contributor=False,
        )
        self.assertEqual(res.action, ACTION_DELETE_SEVERE)

    def test_file_locker_and_shortener_blocked_even_for_contributors(self):
        for url in ("https://mega.nz/file/abc", "https://bit.ly/3xyz", "https://1fichier.com/?abc"):
            res = evaluate_message(f"check {url}", [], is_staff=False, is_contributor=True)
            self.assertEqual(res.action, ACTION_DELETE_SEVERE, f"expected block for {url}")

    def test_torrent_attachment_blocked_for_contributors(self):
        res = evaluate_message("here", ["build.torrent"], is_staff=False, is_contributor=True)
        self.assertEqual(res.action, ACTION_DELETE_SEVERE)

    def test_binary_attachment_blocked_for_non_contributors(self):
        res = evaluate_message("crash log", ["dump.zip"], is_staff=False, is_contributor=False)
        self.assertEqual(res.action, ACTION_DELETE_STRIKE)

    def test_untrusted_link_blocked_for_non_contributors_allowed_for_contributors(self):
        res_guest = evaluate_message("see https://random-example.org/foo", [], is_staff=False, is_contributor=False)
        self.assertEqual(res_guest.action, ACTION_DELETE_STRIKE)

        res_contrib = evaluate_message("see https://random-example.org/foo", [], is_staff=False, is_contributor=True)
        self.assertEqual(res_contrib.action, ACTION_ALLOW)

    def test_github_and_vulkan_links_allowed_for_everyone(self):
        res = evaluate_message(
            "PR at https://github.com/CaullenOmdahl/Axion and spec https://registry.khronos.org/vulkan/",
            [],
            is_staff=False,
            is_contributor=False,
        )
        self.assertEqual(res.action, ACTION_ALLOW)

    def test_codefloe_codeberg_gitlab_links_allowed_for_everyone(self):
        for url in (
            "https://codefloe.com/owner/project",
            "https://codeberg.org/owner/project",
            "https://gitlab.com/owner/project",
            "https://radicle.network/nodes/oak.radicle.garden/rad%3Az3LpR11DDTA6XyYrPfBAXGt4DGCho",
            "https://app.radicle.xyz/nodes/seed.radicle.xyz/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho",
            "https://builds.dumawtf.com/report/github.com/AxionRuntime/Axion",
        ):
            res = evaluate_message(
                f"Check out {url}",
                [],
                is_staff=False,
                is_contributor=False,
            )
            self.assertEqual(res.action, ACTION_ALLOW, f"expected ALLOW for {url}")

    def test_thin_line_keywords_route_to_ai(self):
        res = evaluate_message(
            "Can we decompile the shader and clean up the output for Axion?",
            [],
            is_staff=False,
            is_contributor=False,
        )
        self.assertEqual(res.action, ACTION_CHECK_AI)

    def test_normal_chat_allowed_without_ai(self):
        res = evaluate_message(
            "Hey everyone! Excited to test Rust builds on Linux.",
            [],
            is_staff=False,
            is_contributor=False,
        )
        self.assertEqual(res.action, ACTION_ALLOW)

    def test_staff_bypass(self):
        res = evaluate_message(
            "Testing blocked link https://mega.nz/file/abc",
            ["sample.exe"],
            is_staff=True,
            is_contributor=True,
        )
        self.assertEqual(res.action, ACTION_ALLOW)


class TestStrikeStore(unittest.TestCase):
    def test_escalation_ladder(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "strikes.db")
            store = StrikeStore(db)
            try:
                e1 = store.record_strike("u1", "Rule 4", "bad link", severity="medium")
                self.assertEqual((e1.strike_count, e1.action), (1, "WARN"))

                e2 = store.record_strike("u1", "Rule 4", "bad link again", severity="medium")
                self.assertEqual((e2.strike_count, e2.action), (2, "TIMEOUT_1H"))

                e3 = store.record_strike("u1", "Rule 4", "third time", severity="medium")
                self.assertEqual((e3.strike_count, e3.action), (3, "BAN"))

                # High severity jumps straight to timeout on strike 1, ban on strike 2
                s1 = store.record_strike("u2", "Rule 1", "magnet link", severity="high")
                self.assertEqual((s1.strike_count, s1.action), (1, "TIMEOUT_1H"))
                s2 = store.record_strike("u2", "Rule 1", "warez domain", severity="high")
                self.assertEqual((s2.strike_count, s2.action), (2, "BAN"))
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
