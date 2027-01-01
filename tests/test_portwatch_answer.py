"""Unit tests for moderator-invoked `!answer` / `!a` PortWatch + Axion DB fusion."""

from __future__ import annotations

import asyncio
import unittest

from bot.memory import MemoryStore
from bot.portwatch_answer import (
    PortWatchFeedCache,
    build_answer_reply,
    detect_macro_slug,
    format_fused_build_summary,
    parse_answer_command,
)


def _sample_pw_cache() -> PortWatchFeedCache:
    cache = PortWatchFeedCache()
    cache.seed_for_test(
        "community.json",
        {
            "updated": "2027-01-01T09:00:00Z",
            "builds": {
                "wingvin": {
                    "name": "WingVIn",
                    "repo": "rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho",
                    "platforms": ["windows"],
                    "gpus": ["amd"],
                    "status": "active",
                    "siteScore": 84.5,
                    "fpsMedian": 42,
                    "reports": 31,
                },
                "mandy": {
                    "name": "Mandy",
                    "repo": "MandyFR/mandy",
                    "platforms": ["windows", "linux"],
                    "gpus": ["amd", "nvidia"],
                    "status": "active",
                    "siteScore": 79.2,
                    "fpsMedian": 36,
                    "reports": 48,
                },
                "tequila": {
                    "name": "Tequila",
                    "repo": "recompdev/tequila",
                    "platforms": ["windows"],
                    "gpus": ["nvidia"],
                    "status": "nuked",
                    "siteScore": 70.0,
                    "fpsMedian": 30,
                    "reports": 10,
                },
            },
        },
    )
    cache.seed_for_test(
        "tracker.json",
        {
            "efforts": [
                {
                    "id": "wingvin",
                    "name": "WingVIn",
                    "repo": "rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho",
                    "summary": "Windows AMD-only port hosted on Radicle.",
                }
            ],
            "nukedBuilds": [
                {
                    "name": "Tequila",
                    "repo": "recompdev/tequila",
                    "at": "2026-12-30T12:00:00Z",
                    "cause": "crypto token promotion",
                }
            ],
            "flagged": [],
            "candidates": [
                {
                    "name": "EngineHook",
                    "repo": "example/enginehook",
                    "status": "pending",
                }
            ],
            "dmca": [],
        },
    )
    cache.seed_for_test("mods.json", {"mods": []})
    return cache


class _FakeProvenance:
    def load_materialized_builds(self) -> dict[str, dict]:
        return {
            "github.com/mandyfr/mandy": {
                "novel_pct": 37.0,
                "primary_origin": "git.gtahub.st/trustno1/darner",
            },
            "rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho": {
                "novel_pct": 14.1,
                "primary_origin": "rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b",
            },
        }


class PortWatchAnswerTests(unittest.TestCase):
    def test_parse_answer_command_variants(self) -> None:
        # External guild requires mention
        self.assertIsNone(parse_answer_command("!a tequila", "123", require_mention=True))
        p = parse_answer_command("<@123> !a tequila", "123", require_mention=True)
        self.assertIsNotNone(p)
        assert p is not None
        self.assertEqual((p.action, p.slug), ("answer", "tequila"))

        p2 = parse_answer_command("@Axion !answer", "123", require_mention=True)
        assert p2 is not None
        self.assertEqual((p2.action, p2.slug, p2.text), ("answer", "", ""))

        p3 = parse_answer_command("!a set crypto Donations fine; memecoins not allowed.", "123", require_mention=False)
        assert p3 is not None
        self.assertEqual(p3.action, "set")
        self.assertEqual(p3.slug, "crypto")
        self.assertIn("memecoins", p3.text)

        p4 = parse_answer_command("@Axion !a list", "123", require_mention=True)
        assert p4 is not None
        self.assertEqual(p4.action, "list")

        p5 = parse_answer_command("!a del custom", "123", require_mention=False)
        assert p5 is not None
        self.assertEqual((p5.action, p5.slug), ("del", "custom"))

    def test_detect_macro_slug_hits_common_questions(self) -> None:
        self.assertEqual(detect_macro_slug("best for rtx 5060 8gb gpu?"), "8gb")
        self.assertEqual(detect_macro_slug("Whats the best build right now for nvidia?"), "best")
        self.assertEqual(detect_macro_slug("Why tequila got removed from pw?"), "tequila")
        self.assertEqual(detect_macro_slug("why aren't crypto memecoins allowed if donations are?"), "crypto")
        self.assertEqual(detect_macro_slug("vodka-continued is dead? codefloe is 404"), "vodka")
        self.assertEqual(detect_macro_slug("are gifs special permission?"), "roles")
        self.assertEqual(detect_macro_slug("VIrage doesn't support this build, how do I test?"), "virage")

    def test_live_best_builds_fused_with_axion_provenance(self) -> None:
        cache = _sample_pw_cache()
        prov = _FakeProvenance()
        # NVIDIA filter should exclude AMD-only WingVIn and nuked Tequila, leaving Mandy + its Axion novel%
        reply = asyncio.run(
            build_answer_reply(
                question_text="what is the best build for nvidia windows?",
                pw_cache=cache,
                provenance=prov,
            )
        )
        self.assertIn("Mandy", reply)
        self.assertIn("Novel `37.0%`", reply)
        self.assertIn("builds.dumawtf.com/report/github.com/mandyfr/mandy", reply)
        self.assertNotIn("WingVIn", reply)
        self.assertNotIn("Tequila", reply)

    def test_fused_build_summary_combines_portwatch_and_axion(self) -> None:
        cache = _sample_pw_cache()
        prov = _FakeProvenance()
        card = format_fused_build_summary("wingvin", cache, None, prov)
        self.assertIn("WingVIn", card)
        self.assertIn("Lab Score `84.5`", card)
        self.assertIn("Novel `14.1%`", card)
        self.assertIn("builds.dumawtf.com/report/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho", card)

        teq = format_fused_build_summary("tequila", cache, None, prov)
        self.assertIn("Removed (crypto token promotion", teq)

    def test_custom_macro_persistence_override(self) -> None:
        mem = MemoryStore(":memory:")
        try:
            mem.upsert_answer_macro("crypto", "Crypto Policy", "Custom mod wording here.", updated_by="owner")
            cache = _sample_pw_cache()
            reply = asyncio.run(build_answer_reply(slug="crypto", pw_cache=cache, memory=mem))
            self.assertIn("Custom mod wording here.", reply)
            self.assertTrue(mem.delete_answer_macro("crypto"))
            reply2 = asyncio.run(build_answer_reply(slug="crypto", pw_cache=cache, memory=mem))
            self.assertIn("Voluntary **donations**", reply2)
        finally:
            mem.close()


if __name__ == "__main__":
    unittest.main()
