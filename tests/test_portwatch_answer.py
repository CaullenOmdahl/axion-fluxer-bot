"""Unit tests for moderator-invoked `!answer` / `!a` PortWatch + Axion DB fusion."""

from __future__ import annotations

import asyncio
import unittest

from bot.memory import MemoryStore
from bot.pipeline_knowledge import select_pipeline_knowledge
from bot.portwatch_answer import (
    PortWatchFeedCache,
    RepoReadmeCache,
    build_answer_reply,
    build_self_invoke_roast,
    detect_macro_slug,
    distill_qa_pairs_with_toxicity_filter,
    format_fused_build_summary,
    is_roast_exempt,
    parse_answer_command,
    readme_candidate_urls,
)
from bot.repo_ledger import seed_curated_ledger_entries
from bot.web_dashboard import SubmissionManager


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
        self.assertEqual(detect_macro_slug("Where can I find the download of tequila"), "tequila")
        self.assertIsNone(detect_macro_slug("you wont link ports to gtahub?"))
        self.assertEqual(detect_macro_slug("how do I get my build listed on portwatch?"), "listing")
        self.assertEqual(detect_macro_slug("why aren't crypto memecoins allowed if donations are?"), "crypto")
        self.assertEqual(detect_macro_slug("vodka-continued is dead? codefloe is 404"), "vodka")
        self.assertEqual(detect_macro_slug("are gifs special permission?"), "roles")
        self.assertEqual(detect_macro_slug("VIrage doesn't support this build, how do I test?"), "virage")
        self.assertEqual(detect_macro_slug("what is CNF 2.0?"), "cnf")
        self.assertEqual(detect_macro_slug("where do I get CNF / CNF's Fluxer link?"), "cnf")
        self.assertEqual(detect_macro_slug("does CNF support keyboard and mouse?"), "cnf")

    def test_cnf_macro_and_unvalidated_ledger_card(self) -> None:
        mem = MemoryStore(":memory:")
        try:
            seed_curated_ledger_entries(mem)
            cache = _sample_pw_cache()
            reply = asyncio.run(build_answer_reply(slug="cnf", pw_cache=cache, memory=mem))
            self.assertIn("CNF (Closed-Source Binary Build)", reply)
            self.assertIn("Fluxer server", reply)
            self.assertIn("UNVALIDATED", reply)
            self.assertIn("builds.dumawtf.com/report/direct/cnf", reply)
            self.assertNotIn("https://fluxer", reply)

            card = format_fused_build_summary("cnf", cache, mem, None)
            self.assertIn("**CNF**", card)
            self.assertIn("Verdict `UNVALIDATED`", card)
            self.assertIn("builds.dumawtf.com/report/direct/cnf", card)
        finally:
            mem.close()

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

    def test_harvest_toxicity_and_shitpost_filter_and_deepseek_synthesis(self) -> None:
        import json

        class _FakeDeepSeek:
            enabled = True

            async def _chat(self, sys_prompt: str, user_content: str, *, json_mode: bool = False, **kwargs) -> str:
                if json_mode:
                    return json.dumps(
                        {
                            "results": [
                                {
                                    "id": "m1",
                                    "accept": False,
                                    "reject_reason": "shitpost",
                                    "topic": "tequila",
                                    "clean_question": "",
                                    "clean_answer": "",
                                    "confidence": "low",
                                },
                                {
                                    "id": "m2",
                                    "accept": False,
                                    "reject_reason": "toxic",
                                    "topic": "virage",
                                    "clean_question": "",
                                    "clean_answer": "",
                                    "confidence": "low",
                                },
                                {
                                    "id": "m3",
                                    "accept": True,
                                    "reject_reason": "",
                                    "topic": "enginehook",
                                    "clean_question": "Why is EngineHook not listed on PortWatch?",
                                    "clean_answer": "EngineHook was kept off PortWatch because the developer tried to bypass the nomination process using alt accounts.",
                                    "confidence": "high",
                                },
                            ]
                        }
                    )
                # Synthesis call: verify learned_qa was injected into the prompt
                assert "bypass the nomination process" in user_content
                return "EngineHook is not listed on PortWatch because its developer attempted to bypass the nomination process."

        cands = [
            {"id": "m1", "author": "mod1", "question": "can i talk about tequila here", "reply": "They turn you into a golden eagle for that"},
            {"id": "m2", "author": "mod2", "question": "why was my report deleted", "reply": "learn to read idiot, stop ruining our data"},
            {"id": "m3", "author": "nullishcat", "question": "why is enginehook not on portwatch?", "reply": "dev tried to workaround the nomination process using alts"},
        ]
        fake_ds = _FakeDeepSeek()
        accepted, rejects = asyncio.run(distill_qa_pairs_with_toxicity_filter(cands, fake_ds))
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0]["topic"], "enginehook")
        self.assertEqual(rejects["shitpost"], 1)
        self.assertEqual(rejects["toxic"], 1)

        mem = MemoryStore(":memory:")
        try:
            mem.upsert_learned_qa(
                guild_id="1576681696193949697",
                topic=accepted[0]["topic"],
                question=accepted[0]["question"],
                answer=accepted[0]["answer"],
                source_author=accepted[0]["source_author"],
                source_msg_id=accepted[0]["source_msg_id"],
                confidence=accepted[0]["confidence"],
            )
            cache = _sample_pw_cache()
            out = asyncio.run(
                build_answer_reply(
                    question_text="why is enginehook not on portwatch?",
                    pw_cache=cache,
                    memory=mem,
                    deepseek=fake_ds,
                )
            )
            self.assertIn("bypass the nomination process", out)
        finally:
            mem.close()

    def test_parse_harvest_and_qa_commands(self) -> None:
        p1 = parse_answer_command("@Axion !a harvest 48", "123", require_mention=True)
        assert p1 is not None
        self.assertEqual((p1.action, p1.slug), ("harvest", "48"))

        p2 = parse_answer_command("!a qa list", "123", require_mention=False)
        assert p2 is not None
        self.assertEqual(p2.action, "qa_list")

        p3 = parse_answer_command("!a qa del 7", "123", require_mention=False)
        assert p3 is not None
        self.assertEqual((p3.action, p3.slug), ("qa_del", "7"))

    def test_fallback_attaches_only_detected_topic_and_suppresses_urls(self) -> None:
        cache = _sample_pw_cache()
        reply = asyncio.run(
            build_answer_reply(
                question_text="best runner other than pengvin rn? also why did tequila get taken down?",
                pw_cache=cache,
            )
        )
        self.assertIn("Tequila", reply)
        self.assertNotIn("PengVIn", reply)
        self.assertIn("<https://portwatch-vi.xyz>", reply)

    def test_hardware_specific_recommendations(self) -> None:
        cache = _sample_pw_cache()
        prov = _FakeProvenance()

        # 1. GT 1030 -> honest below-min-specs answer, NOT AMD builds
        r_1030 = asyncio.run(
            build_answer_reply(
                question_text="Ryzen 3 1200 Gt 1030 what build should I play",
                pw_cache=cache,
                provenance=prov,
            )
        )
        self.assertIn("below realistic minimum specs", r_1030)
        self.assertNotIn("WingVIn", r_1030)

        # 2. RX 6400 4GB -> honest below-min-specs answer, NOT generic 8GB blurb
        r_6400 = asyncio.run(
            build_answer_reply(
                question_text="what build can I run with a I7-3770 + RX6400 4GB + 16GB RAM?",
                pw_cache=cache,
                provenance=prov,
            )
        )
        self.assertIn("below realistic minimum specs", r_6400)

        # 3. Ryzen 7 9800x3d + 9070xt -> recognized as capable AMD GPU, recommends WingVIn
        r_9070 = asyncio.run(
            build_answer_reply(
                question_text="Ryzen 7 9800x3d 9070xt 32gb ddr5 what build do i play",
                pw_cache=cache,
                provenance=prov,
            )
        )
        self.assertIn("AMD", r_9070)
        self.assertIn("WingVIn", r_9070)

    def test_self_invoke_roast_and_vip_exemptions(self) -> None:
        self.assertTrue(is_roast_exempt("4lwayz"))
        self.assertTrue(is_roast_exempt("4lways"))
        self.assertTrue(is_roast_exempt("nullishcat"))
        self.assertTrue(is_roast_exempt("Nullish"))
        self.assertFalse(is_roast_exempt("Caullen"))
        self.assertFalse(is_roast_exempt("Holo143"))
        roast = asyncio.run(build_self_invoke_roast("Holo143", "what build do i play", deepseek=None))
        self.assertTrue(len(roast) > 20)
        emoji_roast = asyncio.run(
            build_self_invoke_roast("Ftaj", "im I a goyim", deepseek=None, trigger="📘")
        )
        self.assertIn("Ftaj", emoji_roast)
        self.assertIn("📘", emoji_roast)

        class _FakeDeepSeek:
            enabled = True

            def __init__(self) -> None:
                self.sys_prompt = ""
                self.user_content = ""

            async def _chat(self, sys_prompt: str, user_content, **kwargs) -> str:
                self.sys_prompt = sys_prompt
                self.user_content = user_content
                return "Ftaj really summoned a bot on his own banger of a post. Bold."

        fake = _FakeDeepSeek()
        harsh = asyncio.run(build_self_invoke_roast("Ftaj", "im I a goyim", fake, trigger="📘"))
        self.assertIn("📘", fake.sys_prompt)
        self.assertIn("📘", fake.user_content)
        self.assertIn("Ftaj", harsh)

    def test_answer_reads_attached_screenshot(self) -> None:
        class _FakeFluxer:
            async def download_attachment(self, att: dict, **kwargs):
                # Minimal valid PNG header bytes
                return (b"\x89PNG\r\n\x1a\n" + b"\x00" * 32, "image/png")

        captured: list = []

        class _FakeVisionDeepSeek:
            enabled = True

            async def _chat(self, sys_prompt: str, user_content, **kwargs) -> str:
                captured.append(user_content)
                return "That screenshot shows a Vulkan out-of-memory error; try a Series S target."

        cache = _sample_pw_cache()
        out = asyncio.run(
            build_answer_reply(
                question_text="",
                raw_attachments=[{"filename": "crash.png", "url": "https://cdn.example/crash.png", "content_type": "image/png", "size": 40}],
                fluxer=_FakeFluxer(),
                pw_cache=cache,
                deepseek=_FakeVisionDeepSeek(),
            )
        )
        self.assertIn("Vulkan out-of-memory", out)
        self.assertEqual(len(captured), 1)
        self.assertIsInstance(captured[0], list)
        self.assertEqual(captured[0][1]["type"], "image_url")
        self.assertTrue(captured[0][1]["image_url"]["url"].startswith("data:image/png;base64,"))

    def test_three_letter_exact_build_lookup(self) -> None:
        class _ProvXcl:
            def load_materialized_builds(self) -> dict[str, dict]:
                return {"github.com/ivall/xcl": {"novel_pct": 100.0, "primary_origin": ""}}

        cache = _sample_pw_cache()
        reply = asyncio.run(
            build_answer_reply(
                question_text="Is XCL original code?",
                pw_cache=cache,
                provenance=_ProvXcl(),
            )
        )
        self.assertIn("Novel `100.0%`", reply)
        self.assertIn("builds.dumawtf.com/report/github.com/ivall/xcl", reply)

    def test_top_builds_ranks_by_lab_score_not_raw_fps(self) -> None:
        cache = PortWatchFeedCache()
        cache.seed_for_test(
            "community.json",
            {
                "builds": {
                    "sixmoon2": {
                        "name": "sixmoon2",
                        "status": "testing",
                        "fpsMedian": 39.9,
                        "reports": 4,
                        "lab": {"score": 0, "playable": False},
                    },
                    "vdl-fsr": {
                        "name": "VDL-FSR",
                        "status": "testing",
                        "gpus": ["AMD"],
                        "platforms": ["Windows"],
                        "fpsMedian": 42.0,
                        "reports": 17,
                        "lab": {"score": 30.0, "playable": True},
                    },
                    "wingvin": {
                        "name": "WingVIn",
                        "status": "testing",
                        "gpus": ["AMD"],
                        "platforms": ["Windows"],
                        "fpsMedian": 41.0,
                        "reports": 31,
                        "lab": {"score": 97.2, "playable": True},
                    },
                    "pengvin": {
                        "name": "PengVIn",
                        "status": "testing",
                        "fpsMedian": 39.5,
                        "reports": 314,
                        "lab": {"score": 98.6, "playable": True},
                    },
                }
            },
        )
        top = cache.top_builds(limit=3)
        names = [b["name"] for b in top]
        self.assertEqual(names, ["PengVIn", "WingVIn", "VDL-FSR"])
        self.assertNotIn("sixmoon2", names)

    def test_pipeline_knowledge_selects_relevant_sections(self) -> None:
        sh = select_pipeline_knowledge("Why can't devs precompile shaders for us to use?")
        self.assertIn("Shader Translation", sh)
        self.assertIn("ISA", sh)

        fg = select_pipeline_knowledge("How do I enable DLSS frame generation on my RTX 3080?")
        self.assertIn("RTX 30-series", fg)
        self.assertIn("OptiScaler", fg)

        wv = select_pipeline_knowledge("I tried PengVIn on Linux NVIDIA and got water and reflection glitches")
        self.assertIn("Wave64", wv)
        self.assertIn("RADV", wv)

        sc = select_pipeline_knowledge("Guy in DMs is begging me to download his multiplayer mod exe, is it a scam?")
        self.assertIn("malware/infostealer", sc)

    def test_readme_candidate_urls_all_hosts(self) -> None:
        gh = readme_candidate_urls("https://github.com/MandyFR/mandy", branch="dev")
        self.assertEqual(gh[0], "https://raw.githubusercontent.com/MandyFR/mandy/dev/README.md")

        gl = readme_candidate_urls("https://gitlab.com/foo/bar")
        self.assertEqual(gl[0], "https://gitlab.com/foo/bar/-/raw/main/README.md")

        fg = readme_candidate_urls("https://git.dumawtf.com/axion-dev/boxon")
        self.assertEqual(fg[0], "https://git.dumawtf.com/axion-dev/boxon/raw/branch/main/README.md")

        rad = readme_candidate_urls("rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b@iris.radicle.network")
        self.assertEqual(rad[0], "https://iris.radicle.network/api/v1/repos/rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b")

    def test_cnf_does_not_collide_with_retired_larpcity(self) -> None:
        cache = PortWatchFeedCache()
        cache.seed_for_test(
            "community.json",
            {
                "builds": {
                    "cnf": {
                        "name": "LarpCity",
                        "status": "retired",
                        "fpsMedian": 29.1,
                        "lab": {"score": 0},
                    }
                }
            },
        )
        self.assertEqual(cache.lookup_build("cnf"), {})

    def test_top_builds_retains_null_gpu_os_entries(self) -> None:
        cache = PortWatchFeedCache()
        cache.seed_for_test(
            "community.json",
            {
                "builds": {
                    "pengvin": {
                        "name": "PengVIn",
                        "status": "testing",
                        "gpus": None,
                        "platforms": None,
                        "fpsMedian": 39.5,
                        "reports": 314,
                        "lab": {"score": 98.6, "playable": True},
                    },
                    "darner": {
                        "name": "Darner",
                        "status": "testing",
                        "gpus": None,
                        "platforms": None,
                        "fpsMedian": 30.0,
                        "reports": 90,
                        "lab": {"score": 96.9, "playable": True},
                    },
                    "wingvin": {
                        "name": "WingVIn",
                        "status": "testing",
                        "gpus": ["AMD"],
                        "platforms": ["Windows"],
                        "fpsMedian": 41.0,
                        "reports": 31,
                        "lab": {"score": 97.2, "playable": True},
                    },
                }
            },
        )
        nv_linux = [b["name"] for b in cache.top_builds(gpu="nvidia", os_name="linux", limit=4)]
        self.assertIn("PengVIn", nv_linux)
        self.assertIn("Darner", nv_linux)
        self.assertNotIn("WingVIn", nv_linux)

        nv_win = [b["name"] for b in cache.top_builds(gpu="nvidia", os_name="windows", limit=4)]
        self.assertIn("Darner", nv_win)
        self.assertNotIn("PengVIn", nv_win)
        self.assertNotIn("WingVIn", nv_win)

    def test_stale_report_over_24h_queues_refresh_and_feeds_readme(self) -> None:
        import time

        mem = MemoryStore(":memory:")
        try:
            seed_curated_ledger_entries(mem)
            # Record one stale build (>30h old) and one fresh build (2h old)
            mem.record_ledger_validation(
                repo_key="github.com/mandyfr/mandy",
                display_repo="MandyFR/mandy",
                host="github.com",
                url="https://github.com/MandyFR/mandy",
                verdict="PASS",
                fidelity=95,
                dmca_risk=10,
                novel_pct=35.6,
                license_spdx="MIT",
                branch="main",
                head_sha="abc1234",
            )
            stale_ts = int(time.time()) - (30 * 3600)
            mem._conn.execute(
                "UPDATE repo_ledger SET last_validated_at = ? WHERE repo_key = ?",
                (stale_ts, "github.com/mandyfr/mandy"),
            )
            # Populate validation_cache with compatibility + deep_summary so `_load_cached_report_details` is verified end-to-end.
            import json
            from bot.repo_validator import ValidationReport, _validation_report_to_dict

            rep = ValidationReport(
                repo="MandyFR/mandy",
                host="github.com",
                url="https://github.com/MandyFR/mandy",
                default_branch="main",
                license_spdx="MIT",
                files_scanned=100,
                tree_entries=200,
                deep_summary="Vulkan + DX12 fork with Wave32 lowering and FSR 3 support.",
                compatibility={
                    "os": {"windows": "native", "linux": "native", "macos": "none"},
                    "apis": ["Vulkan", "D3D12"],
                    "shader_pipeline": {"wave32": True},
                    "gpus": {"amd": "targeted", "nvidia": "targeted", "intel": "unverified", "apple": "none"},
                    "upscalers": ["FSR 3"],
                    "min_vram_gb": 8,
                    "series_s_mode": True,
                },
            )
            mem.put_validation_cache(
                cache_key="github.com/mandyfr/mandy@abc1234",
                scope_key="github.com/mandyfr/mandy",
                host="github.com",
                repo="MandyFR/mandy",
                branch="main",
                head_sha="abc1234",
                payload=json.dumps({"report": _validation_report_to_dict(rep)}),
                max_entries=100,
            )
            mem.record_ledger_validation(
                repo_key="github.com/dksus17/suspect",
                display_repo="DKSus17/Suspect",
                host="github.com",
                url="https://github.com/DKSus17/Suspect",
                verdict="PASS",
                fidelity=90,
                dmca_risk=0,
                novel_pct=42.0,
                license_spdx="MIT",
                branch="main",
                head_sha="def5678",
            )
            mem._conn.commit()

            class _FakeValidator:
                async def validate(self, *args, **kwargs):
                    await asyncio.sleep(5.0)

            submitter = SubmissionManager(mem, _FakeValidator())
            # Fresh repo should not queue
            fresh_res = submitter.enqueue_stale_refresh("github.com/dksus17/suspect")
            self.assertFalse(fresh_res["stale"])
            self.assertFalse(fresh_res["queued"])

            # Unvalidated URL-less CNF should never queue
            cnf_res = submitter.enqueue_stale_refresh("direct/cnf")
            self.assertFalse(cnf_res["queued"])

            # DeepSeek grounded path with seeded README + stale Mandy should queue refresh & pass both
            rc = RepoReadmeCache()
            rc.seed_for_test("github.com/mandyfr/mandy", "# Mandy\nSupports FSR 3 and native KBM via TrueKeys.")
            captured_prompts: list[str] = []

            class _CaptureDeepSeek:
                enabled = True

                async def _chat(self, sys_prompt: str, user_content: str, **kwargs) -> str:
                    captured_prompts.append(str(user_content))
                    return "Mandy supports FSR 3 and KBM via TrueKeys. Note: Axion Validator's page is ~30h old and has been queued for refresh."

            cache = _sample_pw_cache()

            async def _run_scenario() -> tuple[str, dict, str]:
                r1 = await build_answer_reply(
                    question_text="Does Mandy support FSR 3 or KBM?",
                    pw_cache=cache,
                    memory=mem,
                    provenance=_FakeProvenance(),
                    deepseek=_CaptureDeepSeek(),
                    submitter=submitter,
                    readme_cache=rc,
                )
                # Second call while job is still in-flight deduplicates cleanly
                dedup = submitter.enqueue_stale_refresh("github.com/mandyfr/mandy")
                # Deterministic explicit build card also includes the >24h advisory
                det = await build_answer_reply(
                    slug="mandy",
                    pw_cache=cache,
                    memory=mem,
                    provenance=_FakeProvenance(),
                    submitter=submitter,
                )
                for t in list(submitter._tasks):
                    t.cancel()
                return r1, dedup, det

            reply, res_dedup, det_reply = asyncio.run(_run_scenario())
            self.assertIn("queued for refresh", reply)
            self.assertEqual(len(captured_prompts), 1)
            self.assertIn("Live project README excerpts", captured_prompts[0])
            self.assertIn("Supports FSR 3 and native KBM via TrueKeys", captured_prompts[0])
            self.assertIn("Wave32", captured_prompts[0])
            self.assertIn("Vulkan/D3D12", captured_prompts[0])
            self.assertIn(">24h", captured_prompts[0])
            self.assertIn("queued it for a background refresh", captured_prompts[0])
            self.assertTrue(res_dedup["queued"])
            self.assertTrue(res_dedup["already_queued"])
            self.assertIn(">24h", det_reply)
            self.assertIn("already queued", det_reply)
        finally:
            mem.close()

    def test_followup_question_resolves_build_from_replied_parent_context(self) -> None:
        cache = _sample_pw_cache()
        rc = RepoReadmeCache()
        rc.seed_for_test("github.com/mandyfr/mandy", "# Mandy\nKeyboard and mouse works out of the box.")
        captured: list[str] = []

        class _CaptureDeepSeek:
            enabled = True

            async def _chat(self, sys_prompt: str, user_content: str, **kwargs) -> str:
                captured.append(str(user_content))
                return "Yes, Mandy's README notes KBM works out of the box."

        out = asyncio.run(
            build_answer_reply(
                question_text="Does it have KBM support?",
                context_lines=["[Replied-to message] alice: Have you guys tried Mandy yet?"],
                pw_cache=cache,
                provenance=_FakeProvenance(),
                deepseek=_CaptureDeepSeek(),
                readme_cache=rc,
            )
        )
        self.assertIn("Mandy", out)
        self.assertEqual(len(captured), 1)
        self.assertIn("Mandy", captured[0])
        self.assertIn("Keyboard and mouse works out of the box", captured[0])

    def test_chat_outputs_strip_all_source_hosts_and_direct_repo_urls(self) -> None:
        from bot.repo_validator import ValidationReport, format_lineage_embed, format_validation_embed, format_validation_short
        from bot.source_sanitize import sanitize_chat_sources, sanitize_embed_sources, strip_repo_source_label

        self.assertEqual(strip_repo_source_label("git.gtahub.st/skodar/cointosser"), "skodar/cointosser")
        self.assertEqual(strip_repo_source_label("https://codefloe.com/ClemEsBot1/vodka-continued"), "ClemEsBot1/vodka-continued")
        self.assertEqual(strip_repo_source_label("https://github.com/shadder6/SHADDER"), "shadder6/SHADDER")
        self.assertEqual(strip_repo_source_label("WingVIn (rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho)"), "WingVIn")
        self.assertEqual(strip_repo_source_label("rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b"), "PengVIn")

        cleaned = sanitize_chat_sources(
            "Check https://github.com/shadder6/SHADDER and git.gtahub.st/skodar/cointosser and "
            "[vodka](https://codefloe.com/ClemEsBot1/vodka-continued). "
            "Precedent: [dmca](https://github.com/github/dmca/blob/master/2026/12/2026-12-22-take-two.md). "
            "Report: https://builds.dumawtf.com/report/github.com/shadder6/shadder"
        )
        self.assertIn("shadder6/SHADDER", cleaned)
        self.assertIn("skodar/cointosser", cleaned)
        self.assertIn("github.com/github/dmca/", cleaned)
        self.assertIn("[Axion report](<https://builds.dumawtf.com/report/github.com/shadder6/shadder>)", cleaned)
        self.assertNotIn("https://github.com/shadder6", cleaned)
        self.assertNotIn("codefloe.com", cleaned)
        self.assertNotIn("git.gtahub.st", cleaned)
        scrubbed_hub = sanitize_chat_sources("PortWatch does not link to GTA Hub or gtahub.st.")
        self.assertNotIn("gta hub", scrubbed_hub.lower())
        self.assertNotIn("gtahub", scrubbed_hub.lower())

        # Validation embed never sets `url` to GitHub/Codefloe/gtahub
        rep = ValidationReport(
            repo="shadder6/SHADDER",
            host="github.com",
            url="https://github.com/shadder6/SHADDER",
            default_branch="main",
            license_spdx="GPL-3.0",
            files_scanned=100,
            tree_entries=100,
        )
        emb = format_validation_embed(rep)
        self.assertNotIn("url", emb)
        short = format_validation_short(rep, report_url="https://builds.dumawtf.com/report/github.com/shadder6/shadder")
        self.assertEqual(short.get("url"), "https://builds.dumawtf.com/report/github.com/shadder6/shadder")

        # Lineage embed strips git.gtahub.st / git.larpcity.xyz and merges duplicate larpcity/larp slices
        lin = format_lineage_embed(
            {
                "repo_id": "github.com/shadder6/shadder",
                "denom_tokens": 1000,
                "novel_tokens": 100,
                "novel_pct": 10.0,
                "lineage_state": "indeterminate_co_origin",
                "primary_parent_repo_id": "git.gtahub.st/skodar/cointosser",
                "slices": [
                    {"id": "original", "role": "original", "tokens": 100, "pct": 10.0},
                    {"id": "git.gtahub.st/skodar/cointosser", "label": "git.gtahub.st/skodar/cointosser", "role": "co_origin", "tokens": 500, "pct": 50.0},
                    {"id": "github.com/larpcity/larp", "label": "github.com/larpcity/larp", "role": "co_origin", "tokens": 300, "pct": 30.0},
                    {"id": "git.larpcity.xyz/larpcity/larp", "label": "git.larpcity.xyz/larpcity/larp", "role": "co_origin", "tokens": 100, "pct": 10.0},
                ],
            },
            display_repo="shadder6/SHADDER",
            repo_url="https://github.com/shadder6/SHADDER",
            report_url="https://builds.dumawtf.com/report/github.com/shadder6/shadder",
        )
        comp_val = lin["fields"][0]["value"]
        self.assertNotIn("git.gtahub.st", comp_val)
        self.assertNotIn("git.larpcity.xyz", comp_val)
        self.assertIn("**skodar/cointosser**", comp_val)
        self.assertIn("**larpcity/larp**", comp_val)
        self.assertEqual(comp_val.count("**larpcity/larp**"), 1)
        self.assertIn("40.0%", comp_val)
        self.assertNotIn("git.gtahub.st", lin["description"])

        # sanitize_embed_sources strips legacy embed `url` pointing to github/codefloe/gtahub
        legacy = sanitize_embed_sources(
            {
                "title": "WingVIn (rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho) (main)",
                "url": "https://app.radicle.xyz/nodes/oak.radicle.garden/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho",
                "fields": [{"name": "Full Report", "value": "[View full audit report](https://builds.dumawtf.com/report/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho)"}],
            },
            report_url="https://builds.dumawtf.com/report/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho",
        )
        self.assertEqual(legacy["title"], "WingVIn (main)")
        self.assertEqual(legacy["url"], "https://builds.dumawtf.com/report/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho")

    def test_fuzzy_build_lookup_and_token_counts_in_prompt(self) -> None:
        class _ProvBiza:
            def load_materialized_builds(self) -> dict[str, dict]:
                return {
                    "github.com/bizarelli22/bizarelli-tunga-automoveis-bta6": {
                        "novel_pct": 6.7,
                        "novel_tokens": 156088,
                        "denom_tokens": 2316490,
                        "primary_origin": "github.com/larpcity/larp",
                    }
                }

        captured: list[str] = []

        class _CaptureDS:
            enabled = True

            async def _chat(self, sys_prompt: str, user_content: str, **kwargs) -> str:
                captured.append(str(user_content))
                return "Bizarelli has 156,088 novel tokens (~6.7%)."

        cache = _sample_pw_cache()
        out = asyncio.run(
            build_answer_reply(
                question_text="Can you check bizzarelli's code for 900,000 commits per novel line?",
                pw_cache=cache,
                provenance=_ProvBiza(),
                deepseek=_CaptureDS(),
            )
        )
        self.assertIn("156,088", out)
        self.assertEqual(len(captured), 1)
        self.assertIn("156,088", captured[0])
        self.assertIn("2,316,490", captured[0])
        self.assertIn("Novel `6.7%`", captured[0])

    def test_unrelated_build_macros_not_injected_into_generic_safety_question(self) -> None:
        captured: list[str] = []

        class _CaptureDS:
            enabled = True

            async def _chat(self, sys_prompt: str, user_content: str, **kwargs) -> str:
                captured.append(str(user_content))
                return "Check PortWatch for vetted builds."

        cache = _sample_pw_cache()
        asyncio.run(
            build_answer_reply(
                question_text="what would be a safe and good port right now?",
                pw_cache=cache,
                deepseek=_CaptureDS(),
            )
        )
        self.assertEqual(len(captured), 1)
        self.assertNotIn("[cnf]", captured[0])
        self.assertNotIn("[tequila]", captured[0])
        self.assertNotIn("[enginehook]", captured[0])
        self.assertIn("[scam]", captured[0])

    def test_answer_guild_tools_unbiased_staff_sampling_and_no_refusal_prompt(self) -> None:
        import datetime as dt
        import json
        from bot.portwatch_answer import _build_answer_guild_tools

        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()

        class _FakeFluxer:
            async def list_guild_roles(self, guild_id: str) -> list[dict]:
                return [
                    {"id": "r_admin", "name": "Admin"},
                    {"id": "r_mod", "name": "Moderator"},
                    {"id": "r_moddev", "name": "Mod Developer"},
                    {"id": "r_member", "name": "Member"},
                ]

            async def list_all_members(self, guild_id: str) -> list[dict]:
                return [
                    {"user": {"id": "u1", "username": "mod_calm", "global_name": "CalmMod"}, "roles": ["r_mod"]},
                    {"user": {"id": "u2", "username": "admin_spicy", "global_name": "SpicyAdmin"}, "roles": ["r_admin"]},
                    {"user": {"id": "u3", "username": "bot_acc", "bot": True}, "roles": ["r_admin"]},
                    {"user": {"id": "u4", "username": "regular_user"}, "roles": ["r_member"]},
                    {"user": {"id": "u5", "username": "game_modder"}, "roles": ["r_moddev"]},
                ]

            async def read(self, path: str, **params):
                if path.endswith("/channels"):
                    return [
                        {"id": "c_pub", "name": "general", "type": 0, "permission_overwrites": []},
                        {"id": "c_priv", "name": "mod-chat", "type": 0, "permission_overwrites": []},
                        {
                            "id": "c_deny",
                            "name": "secret",
                            "type": 0,
                            "permission_overwrites": [{"id": "g1", "deny": str(0x400)}],
                        },
                    ]
                if "/channels/c_pub/messages" in path:
                    return [
                        {"id": "m1", "author": {"id": "u1", "username": "mod_calm"}, "content": "Please check #faq for setup.", "timestamp": now_iso},
                        {"id": "m2", "author": {"id": "u2", "username": "admin_spicy"}, "content": "What a stupid dumbass take lol", "timestamp": now_iso},
                        {"id": "m3", "author": {"id": "u2", "username": "admin_spicy"}, "content": "STOP SPAMMING THAT RIGHT NOW", "timestamp": now_iso},
                        {"id": "m4", "author": {"id": "u4", "username": "regular_user"}, "content": "fuck this", "timestamp": now_iso},
                    ]
                return []

            async def search_messages(
                self,
                guild_id: str,
                *,
                author_ids=None,
                content=None,
                channel_ids=None,
                hits_per_page=25,
                page=1,
            ):
                if page > 1:
                    return {"messages": [], "total": 0}
                uid = (author_ids or [""])[0]
                if uid == "u1":
                    return {
                        "total": 120,
                        "messages": [
                            {"id": "m1", "channel_id": "c_pub", "author": {"id": "u1", "username": "mod_calm"}, "content": "Please check #faq for setup.", "timestamp": now_iso},
                        ],
                    }
                if uid == "u2":
                    return {
                        "total": 340,
                        "messages": [
                            {"id": "m2", "channel_id": "c_pub", "author": {"id": "u2", "username": "admin_spicy"}, "content": "What a stupid dumbass take lol", "timestamp": now_iso},
                            {"id": "m3", "channel_id": "c_pub", "author": {"id": "u2", "username": "admin_spicy"}, "content": "STOP SPAMMING THAT RIGHT NOW", "timestamp": now_iso},
                            {"id": "m_priv", "channel_id": "c_priv", "author": {"id": "u2", "username": "admin_spicy"}, "content": "private staff secret fuck", "timestamp": now_iso},
                        ],
                    }
                if uid == "u4":
                    return {
                        "total": 12,
                        "messages": [
                            {"id": "m4", "channel_id": "c_pub", "author": {"id": "u4", "username": "regular_user"}, "content": "fuck this", "timestamp": now_iso},
                        ],
                    }
                if not uid and content:
                    return {
                        "total": 1,
                        "messages": [
                            {"id": "m4", "channel_id": "c_pub", "author": {"id": "u4", "username": "regular_user"}, "content": "fuck this", "timestamp": now_iso},
                        ],
                    }
                return {"messages": [], "total": 0}

        tools, exec_tool = _build_answer_guild_tools(_FakeFluxer(), "g1")
        tool_names = [t["function"]["name"] for t in tools]
        self.assertEqual(
            tool_names,
            [
                "list_guild_staff",
                "sample_staff_messages",
                "search_user_messages",
                "read_public_channel_recent",
                "read_message_context",
                "query_portwatch_builds",
                "search_gpu_benchmarks",
                "read_bot_source",
            ],
        )

        staff_out = json.loads(asyncio.run(exec_tool("list_guild_staff", {})))
        self.assertEqual(staff_out["staff_count"], 2)
        self.assertEqual([s["username"] for s in staff_out["staff"]], ["admin_spicy", "mod_calm"])

        sample_out = json.loads(asyncio.run(exec_tool("sample_staff_messages", {"pages_per_staff": 2})))
        self.assertEqual(sample_out["method"], "search_messages")
        self.assertEqual(sample_out["staff_stats"][0]["username"], "admin_spicy")
        self.assertEqual(sample_out["staff_stats"][0]["sampled_public_messages"], 2)
        self.assertEqual(sample_out["staff_stats"][0]["profanity_or_insult_hits"], 1)
        self.assertEqual(sample_out["staff_stats"][0]["caps_shout_msgs"], 1)
        self.assertEqual(sample_out["staff_stats"][1]["username"], "mod_calm")
        self.assertEqual(sample_out["staff_stats"][1]["profanity_or_insult_hits"], 0)

        user_search = json.loads(asyncio.run(exec_tool("search_user_messages", {"username": "spicy"})))
        self.assertEqual(user_search["public_hits_returned"], 2)
        self.assertNotIn("profanity_or_insult_hits", user_search)
        self.assertTrue(all("private staff secret" not in m for m in user_search["messages"]))

        # Opt-in profanity stats when explicitly requested for toxicity checks.
        user_prof = json.loads(
            asyncio.run(exec_tool("search_user_messages", {"username": "spicy", "include_profanity_stats": True}))
        )
        self.assertEqual(user_prof["profanity_or_insult_hits"], 1)

        # Any non-staff member can also be looked up by username, and server-wide keyword search works without username.
        non_staff = json.loads(asyncio.run(exec_tool("search_user_messages", {"username": "regular_user"})))
        self.assertEqual(non_staff["public_hits_returned"], 1)
        self.assertNotIn("profanity_or_insult_hits", non_staff)
        kw_only = json.loads(asyncio.run(exec_tool("search_user_messages", {"query": "fuck"})))
        self.assertEqual(kw_only["public_hits_returned"], 1)
        self.assertIn("regular_user:", kw_only["messages"][0])

        # Private channels must never be readable via read_public_channel_recent or read_message_context.
        priv_out = json.loads(asyncio.run(exec_tool("read_public_channel_recent", {"channel_name": "mod-chat"})))
        self.assertIn("error", priv_out)
        priv_ctx = json.loads(
            asyncio.run(exec_tool("read_message_context", {"channel_id": "c_priv", "message_id": "9001"}))
        )
        self.assertIn("error", priv_ctx)
        pub_ctx = json.loads(
            asyncio.run(exec_tool("read_message_context", {"channel_id": "c_pub", "message_id": "9001", "limit": 5}))
        )
        self.assertEqual(pub_ctx["channel"], "#general")
        self.assertGreaterEqual(pub_ctx["count"], 1)

        # read_bot_source must allow tracked bot/*.py files and block private notes / secrets.
        src_list = json.loads(asyncio.run(exec_tool("read_bot_source", {})))
        self.assertIn("bot/portwatch_answer.py", src_list["files"])
        self.assertNotIn("bot/owner_notes.md", src_list["files"])
        blocked = json.loads(asyncio.run(exec_tool("read_bot_source", {"path": "bot/owner_notes.md"})))
        self.assertIn("error", blocked)
        blocked_env = json.loads(asyncio.run(exec_tool("read_bot_source", {"path": ".env"})))
        self.assertIn("error", blocked_env)
        src_read = json.loads(
            asyncio.run(exec_tool("read_bot_source", {"path": "bot/portwatch_answer.py", "start_line": 1, "end_line": 5}))
        )
        self.assertIn("https://github.com/CaullenOmdahl/axion-fluxer-bot/blob/main/bot/portwatch_answer.py#L1-L5", src_read["permalink"])
        self.assertEqual(len(src_read["lines"]), 5)

        # Substring lookup must never false-match an unplayable score-0 build like "smooth" -> "Smoothlarp".
        pw_sub = PortWatchFeedCache()
        pw_sub.seed_for_test(
            "community.json",
            {
                "builds": {
                    "larp": {"name": "Smoothlarp", "repo": None, "status": "testing", "lab": {"score": 0, "playable": False}},
                    "vodka-continued": {
                        "name": "vodka-continued",
                        "repo": "x/vodka",
                        "status": "testing",
                        "reports": 250,
                        "fpsMedian": 30.6,
                        "crashesPerHour": 0.28,
                        "worksShare": 0.9,
                        "gta": {"vramGb": 11},
                        "lab": {"score": 97.6, "playable": True, "tracks": {"render": 0.93}},
                        "seriesS1080": {"score": 95.1, "fpsMedian": 44.2, "reports": 11, "gta": {"vramGb": 6.7}, "lab": {"playable": True}},
                        "features": {"lighting": 0.95, "shadows": 0.93},
                    },
                }
            },
        )
        self.assertEqual(pw_sub.lookup_build("smooth"), {})
        _, exec_with_pw = _build_answer_guild_tools(_FakeFluxer(), "g1", pw_cache=pw_sub)
        q_out = json.loads(asyncio.run(exec_with_pw("query_portwatch_builds", {"gpu_vendor": "nvidia", "vram_gb": 8, "series_s": True})))
        self.assertEqual(q_out["count"], 1)
        self.assertEqual(q_out["builds"][0]["name"], "vodka-continued")
        self.assertEqual(q_out["builds"][0]["series_s_1080"]["vram_gb"], 6.7)

        # Verify build_answer_reply passes guild tools + no-refusal prompt via chat_with_tools.
        captured_prompt: list[str] = []
        captured_tools: list[list[str]] = []

        class _ToolDS:
            enabled = True

            async def chat_with_tools(self, sys_prompt: str, user_content, *, tools, execute_tool, **kwargs) -> str:
                captured_prompt.append(sys_prompt)
                captured_tools.append([t["function"]["name"] for t in tools])
                return "Based on public search, admin_spicy had 1 flagged hit (50%)."

        out = asyncio.run(
            build_answer_reply(
                question_text="who is the most toxic moderator/admin",
                fluxer=_FakeFluxer(),
                pw_cache=_sample_pw_cache(),
                deepseek=_ToolDS(),
                guild_id="g1",
            )
        )
        self.assertIn("admin_spicy", out)
        self.assertEqual(
            captured_tools,
            [
                [
                    "list_guild_staff",
                    "sample_staff_messages",
                    "search_user_messages",
                    "read_public_channel_recent",
                    "read_message_context",
                    "query_portwatch_builds",
                    "search_gpu_benchmarks",
                    "read_bot_source",
                ]
            ],
        )
        self.assertIn("Do NOT refuse questions about server members, moderators, admins", captured_prompt[0])
        self.assertIn("NEVER claim you can only look up staff", captured_prompt[0])


if __name__ == "__main__":
    unittest.main()
