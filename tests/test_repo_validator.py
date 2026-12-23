import os
import tempfile
import unittest
from unittest import mock

import httpx

from bot.memory import MemoryStore
from bot.repo_validator import (
    PublicRepoValidator,
    ValidationReport,
    _deterministic_remediation,
    _is_mod_repo,
    compute_blob_overlap,
    format_help_embed,
    format_validation_embed,
    format_validation_report,
    has_anchor_admin_role,
    has_validator_role,
    is_help_command,
    line_overlap_ratio,
    parse_anchor_args,
    parse_validate_args,
    parse_validate_command,
    parse_validate_options,
    parse_validate_request,
    scan_mod_tree_and_files,
    scan_tree_and_files,
)


class RepoValidatorTests(unittest.TestCase):
    def test_parse_validate_command_external_requires_mention(self) -> None:
        self.assertIsNone(
            parse_validate_command("!validate CaullenOmdahl/Axion", "12345", require_mention=True)
        )
        self.assertEqual(
            parse_validate_command("<@12345> !validate CaullenOmdahl/Axion", "12345", require_mention=True),
            "CaullenOmdahl/Axion",
        )
        self.assertEqual(
            parse_validate_command(
                "<@!12345> !validate https://github.com/octocat/Hello-World.git",
                "12345",
                require_mention=True,
            ),
            "octocat/Hello-World",
        )
        self.assertEqual(
            parse_validate_command("<@12345> !validate", "12345", require_mention=True),
            "",
        )

    def test_parse_validate_command_home_guild_no_mention_needed(self) -> None:
        self.assertEqual(
            parse_validate_command("!validate CaullenOmdahl/Axion", "12345", require_mention=False),
            "CaullenOmdahl/Axion",
        )
        self.assertEqual(
            parse_validate_args("<@12345> !validate --deep Kosko4578/yotikz", "12345", require_mention=True),
            ("Kosko4578/yotikz", True),
        )
        self.assertEqual(
            parse_validate_args("!validate Kosko4578/yotikz --deep", "12345", require_mention=False),
            ("Kosko4578/yotikz", True),
        )

    def test_clean_repo_passes(self) -> None:
        report = scan_tree_and_files(
            "example/clean-emu",
            "main",
            "MIT",
            ["Cargo.toml", "src/main.rs", "src/render.rs"],
            {
                "Cargo.toml": '[package]\nname = "clean-emu"\nlicense = "MIT"\n',
                "src/render.rs": (
                    "pub const render_scale: f32 = 1.0;\n"
                    "pub const frame_gen_default: bool = false;\n"
                    "pub const mip_bias: f32 = 0.0;\n"
                ),
            },
        )
        self.assertEqual(report.overall_status, "PASS")
        self.assertEqual(report.category_status("dmca"), "PASS")
        self.assertEqual(report.category_status("license"), "PASS")
        self.assertEqual(report.category_status("parity"), "PASS")
        self.assertEqual(report.category_status("framegen"), "PASS")
        self.assertEqual(report.fidelity_score, 100)
        self.assertEqual(report.dmca_risk_score, 0)
        embed = format_validation_embed(report)
        self.assertEqual(embed["color"], 0x2ECC71)
        self.assertEqual(embed["fields"][0]["name"], "Hardware Fidelity")
        self.assertIn("100/100", embed["fields"][0]["value"])
        self.assertIn("0/100", embed["fields"][1]["value"])

    def test_flags_dmca_license_downscale_and_framegen(self) -> None:
        # Non-copyleft repo (MIT) with GPL manifest reference -> license FAIL
        report = scan_tree_and_files(
            "example/sus-emu",
            "main",
            "MIT",
            ["Cargo.toml", "assets/prod.keys", "captures/dump.xvd", "src/config.rs"],
            {
                "Cargo.toml": '[package]\nname = "sus"\nlicense = "GPL-3.0"\n',
                "src/config.rs": (
                    "pub const render_scale: f32 = 0.5;\n"
                    "pub const frame_gen_default: bool = true;\n"
                ),
            },
        )
        self.assertEqual(report.overall_status, "FAIL")
        self.assertEqual(report.category_status("dmca"), "FAIL")
        self.assertEqual(report.category_status("license"), "FAIL")
        self.assertEqual(report.category_status("parity"), "FAIL")
        self.assertEqual(report.category_status("framegen"), "FAIL")
        self.assertEqual(report.fidelity_score, 55)  # 100 - 20 (parity FAIL) - 25 (framegen FAIL)
        self.assertEqual(report.dmca_risk_score, 95)  # 35*2 (dmca FAILs) + 25 (license FAIL)
        embed = format_validation_embed(report)
        self.assertEqual(embed["color"], 0xE74C3C)
        self.assertIn("55/100", embed["fields"][0]["value"])
        self.assertIn("95/100", embed["fields"][1]["value"])

        # Copyleft repo (GPL-3.0) referencing GPL-3.0 in its own manifest -> license PASS
        gpl_report = scan_tree_and_files(
            "example/gpl-emu",
            "main",
            "GPL-3.0",
            ["Cargo.toml"],
            {"Cargo.toml": '[package]\nname = "gpl-emu"\nlicense = "GPL-3.0"\n'},
        )
        self.assertEqual(gpl_report.category_status("license"), "PASS")

        # Bundled proprietary DLL, game archive, and bcpack table -> DMCA FAIL (85/100: 35+35+15)
        blob_report = scan_tree_and_files(
            "example/blobs-emu",
            "main",
            "MIT",
            ["vendor/dstorage.dll", "data/world.rpf", "tables/bcpack_tables.bin"],
            {},
        )
        self.assertEqual(blob_report.category_status("dmca"), "FAIL")
        self.assertEqual(blob_report.dmca_risk_score, 85)

        # Clean-room Rust HLE/loader source files (`acphal.rs`, `bcpack_tables.rs`) must NOT false-positive
        axion_like = scan_tree_and_files(
            "CaullenOmdahl/Axion",
            "main",
            "LicenseRef-Axion-Source-Available-1.0",
            ["crates/axion-hle/src/exports/acphal.rs", "crates/axion-runtime/src/bcpack_tables.rs"],
            {},
        )
        self.assertEqual(axion_like.overall_status, "PASS")
        self.assertEqual(axion_like.dmca_risk_score, 0)

        # Repo with ONLY bcpack-tables.bin -> WARN (15/100), not FAIL
        bcpack_only = scan_tree_and_files(
            "example/bcpack-only",
            "main",
            "GPL-3.0",
            ["crates/formats/src/bcpack-tables.bin"],
            {},
        )
        self.assertEqual(bcpack_only.overall_status, "WARN")
        self.assertEqual(bcpack_only.dmca_risk_score, 15)

        # Custom Forgejo/Gitea host URL and explicit branch syntax parse cleanly
        self.assertEqual(
            parse_validate_args("!validate https://codeberg.org/example/project", "12345", require_mention=False),
            ("https://codeberg.org/example/project", False),
        )
        self.assertEqual(
            parse_validate_args("!validate linkoovosh/LA-Port@larp", "12345", require_mention=False),
            ("linkoovosh/LA-Port@larp", False),
        )
        self.assertEqual(
            parse_validate_args("!validate https://github.com/linkoovosh/LA-Port/tree/larp", "12345", require_mention=False),
            ("linkoovosh/LA-Port@larp", False),
        )

    def test_validator_role_gate(self) -> None:
        role_map = {
            "1": "Member",
            "2": "Helper",
            "3": "Moderator",
            "4": "Admin",
            "5": "Lead Dev",
            "6": "Veteran Tester",
        }
        self.assertFalse(has_validator_role({"1"}, role_map))
        for rid in ("2", "3", "4", "5", "6"):
            self.assertTrue(has_validator_role({rid}, role_map), f"role {rid} should be allowed")

    def test_codebase_blob_overlap(self) -> None:
        refs = {
            "Vodka": ("skuza-oss/vodka", {"a", "b", "c", "d"}, {"crates/<pkg>-hle/src/a.rs", "crates/<pkg>-gpu/src/b.rs"}),
            "Larp": ("larp-more-better/larp-more-better", {"c", "d", "e", "f"}, {"crates/<pkg>-hle/src/a.rs"}),
        }
        matches = compute_blob_overlap("someone/fork", {"a", "b", "c", "x"}, refs)
        self.assertEqual(len(matches), 2)
        self.assertEqual(matches[0][0], "Vodka")
        self.assertAlmostEqual(matches[0][4], 75.0)
        # Renamed fork with different SHAs still matches via normalized structural paths
        renamed = compute_blob_overlap(
            "someone/renamed-fork",
            {"z1", "z2"},
            refs,
            target_paths={"crates/myfork-hle/src/a.rs", "crates/myfork-gpu/src/b.rs"},
        )
        self.assertEqual(renamed[0][0], "Vodka")
        self.assertAlmostEqual(renamed[0][4], 100.0)
        # Self-comparison is skipped
        self_matches = compute_blob_overlap("skuza-oss/vodka", {"a", "b", "c", "d"}, refs)
        self.assertEqual([m[0] for m in self_matches], ["Larp"])

    def test_line_overlap_ratio_true_loc(self) -> None:
        ref = "let x = larp_init();\nlet y = compute_frame(x);\nreturn y;\n"
        # Renamed crate prefix (darner_init vs larp_init) + 1 rewritten line -> 2/3 shared LOC
        target = "let x = darner_init();\nlet y = compute_frame(x);\nlet z = custom_rewrite();\n"
        ratio = line_overlap_ratio(target, ref)
        self.assertAlmostEqual(ratio, 2.0 / 3.0, places=2)

    def test_parse_radicle_urls_and_rids(self) -> None:
        rid = "rad:zwTxygwuz5LDGBq255RA2CbNGrz8"
        self.assertEqual(
            parse_validate_command(f"!validate https://app.radicle.xyz/nodes/seed.radicle.xyz/{rid}"),
            f"radicle://seed.radicle.xyz/{rid}",
        )
        self.assertEqual(
            parse_validate_command(f"!validate https://seed.radicle.xyz/{rid}"),
            f"radicle://seed.radicle.xyz/{rid}",
        )
        self.assertEqual(
            parse_validate_command(f"!validate {rid}@main"),
            f"radicle://seed.radicle.xyz/{rid}@main",
        )
        # Plain-text `@Axion !validate ...` (copy-pasted without mention autocomplete) also works
        self.assertEqual(
            parse_validate_command(
                f"@Axion !validate https://radicle.network/nodes/oak.radicle.garden/{rid}",
                bot_user_id="1582703691738128384",
                require_mention=True,
            ),
            f"radicle://oak.radicle.garden/{rid}",
        )

    def test_parse_gitlab_codeberg_and_codefloe_urls(self) -> None:
        # GitLab (standard, nested subgroup, `/-/tree/<branch>`, and self-hosted `gitlab.*`)
        self.assertEqual(
            parse_validate_command("!validate https://gitlab.com/fdroid/fdroidclient"),
            "https://gitlab.com/fdroid/fdroidclient",
        )
        self.assertEqual(
            parse_validate_command("!validate https://gitlab.com/group/sub/project/-/tree/dev"),
            "https://gitlab.com/group/sub/project@dev",
        )
        self.assertEqual(
            parse_validate_command("!validate https://gitlab.freedesktop.org/mesa/mesa.git"),
            "https://gitlab.freedesktop.org/mesa/mesa",
        )
        # Codeberg and Codefloe (Forgejo)
        self.assertEqual(
            parse_validate_command("!validate https://codeberg.org/forgejo/forgejo/src/branch/forgejo"),
            "https://codeberg.org/forgejo/forgejo@forgejo",
        )
        self.assertEqual(
            parse_validate_command("!validate https://codefloe.com/owner/repo"),
            "https://codefloe.com/owner/repo",
        )
        self.assertEqual(
            parse_validate_command("!validate https://codefloe.com/owner/repo/src/branch/dev"),
            "https://codefloe.com/owner/repo@dev",
        )

    def test_generic_bin_and_hud_font_not_hard_dmca_fail(self) -> None:
        report = scan_tree_and_files(
            "example/port",
            "main",
            "GPL-3.0-or-later",
            [
                "crates/app/src/font.bin",
                "first-uses/first-use.bin",
                "first-uses/origins.bin",
                "crates/formats/src/bcpack-tables.bin",
                "crates/app/src/main.rs",
            ],
            {},
        )
        # font.bin ignored; opaque first-uses/*.bin grouped into 1 WARN (+15); bcpack WARN (+15) => 30/100 WARN
        self.assertEqual(report.overall_status, "WARN")
        self.assertEqual(report.dmca_risk_score, 30)
        # Actual firmware/bios/capture .bin still hard-FAILs
        bad = scan_tree_and_files("example/bad", "main", "MIT", ["roms/bootrom.bin"], {})
        self.assertEqual(bad.overall_status, "FAIL")
        self.assertEqual(bad.dmca_risk_score, 35)

    def test_anchor_command_parsing_and_role_gate(self) -> None:
        self.assertEqual(
            parse_anchor_args("!anchor add MiniXS KevRojo/MiniXS"),
            ("add", "MiniXS", "KevRojo/MiniXS"),
        )
        self.assertEqual(
            parse_anchor_args("@Axion !anchor add https://github.com/KevRojo/MiniXS", bot_user_id="123", require_mention=True),
            ("add", "MiniXS", "KevRojo/MiniXS"),
        )
        # Forgejo and Radicle URLs also work as anchors
        self.assertEqual(
            parse_anchor_args("!anchor add Vesper https://codeberg.org/nari442/vesper"),
            ("add", "Vesper", "https://codeberg.org/nari442/vesper"),
        )
        self.assertEqual(
            parse_anchor_args("!anchor add PengVIn https://radicle.network/nodes/oak.radicle.garden/rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b"),
            ("add", "PengVIn", "radicle://oak.radicle.garden/rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b"),
        )
        self.assertEqual(parse_anchor_args("!anchor remove MiniXS"), ("remove", "MiniXS", ""))
        self.assertEqual(parse_anchor_args("!anchor list"), ("list", "", ""))
        self.assertIsNone(parse_anchor_args("!anchor list", bot_user_id="123", require_mention=True))

        role_map = {"1": "Helper", "2": "Moderator", "3": "Admin", "4": "Lead Dev", "5": "Veteran Tester"}
        self.assertFalse(has_anchor_admin_role({"1"}, role_map))
        self.assertFalse(has_anchor_admin_role({"5"}, role_map))
        for rid in ("2", "3", "4"):
            self.assertTrue(has_anchor_admin_role({rid}, role_map))

    def test_help_command_parsing_and_embed(self) -> None:
        self.assertTrue(is_help_command("!help"))
        self.assertFalse(is_help_command("!help", bot_user_id="123", require_mention=True))
        self.assertTrue(is_help_command("<@123> !help", bot_user_id="123", require_mention=True))
        self.assertTrue(is_help_command("@Axion !help", bot_user_id="123", require_mention=True))
        ext = format_help_embed(is_external_guild=True)
        home = format_help_embed(is_external_guild=False)
        self.assertEqual(len(ext["fields"]), 2)
        self.assertEqual(len(home["fields"]), 3)

    def test_forgiving_url_parsing(self) -> None:
        self.assertEqual(parse_validate_command("!validate github.com/CaullenOmdahl/Axion"), "CaullenOmdahl/Axion")
        self.assertEqual(parse_validate_command("!validate www.github.com/CaullenOmdahl/Axion/releases/latest?tab=1"), "CaullenOmdahl/Axion")
        self.assertEqual(parse_validate_command("!validate codeberg.org/nari442/vesper/commits/branch/main#top"), "https://codeberg.org/nari442/vesper")
        self.assertEqual(parse_validate_command("!validate codefloe.com/example/project/"), "https://codefloe.com/example/project")
        self.assertEqual(
            parse_validate_command("!validate radicle.network/nodes/oak.radicle.garden/rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b"),
            "radicle://oak.radicle.garden/rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b",
        )

    def test_mod_mode_parsing_detection_scoring_and_embed(self) -> None:
        # Flag parsing: auto default, explicit --mod / --runner
        self.assertEqual(parse_validate_request("!validate owner/mod"), ("owner/mod", False, "auto"))
        self.assertEqual(parse_validate_request("!validate --mod owner/mod"), ("owner/mod", False, "mod"))
        self.assertEqual(parse_validate_request("!validate owner/runner --runner"), ("owner/runner", False, "runner"))

        # Auto-detection: mod vs full runner
        self.assertTrue(_is_mod_repo(
            ["README.md", "distribution/pengvin/install.py", "poc/screen/live.rs"],
            {"README.md": "# FruitBridge\nA companion bridge tool for runners."},
        ))
        self.assertFalse(_is_mod_repo(
            ["README.md", "crates/axion-gpu/src/lib.rs", "crates/axion-hle/src/lib.rs"],
            {"README.md": "# Axion\nA D3D12.X to Vulkan compatibility layer."},
        ))

        # Clean mod: 0/100 security & 0/100 DMCA PASS, no fidelity penalty even if tweaks exist
        clean = scan_mod_tree_and_files(
            "example/clean-mod",
            "main",
            "MIT",
            ["README.md", "src/main.rs", "install.py"],
            {"src/main.rs": "let render_scale = 0.5;\nlet frame_gen = true;\n"},
        )
        self.assertTrue(clean.is_mod)
        self.assertEqual(clean.overall_status, "PASS")
        self.assertEqual(clean.security_risk_score, 0)
        self.assertEqual(clean.dmca_risk_score, 0)

        # Embed uses Mod Audit layout (Security Risk, DMCA Risk, no Codebase Overlap)
        embed = format_validation_embed(clean)
        self.assertEqual(embed["author"]["name"], "Axion Validator · Mod Audit")
        field_names = [f["name"] for f in embed["fields"]]
        self.assertIn("Security Risk", field_names)
        self.assertIn("DMCA Risk", field_names)
        self.assertNotIn("Hardware Fidelity", field_names)
        self.assertNotIn("Codebase Overlap", field_names)

        # Native DLL mod with WinHttp + ShellExecuteW + hooks surfaces 40/100 Security & Trust WARN
        native_mod = scan_mod_tree_and_files(
            "example/native-menu",
            "main",
            "MIT",
            ["Cargo.toml", "src/core/hook.rs", "src/core/update.rs"],
            {
                "Cargo.toml": 'crate-type = ["cdylib"]\nfeatures = ["Win32_Networking_WinHttp"]\n',
                "src/core/update.rs": "ShellExecuteW(None, url);\n",
            },
        )
        self.assertEqual(native_mod.overall_status, "WARN")
        self.assertEqual(native_mod.security_risk_score, 40)

        # Offline, source-only inline-hook mod (in-process VirtualAlloc trampoline) scores 20/100, not 40/100
        offline_hook = scan_mod_tree_and_files(
            "example/offline-cam",
            "main",
            "GPL-3.0",
            ["src/inline_hook.cpp", "src/main.cpp"],
            {"src/inline_hook.cpp": "void* p = VirtualAlloc(nullptr, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);\nvoid* q = VirtualAlloc(nullptr, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);\n"},
        )
        self.assertEqual(offline_hook.security_risk_score, 20)
        self.assertIn("Native Hooks / Trust", _deterministic_remediation(offline_hook))
        cap_names = {n for n, _ in native_mod.security_capabilities}
        self.assertIn("Native DLL/ASI", cap_names)
        self.assertIn("Memory / Hooks", cap_names)
        self.assertIn("Outbound Network", cap_names)
        self.assertIn("Shell / Subprocess", cap_names)
        native_embed = format_validation_embed(native_mod)
        eli5_field = next(f["value"] for f in native_embed["fields"] if f["name"] == "ELI5 Summary")
        self.assertIn("Security & Trust", eli5_field)
        self.assertIn("unsandboxed", eli5_field.lower())

        # Malicious mod: obfuscated exec + stealer -> FAIL
        bad = scan_mod_tree_and_files(
            "example/bad-mod",
            "main",
            "MIT",
            ["mod.py", "payload.exe"],
            {"mod.py": "exec(base64.b64decode(blob))\nurl = 'https://discord.com/api/webhooks/1/2'\n"},
        )
        self.assertEqual(bad.overall_status, "FAIL")
        self.assertGreaterEqual(bad.security_risk_score, 90)

        # Mod scan refusal embed renders cleanly when mod scans are disabled
        refused = format_validation_embed(
            ValidationReport(
                repo="example/some-mod",
                default_branch="main",
                license_spdx="MIT",
                files_scanned=0,
                tree_entries=0,
                is_mod=True,
                error="Mod/plugin scans are currently disabled.",
            )
        )
        self.assertIn("Mod Scan Disabled", refused["title"])
        self.assertEqual(refused["color"], 0xE67E22)

    def test_dev_flag_parsing_and_remediation_embed(self) -> None:
        opts = parse_validate_options("!validate --dev owner/repo")
        self.assertIsNotNone(opts)
        assert opts is not None
        self.assertEqual((opts.repo, opts.dev, opts.mode), ("owner/repo", True, "auto"))

        opts2 = parse_validate_options("@Axion !validate owner/repo --runner --dev", "123", require_mention=True)
        self.assertIsNotNone(opts2)
        assert opts2 is not None
        self.assertEqual((opts2.repo, opts2.dev, opts2.mode), ("owner/repo", True, "runner"))

        rep = scan_mod_tree_and_files(
            "example/fixable-mod",
            "main",
            "NONE",
            ["assets/thumbs.pak", "dist/mod.asi", "Cargo.toml"],
            {"Cargo.toml": 'crate-type = ["cdylib"]\nfeatures = ["Win32_Networking_WinHttp"]\n'},
        )
        rep.dev_mode = True
        rep.remediation = _deterministic_remediation(rep)
        self.assertIn("DMCA", rep.remediation)
        self.assertIn("Precompiled Binaries", rep.remediation)
        self.assertIn("License", rep.remediation)
        embed = format_validation_embed(rep)
        field_names = [f["name"] for f in embed["fields"]]
        self.assertIn("Remediation Advice (--dev)", field_names)
        self.assertIn("--dev", embed["footer"]["text"])

        # Binary-only repo gets seeded source-code + precompiled-binary guidance without AI
        bin_only = scan_mod_tree_and_files("example/bin-only", "main", "NONE", ["README.md", "mod.asi"], {})
        bin_rem = _deterministic_remediation(bin_only)
        self.assertIn("Source Code", bin_rem)
        self.assertIn("Precompiled Binaries", bin_rem)
        self.assertIn("License", bin_rem)


class ValidationCacheTests(unittest.IsolatedAsyncioTestCase):
    async def test_result_cache_follows_current_head(self) -> None:
        first_head = "a" * 40
        second_head = "b" * 40
        head = {"sha": first_head}
        calls = {"tree": 0, "raw": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            host, path = request.url.host, request.url.path
            if host == "api.github.com" and path == "/repos/example/cache-repo":
                return httpx.Response(200, json={
                    "default_branch": "main",
                    "private": False,
                    "license": {"spdx_id": "MIT"},
                })
            if host == "api.github.com" and path == "/repos/example/cache-repo/commits":
                return httpx.Response(200, json=[{"sha": head["sha"]}])
            if host == "api.github.com" and "/git/trees/" in path:
                calls["tree"] += 1
                tree = [{
                    "path": "src/main.rs",
                    "type": "blob",
                    "sha": "blob-1" if head["sha"] == first_head else "blob-1-changed",
                    "size": 24,
                }]
                if head["sha"] != first_head:
                    tree.append({"path": "src/other.rs", "type": "blob", "sha": "blob-2", "size": 12})
                return httpx.Response(200, json={"tree": tree})
            if host == "raw.githubusercontent.com":
                calls["raw"] += 1
                return httpx.Response(200, text="pub const render_scale: f32 = 1.0;\n")
            return httpx.Response(404)

        real_client = httpx.AsyncClient

        def client_factory(*args, **kwargs):
            return real_client(
                transport=httpx.MockTransport(handler),
                timeout=kwargs.get("timeout", 15.0),
                headers=kwargs.get("headers") or {},
                follow_redirects=bool(kwargs.get("follow_redirects")),
            )

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "memory.db")
            store = MemoryStore(db_path)
            reopened: MemoryStore | None = None
            try:
                validator = PublicRepoValidator(cache_store=store)
                settings_stage = mock.AsyncMock()
                ai_stage = mock.AsyncMock()
                with (
                    mock.patch("bot.repo_validator.httpx.AsyncClient", side_effect=client_factory),
                    mock.patch.object(PublicRepoValidator, "_get_reference_trees", new=mock.AsyncMock(return_value={})),
                    mock.patch("bot.repo_validator.apply_default_settings", new=settings_stage),
                    mock.patch("bot.repo_validator._populate_ai_sections", new=ai_stage),
                ):
                    first = await validator.validate("example/cache-repo")
                    first_calls = dict(calls)
                    second = await validator.validate("example/cache-repo")
                    self.assertEqual(second, first)
                    self.assertEqual(calls, first_calls)
                    self.assertEqual(settings_stage.await_count, 1)
                    self.assertEqual(ai_stage.await_count, 1)

                    # A reopened store/validator simulates a bot restart on the same volume DB.
                    reopened = MemoryStore(db_path)
                    restarted = PublicRepoValidator(cache_store=reopened)
                    third = await restarted.validate("example/cache-repo")
                    self.assertEqual(third, first)
                    self.assertEqual(calls, first_calls)
                    self.assertEqual(settings_stage.await_count, 1)
                    self.assertEqual(ai_stage.await_count, 1)

                    head["sha"] = second_head
                    fourth = await validator.validate("example/cache-repo")
                    self.assertIsNot(fourth, first)
                    self.assertGreater(calls["tree"], first_calls["tree"])
                    self.assertEqual(settings_stage.await_count, 2)
                    self.assertEqual(ai_stage.await_count, 2)

                    # The new HEAD run gets the prior report + changed source paths as context.
                    kwargs = settings_stage.await_args.kwargs
                    self.assertIsNotNone(kwargs["previous_report"])
                    self.assertEqual(kwargs["previous_head"], first_head)
                    self.assertEqual(kwargs["changed_paths"], ["src/main.rs", "src/other.rs"])
                    ai_kwargs = ai_stage.await_args.kwargs
                    self.assertIsNotNone(ai_kwargs["previous_report"])
                    self.assertEqual(ai_kwargs["previous_head"], first_head)
                    self.assertEqual(ai_kwargs["changed_paths"], ["src/main.rs", "src/other.rs"])
            finally:
                store.close()
                if reopened is not None:
                    reopened.close()


if __name__ == "__main__":
    unittest.main()
