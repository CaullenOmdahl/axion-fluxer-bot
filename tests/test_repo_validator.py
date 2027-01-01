import os
import tempfile
import unittest
from unittest import mock

import httpx

from bot import git_source, name_scan, repo_validator
from bot.default_settings import DefaultSetting
from bot.memory import MemoryStore
from bot.repo_validator import (
    PublicRepoValidator,
    ValidationReport,
    _deterministic_remediation,
    _is_mod_repo,
    compute_blob_overlap,
    format_help_embed,
    format_validation_embed,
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
from tests.local_hosts import LocalHosts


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
        # Shorthand `!v` behaves identically to `!validate` and never collides with `!verify`.
        self.assertEqual(
            parse_validate_command("!v CaullenOmdahl/Axion", "12345", require_mention=False),
            "CaullenOmdahl/Axion",
        )
        self.assertEqual(
            parse_validate_command("<@12345> !v CaullenOmdahl/Axion", "12345", require_mention=True),
            "CaullenOmdahl/Axion",
        )
        self.assertIsNone(
            parse_validate_command("!v CaullenOmdahl/Axion", "12345", require_mention=True)
        )
        opts_v = parse_validate_options("!v --dev CaullenOmdahl/Axion", "12345", require_mention=False)
        self.assertIsNotNone(opts_v)
        assert opts_v is not None
        self.assertEqual((opts_v.repo, opts_v.dev), ("CaullenOmdahl/Axion", True))
        self.assertIsNone(parse_validate_options("!verify", "12345", require_mention=False))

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

        # Bundled host DLL (WARN +10), game archive (FAIL +60), and bcpack table (WARN +20) -> DMCA FAIL (90/100)
        blob_report = scan_tree_and_files(
            "example/blobs-emu",
            "main",
            "MIT",
            ["vendor/dstorage.dll", "data/world.rpf", "tables/bcpack_tables.bin"],
            {},
        )
        self.assertEqual(blob_report.category_status("dmca"), "FAIL")
        self.assertEqual(blob_report.dmca_risk_score, 90)

        # Crediting a previously DMCA-removed repo or leaked build version 1.0.2.1 -> DMCA FAIL 100
        credit_report = scan_tree_and_files(
            "example/credit-fork",
            "main",
            "GPL-3.0",
            ["README.md"],
            {"README.md": "# My Runner\nA modified version of VIctory for Windows.\n"},
        )
        self.assertEqual(credit_report.category_status("dmca"), "FAIL")
        self.assertEqual(credit_report.dmca_risk_score, 100)

        ver_report = scan_tree_and_files(
            "example/ver-fork",
            "main",
            "GPL-3.0",
            ["README.md"],
            {"README.md": "Targets Xbox Series build 1.0.2.1.\n"},
        )
        self.assertEqual(ver_report.category_status("dmca"), "FAIL")
        self.assertEqual(ver_report.dmca_risk_score, 100)

        # Committed screenshots (+35) + grouped .dxil/DLL (+10) + SDK header (+15) + BYOF (+25) -> WARN (85/100 <= 95)
        warn_only = scan_tree_and_files(
            "example/warn-only",
            "main",
            "MIT",
            ["vendor/SDL3.dll", "docs/screenshot_menu.png", "include/d3d12_xs.h"]
            + [f"shaders/pass_{i}.dxil" for i in range(50)],
            {"README.md": "Bring your own files to run.\n"},
        )
        self.assertEqual(warn_only.category_status("dmca"), "WARN")
        self.assertEqual(warn_only.dmca_risk_score, 85)
        self.assertTrue(any("github.com/github/dmca" in f.detail for f in warn_only.findings))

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

        # Repo with ONLY bcpack-tables.bin -> WARN (20/100), not FAIL
        bcpack_only = scan_tree_and_files(
            "example/bcpack-only",
            "main",
            "GPL-3.0",
            ["crates/formats/src/bcpack-tables.bin"],
            {},
        )
        self.assertEqual(bcpack_only.overall_status, "WARN")
        self.assertEqual(bcpack_only.dmca_risk_score, 20)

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
        # Browser-copied URLs from `radicle.network` percent-encode `rad:` as `rad%3A` (307 redirect)
        self.assertEqual(
            parse_validate_command(
                "!validate https://radicle.network/nodes/oak.radicle.garden/rad%3Az3LpR11DDTA6XyYrPfBAXGt4DGCho"
            ),
            "radicle://oak.radicle.garden/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho",
        )
        self.assertEqual(
            parse_validate_command(
                "!validate https://radicle.network/nodes/oak.radicle.garden/rad%3Az3LpR11DDTA6XyYrPfBAXGt4DGCho/patches"
            ),
            "radicle://oak.radicle.garden/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho",
        )
        self.assertEqual(
            parse_validate_command("!validate rad%3Az3LpR11DDTA6XyYrPfBAXGt4DGCho"),
            "radicle://seed.radicle.xyz/rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho",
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
        # Actual bootrom .bin still hard-FAILs (+60)
        bad = scan_tree_and_files("example/bad", "main", "MIT", ["roms/bootrom.bin"], {})
        self.assertEqual(bad.overall_status, "FAIL")
        self.assertEqual(bad.dmca_risk_score, 60)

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
        self.assertEqual(len(ext["fields"]), 3)
        self.assertEqual(len(home["fields"]), 4)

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


class ResultReuseTests(unittest.IsolatedAsyncioTestCase):
    """A stored result depends on its inputs, never on its age, and failed parts are retried."""

    APP = "github.com/example/app"
    ANCHOR = "github.com/larp-more-better/larp-more-better"

    def setUp(self) -> None:
        self.hosts = LocalHosts(self)
        self.first = self.hosts.commit(self.APP, {"src/main.rs": "fn main() { let first = 1; }\n"})
        self.hosts.commit(self.ANCHOR, {"src/anchor.rs": "fn anchor() {}\n"})
        self.details = {"default_branch": "main", "license": {"spdx_id": "MIT"}}
        self.status = 200
        self.answer = lambda _request: self.status
        self.reads = 0  # AI readings of the launch settings
        self.summaries = 0
        self.context: dict = {}
        self.readings: list = [[self._setting()]]
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = MemoryStore(os.path.join(folder.name, "memory.db"))
        self.addCleanup(self.store.close)
        real_client = httpx.AsyncClient

        async def read_defaults(*_args, **context):
            self.reads += 1
            self.context = context
            return self.readings[min(self.reads, len(self.readings)) - 1]

        async def chat(*_args, **_kwargs):
            self.summaries += 1
            return "A summary."

        self.ai = mock.Mock(enabled=True, _model="m", _chat=chat)
        transport = httpx.MockTransport(lambda request: httpx.Response(self.answer(request), json=self.details))
        for patch in (
            mock.patch("bot.repo_validator.httpx.AsyncClient", side_effect=lambda **kw: real_client(transport=transport)),
            mock.patch("bot.default_settings.read_defaults", new=read_defaults),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def _setting(**changes) -> DefaultSetting:
        return DefaultSetting(**{
            "kind": "render_scale", "name": "scale", "shown": "0.67", "effect": "console level or better",
            "points": 0, "location": "src/main.rs:1", **changes,
        })

    async def _run(self, **options) -> ValidationReport:
        # A new validator each time: only the store survives, as after a restart.
        report = await PublicRepoValidator(cache_store=self.store).validate("example/app", deep=True, deepseek=self.ai, **options)
        self.assertFalse(report.error)
        return report

    async def test_finished_result_never_expires(self) -> None:
        first = await self._run()
        self.store._conn.execute("UPDATE validation_cache SET stored_at = 1")
        self.assertEqual(await self._run(), first)
        self.assertEqual((self.reads, self.summaries), (1, 1))

    async def test_failed_reading_is_retried_but_finished_parts_are_kept(self) -> None:
        unsettled = self._setting(unsettled=True, judged=False)
        self.readings = [None, [unsettled], [self._setting()]]
        self.assertTrue((await self._run()).fidelity_unverified)
        self.assertTrue((await self._run()).fidelity_unverified)
        self.assertFalse((await self._run()).fidelity_unverified)
        await self._run()
        self.assertEqual(self.reads, 3)

    async def test_partly_read_repository_is_checked_again(self) -> None:
        with mock.patch.object(name_scan, "MAX_TEXT_BYTES", 3):
            self.assertFalse((await self._run()).name_scan_complete)
        self.assertTrue((await self._run()).name_scan_complete)
        self.assertEqual((self.reads, self.summaries), (2, 1))  # settings read without the files are not kept

    async def test_new_commit_starts_from_the_last_result(self) -> None:
        first = await self._run()
        self.hosts.commit(self.APP, {"src/main.rs": "fn main() { let second = 2; }\n", "src/other.rs": "fn other() {}\n"})
        second = await self._run()
        self.assertEqual((first.source_files, second.source_files), (1, 2))
        self.assertEqual(self.context["previous_head"], self.first)
        self.assertEqual(self.context["changed_paths"], ["src/main.rs", "src/other.rs"])
        self.assertEqual(self.context["previous"], first.default_settings)
        # Going back to the first commit needs no new check.
        self.hosts.git(self.APP, "reset", "-q", "--hard", self.first)
        self.assertEqual(await self._run(), first)
        self.assertEqual(self.reads, 2)

    async def test_repository_that_cannot_be_downloaded_is_an_error(self) -> None:
        self.details["default_branch"] = "gone"
        report = await PublicRepoValidator(cache_store=self.store).validate("example/app")
        self.assertIn("not found", report.error)
        report = await PublicRepoValidator(cache_store=self.store).validate("example/gone")
        self.assertIn("could not be downloaded", report.error)

    async def test_blocked_api_does_not_stop_the_check(self) -> None:
        self.status = 429
        report = await self._run()
        self.assertEqual((report.default_branch, report.source_files), ("main", 1))
        self.status = 200
        self.assertEqual((await self._run()).license_spdx, "MIT")
        self.status = 429  # and now the complete result is good enough
        self.assertEqual((await self._run()).license_spdx, "MIT")
        self.assertEqual(self.reads, 1)

    async def test_only_our_own_private_repositories_can_be_checked(self) -> None:
        # GitHub answers 404 for a private repository unless the request carries a login that may read it.
        self.details["private"] = True
        seen = []

        def answer(request):
            seen.append((request.url.path, request.headers.get("Authorization")))
            return 200 if seen[-1][1] == "Bearer secret" else 404

        self.answer = answer
        ours = PublicRepoValidator(cache_store=self.store, own_repos=["Example/App", "example/closed"], own_token="secret")
        report = await ours.validate("example/app", deep=True, deepseek=self.ai)
        self.assertEqual((report.error, report.source_files), ("", 1))
        # The token can read other private repositories too, so it must not even be tried on them.
        seen.clear()
        for other in ("example/other", "example/app2", "https://codeberg.org/example/app"):
            self.assertIn("not found", (await ours.validate(other, deep=True, deepseek=self.ai)).error)
        self.assertEqual({login for _path, login in seen}, {None})

    async def test_token_is_not_used_once_our_repository_is_public(self) -> None:
        seen = []
        self.answer = lambda request: seen.append(request.headers.get("Authorization")) or 200
        ours = PublicRepoValidator(cache_store=self.store, own_repos=["example/app"], own_token="secret")
        with mock.patch("bot.repo_validator.private_access", wraps=git_source.private_access) as access:
            await ours.validate("example/app", deep=True, deepseek=self.ai)
        self.assertEqual(seen, [None])
        self.assertEqual(access.call_args.args[1], "")

    async def test_source_on_another_branch_is_found(self) -> None:
        self.hosts.git(self.APP, "branch", "code")
        self.hosts.commit(self.APP, {"README.md": "hello"})
        report = await self._run()
        self.assertEqual((report.default_branch, report.source_files), ("code", 1))

    async def test_changed_anchor_or_rules_keep_the_settings_reading(self) -> None:
        await self._run()
        self.hosts.commit(self.ANCHOR, {"src/anchor.rs": "fn changed() {}\n"})
        with mock.patch.object(PublicRepoValidator, "_compute_line_verified_overlap", new=mock.AsyncMock(return_value=([], 50.0))) as overlap:
            self.assertEqual((await self._run()).novel_code_pct, 50.0)
            await self._run()
            self.assertEqual(overlap.await_count, 1)
        self.assertEqual((self.reads, self.summaries), (1, 2))  # the summary quotes the overlap
        with mock.patch.object(repo_validator, "_RULES", "other"):
            await self._run()
        self.assertEqual(self.reads, 1)
        with mock.patch.object(repo_validator, "_SETTINGS_RULES", "other"):
            await self._run()
        self.assertEqual(self.reads, 2)

    async def test_every_channel_and_dev_share_one_reading(self) -> None:
        first = await self._run()
        self.assertTrue((await self._run(dev_mode=True)).remediation)
        self.assertEqual(await self._run(allow_mod_scans=False), first)
        self.assertEqual((self.reads, self.summaries), (1, 1))

    async def test_unreachable_anchor_does_not_drop_a_good_result(self) -> None:
        first = await self._run()
        with mock.patch.object(PublicRepoValidator, "_anchor_head", new=mock.AsyncMock(return_value="")):
            self.assertEqual(await self._run(), first)
        self.assertEqual(self.summaries, 1)

    async def test_provenance_same_head_cache_hit_ignores_anchor_drift_and_overlays_materialized(self) -> None:
        class _FakeProvenanceStore:
            def __init__(self, summary: dict[str, object]) -> None:
                self.summary = summary
                self.calls = 0

            def load_materialized_build(self, repo_id: str) -> dict[str, object] | None:
                self.calls += 1
                return dict(self.summary)

        first = await self._run()
        self.assertEqual((self.reads, self.summaries), (1, 1))
        # Advance the anchor repo so legacy anchor-head invalidation would have forced a rescan.
        self.hosts.commit(self.ANCHOR, {"src/anchor.rs": "fn drifted_anchor() {}\n"})
        fake_prov = _FakeProvenanceStore(
            {
                "denom_tokens": 1000,
                "novel_pct": 90.0,
                "slices": [
                    {"id": "novel", "label": "Novel", "role": "novel", "tokens": 900, "pct": 90.0},
                    {"id": "darner", "label": "Darner", "role": "co_origin", "tokens": 69, "pct": 6.9},
                    {"id": "minor_shared", "label": "Minor shared", "role": "minor", "tokens": 25, "pct": 2.5},
                    {"id": "revictory", "label": "ReVIctory", "role": "co_origin", "tokens": 6, "pct": 0.6},
                ],
            }
        )
        with mock.patch.object(PublicRepoValidator, "_anchor_heads", new=mock.AsyncMock()) as anchor_heads:
            second = await PublicRepoValidator(
                cache_store=self.store, provenance_store=fake_prov
            ).validate("example/app", deep=True, deepseek=self.ai)
            self.assertEqual(anchor_heads.await_count, 0)
        # Zero re-reads and zero new AI summaries; overlaid deterministic provenance returned immediately.
        self.assertEqual((self.reads, self.summaries), (1, 1))
        self.assertEqual(second.novel_code_pct, 90.0)
        self.assertGreaterEqual(fake_prov.calls, 1)
        overlap_txt = repo_validator._overlap_text(second)
        self.assertIn("Darner", overlap_txt)
        self.assertIn("90.0%", overlap_txt)
        self.assertIn("deterministic provenance", overlap_txt)

    def test_size_limit_drops_the_least_recently_used(self) -> None:
        def put(key: str) -> None:
            self.store.put_validation_cache(
                cache_key=key, scope_key="s", host="h", repo="r", branch="b", head_sha=key, payload=key, max_entries=2)

        with mock.patch("bot.memory.time.time", side_effect=[1, 2, 3, 4]):
            put("a")
            put("b")
            self.assertEqual(self.store.get_validation_cache("a"), "a")
            put("c")
        self.assertEqual([r[0] for r in self.store._conn.execute("SELECT cache_key FROM validation_cache ORDER BY 1")], ["a", "c"])

    async def test_github_org_transfer_marks_old_entry_relocated_and_links_edge(self) -> None:
        from bot.web_dashboard import build_dashboard_payload

        self.store.record_ledger_validation(
            repo_key="github.com/oldowner/widget",
            display_repo="OldOwner/Widget",
            host="github.com",
            url="https://github.com/OldOwner/Widget",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=95.0,
            license_spdx="MIT",
            branch="main",
            head_sha="1111111111111111",
        )
        self.store.record_ledger_validation(
            repo_key="github.com/neworg/widget",
            display_repo="NewOrg/Widget",
            host="github.com",
            url="https://github.com/NewOrg/Widget",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=95.0,
            license_spdx="MIT",
            branch="main",
            head_sha="2222222222222222",
        )

        seen_calls: list[tuple[str, dict | None, bool]] = []

        class _FakeResp:
            status_code = 200

            def json(self) -> dict:
                return {"full_name": "NewOrg/Widget"}

        class _FakeClient:
            def __init__(self, *args, **kwargs) -> None:
                self.follow_redirects = bool(kwargs.get("follow_redirects", False))

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args) -> None:
                return None

            async def get(self, url: str, headers: dict | None = None):
                seen_calls.append((url, headers, self.follow_redirects))
                return _FakeResp()

        validator = PublicRepoValidator(cache_store=self.store, own_repos=["other/repo"], own_token="secret-token")
        with mock.patch("bot.repo_validator.httpx.AsyncClient", _FakeClient):
            await validator._detect_github_relocations(
                host="github.com",
                repo="NewOrg/Widget",
                url="https://github.com/NewOrg/Widget",
            )

        self.assertEqual(seen_calls, [("https://api.github.com/repos/oldowner/widget", None, True)])
        old_entry = self.store.get_ledger_entry("github.com/oldowner/widget")
        self.assertIsNotNone(old_entry)
        self.assertEqual(old_entry.status, "relocated")
        rel_map = self.store.list_relocations_map()
        edges = rel_map.get("github.com/oldowner/widget") or []
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0].to_repo_key, "github.com/neworg/widget")
        self.assertEqual(edges[0].reason, "GitHub org transfer / rename")

        payload = build_dashboard_payload(self.store)
        keys = [e["repo_key"] for e in payload["entries"]]
        self.assertIn("github.com/neworg/widget", keys)
        self.assertNotIn("github.com/oldowner/widget", keys)

    async def test_github_same_owner_rename_and_redirect_handling(self) -> None:
        self.store.record_ledger_validation(
            repo_key="github.com/sameowner/oldname",
            display_repo="SameOwner/OldName",
            host="github.com",
            url="https://github.com/SameOwner/OldName",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=95.0,
            license_spdx="MIT",
            branch="main",
            head_sha="1111111111111111",
        )
        self.store.record_ledger_validation(
            repo_key="github.com/sameowner/newname",
            display_repo="SameOwner/NewName",
            host="github.com",
            url="https://github.com/SameOwner/NewName",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=95.0,
            license_spdx="MIT",
            branch="main",
            head_sha="2222222222222222",
        )

        seen_calls: list[tuple[str, dict | None, bool]] = []

        class _FakeResp:
            status_code = 200

            def json(self) -> dict:
                return {"full_name": "SameOwner/NewName"}

        class _FakeClient:
            def __init__(self, *args, **kwargs) -> None:
                self.follow_redirects = bool(kwargs.get("follow_redirects", False))

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args) -> None:
                return None

            async def get(self, url: str, headers: dict | None = None, **kwargs):
                seen_calls.append((url, headers, bool(kwargs.get("follow_redirects", self.follow_redirects))))
                return _FakeResp()

        validator = PublicRepoValidator(cache_store=self.store)
        with mock.patch("bot.repo_validator.httpx.AsyncClient", _FakeClient):
            await validator._detect_github_relocations(
                host="github.com",
                repo="SameOwner/NewName",
                url="https://github.com/SameOwner/NewName",
            )
        self.assertEqual(seen_calls, [("https://api.github.com/repos/sameowner/oldname", None, True)])
        old_entry = self.store.get_ledger_entry("github.com/sameowner/oldname")
        self.assertIsNotNone(old_entry)
        self.assertEqual(old_entry.status, "relocated")

    def test_validation_cache_eviction_keeps_latest_per_repo(self) -> None:
        def put(key: str, host: str, repo: str, ts: int) -> None:
            with mock.patch("bot.memory.time.time", return_value=ts):
                self.store.put_validation_cache(
                    cache_key=key, scope_key=f"{host}/{repo}", host=host, repo=repo,
                    branch="main", head_sha=key, payload=key, max_entries=3,
                )

        # Stable older repo should survive newer multi-commit churn on an active repo.
        put("stable-v1", "github.com", "owner/stable", 10)
        put("active-v1", "github.com", "owner/active", 20)
        put("active-v2", "github.com", "owner/active", 30)
        put("active-v3", "github.com", "owner/active", 40)
        put("other-v1", "github.com", "owner/other", 50)
        keys = [r[0] for r in self.store._conn.execute("SELECT cache_key FROM validation_cache ORDER BY 1")]
        self.assertEqual(keys, ["active-v3", "other-v1", "stable-v1"])

    async def test_bare_radicle_rid_falls_back_to_community_seeds(self) -> None:
        rid = "rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho"
        self.hosts.commit("oak.radicle.garden/z3LpR11DDTA6XyYrPfBAXGt4DGCho", {"src/main.rs": "fn main() {}\n"})
        self.details = {
            "visibility": {"type": "public"},
            "payloads": {"xyz.radicle.project": {"data": {"name": "WingVIn", "defaultBranch": "main", "description": "Windows port"}}},
        }
        self.answer = lambda req: 200 if req.url.host == "oak.radicle.garden" and req.url.path == f"/api/v1/repos/{rid}" else 404

        parsed_spec = parse_validate_command(f"!validate {rid}")
        assert parsed_spec is not None
        report = await PublicRepoValidator(cache_store=self.store).validate(parsed_spec)

        self.assertEqual(report.error, "")
        self.assertEqual(report.host, "oak.radicle.garden")
        self.assertEqual(report.repo, f"WingVIn ({rid})")
        self.assertEqual(report.url, f"https://radicle.network/nodes/oak.radicle.garden/{rid}")

    async def test_whole_repo_trust_provenance_and_platform_compatibility(self) -> None:
        # Commit >10 files so non-priority files outside the 8-file sample still get audited via NameScan.files.
        files = {f"crates/filler_{i}/src/lib.rs": f"pub fn f_{i}() -> u32 {{ {i} }}\n" for i in range(12)}
        files.update({
            "Cargo.toml": '[package]\nname = "suspect-runner"\nversion = "3.0.1"\n',
            ".github/workflows/publish.yml": (
                "name: Publish\non:\n  push:\n    # From 2.0.0 on, releases are signed on the owner's PC.\n"
                "    tags: ['v1.*.*']\njobs:\n  rel:\n    steps:\n      - run: gh release upload\n"
            ),
            "launcher/src-tauri/engine-release.json": '{"version": "3.0.1"}\n',
            "launcher/src-tauri/src/update.rs": (
                'const URL: &str = "https://github.com/example/app/releases/latest/download/app.exe";\n'
                'fn fetch() { let _ = reqwest::Client::new(); }\n'
            ),
            "launcher/src-tauri/src/native.rs": (
                'fn bg() { std::process::Command::new("worker").creation_flags(0x0800_0000); }\n'
            ),
            "launcher/linux/proton.py": 'def run():\n    return ["umu-run", "app.exe"]\n',
            "engine/src/nvprofile.rs": (
                'pub const REQUIRED_HEAP_MB: u32 = 2048;\n'
                'fn set_drs() { let _ = "NvAPI_DRS_SetSetting"; }\n'
            ),
            "engine/src/d3d.rs": (
                'fn init() { D3D12CreateDevice(0); let _ = "CreateWindowExW"; '
                'let _ = "nvngx_dlss.dll"; let _ = "amd_fidelityfx_upscaler"; }\n'
            ),
            "engine/src/gpu.rs": 'fn check(v: u32) -> &\'static str { match v { 0x1002 => "AMD", 0x8086 => "Intel", _ => "other" } }\n',
        })
        self.hosts.commit(self.APP, files)
        report = await self._run()

        self.assertGreaterEqual(report.files_scanned, 20)
        cap_names = {n for n, _ in report.security_capabilities}
        self.assertIn("Detached Background Worker", cap_names)
        self.assertIn("Admin / Driver Mutation", cap_names)
        self.assertIn("Self-Updater / Binary Fetch", cap_names)
        self.assertIn("Owner-Built Releases", cap_names)
        self.assertEqual(report.release_provenance.get("kind"), "manual_releases")

        # D3D12-only engine with umu-run/Proton wrapper is Windows native + Linux wrapper (never Linux native).
        # Vendor-name logger tables (`0x1002 => "AMD"`, `0x8086 => "Intel"`) must not grant Intel support.
        # Optional `nvprofile.rs` (`NvAPI_DRS_SetSetting`) must NOT mark the engine NVIDIA-locked or
        # downgrade AMD support to `partial`.
        self.assertEqual(report.compatibility["v"], 6)
        self.assertEqual(report.compatibility["os"], {"windows": "native", "linux": "wrapper", "macos": "none"})
        self.assertEqual(report.compatibility["gpus"], {"nvidia": "targeted", "amd": "targeted", "intel": "unverified", "apple": "none"})
        self.assertFalse(report.compatibility["shader_pipeline"]["nvidia_lock"])
        self.assertIn("D3D12", report.compatibility["apis"])
        self.assertIn("DLSS", report.compatibility["upscalers"])
        self.assertIn("FSR", report.compatibility["upscalers"])

        # Hard NVIDIA-only adapter rejection gate DOES lock AMD/Intel out, while `vendor_id != 0x10de`
        # inside an optional DLSS/upscaler helper does not.
        nv_only = scan_tree_and_files(
            "example/nvonly",
            "main",
            "MIT",
            ["src/device.rs"],
            {"src/device.rs": 'fn init(vendor_id: u32) -> Result<()> { D3D12CreateDevice(0); if vendor_id != 0x10de { bail!("Only NVIDIA GPUs are supported"); } Ok(()) }'},
        )
        self.assertTrue(nv_only.compatibility["shader_pipeline"]["nvidia_lock"])
        self.assertEqual(nv_only.compatibility["gpus"]["amd"], "none")
        self.assertEqual(nv_only.compatibility["gpus"]["intel"], "none")

        dlss_guard = scan_tree_and_files(
            "example/dlssguard",
            "main",
            "MIT",
            ["src/d3d.rs", "src/presentation/upscale/nr/runtime.rs", "src/translate.rs", "launcher-web/frontend/js/i18n/de.js"],
            {
                "src/d3d.rs": 'fn init() { D3D12CreateDevice(0); let _ = "CreateWindowExW"; }',
                "src/presentation/upscale/nr/runtime.rs": 'fn init(vendor_id: u32) { if vendor_id != 0x10de { return; } }',
                "src/translate.rs": 'fn amd_backend() { let _ = "VK_DRIVER_ID_AMD_PROPRIETARY"; }',
                "launcher-web/frontend/js/i18n/de.js": "'Uses DLSS Ray Reconstruction. NVIDIA RTX only.': 'Nur NVIDIA RTX.',",
            },
        )
        self.assertFalse(dlss_guard.compatibility["shader_pipeline"]["nvidia_lock"])
        self.assertEqual(dlss_guard.compatibility["gpus"]["amd"], "targeted")

        # Cross-platform clean-room runner (Vulkan + Metal + AMD Direct DRM + Series S 8 GB profile).
        # Without Wave32/DLSS or Intel Arc code, NVIDIA & Intel stay honestly `unverified`.
        cross = scan_tree_and_files(
            "example/cross",
            "main",
            "Apache-2.0",
            ["crates/vk/src/lib.rs", "crates/metal/src/lib.rs", "crates/amdgpu/src/drm.rs", "crates/cli/src/main.rs"],
            {
                "crates/vk/src/lib.rs": 'fn vk() { let _ = "vkCreateDevice"; let _ = "VK_KHR_win32_surface"; let _ = "VK_KHR_wayland_surface"; }',
                "crates/metal/src/lib.rs": 'fn mtl() { let _ = "MTLCreateSystemDefaultDevice"; let _ = "CAMetalLayer"; }',
                "crates/amdgpu/src/drm.rs": 'fn drm() { let _ = "DRM_IOCTL_AMDGPU"; }',
                "crates/cli/src/main.rs": 'const P: &str = "--console series-s";',
            },
        )
        self.assertEqual(cross.compatibility["os"], {"windows": "native", "linux": "native", "macos": "native"})
        self.assertEqual(
            cross.compatibility["gpus"],
            {"nvidia": "unverified", "amd": "targeted", "intel": "unverified", "apple": "targeted"},
        )
        self.assertFalse(cross.compatibility["shader_pipeline"]["wave64"])
        self.assertFalse(cross.compatibility["shader_pipeline"]["wave64_only"])
        self.assertFalse(cross.compatibility["shader_pipeline"]["wave32"])
        self.assertTrue(cross.compatibility["series_s_mode"])
        self.assertEqual(cross.compatibility["min_vram_gb"], 8)

    async def test_evidence_only_compat_rejects_readme_github_probe_and_trace_noise(self) -> None:
        # Windows-only D3D12 repo stuffed with misleading README claims, `.github/` Proton template,
        # bare `wine_get_version`, a HardwareProbe referencing Vulkan, and a vendor-ID logger table.
        noisy = scan_tree_and_files(
            "example/noisy",
            "main",
            "MIT",
            [
                "README.md",
                ".github/ISSUE_TEMPLATE/bug_report.yml",
                "launcher/HardwareProbe.cs",
                "crates/gpu/src/dxgi.rs",
                "crates/runtime/src/wine_check.rs",
                "crates/runtime/src/trace.rs",
            ],
            {
                "README.md": "Full NVIDIA, AMD, Intel Arc, and native Linux Proton support! NVIDIA Edition!",
                ".github/ISSUE_TEMPLATE/bug_report.yml": "options:\n  - Windows\n  - Linux (Proton)\n",
                "launcher/HardwareProbe.cs": "void Probe() { vkCreateInstance(); var v = VK_DRIVER_ID_INTEL; }",
                "crates/gpu/src/dxgi.rs": (
                    'fn name(id: u32) -> &\'static str { match id { 0x10de => "NVIDIA", 0x1002 => "AMD", 0x8086 => "Intel", _ => "?" } }\n'
                    'fn init() { CreateDXGIFactory2(0); }\n'
                ),
                "crates/runtime/src/wine_check.rs": 'fn is_wine() { let _ = "wine_get_version"; let _ = "vkd3d-proton"; }\n',
                "crates/runtime/src/trace.rs": 'const LABEL: &str = "ID3D12CommandQueue::ExecuteCommandLists";\n',
            },
        )
        c = noisy.compatibility
        self.assertEqual(c["v"], 6)
        self.assertEqual(c["apis"], ["D3D12"])
        self.assertEqual(c["os"], {"windows": "native", "linux": "none", "macos": "none"})
        self.assertEqual(c["gpus"], {"nvidia": "unverified", "amd": "unverified", "intel": "unverified", "apple": "none"})

        # Quoted guest COM trace label alone must not claim host D3D12 on a Vulkan shader translator.
        vk_wave = scan_tree_and_files(
            "example/vk-wave",
            "main",
            "Apache-2.0",
            ["crates/runtime/src/trace.rs", "crates/shader/src/translate.rs", "crates/gpu/src/arc.rs"],
            {
                "crates/runtime/src/trace.rs": 'const LABEL: &str = "ID3D12CommandQueue::ExecuteCommandLists";\n',
                "crates/shader/src/translate.rs": (
                    "fn lower() { vkCreateDevice(); let wave32 = true; let _ = ImageGatherBiasLodAMD; }\n"
                ),
                "crates/gpu/src/arc.rs": "pub fn intel_arc_workaround() {}\n",
            },
        )
        vc = vk_wave.compatibility
        self.assertEqual(vc["apis"], ["Vulkan"])
        self.assertTrue(vc["shader_pipeline"]["wave32"])
        self.assertTrue(vc["shader_pipeline"]["intel_explicit"])
        self.assertTrue(vc["shader_pipeline"]["amd_spv_ext_only"])
        self.assertEqual(vc["gpus"]["nvidia"], "none")
        self.assertEqual(vc["gpus"]["intel"], "none")
        self.assertEqual(vc["gpus"]["amd"], "unverified")

        # Wave64-only shader pipeline without Wave32 lowering must mark NVIDIA and Intel incompatible
        # even when DLSS, XeSS, NvAPI, and an Intel helper file are bundled in the repo.
        w64_only = scan_tree_and_files(
            "example/w64-only",
            "main",
            "MIT",
            ["crates/gpu/src/d3d.rs", "crates/gpu/src/shader.rs", "crates/gpu/src/arc.rs"],
            {
                "crates/gpu/src/d3d.rs": (
                    'fn init() { D3D12CreateDevice(0); let _ = "NvAPI"; let _ = "nvngx_dlss.dll"; let _ = "libxess.dll"; }\n'
                ),
                "crates/gpu/src/shader.rs": 'const HLSL: &str = "[WaveSize(64)] void main() {}";\n',
                "crates/gpu/src/arc.rs": "pub fn arc_hint() {}\n",
            },
        )
        wc = w64_only.compatibility
        self.assertEqual(wc["v"], 6)
        self.assertTrue(wc["shader_pipeline"]["wave64_only"])
        self.assertEqual(wc["gpus"], {"nvidia": "none", "amd": "targeted", "intel": "none", "apple": "none"})
        self.assertIn("Wave64-only", wc["notes"][0])

        # Bundling XeSS alone (DP4a runs on NVIDIA/AMD) must not promote Intel from `unverified`.
        xess_only = scan_tree_and_files(
            "example/xess-only",
            "main",
            "MIT",
            ["crates/gpu/src/d3d.rs"],
            {"crates/gpu/src/d3d.rs": 'fn init() { D3D12CreateDevice(0); let _ = "libxess.dll"; }\n'},
        )
        self.assertEqual(xess_only.compatibility["gpus"]["intel"], "unverified")

    async def test_lightweight_backfill_offline_dmca_and_live_active_repos(self) -> None:
        import json as _json
        from bot.web_dashboard import build_dashboard_payload

        # 1. Seed an archived `dmca_removed` cache + ledger entry with pre-3f00d49 payload (no compatibility).
        dmca_rep = ValidationReport(
            repo="larpcity/larp",
            default_branch="main",
            license_spdx="MIT",
            files_scanned=10,
            tree_entries=4,
            host="github.com",
            url="https://github.com/larpcity/larp",
            source_files=4,
        )
        dmca_payload = _json.dumps({
            "report": repo_validator._validation_report_to_dict(dmca_rep),
            "source_blobs": [
                ["crates/larp-gpu/d3d12ma/D3D12MemAlloc.cpp", "1" * 40],
                ["crates/larp-core/src/wine.rs", "2" * 40],
                ["crates/larp-gpu/src/dlss.rs", "3" * 40],
                ["crates/larp-gpu/src/fsr.rs", "4" * 40],
            ],
            "unfinished": [],
            "rules": "legacy",
            "settings_rules": "legacy",
            "settings_files": "legacy",
            "anchors": {},
            "meta": "",
        })
        self.store.put_validation_cache(
            cache_key='["github.com","larpcity/larp","main",true,"auto","m","deadbeef"]',
            scope_key='["github.com","larpcity/larp","main",true,"auto","m"]',
            host="github.com",
            repo="larpcity/larp",
            branch="main",
            head_sha="deadbeef" * 5,
            payload=dmca_payload,
            max_entries=256,
        )
        self.store.record_ledger_validation(
            repo_key="github.com/larpcity/larp",
            display_repo="larpcity/larp",
            host="github.com",
            url="https://github.com/larpcity/larp",
            verdict="FAIL",
            fidelity=80,
            dmca_risk=100,
            novel_pct=50.0,
            license_spdx="MIT",
            branch="main",
            head_sha="deadbeef" * 5,
            validated_at=1700000000,
        )
        self.store.set_ledger_status(
            repo_key="github.com/larpcity/larp",
            display_repo="larpcity/larp",
            host="github.com",
            url="https://github.com/larpcity/larp",
            status="dmca_removed",
            notes="Archived DMCA takedown",
        )

        # 2. Commit and validate an active GitHub repo and an active case-sensitive Radicle repo.
        self.hosts.commit(self.APP, {
            "Cargo.toml": '[package]\nname = "cross-vk"\nversion = "0.2.0"\nlicense = "Apache-2.0"\n',
            ".github/workflows/release.yml": "name: Rel\njobs:\n  b:\n    steps:\n      - uses: softprops/action-gh-release@v2\n",
            "crates/vk/src/lib.rs": 'pub fn init() { let _ = "vkCreateDevice"; let _ = "VK_KHR_win32_surface"; let _ = "VK_KHR_wayland_surface"; }\n',
            "crates/cli/src/main.rs": 'pub const ARG: &str = "--console series-s";\n',
        })
        await self._run()

        rid = "rad:z3LpR11DDTA6XyYrPfBAXGt4DGCho"
        self.hosts.commit("oak.radicle.garden/z3LpR11DDTA6XyYrPfBAXGt4DGCho", {
            "src/main.rs": (
                'fn main() { D3D12CreateDevice(0); let _ = "CreateWindowExW"; '
                'std::process::Command::new("bg").creation_flags(0x0800_0000); }\n'
            ),
        })
        self.details = {
            "visibility": {"type": "public"},
            "payloads": {"xyz.radicle.project": {"data": {"name": "WingVIn", "defaultBranch": "main", "description": "Runner"}}},
        }
        self.answer = lambda req: 200 if req.url.host == "oak.radicle.garden" and req.url.path == f"/api/v1/repos/{rid}" else 404
        await PublicRepoValidator(cache_store=self.store).validate(f"radicle://oak.radicle.garden/{rid}")

        # Simulate pre-3f00d49 cached rows by stripping `compatibility`, `release_provenance`, and `files_scanned`.
        for ck, _h, _r, _b, _sha, pl, _ts in self.store.iter_validation_cache_entries():
            d = _json.loads(pl)
            d["report"]["compatibility"] = {}
            d["report"]["release_provenance"] = {}
            d["report"]["files_scanned"] = 1
            self.store.update_validation_cache_payload(ck, _json.dumps(d))

        self.reads = 0
        self.summaries = 0
        validator = PublicRepoValidator(cache_store=self.store)

        # Pass 1: Instant offline backfill enriches all 3 cached rows with 0 network/LLM calls.
        self.assertEqual(validator.backfill_offline_cache_metadata(), 3)
        self.assertEqual(validator.backfill_offline_cache_metadata(), 0)

        by_key_pass1 = {
            e["repo_key"]: e
            for e in build_dashboard_payload(self.store, include_findings=True)["entries"]
        }
        dmca_item = by_key_pass1["github.com/larpcity/larp"]
        self.assertTrue(dmca_item["compatibility"]["offline_inferred"])
        self.assertEqual(dmca_item["compatibility"]["os"], {"windows": "native", "linux": "wrapper", "macos": "none"})
        self.assertIn("D3D12", dmca_item["compatibility"]["apis"])
        self.assertIn("DLSS", dmca_item["compatibility"]["upscalers"])
        self.assertIn("FSR", dmca_item["compatibility"]["upscalers"])
        self.assertEqual(dmca_item["validation_count"], 1)
        self.assertEqual(dmca_item["last_validated_at"], 1700000000)

        # Pass 2: Shallow-git pass upgrades the 2 active repos (including mixed-case Radicle RID) with 0 LLM calls.
        with mock.patch("bot.source_resolver.is_safe_public_host", return_value=True):
            self.assertEqual(await validator.backfill_active_repo_metadata(), 2)
            self.assertEqual(await validator.backfill_active_repo_metadata(), 0)

        self.assertEqual((self.reads, self.summaries), (0, 0))
        by_key_pass2 = {
            e["repo_key"]: e
            for e in build_dashboard_payload(self.store, include_findings=True)["entries"]
        }
        gh_item = by_key_pass2["github.com/example/app"]
        self.assertFalse(gh_item["compatibility"]["offline_inferred"])
        self.assertEqual(gh_item["compatibility"]["os"], {"windows": "native", "linux": "native", "macos": "none"})
        self.assertIn("Vulkan", gh_item["compatibility"]["apis"])
        self.assertTrue(gh_item["compatibility"]["series_s_mode"])
        self.assertEqual(gh_item["compatibility"]["min_vram_gb"], 8)
        self.assertEqual(gh_item["release_provenance"]["kind"], "ci_release")
        self.assertGreaterEqual(gh_item["files_scanned"], 4)

        rad_key = next(k for k in by_key_pass2 if "wingvin" in k)
        rad_item = by_key_pass2[rad_key]
        self.assertFalse(rad_item["compatibility"]["offline_inferred"])
        self.assertEqual(rad_item["compatibility"]["os"], {"windows": "native", "linux": "none", "macos": "none"})
        self.assertIn("D3D12", rad_item["compatibility"]["apis"])
        rad_caps = {c["name"] for c in rad_item["security_capabilities"]}
        self.assertIn("Detached Background Worker", rad_caps)


if __name__ == "__main__":
    unittest.main()
