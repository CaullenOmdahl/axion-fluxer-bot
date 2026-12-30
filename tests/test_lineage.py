"""Tests for codebase genealogy, exclusive per-family composition, and `/lineage` routes."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from bot.lineage import (
    NODE_BY_ID,
    _allowed_same_family_ancestors,
    analyze_repo_lineage,
    anchor_to_node,
    build_exclusive_family_breakdown,
    build_lineage_payload,
    compute_closest_relatives,
    node_path,
    should_skip_anchor_for_target,
)
from bot.memory import MemoryStore
from bot.repo_validator import ValidationReport, _validation_report_to_dict
from bot.web_dashboard import _INDEX_HTML, _LINEAGE_HTML, _REPORT_HTML, handle_request


class TestLineageAndComposition(unittest.TestCase):
    def test_exclusive_breakdown_sums_to_100_without_double_counting(self) -> None:
        # File a: 100% VIctory (vertical ancestor)
        # File b: 100% xcl (horizontal port)
        # File c: 100% original
        src_blobs = [("a.cpp", "s1", 500), ("b.cpp", "s2", 200), ("c.cpp", "s3", 300)]
        best_shared = {"a.cpp": 1.0, "b.cpp": 1.0}
        per_file_family = {
            "a.cpp": {"victory": 1.0},
            "b.cpp": {"xcl": 1.0, "victory": 0.2},
        }
        slices = build_exclusive_family_breakdown(src_blobs, best_shared, per_file_family)
        by_id = {s["id"]: s for s in slices}
        self.assertAlmostEqual(sum(s["pct"] for s in slices), 100.0, places=1)
        self.assertEqual(by_id["victory"]["pct"], 50.0)
        self.assertEqual(by_id["victory"]["role"], "primary")
        self.assertEqual(by_id["xcl"]["pct"], 20.0)
        self.assertEqual(by_id["xcl"]["role"], "horizontal")
        self.assertEqual(by_id["original"]["pct"], 30.0)
        self.assertEqual(by_id["original"]["role"], "original")

    def test_analyze_places_deep_vodka_derivative_and_horizontal_port(self) -> None:
        item = {
            "repo_key": "github.com/example/fork",
            "display_repo": "example/fork",
            "novel_pct": 15.0,
            "overlap_matches": [
                {"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 90, "total_files": 100, "shared_pct": 72.0},
                {"anchor": "Larp", "repo": "larp-more-better/larp-more-better", "shared_files": 80, "total_files": 100, "shared_pct": 65.0},
                {"anchor": "xcl", "repo": "ivall/xcl", "shared_files": 12, "total_files": 100, "shared_pct": 13.0},
            ],
            "family_breakdown": [
                {"id": "victory", "label": "VIctory", "pct": 72.0, "role": "primary", "color": "#3b82f6"},
                {"id": "xcl", "label": "xcl", "pct": 13.0, "role": "horizontal", "color": "#06b6d4"},
                {"id": "original", "label": "Original code", "pct": 15.0, "role": "original", "color": "#22c55e"},
            ],
        }
        lin = analyze_repo_lineage(item)
        self.assertEqual(lin["primary_family"], "victory")
        self.assertEqual(lin["parent_node"], "vodka")
        self.assertEqual([n["id"] for n in lin["path"]], ["victory", "larp", "vodka"])
        self.assertEqual(len(lin["horizontal_ports"]), 1)
        self.assertEqual(lin["horizontal_ports"][0]["id"], "xcl")

    def test_analyze_identifies_independent_clean_room(self) -> None:
        item = {
            "repo_key": "github.com/axionruntime/axion",
            "display_repo": "AxionRuntime/Axion",
            "novel_pct": 100.0,
            "overlap_matches": [],
        }
        lin = analyze_repo_lineage(item)
        self.assertEqual(lin["primary_family"], "independent")
        self.assertEqual(lin["composition"], [
            {"id": "original", "label": "Original code", "pct": 100.0, "role": "original", "color": "#22c55e"}
        ])

    def test_closest_relatives_ranks_siblings_and_root_descendants(self) -> None:
        victory = {
            "repo_key": "github.com/marvisak/victory",
            "display_repo": "Marvisak/VIctory",
            "verdict": "FAIL",
            "status": "dmca_removed",
            "novel_pct": 62.9,
            "overlap_matches": [{"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 121, "total_files": 162, "shared_pct": 37.1}],
        }
        nacho1 = {
            "repo_key": "github.com/halfbak3dnacho/nacho-cheese",
            "display_repo": "halfbak3dnacho/nacho-cheese",
            "verdict": "PASS",
            "status": "active",
            "novel_pct": 7.3,
            "overlap_matches": [
                {"anchor": "kelvaroq", "repo": "fablinoo/kelvaroq", "shared_files": 273, "total_files": 501, "shared_pct": 84.4},
                {"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 405, "total_files": 501, "shared_pct": 74.9},
            ],
        }
        nacho2 = {
            "repo_key": "github.com/halfbak3dnacho/nacho-test-build",
            "display_repo": "halfbak3dnacho/nacho-test-build",
            "verdict": "PASS",
            "status": "active",
            "novel_pct": 9.1,
            "overlap_matches": [
                {"anchor": "kelvaroq", "repo": "fablinoo/kelvaroq", "shared_files": 270, "total_files": 510, "shared_pct": 84.3},
                {"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 400, "total_files": 510, "shared_pct": 74.4},
            ],
        }
        axion = {
            "repo_key": "github.com/axionruntime/axion",
            "display_repo": "AxionRuntime/Axion",
            "verdict": "PASS",
            "status": "active",
            "novel_pct": 100.0,
            "overlap_matches": [],
        }
        all_items = [victory, nacho1, nacho2, axion]
        # Sibling fork should be #1 for nacho1
        n_rels = compute_closest_relatives(nacho1, all_items)
        self.assertEqual(n_rels[0]["repo_key"], "github.com/halfbak3dnacho/nacho-test-build")
        self.assertIn("Sibling", n_rels[0]["relationship"])
        # Core root VIctory should list its descendants (not Axion)
        v_rels = compute_closest_relatives(victory, all_items)
        self.assertTrue(all(r["repo_key"] != "github.com/axionruntime/axion" for r in v_rels))
        self.assertGreaterEqual(len(v_rels), 2)
        # Independent clean-room Axion has zero relatives
        self.assertEqual(compute_closest_relatives(axion, all_items), [])

    def test_closest_relatives_bounded_by_non_novel_and_no_clean_room_contradiction(self) -> None:
        """Regression test for Absidian/kestrel-next/kelvaroq: shared ancestry cannot exceed
        min(100 - target_novel, 100 - other_novel), and >=5% overlap is never labeled Clean-Room."""
        absidian = {
            "repo_key": "38.180.3.241/tienne001/absidian",
            "display_repo": "tienne001/Absidian",
            "verdict": "FAIL",
            "status": "active",
            "novel_pct": 82.8,
            "overlap_matches": [
                {"anchor": "Larp", "repo": "larp-more-better/larp-more-better", "shared_files": 1331, "total_files": 2145, "shared_pct": 17.2},
            ],
        }
        kestrel = {
            "repo_key": "github.com/niansi12580/kestrel-next",
            "display_repo": "niansi12580/kestrel-next",
            "verdict": "FAIL",
            "status": "active",
            "novel_pct": 85.1,
            "overlap_matches": [
                {"anchor": "Larp", "repo": "larp-more-better/larp-more-better", "shared_files": 298, "total_files": 483, "shared_pct": 14.9},
            ],
        }
        kelvaroq = {
            "repo_key": "github.com/fablinoo/kelvaroq",
            "display_repo": "fablinoo/kelvaroq",
            "verdict": "FAIL",
            "status": "active",
            "novel_pct": 93.5,
            "overlap_matches": [
                {"anchor": "Larp", "repo": "larp-more-better/larp-more-better", "shared_files": 324, "total_files": 1886, "shared_pct": 6.4},
            ],
        }
        vdl_fsr = {
            "repo_key": "github.com/hjy-hajiyang/vdl-fsr",
            "display_repo": "HJY-hajiyang/VDL-FSR",
            "verdict": "FAIL",
            "status": "active",
            "novel_pct": 39.4,
            "overlap_matches": [
                {"anchor": "Larp", "repo": "larp-more-better/larp-more-better", "shared_files": 658, "total_files": 840, "shared_pct": 60.5},
            ],
        }

        # kestrel-next (14.9% Larp) and kelvaroq (6.4% Larp) must NOT be labeled Independent / Clean-Room.
        k_lin = analyze_repo_lineage(kestrel)
        self.assertEqual(k_lin["primary_family_label"], "Partial overlap")
        self.assertNotIn("Clean-Room", k_lin["primary_family_label"])

        rels = compute_closest_relatives(absidian, [absidian, kestrel, kelvaroq, vdl_fsr])
        by_key = {r["repo_key"]: r for r in rels}
        # Shared ancestry must be strictly bounded by min(100 - target_novel, 100 - other_novel).
        self.assertLessEqual(by_key["github.com/niansi12580/kestrel-next"]["similarity_pct"], 14.9)
        self.assertLessEqual(by_key["github.com/fablinoo/kelvaroq"]["similarity_pct"], 6.5)
        self.assertLessEqual(by_key["github.com/hjy-hajiyang/vdl-fsr"]["similarity_pct"], 17.2)
        # Heavy Larp sibling VDL-FSR (17.2% shared) must rank ABOVE kestrel-next (14.9%) and kelvaroq (6.4%).
        self.assertEqual(rels[0]["repo_key"], "github.com/hjy-hajiyang/vdl-fsr")
        # No relative should contradict itself by saying "Independent / Clean-Room".
        for r in rels:
            self.assertNotIn("Clean-Room", r["relationship"])

    def test_unvalidated_and_dmca_removed_snapshots_never_labeled_clean_room(self) -> None:
        stub = {
            "repo_key": "radicle://seed.radicle.xyz/z2K8fticzSEZb5PF9YDFk2GHY3V3b",
            "display_repo": "rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b",
            "verdict": "UNVALIDATED",
            "novel_pct": None,
            "overlap_matches": [],
        }
        lin = analyze_repo_lineage(stub)
        self.assertEqual(lin["primary_family"], "unvalidated")
        self.assertEqual(lin["primary_family_label"], "Unvalidated")
        self.assertNotIn("Clean-Room", lin["primary_family_label"])

        # Known backbone node (fxceless/victory-fork) keeps its backbone placement even without live scan.
        hyphenn = {
            "repo_key": "github.com/fxceless/victory-fork",
            "display_repo": "fxceless/victory-fork",
            "verdict": "FAIL",
            "status": "dmca_removed",
            "novel_pct": None,
            "overlap_matches": [],
        }
        h_lin = analyze_repo_lineage(hyphenn)
        self.assertEqual(h_lin["primary_family"], "victory")
        self.assertEqual(h_lin["parent_node"], "hyphenn")

    def test_lineage_routes_and_api(self) -> None:
        with TemporaryDirectory() as td:
            mem = MemoryStore(Path(td) / "test.db")
            mem.record_ledger_validation(
                repo_key="github.com/example/vodka-fork",
                display_repo="example/vodka-fork",
                host="github.com",
                url="https://github.com/example/vodka-fork",
                verdict="WARN",
                fidelity=95,
                dmca_risk=15,
                novel_pct=20.0,
                license_spdx="GPL-3.0",
                branch="main",
                head_sha="abc123",
                validated_at=1766600000,
            )
            rep = ValidationReport(
                repo="example/vodka-fork",
                default_branch="main",
                license_spdx="GPL-3.0",
                files_scanned=10,
                tree_entries=10,
                source_files=10,
                host="github.com",
                url="https://github.com/example/vodka-fork",
                overlap_matches=[("Vodka", "skuza-oss/vodka", 8, 10, 80.0)],
                family_breakdown=[
                    {"id": "victory", "label": "VIctory", "pct": 80.0, "role": "primary", "color": "#3b82f6"},
                    {"id": "original", "label": "Original code", "pct": 20.0, "role": "original", "color": "#22c55e"},
                ],
                novel_code_pct=20.0,
            )
            mem.put_validation_cache(
                cache_key="k1",
                scope_key="s1",
                host="github.com",
                repo="example/vodka-fork",
                branch="main",
                head_sha="abc123",
                payload=json.dumps({"report": _validation_report_to_dict(rep), "anchors": {}}),
                max_entries=32,
            )

            # /lineage HTML
            raw_html = handle_request(mem, "GET", "/lineage")
            self.assertIn(b"HTTP/1.1 200 OK", raw_html)
            self.assertIn(b"Codebase Genealogy", raw_html)
            self.assertIn(b"Content-Security-Policy:", raw_html)

            # /api/lineage JSON
            raw_api = handle_request(mem, "GET", "/api/lineage")
            self.assertIn(b"HTTP/1.1 200 OK", raw_api)
            body = json.loads(raw_api.split(b"\r\n\r\n", 1)[1])
            self.assertEqual(body["stats"]["total_builds"], 1)
            vic = next(f for f in body["families"] if f["id"] == "victory")
            self.assertEqual(vic["total_builds"], 1)

            # /report/... contains embedded per-build 23andMe pedigree ladder & composition
            raw_rep = handle_request(mem, "GET", "/report/github.com/example/vodka-fork")
            self.assertIn(b"HTTP/1.1 200 OK", raw_rep)
            self.assertIn(b"Direct Lineage", raw_rep)
            self.assertIn(b'"family_breakdown"', raw_rep)

    def test_fablinoo_kelvaroq_sits_under_victory_larp_vodka(self) -> None:
        item = {
            "repo_key": "github.com/halfbak3dnacho/nacho-cheese",
            "display_repo": "halfbak3dnacho/nacho-cheese",
            "novel_pct": 7.3,
            "overlap_matches": [
                {"anchor": "kelvaroq", "repo": "fablinoo/kelvaroq", "shared_files": 420, "total_files": 501, "shared_pct": 84.4},
                {"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 370, "total_files": 501, "shared_pct": 74.9},
                {"anchor": "Larp", "repo": "larp-more-better/larp-more-better", "shared_files": 80, "total_files": 501, "shared_pct": 16.9},
            ],
            # Stale cached breakdown from before fablinoo/kelvaroq moved under victory
            "family_breakdown": [
                {"id": "kelvaroq", "label": "Kelvaroq (Rust)", "pct": 81.4, "role": "primary", "color": "#f97316"},
                {"id": "victory", "label": "VIctory", "pct": 11.3, "role": "horizontal", "color": "#3b82f6"},
                {"id": "original", "label": "Original code", "pct": 7.3, "role": "original", "color": "#22c55e"},
            ],
        }
        lin = analyze_repo_lineage(item)
        self.assertEqual(lin["primary_family"], "victory")
        self.assertEqual([n["id"] for n in lin["path"]], ["victory", "larp", "kelvaroq_vodka"])
        self.assertEqual(lin["horizontal_ports"], [])
        by_id = {s["id"]: s["pct"] for s in lin["composition"]}
        self.assertAlmostEqual(sum(by_id.values()), 100.0, places=1)
        self.assertAlmostEqual(by_id["original"], 7.3, places=1)
        self.assertIn("kelvaroq_vodka", by_id)
        self.assertIn("larp", by_id)
        self.assertNotIn("victory", by_id)

    def test_core_root_does_not_inherit_from_descendants(self) -> None:
        item = {
            "repo_key": "github.com/marvisak/victory",
            "display_repo": "Marvisak/VIctory",
            "novel_pct": 62.9,
            "overlap_matches": [
                {"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 121, "total_files": 162, "shared_pct": 37.1},
            ],
        }
        lin = analyze_repo_lineage(item)
        self.assertTrue(lin["is_core_root"])
        self.assertEqual(lin["primary_family"], "victory")
        self.assertEqual(lin["composition"], [
            {"id": "original", "label": "Original code", "pct": 100.0, "role": "original", "color": "#22c55e"}
        ])

    def test_v3_breakdown_drops_sub_5_pct_boilerplate_noise_for_clean_room(self) -> None:
        """Clean-room builds with <5% coincidental boilerplate overlap must stay 100% original."""
        src_blobs = [("src/a.rs", "s1", 9940), ("src/boiler.rs", "s2", 60)]
        best_shared = {"src/boiler.rs": 1.0}
        per_file_node = {"src/boiler.rs": {"victory": 1.0}}
        slices = build_exclusive_family_breakdown(src_blobs, best_shared, per_file_node)
        self.assertEqual(len(slices), 1)
        self.assertEqual(slices[0]["id"], "original")
        self.assertEqual(slices[0]["pct"], 100.0)
        self.assertEqual(slices[0]["v"], 3)

    def test_tooltip_isolation_does_not_leak_descendant_match_into_victory(self) -> None:
        """match_by_node['victory'] must stay isolated from Vodka/Larp matches in match_by_family."""
        item = {
            "repo_key": "github.com/example/vodka-only",
            "display_repo": "example/vodka-only",
            "novel_pct": 20.0,
            "overlap_matches": [
                {"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 80, "total_files": 100, "shared_pct": 80.0},
            ],
            "family_breakdown": [
                {"id": "victory", "label": "VIctory", "pct": 10.0, "role": "primary", "color": "#2563eb", "v": 3},
                {"id": "vodka", "label": "Vodka", "pct": 70.0, "role": "primary", "color": "#0ea5e9", "v": 3},
                {"id": "original", "label": "Original code", "pct": 20.0, "role": "original", "color": "#22c55e", "v": 3},
            ],
        }
        lin = analyze_repo_lineage(item)
        by_id = {s["id"]: s for s in lin["composition"]}
        # Cached victory slice refreshes color to unified #3b82f6 and does NOT inherit Vodka's repo/counts.
        self.assertEqual(by_id["victory"]["color"], "#3b82f6")
        self.assertNotIn("repo", by_id["victory"])
        self.assertEqual(by_id["vodka"]["repo"], "skuza-oss/vodka")
        self.assertEqual(by_id["vodka"]["shared_files"], 80)

    def test_partial_overlap_10_to_14_9_gets_dedicated_lineage_section(self) -> None:
        """10%–14.9% overlap classifies as primary_family='partial' and separates from Clean-Room."""
        partial_item = {
            "repo_key": "github.com/example/partial-repo",
            "display_repo": "example/partial-repo",
            "verdict": "WARN",
            "status": "active",
            "novel_pct": 87.5,
            "overlap_matches": [
                {"anchor": "Larp", "repo": "larp-more-better/larp-more-better", "shared_files": 25, "total_files": 200, "shared_pct": 12.5},
            ],
        }
        clean_item = {
            "repo_key": "github.com/axionruntime/axion",
            "display_repo": "AxionRuntime/Axion",
            "verdict": "PASS",
            "status": "active",
            "novel_pct": 100.0,
            "overlap_matches": [],
        }
        lin = analyze_repo_lineage(partial_item)
        self.assertEqual(lin["primary_family"], "partial")
        self.assertEqual(lin["primary_family_label"], "Partial overlap")
        payload = build_lineage_payload([partial_item, clean_item])
        fam_by_id = {f["id"]: f for f in payload["families"]}
        self.assertIn("partial", fam_by_id)
        self.assertEqual(fam_by_id["partial"]["label"], "Partial Overlap & Other Upstreams")
        self.assertEqual(fam_by_id["partial"]["total_builds"], 1)
        self.assertEqual(fam_by_id["independent"]["total_builds"], 1)

    def test_backbone_intermediate_self_placement_and_hyphenn_vodka_cousin_similarity(self) -> None:
        """Backbone nodes filter own descendants and compute cousin similarity at LCA(hyphenn, vodka)=victory."""
        hyphenn = {
            "repo_key": "github.com/fxceless/victory-fork",
            "display_repo": "fxceless/victory-fork",
            "verdict": "FAIL",
            "status": "dmca_removed",
            "novel_pct": 60.0,
            "overlap_matches": [
                {"anchor": "VIctory", "repo": "Marvisak/VIctory", "shared_files": 64, "total_files": 160, "shared_pct": 40.0},
            ],
        }
        vodka = {
            "repo_key": "github.com/skuza-oss/vodka",
            "display_repo": "skuza-oss/vodka",
            "verdict": "FAIL",
            "status": "dmca_removed",
            "novel_pct": 10.0,
            "overlap_matches": [
                {"anchor": "kelvaroq", "repo": "fablinoo/kelvaroq", "shared_files": 300, "total_files": 400, "shared_pct": 85.0},
                {"anchor": "Larp", "repo": "larp-more-better/larp-more-better", "shared_files": 200, "total_files": 400, "shared_pct": 50.0},
                {"anchor": "VIctory", "repo": "Marvisak/VIctory", "shared_files": 140, "total_files": 400, "shared_pct": 35.0},
            ],
        }
        v_lin = analyze_repo_lineage(vodka)
        self.assertEqual(v_lin["parent_node"], "vodka")
        self.assertFalse(v_lin["is_core_root"])
        self.assertTrue(v_lin["is_backbone_self"])
        # Ancestor nodes (`victory`, `larp`) remain in Vodka's lineage; `vodka` itself is excluded.
        v_ids = {s["id"] for s in v_lin["composition"]}
        self.assertNotIn("vodka", v_ids)
        self.assertIn("victory", v_ids)

        # Cousin similarity between hyphenn and Vodka is computed at LCA(hyphenn, vodka) = victory (~35%).
        rels = compute_closest_relatives(hyphenn, [hyphenn, vodka])
        self.assertEqual(len(rels), 1)
        self.assertEqual(rels[0]["repo_key"], "github.com/skuza-oss/vodka")
        self.assertAlmostEqual(rels[0]["similarity_pct"], 35.0, places=1)
        self.assertIn("Cousin", rels[0]["relationship"])

    def test_backbone_self_target_node_id_prefers_own_pedigree_over_sibling(self) -> None:
        """Backbone self breakdown credits ancestor Larp on own pedigree, not sibling Vodka."""
        src_blobs = [("crates/gpu/src/core.rs", "s1", 1000)]
        best_shared = {"crates/gpu/src/core.rs": 0.90}
        per_file_node = {"crates/gpu/src/core.rs": {"larp": 0.88, "vodka": 0.90}}
        slices = build_exclusive_family_breakdown(
            src_blobs,
            best_shared,
            per_file_node,
            target_node_id="kelvaroq_vodka",
        )
        by_id = {s["id"]: s for s in slices}
        self.assertIn("larp", by_id)
        self.assertNotIn("vodka", by_id)
        self.assertAlmostEqual(by_id["larp"]["pct"], 90.0, places=1)
        self.assertAlmostEqual(by_id["original"]["pct"], 10.0, places=1)

    def test_revictory_pedigree_under_hyphenn_and_xcl_dev_aliases(self) -> None:
        """ReVIctory descends from VIctory -> hyphenn, and xcl archive aliases resolve to xcl."""
        self.assertEqual([n["id"] for n in node_path("revictory")], ["victory", "hyphenn", "revictory"])
        self.assertEqual(anchor_to_node("", "xcl-dev/xcl"), "xcl")
        self.assertEqual(anchor_to_node("", "github/xcl-dev--xcl"), "xcl")
        self.assertEqual(anchor_to_node("", "github/reterrydavis--revictory"), "revictory")
        lin = analyze_repo_lineage({
            "repo_key": "github.com/example/revictory-fork",
            "display_repo": "example/revictory-fork",
            "novel_pct": 7.8,
            "overlap_matches": [
                {"anchor": "ReVIctory", "repo": "ReTerryDavis/ReVIctory", "shared_files": 200, "total_files": 250, "shared_pct": 85.9},
                {"anchor": "hyphenn", "repo": "fxceless/victory-fork", "shared_files": 140, "total_files": 250, "shared_pct": 52.1},
                {"anchor": "VIctory", "repo": "Marvisak/VIctory", "shared_files": 60, "total_files": 250, "shared_pct": 21.4},
            ],
        })
        self.assertEqual(lin["parent_node"], "revictory")
        self.assertEqual([n["label"] for n in lin["path"]], ["VIctory", "hyphenn", "ReVIctory"])

    def test_chronological_dag_acyclicity_and_pengvin_under_victory(self) -> None:
        """Backbone ancestor graph (parent + merged_ancestors) is a strict DAG and PengVIn sits under VIctory."""
        for u in NODE_BY_ID:
            u_ancs = _allowed_same_family_ancestors(u)
            self.assertNotIn(u, u_ancs)
            for v in u_ancs:
                self.assertNotIn(u, _allowed_same_family_ancestors(v), f"Cycle between {u} and {v}")

        # PengVIn forked from Marvisak/VIctory (Dec 10), so VIctory/hyphenn/ReVIctory/Larp never inherit from PengVIn.
        self.assertEqual([n["id"] for n in node_path("pengvin")], ["victory", "pengvin"])
        for earlier in ("victory", "hyphenn", "revictory", "larp", "vodka"):
            self.assertTrue(should_skip_anchor_for_target(earlier, "pengvin"))
        self.assertFalse(should_skip_anchor_for_target("pengvin", "victory"))

        # Darner forked from Larp (Dec 9 #866) and merged Vodka + CoinTosser; Vodka Continued forked from Vodka + merged CoinTosser.
        self.assertEqual([n["id"] for n in node_path("darner")], ["victory", "larp", "darner"])
        self.assertEqual([n["id"] for n in node_path("vodka_continued")], ["victory", "larp", "vodka", "vodka_continued"])
        self.assertFalse(should_skip_anchor_for_target("darner", "cointosser"))
        self.assertTrue(should_skip_anchor_for_target("cointosser", "darner"))
        self.assertFalse(should_skip_anchor_for_target("vodka_continued", "cointosser"))
        self.assertTrue(should_skip_anchor_for_target("cointosser", "vodka_continued"))

        # Marvisak/VIctory stays 100.0% Original code even if a stale PengVIn match is present.
        vic_lin = analyze_repo_lineage({
            "repo_key": "github.com/marvisak/victory",
            "display_repo": "Marvisak/VIctory",
            "novel_pct": 83.4,
            "overlap_matches": [
                {"anchor": "PengVIn", "repo": "rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b", "shared_files": 57, "total_files": 136, "shared_pct": 16.6},
            ],
        })
        self.assertEqual(vic_lin["composition"], [
            {"id": "original", "label": "Original code", "pct": 100.0, "role": "original", "color": "#22c55e"},
        ])

        # WingVIn attaches under VIctory -> PengVIn.
        wing_lin = analyze_repo_lineage({
            "repo_key": "oak.radicle.garden/wingvin (rad:z3lpr11ddta6xyyrpfbaxgt4dgcho)",
            "display_repo": "WingVIn",
            "novel_pct": 15.6,
            "overlap_matches": [
                {"anchor": "PengVIn", "repo": "rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b", "shared_files": 410, "total_files": 480, "shared_pct": 84.4},
            ],
        })
        self.assertEqual(wing_lin["primary_family"], "victory")
        self.assertEqual(wing_lin["parent_node"], "pengvin")
        self.assertEqual([n["id"] for n in wing_lin["path"]], ["victory", "pengvin"])

    def test_monotonic_ancestor_gain_prevents_downstream_echo_hijack(self) -> None:
        """Deeper nodes cannot hijack parent_node unless they beat matched ancestors by >= 2.5 percentage points."""
        # 1. Self-hosted LarpCity continuation (`Darner 40.5%` vs `Larp 40.3%`, +0.2% cherry-pick) stays parented to Larp.
        larpxyz = analyze_repo_lineage({
            "repo_key": "git.larpcity.xyz/larpcity/larp",
            "display_repo": "larpcity/larp",
            "host": "git.larpcity.xyz",
            "novel_pct": 55.6,
            "overlap_matches": [
                {"anchor": "Darner", "repo": "TrustNo1/Darner", "shared_files": 320, "total_files": 790, "shared_pct": 40.5},
                {"anchor": "Larp", "repo": "larpcity/larp", "shared_files": 318, "total_files": 790, "shared_pct": 40.3},
                {"anchor": "Larp-More-Better", "repo": "larp-more-better/larp-more-better", "shared_files": 310, "total_files": 790, "shared_pct": 39.6},
            ],
        })
        self.assertEqual(larpxyz["parent_node"], "larp")
        self.assertEqual(larpxyz["parent_label"], "Larp")

        # 2. CoinTosser fork (`CoinTosser 87.1%` > `Vodka Continued 82.8%`) stays parented to CoinTosser.
        anachronic = analyze_repo_lineage({
            "repo_key": "git.gtahub.st/lith/anachronic",
            "display_repo": "lith/anachronic",
            "novel_pct": 9.7,
            "overlap_matches": [
                {"anchor": "Hustler (CoinTosser)", "repo": "skodar/CoinTosser", "shared_files": 510, "total_files": 590, "shared_pct": 87.1},
                {"anchor": "Vodka Continued", "repo": "clemesbot1/vodka-continued", "shared_files": 485, "total_files": 590, "shared_pct": 82.8},
                {"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 370, "total_files": 590, "shared_pct": 63.0},
            ],
        })
        self.assertEqual(anachronic["parent_node"], "cointosser")

        # 3. Genuine deeper forks (+2.5% shadder -> LarpSandwich Native, +9.0% tequila -> Vodka Continued) advance cleanly.
        shadder = analyze_repo_lineage({
            "repo_key": "github.com/shadder6/shadder",
            "display_repo": "shadder6/shadder",
            "novel_pct": 5.0,
            "overlap_matches": [
                {"anchor": "LarpSandwich Native", "repo": "LarpSandwich/LarpSandwich_Native", "shared_files": 935, "total_files": 1000, "shared_pct": 93.5},
                {"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 910, "total_files": 1000, "shared_pct": 91.0},
                {"anchor": "Hustler (CoinTosser)", "repo": "skodar/CoinTosser", "shared_files": 819, "total_files": 1000, "shared_pct": 81.9},
            ],
        })
        self.assertEqual(shadder["parent_node"], "larpsandwich")

        tequila = analyze_repo_lineage({
            "repo_key": "github.com/recompdev/tequila",
            "display_repo": "recompdev/tequila",
            "novel_pct": 33.2,
            "overlap_matches": [
                {"anchor": "Vodka Continued", "repo": "clemesbot1/vodka-continued", "shared_files": 450, "total_files": 900, "shared_pct": 51.5},
                {"anchor": "Vodka", "repo": "skuza-oss/vodka", "shared_files": 380, "total_files": 900, "shared_pct": 42.5},
                {"anchor": "Larp", "repo": "larpcity/larp", "shared_files": 360, "total_files": 900, "shared_pct": 40.6},
            ],
        })
        self.assertEqual(tequila["parent_node"], "vodka_continued")
        self.assertEqual([n["id"] for n in tequila["path"]], ["victory", "larp", "vodka", "vodka_continued"])


if __name__ == "__main__":
    unittest.main()
