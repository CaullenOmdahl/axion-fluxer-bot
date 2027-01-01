"""Tests for repository validation ledger and cross-repo relocation linking."""

import tempfile
import unittest
from pathlib import Path

from bot.memory import MemoryStore
from bot.repo_ledger import (
    backfill_ledger_from_cache,
    canonical_repo_identity,
    format_ledger_entry_embed,
    format_ledger_list_embed,
    normalize_status,
    parse_ledger_command,
    seed_curated_ledger_entries,
)
from bot.repo_validator import ValidationReport, _validation_report_to_dict


class TestRepoLedger(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.mem = MemoryStore(str(Path(self._tmp.name) / "mem.db"))

    def tearDown(self):
        self.mem.close()
        self._tmp.cleanup()

    def test_canonical_repo_identity_across_hosts(self):
        self.assertEqual(
            canonical_repo_identity("Owner/Repo@dev"),
            ("github.com/owner/repo", "Owner/Repo", "github.com", "https://github.com/Owner/Repo"),
        )
        self.assertEqual(
            canonical_repo_identity("https://git.gtahub.st/InternalEXE/coroq.git"),
            ("git.gtahub.st/internalexe/coroq", "InternalEXE/coroq", "git.gtahub.st", "https://git.gtahub.st/InternalEXE/coroq"),
        )
        rad = canonical_repo_identity("rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b")
        assert rad is not None
        self.assertTrue(rad[0].startswith("radicle://"))
        self.assertTrue(rad[0].endswith("/z2K8fticzSEZb5PF9YDFk2GHY3V3b"))

    def test_status_aliases(self):
        self.assertEqual(normalize_status("dmca"), "dmca_removed")
        self.assertEqual(normalize_status("moved"), "relocated")
        self.assertEqual(normalize_status("404"), "unreachable")
        self.assertEqual(normalize_status("unknown"), "")

    def test_seed_curated_ledger_entries_durable(self):
        from bot.provenance.db import ProvenanceStore

        prov = ProvenanceStore(
            str(Path(self._tmp.name) / "mem.db"),
            str(Path(self._tmp.name) / "prov.db"),
        )
        try:
            seed_curated_ledger_entries(self.mem)
            seed_curated_ledger_entries(self.mem)
            e = self.mem.get_ledger_entry("direct/cnf")
            assert e is not None
            self.assertEqual(e.display_repo, "CNF")
            self.assertEqual(e.host, "direct")
            self.assertEqual(e.url, "")
            self.assertEqual(e.status, "active")
            self.assertEqual(e.last_verdict, "UNVALIDATED")
            self.assertEqual(e.last_fidelity, 90)
            self.assertEqual(e.last_head_sha, "ee424ca0e9")
            self.assertEqual(e.validation_count, 0)
            self.assertIn("Fluxer", e.notes)

            from bot.web_dashboard import build_detail_payload

            detail = build_detail_payload(self.mem, "direct/cnf")
            assert detail is not None
            self.assertEqual(detail["fidelity"], 90)
            self.assertEqual(detail["verdict"], "UNVALIDATED")
            self.assertEqual(len(detail["default_settings"]), 18)
            self.assertEqual(detail["compatibility"]["apis"], ["D3D12"])
            self.assertIn("PS5 Pro", detail["deep_summary"])

            reg = self.mem._conn.execute(
                "SELECT discovered_via, primary_url FROM repo_registry WHERE repo_id = 'direct/cnf'"
            ).fetchone()
            assert reg is not None
            self.assertEqual(reg[0], "curated")
            self.assertEqual(reg[1], "")

            ov = self.mem._conn.execute(
                "SELECT status, is_manual_lock FROM repo_status_overrides WHERE repo_id = 'direct/cnf'"
            ).fetchone()
            assert ov is not None
            self.assertEqual(ov[0], "active")
            self.assertEqual(ov[1], 1)
        finally:
            prov.close()

    def test_record_validation_and_cross_repo_relocation_chain(self):
        # 1. Record an initial GitHub validation
        self.mem.record_ledger_validation(
            repo_key="github.com/old/proj",
            display_repo="old/proj",
            host="github.com",
            url="https://github.com/old/proj",
            verdict="FAIL",
            fidelity=100,
            dmca_risk=100,
            novel_pct=52.0,
            license_spdx="NONE",
            branch="main",
            head_sha="a" * 40,
        )
        e1 = self.mem.get_ledger_entry("github.com/old/proj")
        assert e1 is not None
        self.assertEqual(e1.status, "active")
        self.assertEqual(e1.last_verdict, "FAIL")
        self.assertEqual(e1.validation_count, 1)

        # 2. Relocate GitHub -> Codeberg (DMCA), then Codeberg -> Radicle (moved)
        self.mem.link_repo_relocation(
            from_key="github.com/old/proj", from_display="old/proj", from_host="github.com", from_url="https://github.com/old/proj",
            to_key="codeberg.org/new/proj", to_display="new/proj", to_host="codeberg.org", to_url="https://codeberg.org/new/proj",
            reason="dmca", added_by="tester",
        )
        self.mem.link_repo_relocation(
            from_key="codeberg.org/new/proj", from_display="new/proj", from_host="codeberg.org", from_url="https://codeberg.org/new/proj",
            to_key="radicle://iris.radicle.xyz/z2K8fticzSEZb5PF9YDFk2GHY3V3b",
            to_display="rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b",
            to_host="iris.radicle.xyz",
            to_url="https://app.radicle.xyz/nodes/iris.radicle.xyz/rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b",
            reason="moved", added_by="tester",
        )

        # Old GitHub entry keeps its past validation scores while marked dmca_removed
        e1_after = self.mem.get_ledger_entry("github.com/old/proj")
        assert e1_after is not None
        self.assertEqual(e1_after.status, "dmca_removed")
        self.assertEqual(e1_after.last_dmca_risk, 100)

        # Transitive lineage works from both ends
        preds, succs = self.mem.get_repo_lineage("github.com/old/proj")
        self.assertEqual(preds, [])
        self.assertEqual([e.to_repo_key for e, _ in succs], [
            "codeberg.org/new/proj",
            "radicle://iris.radicle.xyz/z2K8fticzSEZb5PF9YDFk2GHY3V3b",
        ])

        preds_rad, succs_rad = self.mem.get_repo_lineage("radicle://iris.radicle.xyz/z2K8fticzSEZb5PF9YDFk2GHY3V3b")
        self.assertEqual(succs_rad, [])
        self.assertEqual([e.from_repo_key for e, _ in preds_rad], [
            "codeberg.org/new/proj",
            "github.com/old/proj",
        ])

        # Embeds format cleanly and strip all git host prefixes / source URLs
        list_embed = format_ledger_list_embed(self.mem.list_ledger_entries(), self.mem.list_relocations_map())
        self.assertIn("`old/proj`", list_embed["description"])
        self.assertIn("`new/proj`", list_embed["description"])
        self.assertIn("`PengVIn`", list_embed["description"])
        self.assertNotIn("github.com/", list_embed["description"])
        self.assertNotIn("codeberg.org/", list_embed["description"])
        self.assertNotIn("https://", list_embed["description"])
        self.assertIn("relocated →", list_embed["description"])
        entry_embed = format_ledger_entry_embed(e1_after, predecessors=preds, successors=succs)
        self.assertNotIn("url", entry_embed)
        self.assertEqual(entry_embed["title"], "old/proj")
        self.assertTrue(any(f["name"] == "New Location(s) / Relocated To" for f in entry_embed["fields"]))

        # Unlink removes the edge
        self.assertTrue(self.mem.unlink_repo_relocation("github.com/old/proj", "codeberg.org/new/proj"))
        self.assertFalse(self.mem.unlink_repo_relocation("github.com/old/proj", "codeberg.org/new/proj"))

    def test_parse_ledger_command(self):
        self.assertEqual(parse_ledger_command("!ledger").action, "list")
        self.assertEqual(parse_ledger_command("!ledger list dmca").args, ("dmca",))
        self.assertEqual(parse_ledger_command("!ledger owner/repo").action, "show")
        self.assertEqual(parse_ledger_command("!ledger link a/b https://codeberg.org/c/d dmca").args, ("a/b", "https://codeberg.org/c/d", "dmca"))
        self.assertIsNone(parse_ledger_command("!ledger list", bot_user_id="199", require_mention=True))
        self.assertEqual(parse_ledger_command("<@199> !ledger list", bot_user_id="199", require_mention=True).action, "list")

    def test_backfill_ledger_from_cache_is_idempotent(self):
        import json
        rep = ValidationReport(
            repo="Owner/CachedRepo",
            default_branch="main",
            license_spdx="MIT",
            files_scanned=10,
            tree_entries=100,
            host="github.com",
            url="https://github.com/Owner/CachedRepo",
            novel_code_pct=88.5,
        )
        payload = json.dumps({"report": _validation_report_to_dict(rep)})
        self.mem.put_validation_cache(
            cache_key="k1",
            scope_key="s1",
            host="github.com",
            repo="owner/cachedrepo",
            branch="main",
            head_sha="b" * 40,
            payload=payload,
            max_entries=10,
        )
        # First backfill adds the cached repo
        self.assertEqual(backfill_ledger_from_cache(self.mem), 1)
        entry = self.mem.get_ledger_entry("github.com/owner/cachedrepo")
        assert entry is not None
        self.assertEqual(entry.last_verdict, "PASS")
        self.assertEqual(entry.last_license, "MIT")
        self.assertAlmostEqual(entry.last_novel_pct or 0.0, 88.5)
        # Manual status update is preserved when backfill runs again on next boot
        self.mem.set_ledger_status(
            repo_key="github.com/owner/cachedrepo",
            display_repo="Owner/CachedRepo",
            host="github.com",
            url="https://github.com/Owner/CachedRepo",
            status="dmca_removed",
        )
        self.assertEqual(backfill_ledger_from_cache(self.mem), 0)
        entry_after = self.mem.get_ledger_entry("github.com/owner/cachedrepo")
        assert entry_after is not None
        self.assertEqual(entry_after.status, "dmca_removed")


if __name__ == "__main__":
    unittest.main()
