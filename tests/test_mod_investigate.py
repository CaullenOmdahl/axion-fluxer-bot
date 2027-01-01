"""Unit tests for read-only cross-server moderation investigation toolset (`bot/mod_investigate.py`)."""

from __future__ import annotations

import datetime
import unittest
from typing import Any

from bot.mod_investigate import (
    format_audit,
    format_brief,
    format_dossier,
    format_timeline,
    mod_audit,
    mod_brief,
    mod_dossier,
    mod_timeline,
    resolve_guild_id,
    snowflake_to_datetime,
)


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload


class _FakeFluxer:
    def __init__(self, *, allow_audit: bool = True) -> None:
        self.allow_audit = allow_audit
        now = datetime.datetime.now(datetime.timezone.utc)
        self._now = now
        ts_recent = (now - datetime.timedelta(hours=1)).isoformat()
        ts_join = (now - datetime.timedelta(hours=2)).isoformat()
        ts_timeout = (now + datetime.timedelta(hours=3)).isoformat()

        self._channels = [
            {"id": "100", "name": "general", "type": 0},
            {"id": "101", "name": "nominations", "type": 0},
            {"id": "102", "name": "Voice", "type": 2},
        ]
        self._messages = {
            "100": [
                {
                    "id": "1588010000000000001",
                    "timestamp": ts_recent,
                    "author": {"id": "1587275874191806464", "username": "EngineHook", "discriminator": "2789"},
                    "content": "Check out my build https://github.com/EngineHook6/EngineHook",
                    "attachments": [],
                    "embeds": [],
                },
                {
                    "id": "1588010000000000002",
                    "timestamp": ts_recent,
                    "author": {"id": "2000000000000000002", "username": "Prime1997", "discriminator": "0"},
                    "content": "Timed out for shilling and making an alt",
                    "attachments": [],
                    "embeds": [],
                },
            ],
            "101": [
                {
                    "id": "1588010000000000003",
                    "timestamp": ts_recent,
                    "author": {"id": "1587275874191806464", "username": "EngineHook", "discriminator": "2789"},
                    "content": "Nominating EngineHook build",
                    "attachments": [],
                    "embeds": [],
                },
            ],
        }
        self._members = [
            {
                "user": {"id": "1587275874191806464", "username": "EngineHook", "discriminator": "2789"},
                "joined_at": ts_join,
                "communication_disabled_until": ts_timeout,
                "roles": ["r1"],
            },
            {
                "user": {"id": "1587279999999999999", "username": "EngineHook2", "discriminator": "0001"},
                "joined_at": ts_recent,
                "communication_disabled_until": None,
                "roles": [],
            },
        ]

    async def list_all_members(self, guild_id: str) -> list[dict[str, Any]]:
        return list(self._members)

    async def _request(self, method: str, path: str, **kwargs: Any) -> _FakeResponse:
        assert method == "GET", f"Read-only invariant violated: {method} {path}"
        if path.endswith("/channels"):
            return _FakeResponse(200, self._channels)
        if path.endswith("/roles"):
            return _FakeResponse(200, [{"id": "r1", "name": "Member"}])
        if "/channels/" in path and path.endswith("/messages"):
            cid = path.split("/channels/")[1].split("/")[0]
            return _FakeResponse(200, self._messages.get(cid, []))
        if path.endswith("/audit-logs"):
            if not self.allow_audit:
                return _FakeResponse(403, {"code": "MISSING_PERMISSIONS"})
            return _FakeResponse(
                200,
                {
                    "audit_log_entries": [
                        {
                            "id": "1588010000000000010",
                            "action_type": 22,
                            "user_id": "2000000000000000002",
                            "target_id": "1587279999999999999",
                            "reason": "timeout evasion alt",
                        }
                    ],
                    "users": [
                        {"id": "2000000000000000002", "username": "Prime1997"},
                        {"id": "1587279999999999999", "username": "EngineHook2"},
                    ],
                },
            )
        if path.endswith("/bans"):
            if not self.allow_audit:
                return _FakeResponse(403, {"code": "MISSING_PERMISSIONS"})
            return _FakeResponse(200, [{"user": {"id": "1587279999999999999"}}])
        return _FakeResponse(404, {})


class ModInvestigateTests(unittest.IsolatedAsyncioTestCase):
    def test_snowflake_and_guild_alias(self) -> None:
        dt = snowflake_to_datetime("1587275874191806464")
        self.assertIsNotNone(dt)
        assert dt is not None
        self.assertEqual((dt.year, dt.month, dt.day), (2026, 12, 29))
        self.assertEqual(resolve_guild_id("portwatch"), "1576681696193949697")
        self.assertEqual(resolve_guild_id("axion"), "1582703271867318276")

    async def test_timeline_dossier_audit_and_brief(self) -> None:
        fx = _FakeFluxer(allow_audit=True)
        tl = await mod_timeline(fx, "1582703271867318276", query="EngineHook", hours=24)
        self.assertEqual(tl["event_count"], 2)
        self.assertIn("#general", format_timeline(tl))

        dos = await mod_dossier(fx, "1582703271867318276", "EngineHook", hours=48)
        self.assertTrue(dos["found_in_guild"])
        self.assertIsNotNone(dos["active_timeout_until"])
        self.assertTrue(dos["alt_signals"], "Expected close-join similar-name alt signal")
        self.assertIn("https://github.com/EngineHook6/EngineHook", dos["repo_urls"])
        self.assertIn("ACTIVE TIMEOUT", format_dossier(dos))

        aud = await mod_audit(fx, "1582703271867318276", hours=48)
        self.assertEqual(aud["bans_count"], 1)
        self.assertEqual(len(aud["audit_entries"]), 1)
        self.assertEqual(aud["audit_entries"][0]["action"], "MEMBER_BAN_ADD")
        self.assertIn("MEMBER_BAN_ADD", format_audit(aud))

        br = await mod_brief(fx, "1582703271867318276", hours=12)
        self.assertEqual(br["total_messages"], 3)
        self.assertGreaterEqual(br["flagged_incident_count"], 1)
        self.assertIn("Mod Briefing", format_brief(br))

    async def test_portwatch_403_audit_degrades_gracefully(self) -> None:
        fx = _FakeFluxer(allow_audit=False)
        aud = await mod_audit(fx, "1576681696193949697", hours=48)
        self.assertEqual(aud["audit_status"], 403)
        self.assertIn("VIEW_AUDIT_LOG", aud["audit_note"])
        self.assertEqual(len(aud["active_timeouts"]), 1)
        self.assertIn("Active timeouts (1)", format_audit(aud))


if __name__ == "__main__":
    unittest.main()


class HelpScopingTests(unittest.TestCase):
    def test_help_is_strictly_scoped_by_user_and_place(self) -> None:
        from bot.repo_validator import format_help_embed

        # 1. Owner DM: shows full personal cross-server triage + Axion community
        owner_dm = str(format_help_embed(is_dm=True, is_owner=True, is_staff=True, can_manage_anchors=True))
        self.assertIn("Personal Moderation & Triage (Owner DM)", owner_dm)
        self.assertIn("!modbrief [hours] [portwatch|axion]", owner_dm)
        self.assertIn("!anchor add", owner_dm)

        # 2. External guild (even for owner!): NEVER leaks mod/triage or Axion community commands
        ext_owner = str(format_help_embed(is_external_guild=True, is_owner=True, is_staff=True, can_manage_anchors=True))
        self.assertNotIn("!modbrief", ext_owner)
        self.assertNotIn("!mystrikes", ext_owner)
        self.assertIn("@Axion !validate", ext_owner)

        # 3. Axion staff in home guild: shows Axion Staff Moderation without Portwatch cross-server flags
        axion_staff = str(format_help_embed(is_external_guild=False, is_dm=False, is_owner=False, is_staff=True))
        self.assertIn("Axion Staff Moderation", axion_staff)
        self.assertIn("!modbrief [hours]", axion_staff)
        self.assertNotIn("portwatch", axion_staff.lower())

        # 4. Non-staff validator user in DM or Axion: no mod commands, no anchor add/remove
        regular = str(format_help_embed(is_external_guild=False, is_dm=False, is_owner=False, is_staff=False, can_manage_anchors=False))
        self.assertNotIn("!modbrief", regular)
        self.assertNotIn("!anchor add", regular)
        self.assertNotIn("!ledger status", regular)
        self.assertIn("!validate", regular)
        self.assertIn("!lineage", regular)


class LineageCommandTests(unittest.TestCase):
    def test_parse_lineage_command(self) -> None:
        from bot.repo_validator import parse_lineage_command

        self.assertEqual(parse_lineage_command("!lineage"), "")
        self.assertEqual(parse_lineage_command("!lineage EngineHook"), "EngineHook")
        self.assertEqual(
            parse_lineage_command("!lineage <https://codefloe.com/shadowdev002/enginehook>"),
            "https://codefloe.com/shadowdev002/enginehook",
        )
        self.assertIsNone(parse_lineage_command("!lineage EngineHook", "123", require_mention=True))
        self.assertEqual(
            parse_lineage_command("<@123> !lineage shadowdev002/enginehook", "123", require_mention=True),
            "shadowdev002/enginehook",
        )
        self.assertEqual(
            parse_lineage_command("@Axion !lineage EngineHook", "123", require_mention=True),
            "EngineHook",
        )
        self.assertIsNone(parse_lineage_command("!validate owner/repo"))

    def test_format_lineage_embed_folds_dust_and_shows_relocations(self) -> None:
        from types import SimpleNamespace
        from bot.repo_validator import format_lineage_embed

        mat = {
            "repo_id": "codefloe.com/shadowdev002/enginehook",
            "commit_sha": "abcdef1234567890",
            "fp_version": 4,
            "denom_tokens": 10000,
            "novel_tokens": 9000,
            "novel_pct": 90.0,
            "lineage_state": "independent",
            "primary_parent_repo_id": "",
            "slices": [
                {"id": "novel", "label": "Novel", "role": "novel", "tokens": 9000, "pct": 90.0},
                {"id": "darner", "label": "Darner", "role": "co_origin", "tokens": 690, "pct": 6.9},
                {"id": "revictory", "label": "ReVIctory", "role": "co_origin", "tokens": 60, "pct": 0.6},
                {"id": "dust1", "label": "Dust1", "role": "co_origin", "tokens": 20, "pct": 0.2},
                {"id": "dust2", "label": "Dust2", "role": "co_origin", "tokens": 30, "pct": 0.3},
            ],
        }
        embed = format_lineage_embed(
            mat,
            display_repo="shadowdev002/EngineHook",
            report_url="https://builds.dumawtf.com/build/codefloe.com/shadowdev002/enginehook",
            preds=[SimpleNamespace(from_repo_key="github.com/enginehook6/enginehook", reason="relocated")],
        )
        self.assertEqual(embed["title"], "shadowdev002/EngineHook")
        self.assertIn("90.0%", embed["description"])
        comp = embed["fields"][0]["value"]
        self.assertIn("Darner", comp)
        self.assertIn("ReVIctory", comp)
        self.assertIn("Minor shared", comp)
        self.assertNotIn("Dust1", comp)
        self.assertEqual(embed["fields"][1]["name"], "Relocation / DMCA Chain")
        self.assertIn("enginehook6/enginehook", embed["fields"][1]["value"])
        self.assertNotIn("github.com/", embed["fields"][1]["value"])

    def test_match_lineage_candidates_and_picker(self) -> None:
        from bot.repo_validator import (
            LINEAGE_PICKER_EMOJIS,
            format_lineage_picker_message,
            match_lineage_candidates,
        )

        corpus = {
            "github.com/alice/larp": {"novel_pct": 85.0},
            "github.com/bob/larp-fork": {"novel_pct": 22.5},
            "codeberg.org/carol/larp-next": {"novel_pct": 64.0},
            "codefloe.com/shadowdev002/enginehook": {"novel_pct": 90.0},
        }
        # Ambiguous family query returns ranked matches (exact short name first)
        matches, exact = match_lineage_candidates("larp", corpus)
        self.assertFalse(exact)
        self.assertEqual(
            matches,
            [
                "github.com/alice/larp",
                "codeberg.org/carol/larp-next",
                "github.com/bob/larp-fork",
            ],
        )
        # Explicit owner/repo resolves unambiguously
        matches_exact, is_exact = match_lineage_candidates("bob/larp-fork", corpus)
        self.assertTrue(is_exact)
        self.assertEqual(matches_exact, ["github.com/bob/larp-fork"])
        # Unique short name returns single match immediately
        matches_single, _ = match_lineage_candidates("enginehook", corpus)
        self.assertEqual(matches_single, ["codefloe.com/shadowdev002/enginehook"])
        # Typo fuzzy match still finds enginehook
        matches_typo, _ = match_lineage_candidates("enginhook", corpus)
        self.assertEqual(matches_typo, ["codefloe.com/shadowdev002/enginehook"])

        # Picker message formatting
        picker_text = format_lineage_picker_message(
            "larp",
            "999",
            [
                (LINEAGE_PICKER_EMOJIS[0], "github.com/alice/larp", "alice/larp", corpus["github.com/alice/larp"]),
                (LINEAGE_PICKER_EMOJIS[1], "github.com/bob/larp-fork", "bob/larp-fork", corpus["github.com/bob/larp-fork"]),
            ],
        )
        self.assertIn(LINEAGE_PICKER_EMOJIS[0], picker_text)
        self.assertIn(LINEAGE_PICKER_EMOJIS[1], picker_text)
        self.assertIn("alice/larp", picker_text)
        self.assertIn("85.0%", picker_text)


class LineageReactionLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def test_invoker_only_and_unselect_resets_to_query_screen(self) -> None:
        import time
        from unittest import mock
        from bot.main import AxionBot
        from bot.repo_validator import LINEAGE_PICKER_EMOJIS

        bot = AxionBot.__new__(AxionBot)
        bot.cfg = mock.Mock()
        bot.fluxer = mock.Mock(bot_user_id="BOT_ID")
        bot.fluxer.replace_with_card = mock.AsyncMock(return_value=True)
        bot.fluxer.send_message = mock.AsyncMock(return_value={})
        bot.memory = mock.Mock()
        bot.memory.get_ledger_entry.return_value = None
        bot.memory.get_repo_lineage.return_value = ([], [])
        bot.provenance = mock.Mock()
        bot.provenance.load_materialized_build.side_effect = lambda rid: {
            "repo_id": rid,
            "denom_tokens": 100,
            "novel_tokens": 50,
            "novel_pct": 50.0,
            "lineage_state": "independent",
            "slices": [{"id": "original", "label": "Novel", "role": "original", "tokens": 50, "pct": 50.0}],
        }
        a_emoji, b_emoji = LINEAGE_PICKER_EMOJIS[0], LINEAGE_PICKER_EMOJIS[1]
        bot._lineage_pickers = {
            "MSG_1": {
                "author_id": "USER_A",
                "channel_id": "CH_1",
                "options": {a_emoji: "git.larpcity.xyz/larpcity/larp", b_emoji: "github.com/larpcity/larp"},
                "content": "QUERY SCREEN TEXT",
                "selected": [],
                "created_at": time.monotonic(),
            }
        }

        # 1. Another user reacting is ignored
        await bot.handle_event(
            "MESSAGE_REACTION_ADD",
            {"user_id": "OTHER_USER", "message_id": "MSG_1", "channel_id": "CH_1", "emoji": {"name": a_emoji}},
        )
        self.assertEqual(bot.fluxer.replace_with_card.await_count, 0)

        # 2. Invoker selects A -> shows A's card
        await bot.handle_event(
            "MESSAGE_REACTION_ADD",
            {"user_id": "USER_A", "message_id": "MSG_1", "channel_id": "CH_1", "emoji": {"name": a_emoji}},
        )
        self.assertEqual(bot.fluxer.replace_with_card.await_count, 1)
        args, kwargs = bot.fluxer.replace_with_card.call_args
        self.assertIsNotNone(args[2])
        self.assertIn(a_emoji, kwargs["content"])

        # 3. Invoker unselects A -> resets back to query screen (embed=None, original content)
        await bot.handle_event(
            "MESSAGE_REACTION_REMOVE",
            {"user_id": "USER_A", "message_id": "MSG_1", "channel_id": "CH_1", "emoji": {"name": a_emoji}},
        )
        self.assertEqual(bot.fluxer.replace_with_card.await_count, 2)
        args, kwargs = bot.fluxer.replace_with_card.call_args
        self.assertIsNone(args[2])
        self.assertEqual(kwargs["content"], "QUERY SCREEN TEXT")
