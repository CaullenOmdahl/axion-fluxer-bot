"""Who may do what, and that risky actions wait for the right person's yes."""

import os
import tempfile
import unittest
from unittest import mock

from bot.access import Tier
from bot.agent_tools import TOOL_DEFINITIONS, TOOL_TIERS, ToolContext, tools_for
from bot.admin_tools import SPECS, AdminTools
from bot.config import Config
from bot.fluxer_client import MAX_MESSAGE_CHARS, split_message
from bot.main import DM_REFUSAL, AxionBot
from bot.repo_validator import Finding, ValidationReport

GUILD, GENERAL, STAFF_ROOM, DM = "1", "20", "21", "90"
OWNER, MAINT, MOD, CONTRIB, MEMBER, NOBODY, BOT = "100", "101", "102", "103", "104", "105", "199"
ROLES = {"MAINT": "11", "MOD": "12", "CONTRIB": "13", "VERIFIED": "14", "MUTED": "15", "TESTER": "16"}


def member(uid, name, *roles, nick=None):
    return {"user": {"id": uid, "username": name}, "nick": nick, "roles": [ROLES[r] for r in roles]}


class FakeFluxer:
    """Stands in for the server: records every write and message."""

    def __init__(self):
        self.bot_user_id = BOT
        self.writes, self.sent = [], []
        self.downloads = {}
        self.next_id = 1000
        self.members = [
            member(OWNER, "boss", "MOD"), member(MAINT, "mia", "MAINT"), member(MOD, "moe", "MOD"),
            member(CONTRIB, "cat", "CONTRIB"), member(MEMBER, "sam", "VERIFIED"), member(NOBODY, "samuel"),
            member(BOT, "axion"),
        ]
        self.roles = [{"id": GUILD, "name": "@everyone", "permissions": "0"}] + [
            {"id": v, "name": k.title(), "permissions": "0"} for k, v in ROLES.items()
        ] + [{"id": "17", "name": "Helper", "permissions": str(1 << 2)}, {"id": "18", "name": "Axion", "permissions": "8"}]
        self.channels = [
            {"id": "19", "name": "Info", "type": 4, "permission_overwrites": [{"id": "14", "type": 0, "allow": str(1 << 11), "deny": "0"}]},
            {"id": GENERAL, "name": "general", "type": 0, "parent_id": "19"},
            {"id": "22", "name": "General", "type": 2, "parent_id": "19"},
            {"id": STAFF_ROOM, "name": "mod-log", "type": 0, "parent_id": "19"},
        ]

    async def get_owner_id(self, guild):
        return OWNER

    async def get_member(self, guild, uid):
        return next((m for m in self.members if m["user"]["id"] == uid), None)

    async def list_all_members(self, guild):
        return self.members

    async def list_guild_roles(self, guild):
        return self.roles

    async def list_guild_channels(self, guild):
        if hasattr(self, "guild_channels") and str(guild) in self.guild_channels:
            return self.guild_channels[str(guild)]
        return self.channels

    async def get_channel(self, cid):
        return {"id": cid, "name": "dm", "type": 1} if cid == DM else {"id": cid, "name": "general", "type": 0, "guild_id": GUILD}

    async def read(self, path, **params):
        if hasattr(self, "messages_by_id") and "/messages/" in path:
            mid = path.rsplit("/", 1)[-1]
            return self.messages_by_id.get(mid)
        return None

    async def get_recent_messages(self, cid, limit=10, *, before=""):
        if hasattr(self, "channel_messages") and str(cid) in self.channel_messages:
            rows = self.channel_messages[str(cid)]
            if before:
                ids = [str(r["id"]) for r in rows]
                if before in ids:
                    rows = rows[ids.index(before) + 1 :]
                else:
                    return []
            return rows[:limit]
        return [{"id": str(i), "author": {"id": MEMBER, "username": "sam"}, "content": "hi"} for i in range(50, 40, -1)]

    async def send_message(self, cid, content="", **kw):
        self.next_id += 1
        self.sent.append((cid, content))
        return {"id": str(self.next_id)}

    async def download_attachment(self, attachment, *, max_bytes=16 * 1024 * 1024):
        return self.downloads.get(str(attachment.get("filename") or ""))

    async def send_dm(self, uid, content="", **kw):
        self.sent.append((f"dm:{uid}", content))
        return True

    async def write(self, method, path, body, reason):
        self.writes.append((method, path, body))
        return ""

    async def set_timeout(self, guild, uid, minutes, reason):
        self.writes.append(("TIMEOUT", uid, minutes))
        return ""

    async def delete_messages(self, cid, ids, reason):
        self.writes.append(("PURGE", cid, ids))
        return ""

    def forget_channel(self, cid):
        pass

    async def close(self):
        pass


class FakeModel:
    """Plays back tool calls, one list per run, then says `reply`."""

    enabled = True

    def __init__(self):
        self.runs, self.reply, self.calls, self.results = [], "ok", [], []
        self.uploads, self.deleted = [], []

    async def run_agent(self, *, execute_tool, **kw):
        self.calls.append(kw)
        self.results = [await execute_tool(n, a) for n, a in (self.runs.pop(0) if self.runs else [])]
        return self.reply

    async def upload_file(self, filename, data, content_type="", *, purpose=""):
        self.uploads.append((filename, purpose, content_type))
        return f"file-api-{len(self.uploads)}"

    async def delete_file(self, file_id):
        self.deleted.append(file_id)

    async def close(self):
        pass


class BotCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Config(
            fluxer_bot_token="x", guild_id=GUILD, mod_log_channel_id=STAFF_ROOM, github_token="t",
            staff_role_ids=frozenset({"11", "12"}), maintainer_role_ids=frozenset({"11"}),
            contributor_role_ids=frozenset({"13"}), tester_role_ids=frozenset({"16"}),
            verified_role_id="14", muted_role_id="15", docs_dir=self.tmp.name,
            strike_db_path=os.path.join(self.tmp.name, "s.db"), memory_db_path=os.path.join(self.tmp.name, "m.db"),
        )
        self.bot = AxionBot(self.cfg)
        await self.bot.fluxer.close()
        self.fx, self.ai = FakeFluxer(), FakeModel()
        self.bot.fluxer = self.bot.tools.fluxer = self.bot.admin.fluxer = self.fx
        self.bot.deepseek = self.ai
        self.msg_id = 5000

    async def asyncTearDown(self):
        await self.bot.close()
        self.tmp.cleanup()

    async def say(self, uid, text, channel=DM, *, msg_id=None, attachments=None):
        self.msg_id = max(self.msg_id, self.fx.next_id) + 1
        name = next(m["user"]["username"] for m in self.fx.members if m["user"]["id"] == uid)
        data = {"id": str(msg_id or self.msg_id), "channel_id": channel, "content": text, "author": {"id": uid, "username": name}}
        if attachments:
            data["attachments"] = attachments
        if channel != DM:
            data["guild_id"] = GUILD
            data["member"] = {"roles": (await self.fx.get_member(GUILD, uid))["roles"]}
        await self.bot.handle_event("MESSAGE_CREATE", data)
        self.fx.next_id = max(self.fx.next_id, self.msg_id)

    async def ctx(self, uid, channel=GENERAL):
        tier = await self.bot._tier(GUILD, uid)
        return ToolContext(GUILD, channel, "9", uid, "x", tier)


class TestValidateReply(BotCase):
    """A short card with the full report in a thread; one complete card where threads do not work."""

    AUDIT = "word " * 500 + "THE END"

    async def run_case(self, channel=GENERAL, *, thread="77", refuse_after=None, **changes):
        report = ValidationReport(**{
            "repo": "o/r", "default_branch": "main", "license_spdx": "MIT", "files_scanned": 1, "tree_entries": 1,
            "source_files": 1, "deep": True, "deep_summary": self.AUDIT, **changes,
        })
        self.cards, self.posts = [], []

        async def send(cid, content="", *, embeds=None, **_kw):
            self.posts.append((cid, content, (embeds or [None])[0]))
            in_thread = sum(c == thread for c, *_ in self.posts)
            return None if refuse_after is not None and in_thread > refuse_after else {"id": str(900 + len(self.posts))}

        async def replace(_cid, _mid, card):
            self.cards.append(card)
            return True

        self.fx.send_message, self.fx.replace_with_card = send, replace
        self.fx.start_thread = mock.AsyncMock(return_value=thread)
        self.bot.validator.validate = mock.AsyncMock(return_value=report)
        with mock.patch.dict("os.environ", {"WEB_DASHBOARD_PUBLIC_URL": ""}):
            await self.say(OWNER, "!validate o/r", channel)
        return self.cards[-1]

    async def test_public_dashboard_sends_brief_card_with_report_link(self):
        report = ValidationReport("o/r", "main", "MIT", 1, 1, deep=True, deep_summary="word " * 260 + "THE END")
        self.posts, self.cards = [], []

        async def send(cid, content="", *, embeds=None, **_kw):
            self.posts.append((cid, content, (embeds or [None])[0]))
            return {"id": str(900 + len(self.posts))}

        async def replace(_cid, _mid, card):
            self.cards.append(card)
            return True

        self.fx.send_message, self.fx.replace_with_card = send, replace
        self.fx.start_thread = mock.AsyncMock(return_value="77")
        self.bot.validator.validate = mock.AsyncMock(return_value=report)
        with mock.patch.dict("os.environ", {"WEB_DASHBOARD_PUBLIC_URL": "https://builds.dumawtf.com"}):
            await self.say(OWNER, "!validate o/r", GENERAL)
        card = self.cards[-1]
        self.assertIn("https://builds.dumawtf.com/report/github.com/o/r", str(card))
        self.assertNotIn("THE END", str(card))
        self.fx.start_thread.assert_not_called()

    async def test_channel_gets_a_short_card_and_the_thread_everything(self):
        findings = [Finding("license", "WARN", f"file{i}", f"detail {i}") for i in range(60)]
        card = await self.run_case(findings=findings)
        self.assertIn("Full Report", str(card))
        self.assertNotIn("word word", str(card))
        thread = [embed for cid, _text, embed in self.posts if cid == "77"]
        self.assertTrue(all(len(e["description"]) <= 4096 for e in thread))
        text = "".join(e["description"] for e in thread)
        self.assertIn("THE END", text)
        self.assertIn("detail 59", text)

    async def test_without_a_thread_the_card_is_complete(self):
        for options in ({"thread": ""}, {"channel": DM}, {"refuse_after": 1}):
            card = await self.run_case(**options)
            self.assertIn("THE END", card["fields"][-1]["value"], options)
            self.assertNotIn("Full Report", str(card))
            self.assertTrue(all(len(f["value"]) <= 1024 for f in card["fields"]))
        await self.run_case(DM)
        self.fx.start_thread.assert_not_called()

    async def test_too_long_for_one_card_continues_below_it(self):
        # Fluxer refuses a card over 6000 characters, and then nothing at all would be shown.
        card = await self.run_case(DM, deep_summary="word " * 1500 + "THE END")
        self.assertIn("messages below", str(card))
        below = [embed["description"] for _cid, _text, embed in self.posts if embed]
        self.assertTrue(all(len(text) <= 4096 for text in below))
        self.assertIn("THE END", below[-1])

    async def test_error_needs_no_thread(self):
        self.assertIn("gone", str(await self.run_case(error="gone")))
        self.fx.start_thread.assert_not_called()


class TestTiers(BotCase):
    async def test_tiers_come_from_id_and_roles(self):
        want = {OWNER: Tier.OWNER, MAINT: Tier.MAINTAINER, MOD: Tier.MODERATOR, CONTRIB: Tier.CONTRIBUTOR, MEMBER: Tier.MEMBER, NOBODY: Tier.NONE, "555": Tier.NONE}
        for uid, tier in want.items():
            self.assertEqual(await self.bot._tier(GUILD, uid), tier, uid)

    async def test_muted_loses_access_and_unknown_owner_matches_nobody(self):
        self.fx.members.append(member("106", "mute", "CONTRIB", "MUTED"))
        self.assertEqual(await self.bot._tier(GUILD, "106"), Tier.NONE)

        async def fail(guild):
            return ""
        self.fx.get_owner_id = fail
        self.bot.admin.owner_id = ""
        self.assertEqual(await self.bot._tier(GUILD, OWNER), Tier.MODERATOR)

    async def test_every_tool_has_a_tier_and_a_handler(self):
        self.assertEqual({t["function"]["name"] for t in TOOL_DEFINITIONS}, set(TOOL_TIERS))
        for name in SPECS:
            self.assertTrue(hasattr(AdminTools, f"_{name}"), name)

    async def test_offered_tools_match_what_runs(self):
        everything = set(TOOL_TIERS) | set(SPECS)
        for uid in (MEMBER, CONTRIB, MOD, MAINT):
            ctx = await self.ctx(uid)
            offered = {t["function"]["name"] for t in tools_for(ctx.tier)}
            for name in everything - offered:
                self.assertIn("Not available", await self.bot.tools.execute(name, {}, ctx), name)
        self.assertEqual(self.fx.writes, [])
        self.assertEqual({t["function"]["name"] for t in tools_for(Tier.OWNER)}, everything)

    async def test_outsiders_cost_no_ai_call(self):
        for uid in (MEMBER, NOBODY):
            await self.say(uid, "write me a poem")
            await self.say(uid, "please")
        self.assertEqual(self.ai.calls, [])
        self.assertEqual([t for _, t in self.fx.sent], [DM_REFUSAL, DM_REFUSAL])  # once each
        await self.say(NOBODY, f"<@{BOT}> hi", GENERAL)
        self.assertEqual(self.ai.calls, [])

    async def test_member_limit(self):
        for _ in range(8):
            await self.say(MEMBER, f"<@{BOT}> what is axion", GENERAL)
        self.assertEqual(len(self.ai.calls), 5)

    async def test_owner_gets_the_general_assistant(self):
        await self.say(OWNER, "what's the capital of Peru?")
        self.assertTrue(self.ai.calls[0]["is_owner"])
        await self.say(MAINT, "hello")
        self.assertFalse(self.ai.calls[1]["is_owner"])


class TestAttachmentMessages(BotCase):
    async def test_owner_attachment_only_message_reaches_the_model(self):
        png = b"\x89PNG\r\n\x1a\n" + b"image bytes"
        self.fx.downloads["shot.png"] = (png, "image/png")
        await self.say(OWNER, "", attachments=[{"filename": "shot.png", "content_type": "image/png", "size": len(png)}])
        self.assertEqual(len(self.ai.calls), 1)
        call = self.ai.calls[0]
        self.assertIn("shot.png", call["attachment_text"])
        self.assertEqual(len(call["images"]), 1)
        self.assertTrue(call["images"][0]["image_url"]["url"].startswith("data:image/png;base64,"))

    async def test_text_attachment_reaches_the_model(self):
        self.fx.downloads["log.txt"] = (b"line one\nline two\n", "text/plain")
        await self.say(
            OWNER, "summarize this",
            attachments=[{"filename": "log.txt", "content_type": "text/plain", "size": 18}],
        )
        self.assertEqual(len(self.ai.calls), 1)
        self.assertIn("line one", self.ai.calls[0]["attachment_text"])

    async def test_owner_pdf_attachment_is_uploaded_referenced_and_deleted(self):
        self.fx.downloads["report.pdf"] = (b"%PDF-1.7\nfake", "application/pdf")
        await self.say(
            OWNER, "summarize this",
            attachments=[{"filename": "report.pdf", "content_type": "application/pdf", "size": 14}],
        )
        self.assertEqual(len(self.ai.calls), 1)
        call = self.ai.calls[0]
        self.assertEqual(call["file_blocks"], [{"type": "file", "file_id": "file-api-1"}])
        self.assertEqual(self.ai.uploads, [("report.pdf", "rich_layout_recognition", "application/pdf")])
        self.assertEqual(self.ai.deleted, ["file-api-1"])

    async def test_member_dm_with_attachment_is_still_refused_without_ai(self):
        self.fx.downloads["shot.png"] = (b"\x89PNG\r\n\x1a\n", "image/png")
        await self.say(MEMBER, "", attachments=[{"filename": "shot.png", "content_type": "image/png"}])
        self.assertEqual(self.ai.calls, [])
        self.assertEqual([t for _, t in self.fx.sent], [DM_REFUSAL])


class TestActions(BotCase):
    async def test_owner_times_out_by_dm(self):
        self.ai.runs = [[("timeout_member", {"user": "sam", "minutes": 60})]]
        await self.say(OWNER, "time out sam for an hour")
        self.assertEqual(self.fx.writes, [("TIMEOUT", MEMBER, 60)])
        self.assertTrue(any(c == STAFF_ROOM and "DONE" in t for c, t in self.fx.sent))

    async def test_ban_waits_for_yes(self):
        self.ai.runs = [[("ban_member", {"user": "sam"})]]
        self.ai.reply = "DONE"
        await self.say(OWNER, "ban sam")
        self.assertEqual(self.fx.writes, [])
        self.assertIn("Ban **sam**", self.fx.sent[-1][1])
        await self.say(OWNER, "Yes.")
        self.assertEqual([w[:2] for w in self.fx.writes], [("PUT", f"/guilds/{GUILD}/bans/{MEMBER}")])
        await self.say(OWNER, "yes")  # nothing left to confirm
        self.assertEqual(len(self.fx.writes), 1)

    async def ask_to_ban(self):
        self.ai.runs = [[("ban_member", {"user": "sam"})]]
        await self.say(MAINT, f"<@{BOT}> ban sam", GENERAL)

    async def test_only_the_requester_can_confirm(self):
        await self.ask_to_ban()
        await self.say(OWNER, "yes", GENERAL)
        await self.say(MAINT, "yes", DM)
        self.assertEqual(self.fx.writes, [])
        await self.say(MAINT, "yes", GENERAL)
        self.assertEqual(len(self.fx.writes), 1)

    async def test_no_other_message_old_yes_expiry_or_lost_role_never_run_it(self):
        await self.ask_to_ban()
        await self.say(MAINT, "no", GENERAL)
        await self.say(MAINT, "yes", GENERAL)
        await self.ask_to_ban()
        await self.say(MAINT, "what time is it", GENERAL)
        await self.say(MAINT, "yes", GENERAL)
        await self.ask_to_ban()
        await self.say(MAINT, "yes", GENERAL, msg_id=1)  # typed before the prompt
        await self.ask_to_ban()
        next(iter(self.bot._pending.values())).expires = 0
        await self.say(MAINT, "yes", GENERAL)
        await self.ask_to_ban()
        self.fx.members[1]["roles"] = [ROLES["CONTRIB"]]
        await self.say(MAINT, "yes", GENERAL)
        self.assertEqual(self.fx.writes, [])

    async def test_outside_text_makes_every_action_wait(self):
        self.ai.runs = [[("read_channel_messages", {"channel": "general"}), ("timeout_member", {"user": "sam", "minutes": 5})]]
        await self.say(OWNER, "check general")
        self.assertEqual(self.fx.writes, [])
        self.assertIn("Please confirm", self.fx.sent[-1][1])
        # The step after the yes still counts as having read it.
        self.ai.runs = [[("timeout_member", {"user": "cat", "minutes": 5})]]
        await self.say(OWNER, "yes")
        self.assertEqual(self.fx.writes, [("TIMEOUT", MEMBER, 5)])

    async def test_protected_targets(self):
        for uid, target in ((MOD, "boss"), (MAINT, "boss"), (MOD, "mia"), (MOD, "moe"), (OWNER, "axion"), (OWNER, "boss")):
            out = await self.bot.tools.execute("timeout_member", {"user": target, "minutes": 5}, await self.ctx(uid))
            self.assertIn("Refused", out, (uid, target))
        self.assertEqual(self.fx.writes, [])

    async def test_unclear_name_is_never_guessed(self):
        self.fx.members.append(member("107", "other", nick="sam"))
        out = await self.bot.tools.execute("kick_member", {"user": "sam"}, await self.ctx(OWNER))
        self.assertIn("107", out)
        self.assertIn("Refused", await self.bot.tools.execute("kick_member", {"user": "samu"}, await self.ctx(OWNER)))

    async def test_only_owner_hands_out_power(self):
        for role in ("Mod", "Maint", "Helper", "Axion"):
            ctx = await self.ctx(MAINT)
            self.assertIn("Refused", await self.bot.tools.execute("manage_role", {"action": "add", "user": "cat", "role": role}, ctx))
        ctx = await self.ctx(OWNER)
        self.assertIn("NOT DONE", await self.bot.tools.execute("manage_role", {"action": "add", "user": "cat", "role": "Mod"}, ctx))
        self.assertIn("✅", await self.bot.tools.execute("manage_role", {"action": "add", "user": "sam", "role": "contrib"}, await self.ctx(MAINT)))

    async def test_faq_from_start_to_finish(self):
        make = ("create_channel", {"name": "faq", "kind": "text", "category": "Info", "read_only": True})
        self.ai.runs = [[make]]
        await self.say(OWNER, "create an FAQ")
        method, path, body = self.fx.writes[0]
        self.assertEqual((method, path, body["parent_id"]), ("POST", f"/guilds/{GUILD}/channels", "19"))
        rules = {o["id"]: o for o in body["permission_overwrites"]}
        self.assertTrue(int(rules[GUILD]["deny"]) & (1 << 11))
        self.assertFalse(int(rules["14"]["allow"]) & (1 << 11))  # the category let members post
        self.assertTrue(int(rules["12"]["allow"]) & (1 << 11))

        self.fx.channels.append({"id": "30", "name": "faq", "type": 0, "parent_id": "19"})
        self.ai.runs = [[("post_message", {"channel": "faq", "text": "What is it? @everyone"})], [("edit_channel", {"channel": "faq", "after": "general"})]]
        await self.say(OWNER, "now fill it")
        self.assertFalse(any(c == "30" for c, _ in self.fx.sent))
        await self.say(OWNER, "yes")  # posts, then carries on with the rest by itself
        self.assertTrue(any(c == "30" for c, _ in self.fx.sent))
        self.assertEqual(self.fx.writes[-1], ("PATCH", f"/guilds/{GUILD}/channels", [{"id": "30", "preceding_sibling_id": GENERAL}]))

    async def test_private_repo_name_stays_private(self):
        import os
        prev = os.environ.get("PRIVATE_REPO_DENYLIST")
        os.environ["PRIVATE_REPO_DENYLIST"] = "secret-private-repo"
        try:
            name = "secret-private-repo"
            self.assertIn("Refused", await self.bot.tools.execute("post_message", {"channel": "general", "text": name}, await self.ctx(OWNER)))
            self.ai.reply = f"see {name}"
            await self.say(MEMBER, f"<@{BOT}> hm", GENERAL)
            self.assertNotIn(name, self.fx.sent[-1][1])
        finally:
            if prev is None:
                os.environ.pop("PRIVATE_REPO_DENYLIST", None)
            else:
                os.environ["PRIVATE_REPO_DENYLIST"] = prev

    async def test_private_notes_stay_with_their_owner(self):
        self.bot.memory.remember(f"user:{OWNER}", "k", "secret plan", OWNER)
        for scope in (None, "user", f"user:{OWNER}"):
            self.assertNotIn("secret", await self.bot.tools.execute("recall_memories", {"query": "secret", "scope": scope}, await self.ctx(CONTRIB)))

    async def test_issue_is_shown_before_it_is_filed(self):
        args = dict(title="t", kind="bug", priority="P2: medium", context="c", area="a", proposal="p", acceptance="x")
        ctx = await self.ctx(CONTRIB)
        self.assertIn("NOT DONE", await self.bot.tools.execute("create_github_issue", args, ctx))
        self.assertIn("`x`", ctx.pending[0].summary)

    async def test_validate_allowed_user_id_gets_dm_full_validate_suite_without_admin_tier(self):
        # Allowlisted user ID gets full validate suite (!validate, !help, !anchor) in DMs and servers,
        # while non-allowlisted users stay blocked in DMs and allowlisted users do not gain admin DM chat.
        from dataclasses import replace
        self.bot.cfg = replace(self.bot.cfg, validate_allowed_user_ids=frozenset({NOBODY}))
        self.assertTrue(await self.bot._can_validate("", NOBODY, {}, is_dm=True, admin_only=False))
        self.assertTrue(await self.bot._can_validate("", NOBODY, {}, is_dm=True, admin_only=True))
        self.assertTrue(await self.bot._can_validate("9999", NOBODY, {}, is_dm=False, admin_only=True))
        self.assertFalse(await self.bot._can_validate("", MEMBER, {}, is_dm=True, admin_only=False))
        # Regular DM assistant chat still refuses non-owner allowlisted user.
        await self.say(NOBODY, "hello bot", DM)
        self.assertEqual(self.fx.sent[-1][1], DM_REFUSAL)

    async def test_owner_can_read_and_summarize_portwatch_channel_while_non_owners_are_refused(self):
        import datetime as dt

        pw_gid = "1576681696193949697"
        pw_gen = "1576681696193949700"
        self.fx.guild_channels = {
            pw_gid: [
                {"id": pw_gen, "name": "general", "type": 0},
                {"id": "1576681696193949701", "name": "General", "type": 2},
            ]
        }
        now = dt.datetime.now(dt.timezone.utc)
        recent_ts = (now - dt.timedelta(minutes=25)).isoformat()
        old_ts = (now - dt.timedelta(hours=5)).isoformat()
        self.fx.channel_messages = {
            pw_gen: [
                {"id": "2002", "timestamp": recent_ts, "author": {"id": "77", "username": "alice"}, "content": "WingVIn is AMD-only"},
                {"id": "2001", "timestamp": old_ts, "author": {"id": "78", "username": "bob"}, "content": "Too old for 2h window"},
            ]
        }

        owner_ctx = await self.ctx(OWNER, DM)
        listed = await self.bot.tools.execute("list_channels", {"server": "portwatch"}, owner_ctx)
        self.assertIn("general", listed)

        # Works both with explicit server="portwatch" and inline channel="portwatch general"
        out1 = await self.bot.tools.execute("read_channel_messages", {"server": "portwatch", "channel": "general", "hours": 2}, owner_ctx)
        self.assertIn("WingVIn is AMD-only", out1)
        self.assertNotIn("Too old for 2h window", out1)
        self.assertTrue(owner_ctx.read_outside_text)

        out2 = await self.bot.tools.execute("read_channel_messages", {"channel": "portwatch General", "hours": 2}, owner_ctx)
        self.assertIn("WingVIn is AMD-only", out2)

        # Non-owners (even maintainers/mods) are strictly blocked from reading external servers
        maint_ctx = await self.ctx(MAINT, GENERAL)
        denied1 = await self.bot.tools.execute("read_channel_messages", {"server": "portwatch", "channel": "general"}, maint_ctx)
        self.assertIn("Only the bot owner", denied1)
        denied2 = await self.bot.tools.execute("list_channels", {"server": "portwatch"}, maint_ctx)
        self.assertIn("Only the bot owner", denied2)

    async def test_gather_answer_context_walks_multihop_reply_chain_including_bot_replies(self):
        self.fx.messages_by_id = {
            "m1": {
                "id": "m1",
                "author": {"id": OWNER, "username": "Caullen"},
                "content": "why does Enginehook need 150GB for shaders?",
            },
            "m2": {
                "id": "m2",
                "author": {"id": BOT, "username": "Axion", "bot": True},
                "content": "So the 150GB is the shader cache.",
                "message_reference": {"message_id": "m1"},
            },
            "m3": {
                "id": "m3",
                "author": {"id": "77", "username": "qFane"},
                "content": "so when you said 190gb of shaders you were wrong",
                "message_reference": {"message_id": "m2"},
            },
        }
        self.fx.channel_messages = {
            GENERAL: [
                {"id": "m2", "author": {"id": BOT, "username": "Axion", "bot": True}, "content": "So the 150GB is the shader cache."},
                {"id": "m1", "author": {"id": OWNER, "username": "Caullen"}, "content": "why does Enginehook need 150GB for shaders?"},
            ]
        }
        ctx_lines = await self.bot._gather_answer_context(GENERAL, self.fx.messages_by_id["m3"], target_msg_id="m3")
        joined = "\n".join(ctx_lines)
        self.assertIn("[Earlier in reply thread #1] Caullen: why does Enginehook need 150GB for shaders?", joined)
        self.assertIn("[Replied-to message] Axion (your previous reply): So the 150GB is the shader cache.", joined)


class TestSplit(unittest.TestCase):
    def test_long_text_is_split_without_loss(self):
        text = "\n".join(f"line {i} " + "word " * 20 for i in range(200))
        parts = split_message(text)
        self.assertTrue(all(len(p) <= MAX_MESSAGE_CHARS for p in parts))
        self.assertEqual(" ".join(parts).split(), text.split())
        self.assertEqual("".join(split_message("x" * 5000)), "x" * 5000)

    def test_code_blocks_stay_closed(self):
        parts = split_message("```\n" + "let a = 1;\n" * 600 + "```\nend")
        self.assertTrue(all(p.count("```") % 2 == 0 and len(p) <= MAX_MESSAGE_CHARS for p in parts))


if __name__ == "__main__":
    unittest.main()
