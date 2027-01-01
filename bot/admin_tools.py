"""
Server actions the bot can carry out from a plain-language request.

Each action has two steps. `prepare` checks access, finds the exact member, channel or role,
and returns an `Action` with a summary written by this code. `Action.run` then does it. When
an action needs a "yes", the stored `Action` is what runs, so the thing confirmed is exactly
the thing done and the AI model has no say in between.

INVARIANT: every action names its lowest allowed tier in `SPECS`, and `prepare` enforces it
even though the model is only shown the tools its user may use.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import re
from typing import Any, Awaitable, Callable

from bot.access import Tier, resolve_tier
from bot.config import Config
from bot.fluxer_client import MAX_MESSAGE_CHARS, FluxerClient
from bot.memory import MemoryStore
from bot.strikes import StrikeStore

TEXT, VOICE, CATEGORY, FORUM = 0, 2, 4, 15
CHANNEL_TYPES = {"text": TEXT, "voice": VOICE, "category": CATEGORY, "forum": FORUM}
ROLE_OVERWRITE = 0

VIEW_CHANNEL = 1 << 10
SEND_MESSAGES = 1 << 11
SEND_IN_THREADS = 1 << 38
# Administrator is left out on purpose: it bypasses every other rule, so it stays a manual step.
PERMISSIONS = {
    "kick_members": 1 << 1,
    "ban_members": 1 << 2,
    "manage_channels": 1 << 4,
    "add_reactions": 1 << 6,
    "view_audit_log": 1 << 7,
    "view_channels": VIEW_CHANNEL,
    "send_messages": SEND_MESSAGES,
    "manage_messages": 1 << 13,
    "embed_links": 1 << 14,
    "attach_files": 1 << 15,
    "mention_everyone": 1 << 17,
    "manage_nicknames": 1 << 27,
    "manage_roles": 1 << 28,
    "moderate_members": 1 << 40,
}
# A role with any of these (Administrator, server or webhook management included) gives power
# over others, so only the owner may hand it out, whatever the role is called.
POWERFUL = 8 | (1 << 5) | (1 << 29) | sum(
    PERMISSIONS[p]
    for p in (
        "kick_members", "ban_members", "manage_channels", "view_audit_log", "manage_messages",
        "mention_everyone", "manage_nicknames", "manage_roles", "moderate_members",
    )
)
MODERATOR_MAX_TIMEOUT_MIN = 24 * 60
MAX_TIMEOUT_MIN = 365 * 24 * 60


@dataclass
class Action:
    """One fully resolved change. `run` returns an error message, or "" on success."""

    summary: str
    run: Callable[[], Awaitable[str]]
    # Set when this particular request is riskier than its kind usually is.
    confirm: bool = False


@dataclass(frozen=True)
class Spec:
    tier: Tier
    confirm: bool
    description: str
    properties: dict[str, Any]
    required: tuple[str, ...] = ()


def _s(description: str) -> dict[str, Any]:
    return {"type": "string", "description": description}


def _i(description: str) -> dict[str, Any]:
    return {"type": "integer", "description": description}


def _pick(*options: str) -> dict[str, Any]:
    return {"type": "string", "enum": list(options)}


_USER = _s("Member: username, nickname, @mention or numeric ID")
_REASON = _s("Short reason, as the requester gave it")
_CHANNEL = _s("Channel name or ID")

SPECS: dict[str, Spec] = {
    # --- Members ---
    "timeout_member": Spec(Tier.MODERATOR, False, "Stop a member from talking for some minutes.", {"user": _USER, "minutes": _i("Length in minutes"), "reason": _REASON}, ("user", "minutes")),
    "remove_timeout": Spec(Tier.MODERATOR, False, "End a member's timeout early.", {"user": _USER}, ("user",)),
    "warn_member": Spec(Tier.MODERATOR, False, "Record one strike for a member and send them the reason by DM.", {"user": _USER, "reason": _REASON}, ("user", "reason")),
    "delete_messages": Spec(Tier.MODERATOR, True, "Delete recent messages in a channel, optionally only one member's.", {"channel": _CHANNEL, "count": _i("How many, 1-100"), "user": _s("Only this member's messages (optional)")}, ("channel", "count")),
    "set_nickname": Spec(Tier.MODERATOR, False, "Change a member's server nickname. An empty nickname clears it.", {"user": _USER, "nickname": _s("New nickname")}, ("user", "nickname")),
    "manage_role": Spec(Tier.MAINTAINER, False, "Give a member a role or take it away.", {"action": _pick("add", "remove"), "user": _USER, "role": _s("Role name")}, ("action", "user", "role")),
    "kick_member": Spec(Tier.MAINTAINER, True, "Remove a member from the server. They can rejoin.", {"user": _USER, "reason": _REASON}, ("user",)),
    "ban_member": Spec(Tier.MAINTAINER, True, "Ban a member, permanently unless hours is given.", {"user": _USER, "reason": _REASON, "hours": _i("Ban length in hours; leave out for permanent"), "delete_message_hours": _i("Also delete their messages from the last N hours, up to 168")}, ("user",)),
    "unban_member": Spec(Tier.MAINTAINER, True, "Lift a ban.", {"user": _s("Username or numeric ID of the banned account")}, ("user",)),
    # --- Posts ---
    "post_message": Spec(Tier.MAINTAINER, True, "Post a message as the bot in a server channel, such as announcements. In a forum this creates a post, and the title is required.", {"channel": _CHANNEL, "text": _s("Exact text to post, up to 6000 characters (4000 with a title, 3900 in a forum)"), "title": _s("Give a title to post it as an embed card (optional)")}, ("channel", "text")),
    "edit_message": Spec(Tier.MAINTAINER, True, "Replace the text of a message the bot posted earlier. Read the channel first to get its ID and current text.", {"channel": _CHANNEL, "message_id": _s("Message ID"), "text": _s("Complete new text")}, ("channel", "message_id", "text")),
    # --- Server setup ---
    "create_channel": Spec(Tier.OWNER, False, "Create a channel or category. A channel gets the same access rules as its category and goes last in it; place it with edit_channel.", {"name": _s("Name"), "kind": _pick(*CHANNEL_TYPES), "category": _s("Category to put it in; required unless kind is category"), "topic": _s("Topic (optional)"), "staff_only": {"type": "boolean", "description": "True to hide it from everyone except staff"}, "read_only": {"type": "boolean", "description": "True so members can read but not post, as for an FAQ or announcements"}}, ("name", "kind")),
    "edit_channel": Spec(Tier.OWNER, False, "Rename a channel, or change its topic, slowmode, category or place in the list.", {"channel": _CHANNEL, "name": _s("New name"), "topic": _s("New topic"), "slowmode_seconds": _i("0-21600; 0 turns it off"), "category": _s("Category to move it to; its access rules are not changed"), "after": _s("Channel in the same category to place it directly below, or first")}, ("channel",)),
    "delete_channel": Spec(Tier.OWNER, True, "Delete a channel or category for good.", {"channel": _CHANNEL}, ("channel",)),
    "set_channel_access": Spec(Tier.OWNER, True, "Set whether a role can see or post in a channel.", {"channel": _CHANNEL, "role": _s("Role name, or everyone"), "view": _pick("allow", "deny", "inherit"), "send": _pick("allow", "deny", "inherit")}, ("channel", "role")),
    "create_role": Spec(Tier.OWNER, False, "Create a role without any special permissions.", {"name": _s("Name"), "color": _s("Hex colour such as #f59e0b (optional)")}, ("name",)),
    "edit_role": Spec(Tier.OWNER, False, "Rename or recolour a role.", {"role": _s("Role name"), "name": _s("New name"), "color": _s("Hex colour")}, ("role",)),
    "set_role_permission": Spec(Tier.OWNER, True, "Grant or revoke one server-wide permission for a role.", {"role": _s("Role name, or everyone"), "permission": _pick(*PERMISSIONS), "allowed": {"type": "boolean"}}, ("role", "permission", "allowed")),
    "delete_role": Spec(Tier.OWNER, True, "Delete a role for good.", {"role": _s("Role name")}, ("role",)),
    "rename_server": Spec(Tier.OWNER, True, "Change the server's name.", {"name": _s("New name")}, ("name",)),
}


def definitions_for(tier: Tier) -> list[dict[str, Any]]:
    """Tool definitions, in the model's format, for the actions `tier` may request."""
    return [
        {
            "type": "function",
            "function": {
                "name": name,
                "description": spec.description,
                "parameters": {"type": "object", "properties": spec.properties, "required": list(spec.required)},
            },
        }
        for name, spec in SPECS.items()
        if tier >= spec.tier
    ]


def _private_repo_terms() -> list[str]:
    raw = os.environ.get("PRIVATE_REPO_DENYLIST", "")
    return [t.strip() for t in raw.split(",") if t.strip()]


def names_private_repo(text: str) -> bool:
    """True when `text` mentions any comma-separated term in `PRIVATE_REPO_DENYLIST`."""
    terms = _private_repo_terms()
    if not terms:
        return False
    low = text.lower()
    return any(term.lower() in low for term in terms)


def redact_private_repo(text: str) -> str:
    """Replace any configured `PRIVATE_REPO_DENYLIST` term with 'GPU layer'."""
    for term in _private_repo_terms():
        text = re.sub(re.escape(term), "GPU layer", text, flags=re.IGNORECASE)
    return text


class Refused(Exception):
    """The request cannot be carried out; the message says why."""


def _duration(minutes: int) -> str:
    for size, unit in ((1440, "day"), (60, "hour")):
        if minutes >= size and minutes % size == 0:
            n = minutes // size
            return f"{n} {unit}{'' if n == 1 else 's'}"
    return f"{minutes} minute{'' if minutes == 1 else 's'}"


def _colour(raw: Any) -> int:
    try:
        value = int(str(raw).strip().lstrip("#"), 16)
    except ValueError:
        value = -1
    if not 0 <= value <= 0xFFFFFF:
        raise Refused(f"`{raw}` is not a hex colour such as #f59e0b.")
    return value


class AdminTools:
    """Resolves and runs the actions in `SPECS`."""

    def __init__(self, fluxer: FluxerClient, strikes: StrikeStore, memory: MemoryStore, cfg: Config) -> None:
        self.fluxer = fluxer
        self.strikes = strikes
        self.memory = memory
        self.cfg = cfg
        # The server owner's account ID. Empty until read, and an empty ID never matches.
        self.owner_id = ""

    # --- Lookups. An unclear name is refused with the candidates, never guessed. ---

    async def member(self, guild: str, raw: Any) -> dict[str, Any]:
        needle = str(raw or "").strip().strip("<@!>").strip().lstrip("@")
        if not needle:
            raise Refused("Which member?")
        if needle.isdigit():
            found = await self.fluxer.get_member(guild, needle)
            if found:
                return found
            raise Refused(f"No member with ID `{needle}` is in the server.")
        low = needle.lower()
        members = await self.fluxer.list_all_members(guild)

        def names(m: dict[str, Any]) -> list[str]:
            user = m.get("user") or {}
            return [str(x).lower() for x in (user.get("username"), user.get("global_name"), m.get("nick")) if x]

        exact = [m for m in members if low in names(m)]
        if len(exact) == 1:
            return exact[0]
        options = exact or [m for m in members if any(low in n for n in names(m))]
        if not options:
            # GitHub links are claimed by the member, not proven, so they only ever suggest.
            link = self.memory.get_link_by_github(needle)
            hint = f" `{link.fluxer_username}` (ID {link.fluxer_user_id}) says that is their GitHub name. Ask if they are meant." if link else ""
            raise Refused(f"I can't find a member called `{needle}`.{hint}")
        listed = ", ".join(f"`{m['user']['username']}` (ID {m['user']['id']})" for m in options[:8])
        raise Refused(f"`{needle}` is not an exact match. Ask which one is meant: {listed}")

    async def channel(self, guild: str, raw: Any, *, category: bool = False, text_only: bool = False) -> dict[str, Any]:
        exact = str(raw or "").strip().strip("<#>").strip().lstrip("#")
        needle = exact.lower()
        chans = await self.fluxer.list_guild_channels(guild)
        if category:
            chans = [c for c in chans if c.get("type") == CATEGORY]
        elif text_only:
            text_chans = [c for c in chans if c.get("type") in (0, 5, 11, 12, 15)]
            if text_chans:
                chans = text_chans
        hits = [c for c in chans if str(c["id"]) == needle or str(c.get("name", "")).lower() == needle]
        if len(hits) > 1:  # `general` and `General` are different channels.
            hits = [c for c in hits if c.get("name") == exact] or hits
        if len(hits) > 1:
            listed = ", ".join(f"`{c['name']}` (ID {c['id']})" for c in hits)
            raise Refused(f"More than one is called `{needle}`. Ask which: {listed}")
        if not hits:
            listed = ", ".join(str(c.get("name")) for c in chans)
            raise Refused(f"There is no {'category' if category else 'channel'} called `{needle}`. There are: {listed}")
        return hits[0]

    async def role(self, guild: str, raw: Any) -> dict[str, Any]:
        needle = str(raw or "").strip().strip("<@&>").strip().lstrip("@").lower()
        roles = await self.fluxer.list_guild_roles(guild)
        hits = [r for r in roles if str(r["id"]) == needle or str(r.get("name", "")).lower().lstrip("@") == needle]
        if len(hits) != 1:
            raise Refused(f"There is no single role called `{needle}`. There are: {', '.join(r['name'] for r in roles)}")
        return hits[0]

    def tier_of(self, member: dict[str, Any]) -> Tier:
        user_id = str((member.get("user") or {}).get("id", ""))
        return resolve_tier(self.cfg, self.owner_id, user_id, {str(r) for r in member.get("roles") or []})

    def _staff_roles(self) -> frozenset[str]:
        return self.cfg.staff_role_ids | self.cfg.maintainer_role_ids

    async def _target(self, ctx: Any, raw: Any) -> tuple[str, str]:
        """Find the member to act on. Nobody may act on the bot, themselves, or an equal."""
        found = await self.member(ctx.guild_id, raw)
        uid, name = str(found["user"]["id"]), str(found["user"]["username"])
        if uid == self.fluxer.bot_user_id:
            raise Refused("I won't do that to myself.")
        if uid == self.owner_id:
            raise Refused("That is the server owner, so this can't be done.")
        if self.tier_of(found) >= ctx.tier:
            raise Refused(f"`{name}` has the same or a higher role than the requester.")
        return uid, name

    # --- Preparing ---

    async def prepare(self, name: str, args: dict[str, Any], ctx: Any) -> Action:
        spec = SPECS[name]
        if ctx.tier < spec.tier:
            raise Refused(f"Not allowed: `{name}` needs {spec.tier.name.title()} access.")
        missing = [k for k in spec.required if args.get(k) is None]
        if missing:
            raise Refused(f"Missing: {', '.join(missing)}. Ask the requester.")
        action: Action = await getattr(self, f"_{name}")(args, ctx)
        action.confirm = action.confirm or spec.confirm
        return action

    @staticmethod
    def _reason(args: dict[str, Any], ctx: Any) -> tuple[str, str]:
        """Return the reason for the audit log, and the part to show in a summary."""
        why = " ".join(str(args.get("reason") or "").split())[:300]
        return f"{why or 'No reason given'} (by {ctx.author_name})", f" Reason: {why}" if why else ""

    async def _timeout_member(self, args: dict[str, Any], ctx: Any) -> Action:
        uid, name = await self._target(ctx, args["user"])
        minutes = int(args["minutes"])
        top = MAX_TIMEOUT_MIN if ctx.tier >= Tier.MAINTAINER else MODERATOR_MAX_TIMEOUT_MIN
        if not 1 <= minutes <= top:
            raise Refused(f"A timeout must be between 1 minute and {_duration(top)}.")
        audit, shown = self._reason(args, ctx)
        return Action(f"Time out **{name}** for {_duration(minutes)}.{shown}", lambda: self.fluxer.set_timeout(ctx.guild_id, uid, minutes, audit))

    async def _remove_timeout(self, args: dict[str, Any], ctx: Any) -> Action:
        uid, name = await self._target(ctx, args["user"])
        return Action(f"End **{name}**'s timeout.", lambda: self.fluxer.set_timeout(ctx.guild_id, uid, 0, f"By {ctx.author_name}"))

    async def _warn_member(self, args: dict[str, Any], ctx: Any) -> Action:
        uid, name = await self._target(ctx, args["user"])
        why = str(args["reason"]).strip()[:400]

        async def run() -> str:
            # Only the automatic filter escalates strikes to a timeout or ban; a manual
            # warning records the strike and leaves any further step to a person.
            self.strikes.record_strike(uid, "Staff warning", why)
            count = self.strikes.recent_strike_count(uid)
            sent = await self.fluxer.send_dm(uid, f"A moderator of the Axion server has warned you: {why}\nYou have {count} strike(s) from the last 30 days.")
            return "" if sent else "the strike is recorded, but their DMs are closed, so they were not told"

        return Action(f"Warn **{name}** (one strike, sent by DM). Reason: {why}", run)

    async def _delete_messages(self, args: dict[str, Any], ctx: Any) -> Action:
        chan = await self.channel(ctx.guild_id, args["channel"])
        count = int(args["count"])
        if not 1 <= count <= 100:
            raise Refused("I can delete 1 to 100 messages at a time.")
        uid, who = "", ""
        if args.get("user"):
            uid, who = await self._target(ctx, args["user"])
        recent = await self.fluxer.get_recent_messages(str(chan["id"]), limit=100)
        ids = [
            str(m["id"])
            for m in recent
            # The request itself is not one of the messages to clean up.
            if (not uid or str((m.get("author") or {}).get("id")) == uid) and str(m["id"]) != ctx.message_id
        ][:count]
        if not ids:
            raise Refused("There are no matching messages among the last 100.")
        whose = f" from **{who}**" if who else ""
        return Action(f"Delete the latest {len(ids)} message(s){whose} in #{chan['name']}. This can't be undone.", lambda: self.fluxer.delete_messages(str(chan["id"]), ids, f"By {ctx.author_name}"))

    async def _set_nickname(self, args: dict[str, Any], ctx: Any) -> Action:
        uid, name = await self._target(ctx, args["user"])
        nick = str(args["nickname"]).strip()[:32]
        text = f"Change **{name}**'s nickname to “{nick}”." if nick else f"Clear **{name}**'s nickname."
        return Action(text, lambda: self.fluxer.write("PATCH", f"/guilds/{ctx.guild_id}/members/{uid}", {"nick": nick}, f"By {ctx.author_name}"))

    async def _manage_role(self, args: dict[str, Any], ctx: Any) -> Action:
        role = await self.role(ctx.guild_id, args["role"])
        rid, adding = str(role["id"]), args["action"] == "add"
        # Staff access is worth a second look, and only the owner hands it out.
        sensitive = rid in self._staff_roles() or bool(int(role.get("permissions") or 0) & POWERFUL)
        if sensitive and ctx.tier < Tier.OWNER:
            raise Refused(f"Only the server owner can change who has `{role['name']}`.")
        if args["action"] not in ("add", "remove") or rid == ctx.guild_id:
            raise Refused("That role can't be given or taken away.")
        found = await self.member(ctx.guild_id, args["user"])
        uid, name = str(found["user"]["id"]), str(found["user"]["username"])
        if uid != ctx.author_id and self.tier_of(found) >= ctx.tier:
            raise Refused(f"`{name}` has the same or a higher role than the requester.")
        text = f"Give **{name}** the {role['name']} role." if adding else f"Take the {role['name']} role from **{name}**."
        return Action(text, lambda: self.fluxer.write("PUT" if adding else "DELETE", f"/guilds/{ctx.guild_id}/members/{uid}/roles/{rid}", None, f"By {ctx.author_name}"), confirm=sensitive)

    async def _kick_member(self, args: dict[str, Any], ctx: Any) -> Action:
        uid, name = await self._target(ctx, args["user"])
        audit, shown = self._reason(args, ctx)
        return Action(f"Kick **{name}** (ID {uid}). They can rejoin.{shown}", lambda: self.fluxer.write("DELETE", f"/guilds/{ctx.guild_id}/members/{uid}", None, audit))

    async def _ban_member(self, args: dict[str, Any], ctx: Any) -> Action:
        uid, name = await self._target(ctx, args["user"])
        hours = int(args.get("hours") or 0)
        wipe = int(args.get("delete_message_hours") or 0)
        if not 0 <= hours <= 17520 or not 0 <= wipe <= 168:
            raise Refused("A ban can last up to 2 years, and can delete up to 168 hours of messages.")
        audit, shown = self._reason(args, ctx)
        body = {"delete_message_seconds": wipe * 3600, "ban_duration_seconds": hours * 3600, "reason": audit[:512]}
        length = f"for {_duration(hours * 60)}" if hours else "permanently"
        extra = f" Delete their messages from the last {wipe} hour(s)." if wipe else ""
        return Action(f"Ban **{name}** (ID {uid}) {length}.{extra}{shown}", lambda: self.fluxer.write("PUT", f"/guilds/{ctx.guild_id}/bans/{uid}", body, audit))

    async def _unban_member(self, args: dict[str, Any], ctx: Any) -> Action:
        needle = str(args["user"]).strip().strip("<@!>").lower()
        bans = await self.fluxer.read(f"/guilds/{ctx.guild_id}/bans")
        hits = [b["user"] for b in bans or [] if needle in (str(b["user"]["id"]), str(b["user"].get("username", "")).lower())]
        if len(hits) != 1:
            names = ", ".join(str(b["user"].get("username")) for b in bans or [])
            raise Refused(f"No single ban matches `{needle}`. Banned now: {names or 'nobody'}.")
        return Action(f"Lift the ban on **{hits[0]['username']}**.", lambda: self.fluxer.write("DELETE", f"/guilds/{ctx.guild_id}/bans/{hits[0]['id']}", None, f"By {ctx.author_name}"))

    async def _post_message(self, args: dict[str, Any], ctx: Any) -> Action:
        chan = await self.channel(ctx.guild_id, args["channel"])
        text = str(args["text"]).strip()
        forum = chan.get("type") == FORUM
        if chan.get("type") not in (TEXT, 5, FORUM):
            raise Refused(f"#{chan['name']} is not a text channel or forum.")
        title = str(args.get("title") or "").strip()[:250]
        if forum and not title:
            raise Refused("A forum post needs a title.")
        top = MAX_MESSAGE_CHARS if forum else 4000 if title else 6000
        if not text or len(text) > top:
            raise Refused(f"The message must be 1 to {top} characters.")
        # INVARIANT: the private GPU repository is never named in the server.
        if names_private_repo(title + text):
            raise Refused("That text names the private GPU repository. Say “GPU layer” instead.")
        # Pings inside an embed do nothing, so only plain text can notify people.
        loud = not title and ("@everyone" in text or "@here" in text or "<@&" in text)
        if loud and ctx.tier < Tier.OWNER:
            raise Refused("Only the server owner can have me notify everyone or a whole role.")
        embeds = [{"title": title, "description": text, "color": 0xF59E0B}] if title else None

        async def run() -> str:
            if forum:
                post = {"name": title[:100], "message": {"content": text, "allowed_mentions": {"parse": ["users"]}}}
                return await self.fluxer.write("POST", f"/channels/{chan['id']}/threads", post, f"By {ctx.author_name}")
            sent = await self.fluxer.send_message(str(chan["id"]), "" if title else text, embeds=embeds, notify_all=loud)
            return "" if sent else "Fluxer refused the message"

        head = f"Post this in #{chan['name']}{' as a new post' if forum else ' as a card' if title else ''}{' (notifies people)' if loud else ''}:"
        return Action(f"{head}\n\n{f'**{title}**' + chr(10) if title else ''}{text}", run)

    async def _edit_message(self, args: dict[str, Any], ctx: Any) -> Action:
        chan = await self.channel(ctx.guild_id, args["channel"])
        mid, text = str(args["message_id"]).strip(), str(args["text"]).strip()
        old = await self.fluxer.read(f"/channels/{chan['id']}/messages/{mid}") if mid.isdigit() else None
        if not old or str((old.get("author") or {}).get("id")) != self.fluxer.bot_user_id:
            raise Refused("I can only edit my own messages, and I can't find one of mine with that ID there.")
        if names_private_repo(text):
            raise Refused("That text names the private GPU repository. Say “GPU layer” instead.")
        body: dict[str, Any] = {"content": text, "allowed_mentions": {"parse": ["users"]}}
        top = MAX_MESSAGE_CHARS
        if old.get("embeds") and not old.get("content"):
            # A card keeps its title and colour; only its text is replaced.
            card = old["embeds"][0]
            body = {"embeds": [{**{k: card[k] for k in ("title", "color", "fields") if card.get(k)}, "description": text}]}
            top = 4000
        if not text or len(text) > top:
            raise Refused(f"The message must be 1 to {top} characters.")
        return Action(f"Change my message in #{chan['name']} to:\n\n{text}", lambda: self.fluxer.write("PATCH", f"/channels/{chan['id']}/messages/{mid}", body, f"By {ctx.author_name}"))

    async def _create_channel(self, args: dict[str, Any], ctx: Any) -> Action:
        kind = str(args["kind"])
        if kind not in CHANNEL_TYPES:
            raise Refused(f"The kind must be one of: {', '.join(CHANNEL_TYPES)}.")
        body: dict[str, Any] = {"name": str(args["name"]).strip().lstrip("#")[:100], "type": CHANNEL_TYPES[kind]}
        if not body["name"]:
            raise Refused("What should it be called?")
        where, overwrites = "", []
        if kind != "category":
            if not args.get("category"):
                cats = [c["name"] for c in await self.fluxer.list_guild_channels(ctx.guild_id) if c.get("type") == CATEGORY]
                raise Refused(f"Ask which category it goes in: {', '.join(cats)}")
            parent = await self.channel(ctx.guild_id, args["category"], category=True)
            body["parent_id"] = str(parent["id"])
            where = f" in {parent['name']}"
            # Copied explicitly, so a channel added to a private category is private at once.
            overwrites = [
                {"id": str(o["id"]), "type": int(o["type"]), "allow": str(o["allow"]), "deny": str(o["deny"])}
                for o in parent.get("permission_overwrites") or []
            ]
        if args.get("topic"):
            body["topic"] = str(args["topic"])[:1024]
        who = f"same access as {where[4:]}" if where else "visible to everyone"
        if args.get("staff_only"):
            overwrites = [{"id": ctx.guild_id, "type": ROLE_OVERWRITE, "allow": "0", "deny": str(VIEW_CHANNEL)}]
            overwrites += [{"id": r, "type": ROLE_OVERWRITE, "allow": str(VIEW_CHANNEL), "deny": "0"} for r in sorted(self._staff_roles())]
            who = "staff only"
        if args.get("read_only"):
            everyone = next((o for o in overwrites if o["id"] == ctx.guild_id), None)
            if not everyone:
                everyone = {"id": ctx.guild_id, "type": ROLE_OVERWRITE, "allow": "0", "deny": "0"}
                overwrites.append(everyone)
            # Taken from every entry: a role allowed to post by the category would still win.
            for o in overwrites:
                if o["id"] not in self._staff_roles():
                    o["allow"] = str(int(o["allow"]) & ~(SEND_MESSAGES | SEND_IN_THREADS))
            everyone["deny"] = str(int(everyone["deny"]) | SEND_MESSAGES | SEND_IN_THREADS)
            # Without this the rule above would keep staff from posting too.
            for rid in sorted(self._staff_roles()):
                own = next((o for o in overwrites if o["id"] == rid), None)
                if not own:
                    own = {"id": rid, "type": ROLE_OVERWRITE, "allow": "0", "deny": "0"}
                    overwrites.append(own)
                own["allow"] = str(int(own["allow"]) | SEND_MESSAGES | SEND_IN_THREADS)
            who += ", only staff can post"
        if overwrites:
            body["permission_overwrites"] = overwrites
        label = "category" if kind == "category" else f"{kind} channel"
        return Action(f"Create the {label} **{body['name']}**{where} ({who}).", lambda: self.fluxer.write("POST", f"/guilds/{ctx.guild_id}/channels", body, f"By {ctx.author_name}"))

    async def _edit_channel(self, args: dict[str, Any], ctx: Any) -> Action:
        chan = await self.channel(ctx.guild_id, args["channel"])
        body: dict[str, Any] = {}
        parts = []
        if args.get("name"):
            body["name"] = str(args["name"]).strip().lstrip("#")[:100]
            parts.append(f"rename it to **{body['name']}**")
        if args.get("topic") is not None:
            body["topic"] = str(args["topic"])[:1024] or None
            parts.append(f"set the topic to “{body['topic']}”" if body["topic"] else "clear the topic")
        if args.get("slowmode_seconds") is not None:
            slow = int(args["slowmode_seconds"])
            if not 0 <= slow <= 21600:
                raise Refused("Slowmode can be 0 to 21600 seconds.")
            body["rate_limit_per_user"] = slow
            parts.append(f"set slowmode to {slow} seconds" if slow else "turn slowmode off")
        if args.get("category"):
            parent = await self.channel(ctx.guild_id, args["category"], category=True)
            body["parent_id"] = str(parent["id"])
            parts.append(f"move it to {parent['name']}")
        move: dict[str, Any] = {}
        if args.get("after"):
            home = body.get("parent_id") or chan.get("parent_id")
            move = {"id": str(chan["id"]), "preceding_sibling_id": None}
            if str(args["after"]).strip().lower() == "first":
                parts.append("place it first")
            else:
                above = await self.channel(ctx.guild_id, args["after"])
                if str(above.get("parent_id")) != str(home) or above["id"] == chan["id"]:
                    raise Refused(f"#{above['name']} is not another channel in the same category.")
                move["preceding_sibling_id"] = str(above["id"])
                parts.append(f"place it below #{above['name']}")
        if not parts:
            raise Refused("What should change: the name, topic, slowmode, category or place?")
        return Action(f"#{chan['name']}: {', '.join(parts)}.", lambda: self._change_channel(str(chan["id"]), body, move, ctx))

    async def _change_channel(self, channel_id: str, body: dict[str, Any], move: dict[str, Any], ctx: Any) -> str:
        error = ""
        if body:
            error = await self.fluxer.write("PATCH", f"/channels/{channel_id}", body, f"By {ctx.author_name}")
        # Moved second, because the new place may be in the category set just above.
        if move and not error:
            error = await self.fluxer.write("PATCH", f"/guilds/{ctx.guild_id}/channels", [move], f"By {ctx.author_name}")
        self.fluxer.forget_channel(channel_id)
        return error

    async def _delete_channel(self, args: dict[str, Any], ctx: Any) -> Action:
        chan = await self.channel(ctx.guild_id, args["channel"])
        if str(chan["id"]) in (self.cfg.mod_log_channel_id, self.cfg.verify_channel_id):
            raise Refused(f"#{chan['name']} is needed for the bot's log or for verifying new members, so I won't delete it.")
        what = "category (its channels stay)" if chan.get("type") == CATEGORY else "channel and all its messages"
        return Action(f"Delete the {what}: **{chan['name']}**. This can't be undone.", lambda: self.fluxer.write("DELETE", f"/channels/{chan['id']}", None, f"By {ctx.author_name}"))

    async def _set_channel_access(self, args: dict[str, Any], ctx: Any) -> Action:
        chan = await self.channel(ctx.guild_id, args["channel"])
        role = await self.role(ctx.guild_id, args["role"])
        rid = str(role["id"])
        old = next((o for o in chan.get("permission_overwrites") or [] if str(o["id"]) == rid), {})
        allow, deny = int(old.get("allow") or 0), int(old.get("deny") or 0)
        parts = []
        # Only the bits asked about change; the role's other settings here are kept.
        for key, bits, verb in (("view", VIEW_CHANNEL, "see it"), ("send", SEND_MESSAGES | SEND_IN_THREADS, "post in it")):
            mode = args.get(key)
            if mode is None:
                continue
            if mode not in ("allow", "deny", "inherit"):
                raise Refused("Access must be allow, deny or inherit.")
            allow = allow | bits if mode == "allow" else allow & ~bits
            deny = deny | bits if mode == "deny" else deny & ~bits
            parts.append({"allow": f"can {verb}", "deny": f"can't {verb}", "inherit": f"default for “{verb}”"}[mode])
        if not parts:
            raise Refused("Should the role be able to see it, post in it, or both?")
        body = {"type": ROLE_OVERWRITE, "allow": str(allow), "deny": str(deny)}
        return Action(f"#{chan['name']}: {role['name'].lstrip('@')} {' and '.join(parts)}.", lambda: self.fluxer.write("PUT", f"/channels/{chan['id']}/permissions/{rid}", body, f"By {ctx.author_name}"))

    async def _create_role(self, args: dict[str, Any], ctx: Any) -> Action:
        name = str(args["name"]).strip()[:100]
        roles = await self.fluxer.list_guild_roles(ctx.guild_id)
        if not name or any(str(r["name"]).lower() == name.lower() for r in roles):
            raise Refused("Give it a name that no other role has.")
        body: dict[str, Any] = {"name": name, "permissions": "0"}
        if args.get("color"):
            body["color"] = _colour(args["color"])
        return Action(f"Create the role **{name}** with no special permissions.", lambda: self.fluxer.write("POST", f"/guilds/{ctx.guild_id}/roles", body, f"By {ctx.author_name}"))

    async def _edit_role(self, args: dict[str, Any], ctx: Any) -> Action:
        role = await self._own_role(ctx, args["role"])
        body: dict[str, Any] = {}
        parts = []
        if args.get("name"):
            body["name"] = str(args["name"]).strip()[:100]
            parts.append(f"rename it to **{body['name']}**")
        if args.get("color"):
            body["color"] = _colour(args["color"])
            parts.append(f"set its colour to #{body['color']:06x}")
        if not body:
            raise Refused("What should change: the name or the colour?")
        return Action(f"Role {role['name']}: {' and '.join(parts)}.", lambda: self.fluxer.write("PATCH", f"/guilds/{ctx.guild_id}/roles/{role['id']}", body, f"By {ctx.author_name}"))

    async def _set_role_permission(self, args: dict[str, Any], ctx: Any) -> Action:
        bit = PERMISSIONS.get(str(args["permission"]))
        if bit is None:
            raise Refused(f"I can change these: {', '.join(PERMISSIONS)}.")
        role = await self._own_role(ctx, args["role"], everyone=True)
        now = int(role.get("permissions") or 0)
        allowed = bool(args["allowed"])
        body = {"permissions": str(now | bit if allowed else now & ~bit)}
        verb = "Allow" if allowed else "Stop"
        return Action(f"{verb} everyone with {role['name'].lstrip('@')} to use “{str(args['permission']).replace('_', ' ')}” across the server.", lambda: self.fluxer.write("PATCH", f"/guilds/{ctx.guild_id}/roles/{role['id']}", body, f"By {ctx.author_name}"))

    async def _delete_role(self, args: dict[str, Any], ctx: Any) -> Action:
        role = await self._own_role(ctx, args["role"])
        wired = self._staff_roles() | self.cfg.contributor_role_ids | self.cfg.tester_role_ids | {self.cfg.verified_role_id, self.cfg.muted_role_id}
        if str(role["id"]) in wired:
            raise Refused(f"`{role['name']}` decides who can do what with the bot, so I won't delete it.")
        return Action(f"Delete the role **{role['name']}**. Everyone loses it, and this can't be undone.", lambda: self.fluxer.write("DELETE", f"/guilds/{ctx.guild_id}/roles/{role['id']}", None, f"By {ctx.author_name}"))

    async def _own_role(self, ctx: Any, raw: Any, *, everyone: bool = False) -> dict[str, Any]:
        """Find a role that may be edited: not the bot's own, nor (usually) @everyone."""
        role = await self.role(ctx.guild_id, raw)
        if int(role.get("permissions") or 0) & 8:
            raise Refused(f"`{role['name']}` has full administrator rights, so change it in the server settings.")
        if str(role["id"]) == ctx.guild_id and not everyone:
            raise Refused("The everyone role can't be changed that way.")
        return role

    async def _rename_server(self, args: dict[str, Any], ctx: Any) -> Action:
        name = str(args["name"]).strip()[:100]
        if not name:
            raise Refused("What should it be called?")
        return Action(f"Rename the server to **{name}**.", lambda: self.fluxer.write("PATCH", f"/guilds/{ctx.guild_id}", {"name": name}, f"By {ctx.author_name}"))
