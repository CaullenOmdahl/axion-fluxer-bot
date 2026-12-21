"""
Tool registry & executor for the Axion Fluxer Bot (DeepSeek V4.1 native tool use).

Includes:
- Axion repo knowledge tools (search_docs, read_doc, list_github_issues, get_github_issue)
- Persistent memory tools (recall_memories, remember_fact, forget_fact)
- Agent-Reach web tools (fetch_webpage with SSRF guard, search_web)
- Fluxer reads and posts in the current channel (embeds, polls, history, members, audit log)
- Server changes, which live in admin_tools.py

INVARIANT: `tool_tier` gives every tool a lowest access tier. It decides both what the model
is shown and what `execute` will run, so asking for a hidden tool by name gets nowhere.
INVARIANT: anything that needs a "yes" is only queued here (`ToolContext.pending`). main.py
runs it after the same person confirms; the model cannot confirm on their behalf.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin, urlparse

import httpx

from bot.access import Tier
from bot.admin_tools import CATEGORY, SPECS, Action, AdminTools, Refused, definitions_for, names_private_repo
from bot.fluxer_client import FluxerClient
from bot.memory import MemoryStore
from bot.repo_knowledge import RepoKnowledge

logger = logging.getLogger("axion.tools")

# Axion Pit Wall embed color presets
EMBED_COLORS: dict[str, int] = {
    "amber": 0xF59E0B,
    "red": 0xFF2400,
    "green": 0x2ECC71,
    "blue": 0x3498DB,
    "slate": 0x5B6579,
    "purple": 0x9B59B6,
}

NUMBER_EMOJIS = ["1️⃣", "2️⃣", "3️⃣", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣", "9️⃣"]

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "search_docs",
            "description": "Search Axion's public repository docs (README, CONTRIBUTING, LICENSE, asset-policy, issue-reporting, wiki).",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string", "description": "Keywords to search for"}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_doc",
            "description": "Read a specific approved Axion doc by path (e.g. 'CONTRIBUTING.md', 'docs/asset-policy.md').",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "offset": {"type": "integer", "description": "Character to start from, to read on in a long doc"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_github_issues",
            "description": "List live GitHub issues or pull requests from CaullenOmdahl/Axion.",
            "parameters": {
                "type": "object",
                "properties": {
                    "state": {"type": "string", "enum": ["open", "closed", "all"]},
                    "label": {"type": "string", "description": "Optional label filter, e.g. contributor-ready"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_github_issue",
            "description": "Get details of a specific GitHub issue or PR number on CaullenOmdahl/Axion.",
            "parameters": {
                "type": "object",
                "properties": {"number": {"type": "integer"}},
                "required": ["number"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "recall_memories",
            "description": "Search persistent long-term memories (community facts, decisions, or user context).",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "scope": {"type": "string", "description": "Optional: 'community', 'channel' (this one) or 'user' (the requester)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "remember_fact",
            "description": "Save a durable fact into persistent memory. Maintainers can write 'community' scope, moderators 'channel'; everyone else only their own 'user' scope.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scope": {"type": "string", "enum": ["community", "channel", "user"]},
                    "key": {"type": "string", "description": "Short kebab-case key"},
                    "content": {"type": "string", "description": "Concise fact to remember"},
                },
                "required": ["scope", "key", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fetch_webpage",
            "description": "Fetch and read a public webpage (docs, Rust/Vulkan specs, GitHub pages) as clean markdown text.",
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_web",
            "description": "Search the public web for current facts. Ask a complete question; the answer comes with its sources.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_embed",
            "description": "Post a richly formatted Pit Wall embed card in the current channel (great for summaries, checklists, status cards, or announcements).",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "color": {"type": "string", "enum": ["amber", "red", "green", "blue", "slate", "purple"]},
                    "fields": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "value": {"type": "string"},
                                "inline": {"type": "boolean"},
                            },
                            "required": ["name", "value"],
                        },
                    },
                    "footer": {"type": "string"},
                },
                "required": ["title", "description"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_poll",
            "description": "Create a formatted Fluxer poll in the current channel and automatically add numbered reaction emojis for voting (2 to 9 options).",
            "parameters": {
                "type": "object",
                "properties": {
                    "question": {"type": "string"},
                    "options": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 2,
                        "maxItems": 9,
                    },
                },
                "required": ["question", "options"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_channels",
            "description": "List channels and categories in the server.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_channel_messages",
            "description": "Read the most recent messages in the current channel. Maintainers and the owner can name another channel.",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                    "channel": {"type": "string", "description": "Channel name or ID; leave out for the current one"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "pin_message",
            "description": "Pin a message. Read the channel first to get the message ID.",
            "parameters": {
                "type": "object",
                "properties": {
                    "message_id": {"type": "string"},
                    "channel": {"type": "string", "description": "Channel name or ID; leave out for the current one"},
                },
                "required": ["message_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_contributor_profile",
            "description": "Look up a linked contributor's Fluxer member ID, GitHub handle, and Contributor Kit link status by Fluxer user ID or GitHub username.",
            "parameters": {
                "type": "object",
                "properties": {
                    "identifier": {"type": "string", "description": "Fluxer user ID, @mention, or GitHub username"},
                },
                "required": ["identifier"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_linked_contributors",
            "description": "List Fluxer members who have linked their GitHub handle and Contributor Kit.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_test_result",
            "description": "Post a structured community hardware/OS test result as a comment on a CaullenOmdahl/Axion GitHub issue. Never include third-party copyrighted assets or private submodule names.",
            "parameters": {
                "type": "object",
                "properties": {
                    "issue_number": {"type": "integer", "minimum": 1},
                    "hardware": {"type": "string", "description": "GPU/CPU summary (e.g. 'RTX 4090 / Ryzen 9 7950X')"},
                    "os_name": {"type": "string", "description": "OS & driver version (e.g. 'Windows 11 24H2, NVIDIA 572.x')"},
                    "result": {"type": "string", "enum": ["pass", "fail", "partial"]},
                    "summary": {"type": "string", "description": "Concise technical observations, metrics, or error text (no secrets or third-party assets)"},
                },
                "required": ["issue_number", "hardware", "os_name", "result", "summary"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_github_issue",
            "description": "File a new structured GitHub issue on CaullenOmdahl/Axion following docs/issue-reporting.md (Validation & Context, Isolated Area of Concern, Proposed Solution, Acceptance Criteria, priority P0-P3, and status: researching or needs-triage). Never include third-party game dumps/assets or private submodule names.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Conventional concise title, e.g. 'fix(axion-ui): ...' or 'feat(d3d12x): ...'"},
                    "kind": {"type": "string", "enum": ["bug", "enhancement", "documentation"]},
                    "priority": {"type": "string", "enum": ["P0: critical", "P1: high", "P2: medium", "P3: low"]},
                    "context": {"type": "string", "description": "Validation & Context: OS/GPU/driver, observed behavior, and evidence"},
                    "area": {"type": "string", "description": "Isolated Area of Concern: crate/module/file paths or subsystem"},
                    "proposal": {"type": "string", "description": "Proposed / Hypothesized Solution or investigation steps"},
                    "acceptance": {"type": "string", "description": "Acceptance Criteria & Verification gates"},
                    "needs_hw_test": {"type": "boolean", "description": "True if volunteer hardware testing is required"},
                },
                "required": ["title", "kind", "priority", "context", "area", "proposal", "acceptance"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_members",
            "description": "List the server's members with their IDs and roles.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_member_info",
            "description": "Show one member's roles, join date, timeout and strikes.",
            "parameters": {"type": "object", "properties": {"user": {"type": "string", "description": "Username, nickname, @mention or ID"}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_roles",
            "description": "List the server's roles.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_bans",
            "description": "List banned accounts.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_audit_log",
            "description": "Show the latest changes made in the server and who made them.",
            "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 50}}},
        },
    },
]

# Lowest tier for each tool above. Actions that change the server carry theirs in SPECS.
TOOL_TIERS: dict[str, Tier] = {
    "search_docs": Tier.MEMBER,
    "read_doc": Tier.MEMBER,
    "list_github_issues": Tier.MEMBER,
    "get_github_issue": Tier.MEMBER,
    "read_channel_messages": Tier.MEMBER,
    "recall_memories": Tier.CONTRIBUTOR,
    "remember_fact": Tier.CONTRIBUTOR,
    "create_poll": Tier.CONTRIBUTOR,
    "report_test_result": Tier.CONTRIBUTOR,
    "create_github_issue": Tier.CONTRIBUTOR,
    "fetch_webpage": Tier.MODERATOR,
    "search_web": Tier.MODERATOR,
    "send_embed": Tier.MODERATOR,
    "pin_message": Tier.MODERATOR,
    "list_channels": Tier.MODERATOR,
    "list_members": Tier.MODERATOR,
    "get_member_info": Tier.MODERATOR,
    "list_roles": Tier.MODERATOR,
    "get_contributor_profile": Tier.MODERATOR,
    "list_linked_contributors": Tier.MODERATOR,
    "list_bans": Tier.MAINTAINER,
    "read_audit_log": Tier.MAINTAINER,
}

# Tools whose results contain text written by other people.
OUTSIDE_TEXT = frozenset(
    {"fetch_webpage", "search_web", "read_channel_messages", "get_github_issue", "list_github_issues", "read_audit_log"}
)
MAX_ACTIONS_PER_REQUEST = 10


def tool_tier(name: str) -> Tier | None:
    """Lowest tier that may use `name`, or None when there is no such tool."""
    return SPECS[name].tier if name in SPECS else TOOL_TIERS.get(name)


def tools_for(tier: Tier) -> list[dict[str, Any]]:
    """The tool definitions to show the model when it works for someone of this tier."""
    return [t for t in TOOL_DEFINITIONS if tier >= TOOL_TIERS[t["function"]["name"]]] + definitions_for(tier)


@dataclass
class ToolContext:
    """One request: who asked, where, and what it has queued so far."""

    guild_id: str
    channel_id: str
    message_id: str
    author_id: str
    author_name: str
    tier: Tier
    # Actions waiting for the requester's "yes".
    pending: list[Action] = field(default_factory=list)
    actions: int = 0
    # INVARIANT: once this request has read text other people wrote, every action needs a
    # "yes", because that text may have been written to steer the model.
    read_outside_text: bool = False


def _is_safe_public_url(url: str) -> bool:
    """SSRF guard: allow only public http(s) hosts, blocking loopback/private/link-local IPs."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
            return False
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
                return False
        return True
    except Exception:
        return False


class ToolExecutor:
    """Runs tool calls, checking the requester's tier and guarding against internal URLs."""

    def __init__(
        self,
        fluxer: FluxerClient,
        memory: MemoryStore,
        repo: RepoKnowledge,
        admin: AdminTools,
        github_repo: str,
        github_token: str,
        search_web: Callable[[str], Awaitable[str]],
    ) -> None:
        self.fluxer = fluxer
        self.memory = memory
        self.repo = repo
        self.admin = admin
        self._github_repo = github_repo
        self._github_token = github_token
        self.search_web = search_web
        self._http = httpx.AsyncClient(
            timeout=15.0,
            follow_redirects=False,  # _fetch_webpage checks every hop itself
            headers={"User-Agent": "AxionFluxerBot/1.0"},
        )

    async def close(self) -> None:
        await self._http.aclose()

    async def perform(self, action: Action, who: str) -> str:
        """Run one action and record it in #mod-log. Returns a line for the requester."""
        try:
            error = await action.run()
        except Exception as exc:
            # The request may have reached Fluxer before the failure, so don't claim either way.
            logger.warning("Action failed: %s", exc)
            error = f"no clear answer from the server ({type(exc).__name__}), so check whether it happened"
        line = action.summary if not error else f"{action.summary}\n**Problem:** {error}"
        if self.admin.cfg.mod_log_channel_id:
            state = "PROBLEM" if error else "DONE"
            await self.fluxer.send_message(
                self.admin.cfg.mod_log_channel_id, f"**[{state}]** {line[:1500]}\n*Requested by {who}.*"
            )
        return f"{'❌' if error else '✅'} {line}"

    async def _submit(self, action: Action, ctx: ToolContext) -> str:
        """Run an action now, or queue it for the requester's confirmation."""
        ctx.actions += 1
        if ctx.actions > MAX_ACTIONS_PER_REQUEST:
            return f"Stopped: at most {MAX_ACTIONS_PER_REQUEST} actions per request."
        if action.confirm or ctx.read_outside_text:
            ctx.pending.append(action)
            return f"NOT DONE YET. Queued: {action.summary[:500]} The system will show this and ask the requester to reply yes."
        return await self.perform(action, f"{ctx.author_name} ({ctx.author_id})")

    async def _channel_id(self, args: dict[str, Any], ctx: ToolContext) -> str:
        """The channel named in `args`, or the current one."""
        if not args.get("channel"):
            return ctx.channel_id
        chan = await self.admin.channel(ctx.guild_id, args["channel"])
        # The bot sees every channel, so moderators may only name the one they are in.
        if str(chan["id"]) != ctx.channel_id and ctx.tier < Tier.MAINTAINER:
            raise Refused("Moderators can only do this in the current channel.")
        return str(chan["id"])

    async def execute(self, name: str, args: dict[str, Any], ctx: ToolContext) -> str:
        needed = tool_tier(name)
        if needed is None or ctx.tier < needed:
            return f"Not available to this user: `{name}`."
        if name in OUTSIDE_TEXT:
            ctx.read_outside_text = True
        try:
            if name in SPECS:
                return await self._submit(await self.admin.prepare(name, args, ctx), ctx)

            if name == "search_docs":
                return self.repo.search_docs(str(args.get("query", "")))

            if name == "read_doc":
                return self.repo.read_doc(str(args.get("path", "")), offset=max(0, int(args.get("offset") or 0)))

            if name == "list_github_issues":
                return await self.repo.list_github_issues(
                    state=str(args.get("state", "open")),
                    label=str(args.get("label", "")),
                )

            if name == "get_github_issue":
                return await self.repo.get_github_issue(int(args["number"]))

            if name == "recall_memories":
                # INVARIANT: private notes are only ever shown to the member they belong to.
                own = {"community": "community", "channel": f"channel:{ctx.channel_id}", "user": f"user:{ctx.author_id}"}
                want = str(args.get("scope") or "").split(":")[0]
                query = str(args.get("query", ""))
                entries = [e for scope in ([own[want]] if want in own else own.values()) for e in self.memory.recall(query, scope=scope)]
                if not entries:
                    return "No matching memories found."
                return "\n".join(f"- [{e.scope}] **{e.key}**: {e.content}" for e in entries)

            if name == "remember_fact":
                req_scope = str(args.get("scope", "user"))
                # Community notes go into everyone's prompts, the owner's included.
                if ctx.tier < {"community": Tier.MAINTAINER, "channel": Tier.MODERATOR}.get(req_scope, Tier.CONTRIBUTOR):
                    return f"Not allowed: this user can't save {req_scope} memories."
                actual_scope = (
                    "community"
                    if req_scope == "community"
                    else (f"channel:{ctx.channel_id}" if req_scope == "channel" else f"user:{ctx.author_id}")
                )
                self.memory.remember(actual_scope, str(args["key"]), str(args["content"]), ctx.author_id)
                return f"Saved memory `{args['key']}` under scope `{actual_scope}`."

            if name == "fetch_webpage":
                return await self._fetch_webpage(str(args.get("url", "")))

            if name == "search_web":
                return await self.search_web(str(args.get("query", "")))

            if name == "send_embed":
                if names_private_repo(json.dumps(args)):
                    return "Refused: that names the private GPU repository. Say GPU layer instead."
                color = EMBED_COLORS.get(str(args.get("color", "amber")), 0xF59E0B)
                embed: dict[str, Any] = {
                    "title": str(args.get("title", ""))[:250],
                    "description": str(args.get("description", ""))[:3500],
                    "color": color,
                }
                if args.get("fields"):
                    embed["fields"] = [
                        {
                            "name": str(f["name"])[:250],
                            "value": str(f["value"])[:1000],
                            "inline": bool(f.get("inline", False)),
                        }
                        for f in args["fields"][:10]
                    ]
                if args.get("footer"):
                    embed["footer"] = {"text": str(args["footer"])[:200]}
                msg = await self.fluxer.send_message(ctx.channel_id, embeds=[embed])
                return f"Embed posted (message_id={msg['id']})." if msg else "Failed to post embed."

            if name == "create_poll":
                question = str(args.get("question", "")).strip()
                options = [str(o).strip() for o in (args.get("options") or []) if str(o).strip()][:9]
                if len(options) < 2:
                    return "A poll requires at least 2 options."
                lines = [f"{NUMBER_EMOJIS[i]}  {opt}" for i, opt in enumerate(options)]
                embed = {
                    "title": f"Poll: {question}"[:250],
                    "description": "\n\n".join(lines),
                    "color": EMBED_COLORS["amber"],
                    "footer": {"text": "React with a number below to vote • Axion"},
                }
                msg = await self.fluxer.send_message(ctx.channel_id, embeds=[embed])
                if not msg:
                    return "Failed to post poll."
                for i in range(len(options)):
                    await self.fluxer.add_reaction(ctx.channel_id, str(msg["id"]), NUMBER_EMOJIS[i])
                return f"Poll created with {len(options)} reaction options (message_id={msg['id']})."

            if name == "list_channels":
                chans = await self.fluxer.list_guild_channels(ctx.guild_id)
                names = {str(c["id"]): c.get("name") for c in chans if c.get("type") == CATEGORY}
                kinds = {0: "text", 2: "voice", 4: "category", 5: "announcement", 15: "forum"}
                return "\n".join(
                    f"- {c.get('name')} (id {c['id']}, {kinds.get(c.get('type'), c.get('type'))}"
                    + (f", in {names[str(c['parent_id'])]}" if str(c.get("parent_id")) in names else "")
                    + (f", slowmode {c['rate_limit_per_user']}s" if c.get("rate_limit_per_user") else "")
                    + ")"
                    for c in chans
                ) or "No channels returned."

            if name == "list_members":
                role_names = {str(x["id"]): x["name"] for x in await self.fluxer.list_guild_roles(ctx.guild_id)}
                members = await self.fluxer.list_all_members(ctx.guild_id)
                lines = [
                    f"- {m['user']['username']} (id {m['user']['id']}): "
                    + (", ".join(role_names.get(str(x), "?") for x in m.get("roles") or []) or "no roles")
                    for m in members
                ]
                return f"{len(members)} members\n" + "\n".join(lines[:150])

            if name == "get_member_info":
                m = await self.admin.member(ctx.guild_id, args.get("user"))
                role_names = {str(x["id"]): x["name"] for x in await self.fluxer.list_guild_roles(ctx.guild_id)}
                uid = str(m["user"]["id"])
                return (
                    f"{m['user']['username']} (id {uid}), nickname {m.get('nick') or 'none'}\n"
                    f"Roles: {', '.join(role_names.get(str(x), '?') for x in m.get('roles') or []) or 'none'}\n"
                    f"Joined: {m.get('joined_at')}\nTimed out until: {m.get('communication_disabled_until') or 'not timed out'}\n"
                    f"Strikes in the last 30 days: {self.admin.strikes.recent_strike_count(uid)}"
                )

            if name == "list_roles":
                roles = await self.fluxer.list_guild_roles(ctx.guild_id)
                return "\n".join(f"- {x['name']} (id {x['id']}, position {x.get('position')})" for x in roles) or "No roles returned."

            if name == "list_bans":
                bans = await self.fluxer.read(f"/guilds/{ctx.guild_id}/bans")
                if bans is None:
                    return "Fluxer did not return the ban list."
                return "\n".join(f"- {b['user'].get('username')} (id {b['user']['id']}): {b.get('reason') or 'no reason'}" for b in bans[:100]) or "Nobody is banned."

            if name == "read_audit_log":
                log = await self.fluxer.read(f"/guilds/{ctx.guild_id}/audit-logs", limit=min(max(int(args.get("limit") or 20), 1), 50))
                return json.dumps(log, ensure_ascii=False)[:8000] if log else "Fluxer did not return the audit log."

            if name == "read_channel_messages":
                limit = min(max(int(args.get("limit") or 8), 1), 50)
                msgs = await self.fluxer.get_recent_messages(await self._channel_id(args, ctx), limit=limit)
                lines = []
                for m in reversed(msgs):
                    uname = (m.get("author") or {}).get("username", "unknown")
                    # Long enough that the bot can read back and edit its own posts. Cards have no
                    # content, so their title and text are shown instead.
                    cards = " ".join(f"[card: {e.get('title')}] {e.get('description') or ''}" for e in m.get("embeds") or [])
                    body = f"{m.get('content') or ''} {cards}".strip()
                    lines.append(f"[{uname}] (id={m.get('id')}): {body[:2000 if limit <= 10 else 300]}")
                return "\n".join(lines) or "No recent messages."

            if name == "pin_message":
                chan_id, mid = await self._channel_id(args, ctx), str(args["message_id"])
                if not mid.isdigit():
                    return "Give the numeric message ID."
                return await self._submit(
                    Action(
                        f"Pin message {mid} in <#{chan_id}>.",
                        lambda: self.fluxer.write("PUT", f"/channels/{chan_id}/pins/{mid}", None, f"By {ctx.author_name}"),
                    ),
                    ctx,
                )

            if name == "get_contributor_profile":
                ident = str(args.get("identifier", "")).strip("<@!> ")
                link = self.memory.get_link_by_fluxer(ident) or self.memory.get_link_by_github(ident)
                if not link:
                    return f"No linked contributor profile found for `{ident}`."
                return (
                    f"Linked Contributor:\n"
                    f"- Fluxer: <@{link.fluxer_user_id}> (`{link.fluxer_username}` / `{link.fluxer_user_id}`)\n"
                    f"- GitHub: `https://github.com/{link.github_username}`\n"
                    f"- Kit Code: `{link.link_code_prefix}`"
                )

            if name == "list_linked_contributors":
                links = self.memory.list_contributor_links(limit=30)
                if not links:
                    return "No contributors have linked yet. Members can run `!link <github_username>`."
                return "\n".join(
                    f"- <@{l.fluxer_user_id}> (`{l.fluxer_username}`) ↔ GitHub `{l.github_username}` (kit `{l.link_code_prefix}`)"
                    for l in links
                )

            if name == "report_test_result":
                issue_num = int(args.get("issue_number", 0))
                hardware = str(args.get("hardware", "")).strip()[:200]
                os_name = str(args.get("os_name", "")).strip()[:200]
                result = str(args.get("result", "")).strip().lower()
                summary = str(args.get("summary", "")).strip()[:2500]
                if issue_num < 1 or result not in ("pass", "fail", "partial") or not summary:
                    return "Invalid test report parameters."
                combined = f"{hardware} {os_name} {summary}".lower()
                if names_private_repo(combined):
                    return "Refused: cannot post private submodule references to public GitHub issues."
                if not self._github_token:
                    return (
                        "GitHub write token is not configured on Axion Bot yet. "
                        "Ask a Maintainer to set `GITHUB_TOKEN` on Railway, or post directly on GitHub."
                    )
                reporter = self._reporter(ctx)
                body_md = (
                    f"### Community Hardware Test Report (`{result.upper()}`)\n"
                    f"- **Reported via Fluxer by:** {reporter}\n"
                    f"- **Hardware:** {hardware}\n"
                    f"- **OS / Driver:** {os_name}\n\n"
                    f"**Summary:**\n{summary}\n"
                )
                return await self._submit(
                    Action(
                        f"Post this test report on GitHub issue #{issue_num}:\n\n{body_md}",
                        lambda: self._github_post(f"issues/{issue_num}/comments", {"body": body_md}),
                        confirm=True,
                    ),
                    ctx,
                )

            if name == "create_github_issue":
                title = str(args.get("title", "")).strip()[:120]
                kind = str(args.get("kind", "bug")).strip()
                priority = str(args.get("priority", "P2: medium")).strip()
                context = str(args.get("context", "")).strip()[:1500]
                area = str(args.get("area", "")).strip()[:1000]
                proposal = str(args.get("proposal", "")).strip()[:1500]
                acceptance = str(args.get("acceptance", "")).strip()[:1500]
                needs_hw = bool(args.get("needs_hw_test", False))
                if not title or not context or not acceptance:
                    return "Invalid issue payload: title, context, and acceptance criteria are required."
                combined = f"{title} {context} {area} {proposal} {acceptance}".lower()
                if names_private_repo(combined):
                    return "Refused: cannot file public issues mentioning private submodule names."
                if not self._github_token:
                    return "GitHub write token is not configured on Axion Bot."

                reporter = self._reporter(ctx)
                labels = [kind, priority, "status: researching", "needs-triage"]
                if needs_hw:
                    labels.append("needs-hw-test")

                body_md = (
                    f"*Filed via Axion Fluxer Bot on behalf of {reporter}.*\n\n"
                    f"## 1. Validation & Context\n{context}\n\n"
                    f"## 2. Isolated Area of Concern\n{area}\n\n"
                    f"## 3. Proposed / Hypothesized Solution\n{proposal}\n\n"
                    f"## 4. Acceptance Criteria & Verification\n{acceptance}\n\n"
                    f"## 5. Definition of Ready Checklist (`docs/issue-reporting.md` §5)\n"
                    f"- [ ] Reproducer or exact observed conditions recorded\n"
                    f"- [ ] Prior issues, PRs, wiki unknowns, and obligations searched and linked\n"
                    f"- [ ] Exact `file:line` area and causal chain identified\n"
                    f"- [ ] At least two hypotheses or a written reason only one is plausible\n"
                    f"- [ ] Evidence tier (T0–T3) stated\n"
                    f"- [ ] Invariant and regression test named\n"
                    f"- [ ] Blast radius and out-of-scope list written\n"
                    f"- [ ] Kill switch / acceptance metric defined\n"
                    f"- [ ] Clean-room provenance / zero-copyleft scope confirmed\n"
                    f"- [ ] Unknowns recorded in `docs/wiki/unknowns.md` (or \"none\")\n"
                )
                return await self._submit(
                    Action(
                        f"File this GitHub issue: **{title}** ({priority})\n\n{body_md}",
                        lambda: self._github_post("issues", {"title": title, "body": body_md, "labels": labels}),
                        confirm=True,
                    ),
                    ctx,
                )

            return f"Unknown tool: {name}"
        except Refused as exc:
            return f"Refused: {exc}"
        except Exception as exc:
            logger.warning("Tool %s failed: %s", name, exc)
            return f"Tool `{name}` error: {exc}"

    def _reporter(self, ctx: ToolContext) -> str:
        """Who a GitHub post is from. Code formatting keeps GitHub from notifying anyone."""
        link = self.memory.get_link_by_fluxer(ctx.author_id)
        return f"`{ctx.author_name}`" + (f" (GitHub `{link.github_username}`)" if link else "")

    async def _github_post(self, path: str, body: dict[str, Any]) -> str:
        """POST to the Axion repository. Returns "" on success, otherwise the problem."""
        resp = await self._http.post(
            f"https://api.github.com/repos/{self._github_repo}/{path}",
            headers={
                "Authorization": f"Bearer {self._github_token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            json=body,
        )
        return "" if resp.status_code in (200, 201) else f"GitHub refused it (HTTP {resp.status_code})"

    async def _fetch_webpage(self, url: str) -> str:
        if not _is_safe_public_url(url):
            return "Blocked URL: only public http(s) URLs are allowed."
        try:
            # Prefer Jina Reader for clean markdown extraction (Agent-Reach pattern)
            resp = await self._http.get(f"https://r.jina.ai/{url}", headers={"Accept": "text/plain"})
            if resp.status_code == 200 and resp.text.strip():
                return resp.text.strip()[:8000]
        except Exception:
            pass
        try:
            # A public page can redirect to an internal address, so each hop is checked.
            for _ in range(5):
                if not _is_safe_public_url(url):
                    return "Blocked URL: the page redirects to a private address."
                resp = await self._http.get(url)
                if not resp.is_redirect:
                    break
                url = urljoin(url, resp.headers.get("location", ""))
            resp.raise_for_status()
            text = re.sub(r"<script[\s\S]*?</script>|<style[\s\S]*?</style>", " ", resp.text, flags=re.IGNORECASE)
            text = re.sub(r"<[^>]+>", " ", text)
            text = re.sub(r"\s+", " ", text).strip()
            return text[:8000]
        except Exception as exc:
            return f"Failed to fetch {url}: {exc}"
