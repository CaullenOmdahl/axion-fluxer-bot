"""Read-only cross-server moderation investigation & audit toolset (Portwatch + Axion).

Ownership/threading: pure async read-only helpers over `FluxerClient` (zero write/mutation API
calls, zero passive message-delete archiving). Designed to be shared identically by:
1. `scripts/mod_cli.py` (local CLI / agent-assisted triage)
2. Fluxer staff commands in `bot/main.py` (`!modbrief`, `!moddossier`, `!modtimeline`, `!modaudit`)
3. Read-only staff AI tools in `bot/agent_tools.py`

// INVARIANT (read-only-investigation): this module NEVER issues POST/PUT/PATCH/DELETE requests
// to Fluxer. On Portwatch (where the bot lacks `VIEW_AUDIT_LOG` / `BAN_MEMBERS`), 403 responses
// degrade gracefully with an explicit permission note while still surfacing active timeouts via
// `communication_disabled_until`, cross-channel timelines, member metadata, and alt signals.
"""

from __future__ import annotations

import asyncio
import datetime
import logging
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("axion.mod_investigate")

# Standard Fluxer/Discord snowflake epoch (2015-01-01T00:00:00Z in ms).
FLUXER_EPOCH_MS = 1420070400000

GUILD_ALIASES: dict[str, str] = {
    "portwatch": "1576681696193949697",
    "pw": "1576681696193949697",
    "axion": "1582703271867318276",
}

GUILD_NAMES: dict[str, str] = {
    "1576681696193949697": "Portwatch",
    "1582703271867318276": "Axion",
}

# Standard Discord/Fluxer audit-log action_type labels.
AUDIT_ACTION_NAMES: dict[int, str] = {
    1: "GUILD_UPDATE",
    10: "CHANNEL_CREATE",
    11: "CHANNEL_UPDATE",
    12: "CHANNEL_DELETE",
    13: "CHANNEL_OVERWRITE_CREATE",
    14: "CHANNEL_OVERWRITE_UPDATE",
    15: "CHANNEL_OVERWRITE_DELETE",
    20: "MEMBER_KICK",
    21: "MEMBER_PRUNE",
    22: "MEMBER_BAN_ADD",
    23: "MEMBER_BAN_REMOVE",
    24: "MEMBER_UPDATE",
    25: "MEMBER_ROLE_UPDATE",
    26: "MEMBER_MOVE",
    27: "MEMBER_DISCONNECT",
    28: "BOT_ADD",
    30: "ROLE_CREATE",
    31: "ROLE_UPDATE",
    32: "ROLE_DELETE",
    72: "MESSAGE_DELETE",
    73: "MESSAGE_BULK_DELETE",
    74: "MESSAGE_PIN",
    75: "MESSAGE_UNPIN",
}

_URL_RE = re.compile(r"https?://[^\s<>()\"'`]+", re.IGNORECASE)
_REPO_URL_RE = re.compile(
    r"https?://(?:github\.com|gitlab\.com|codefloe\.com|git\.gtahub\.st|radicle\.network)/[^\s<>()\"'`]+",
    re.IGNORECASE,
)
_INCIDENT_KEYWORDS_RE = re.compile(
    r"\b(?:ban(?:ned|ning)?|time[ -]?out|timed out|mute[ds]?|alt(?:s| account)?|shill(?:ing)?|"
    r"denied|dispute[ds]?|deleted|purge[ds]?|drama|dmca|stolen|plagiar|evad(?:e|ing|ed)|nominat(?:e|ed|ion))\b",
    re.IGNORECASE,
)
_PRIORITY_CHANNEL_NAMES = frozenset({
    "general", "disputes", "mods-talk", "nominations", "results",
    "build-talk", "testers-talk", "lab-leads", "hall-of-shame", "evidence",
    "mod-log", "announcements",
})


def resolve_guild_id(raw: str | None, *, default_guild_id: str = "") -> str:
    """Resolve a guild alias (`portwatch`, `pw`, `axion`) or raw snowflake ID."""
    val = (raw or "").strip().lower()
    if not val:
        return default_guild_id or GUILD_ALIASES["portwatch"]
    if val in GUILD_ALIASES:
        return GUILD_ALIASES[val]
    if val.isdigit():
        return val
    return default_guild_id or GUILD_ALIASES["portwatch"]


def guild_label(guild_id: str) -> str:
    return GUILD_NAMES.get(guild_id, guild_id)


def snowflake_to_datetime(snowflake: str | int) -> datetime.datetime | None:
    """Decode a Fluxer snowflake ID into its UTC creation `datetime`."""
    try:
        sf = int(snowflake)
    except (TypeError, ValueError):
        return None
    if sf <= 0:
        return None
    ts_ms = (sf >> 22) + FLUXER_EPOCH_MS
    try:
        return datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=datetime.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def parse_iso_ts(raw: str | None) -> datetime.datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC-aware `datetime`."""
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None


def _fmt_dt(dt: datetime.datetime | None) -> str:
    if dt is None:
        return "unknown"
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _member_tag(member_or_user: dict[str, Any]) -> str:
    u = member_or_user.get("user") if isinstance(member_or_user.get("user"), dict) else member_or_user
    uname = str(u.get("username") or "unknown")
    disc = str(u.get("discriminator") or "")
    gname = str(u.get("global_name") or "")
    nick = str(member_or_user.get("nick") or "") if isinstance(member_or_user.get("user"), dict) else ""
    base = f"{uname}#{disc}" if disc and disc != "0" else uname
    alias = nick or gname
    if alias and alias.lower() != uname.lower():
        return f"{alias} ({base})"
    return base


def _member_uid(member: dict[str, Any]) -> str:
    u = member.get("user") if isinstance(member.get("user"), dict) else member
    return str(u.get("id") or "")


def _is_active_timeout(member: dict[str, Any], now: datetime.datetime) -> datetime.datetime | None:
    until = parse_iso_ts(member.get("communication_disabled_until"))
    if until is not None and until > now:
        return until
    return None


async def _safe_read(fluxer: Any, path: str, **params: Any) -> tuple[Any | None, int]:
    """Read a Fluxer GET endpoint, returning `(json_or_none, status_code)` without raising on 403/404."""
    try:
        resp = await fluxer._request("GET", path, params=params or None)
        if resp.status_code == 200:
            return resp.json(), 200
        return None, resp.status_code
    except Exception as exc:
        logger.debug("Read %s failed: %r", path, exc)
        return None, 0


async def _fetch_channel_messages_since(
    fluxer: Any,
    channel_id: str,
    cutoff: datetime.datetime,
    *,
    max_messages: int = 150,
) -> list[dict[str, Any]]:
    """Fetch recent messages in one channel back to `cutoff` (capped at `max_messages`)."""
    collected: list[dict[str, Any]] = []
    before: str | None = None
    remaining = max(1, min(max_messages, 500))
    while remaining > 0:
        batch_size = min(100, remaining)
        params: dict[str, Any] = {"limit": batch_size}
        if before:
            params["before"] = before
        data, status = await _safe_read(fluxer, f"/channels/{channel_id}/messages", **params)
        if status != 200 or not isinstance(data, list) or not data:
            break
        hit_cutoff = False
        for msg in data:
            ts = parse_iso_ts(msg.get("timestamp")) or snowflake_to_datetime(msg.get("id", ""))
            if ts is not None and ts < cutoff:
                hit_cutoff = True
                break
            collected.append(msg)
        remaining -= len(data)
        before = str(data[-1].get("id") or "")
        if hit_cutoff or len(data) < batch_size or not before:
            break
    return collected


@dataclass
class TimelineEvent:
    timestamp: datetime.datetime
    channel_id: str
    channel_name: str
    message_id: str
    author_id: str
    author_tag: str
    content: str
    attachments: list[str] = field(default_factory=list)
    repo_urls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "channel_id": self.channel_id,
            "channel_name": self.channel_name,
            "message_id": self.message_id,
            "author_id": self.author_id,
            "author_tag": self.author_tag,
            "content": self.content,
            "attachments": list(self.attachments),
            "repo_urls": list(self.repo_urls),
        }


async def mod_timeline(
    fluxer: Any,
    guild_id: str,
    *,
    user: str | None = None,
    query: str | None = None,
    hours: float = 24.0,
    max_per_channel: int = 120,
    channel_filter: str | None = None,
) -> dict[str, Any]:
    """Scan all readable text channels in `guild_id` and build a chronological timeline."""
    now = datetime.datetime.now(datetime.timezone.utc)
    cutoff = now - datetime.timedelta(hours=max(0.25, float(hours)))
    chans, ch_status = await _safe_read(fluxer, f"/guilds/{guild_id}/channels")
    if ch_status != 200 or not isinstance(chans, list):
        return {
            "guild_id": guild_id,
            "guild_name": guild_label(guild_id),
            "error": f"Unable to list channels (HTTP {ch_status})",
            "events": [],
        }

    text_chans = [c for c in chans if c.get("type") in (0, 5)]
    if channel_filter:
        cf = channel_filter.strip().lstrip("#").lower()
        text_chans = [
            c for c in text_chans
            if str(c.get("id") or "") == cf or cf in str(c.get("name") or "").lower()
        ]

    user_norm = (user or "").strip().lstrip("@<>!").lower()
    if user_norm.startswith("@"):
        user_norm = user_norm[1:]
    query_norm = (query or "").strip().lower()

    sem = asyncio.Semaphore(6)

    async def _scan_one(ch: dict[str, Any]) -> tuple[str, list[TimelineEvent]]:
        cid = str(ch.get("id") or "")
        cname = str(ch.get("name") or cid)
        async with sem:
            msgs = await _fetch_channel_messages_since(fluxer, cid, cutoff, max_messages=max_per_channel)
        out: list[TimelineEvent] = []
        for m in msgs:
            author = m.get("author") or {}
            aid = str(author.get("id") or "")
            atag = _member_tag(author)
            content = str(m.get("content") or "")
            embeds_text = " ".join(
                f"{e.get('title', '')} {e.get('description', '')}"
                for e in (m.get("embeds") or [])
                if isinstance(e, dict)
            ).strip()
            combined = f"{content} {embeds_text}".strip()

            if user_norm:
                uname = str(author.get("username") or "").lower()
                gname = str(author.get("global_name") or "").lower()
                if not (
                    aid == user_norm
                    or user_norm in uname
                    or user_norm in gname
                    or user_norm in atag.lower()
                ):
                    continue
            if query_norm and query_norm not in combined.lower():
                continue

            ts = parse_iso_ts(m.get("timestamp")) or snowflake_to_datetime(m.get("id", "")) or now
            atts = [str(a.get("url") or a.get("filename") or "") for a in (m.get("attachments") or []) if isinstance(a, dict)]
            repos = sorted(set(_REPO_URL_RE.findall(combined)))
            out.append(TimelineEvent(
                timestamp=ts,
                channel_id=cid,
                channel_name=cname,
                message_id=str(m.get("id") or ""),
                author_id=aid,
                author_tag=atag,
                content=combined[:600],
                attachments=atts,
                repo_urls=repos,
            ))
        return cname, out

    results = await asyncio.gather(*(_scan_one(c) for c in text_chans))
    events: list[TimelineEvent] = []
    scanned_channels = 0
    for _cname, evs in results:
        scanned_channels += 1
        events.extend(evs)
    events.sort(key=lambda e: (e.timestamp, e.message_id))

    return {
        "guild_id": guild_id,
        "guild_name": guild_label(guild_id),
        "hours": hours,
        "user_filter": user or "",
        "query_filter": query or "",
        "channels_scanned": scanned_channels,
        "event_count": len(events),
        "events": [e.to_dict() for e in events],
    }


def _resolve_member_in_list(members: list[dict[str, Any]], query: str) -> dict[str, Any] | None:
    q = query.strip().lstrip("<@!").rstrip(">").strip().lower()
    if not q:
        return None
    # Exact ID match first
    for m in members:
        if _member_uid(m) == q:
            return m
    # Exact username / tag match
    for m in members:
        u = m.get("user") or {}
        uname = str(u.get("username") or "").lower()
        disc = str(u.get("discriminator") or "")
        tag = f"{uname}#{disc}".lower() if disc else uname
        if q in (uname, tag):
            return m
    # Substring match on username / global_name / nick
    for m in members:
        u = m.get("user") or {}
        for fld in (u.get("username"), u.get("global_name"), m.get("nick")):
            if fld and q in str(fld).lower():
                return m
    return None


async def mod_dossier(
    fluxer: Any,
    guild_id: str,
    target_user: str,
    *,
    hours: float = 72.0,
    memory: Any = None,
) -> dict[str, Any]:
    """Build a complete read-only dossier on one user: metadata, timeline, repos, and alt signals."""
    now = datetime.datetime.now(datetime.timezone.utc)
    members = await fluxer.list_all_members(guild_id)
    roles_raw, _ = await _safe_read(fluxer, f"/guilds/{guild_id}/roles")
    role_names = {str(r.get("id")): str(r.get("name")) for r in (roles_raw or []) if isinstance(r, dict)}

    member = _resolve_member_in_list(members, target_user)
    uid = _member_uid(member) if member else (target_user.strip().lstrip("<@!").rstrip(">") if target_user.strip().lstrip("<@!").rstrip(">").isdigit() else "")

    tl = await mod_timeline(
        fluxer,
        guild_id,
        user=uid or target_user,
        hours=hours,
        max_per_channel=120,
    )
    events = tl.get("events") or []

    created_at = snowflake_to_datetime(uid) if uid else None
    joined_at = parse_iso_ts(member.get("joined_at")) if member else None
    timeout_until = _is_active_timeout(member, now) if member else None
    member_roles = [role_names.get(str(r), str(r)) for r in (member.get("roles") or [])] if member else []

    repo_urls = sorted({u for ev in events for u in (ev.get("repo_urls") or [])})
    channel_counts = Counter(ev["channel_name"] for ev in events)

    # Deterministic alt / timeout-evasion signals:
    # 1. Accounts joining within +/- 6 hours of this user's join time with a similar name stem
    # 2. Any other user posting the exact same repo URL in the scanned window
    alt_signals: list[str] = []
    target_uname = str(((member or {}).get("user") or {}).get("username") or target_user).lower()
    stem = re.sub(r"[0-9_.\-]+$", "", target_uname)
    if joined_at is not None:
        for other in members:
            oid = _member_uid(other)
            if not oid or oid == uid:
                continue
            oj = parse_iso_ts(other.get("joined_at"))
            if oj is None:
                continue
            delta_h = abs((oj - joined_at).total_seconds()) / 3600.0
            ouname = str((other.get("user") or {}).get("username") or "").lower()
            ostem = re.sub(r"[0-9_.\-]+$", "", ouname)
            if delta_h <= 6.0 and len(stem) >= 4 and (stem in ouname or (len(ostem) >= 4 and ostem in target_uname)):
                alt_signals.append(
                    f"Similar name + close join ({delta_h:.1f}h apart): {_member_tag(other)} (`{oid}`, joined {_fmt_dt(oj)})"
                )

    # Cross-reference posted repo URLs with MemoryStore ledger/relocations if available
    ledger_links: list[dict[str, Any]] = []
    if memory is not None and repo_urls:
        for rurl in repo_urls[:10]:
            try:
                key = memory._norm_repo_key(rurl)
                entry = memory.get_ledger_entry(key)
                if entry is not None:
                    ledger_links.append({
                        "url": rurl,
                        "repo_key": entry.repo_key,
                        "status": entry.status,
                        "verdict": entry.last_verdict,
                        "novel_pct": entry.last_novel_pct,
                    })
            except Exception:
                continue

    return {
        "guild_id": guild_id,
        "guild_name": guild_label(guild_id),
        "query": target_user,
        "found_in_guild": member is not None,
        "user_id": uid,
        "tag": _member_tag(member) if member else target_user,
        "account_created_at": created_at.isoformat() if created_at else None,
        "joined_at": joined_at.isoformat() if joined_at else None,
        "active_timeout_until": timeout_until.isoformat() if timeout_until else None,
        "roles": member_roles,
        "hours_scanned": hours,
        "message_count": len(events),
        "channels_active": dict(channel_counts.most_common(10)),
        "repo_urls": repo_urls,
        "ledger_matches": ledger_links,
        "alt_signals": alt_signals,
        "recent_messages": events[-15:],
    }


async def mod_audit(
    fluxer: Any,
    guild_id: str,
    *,
    hours: float = 48.0,
    action: str | None = None,
    user: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Read guild audit logs, active bans, and active timeouts (gracefully handles 403 on Portwatch)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    cutoff = now - datetime.timedelta(hours=max(1.0, float(hours)))

    audit_data, audit_status = await _safe_read(fluxer, f"/guilds/{guild_id}/audit-logs", limit=min(100, max(1, limit)))
    bans_data, bans_status = await _safe_read(fluxer, f"/guilds/{guild_id}/bans", limit=50)
    members = await fluxer.list_all_members(guild_id)

    member_map = {_member_uid(m): _member_tag(m) for m in members}
    active_timeouts = []
    for m in members:
        until = _is_active_timeout(m, now)
        if until is not None:
            active_timeouts.append({
                "user_id": _member_uid(m),
                "tag": _member_tag(m),
                "until": until.isoformat(),
            })

    entries_out: list[dict[str, Any]] = []
    audit_note = ""
    if audit_status == 403:
        audit_note = f"Bot lacks VIEW_AUDIT_LOG on {guild_label(guild_id)} (HTTP 403); showing active timeouts from member list."
    elif audit_status != 200 or not isinstance(audit_data, dict):
        audit_note = f"Audit log unavailable (HTTP {audit_status})."
    else:
        users_by_id = {
            str(u.get("id")): _member_tag(u)
            for u in (audit_data.get("users") or [])
            if isinstance(u, dict)
        }
        users_by_id.update(member_map)
        action_filter = (action or "").strip().upper()
        user_filter = (user or "").strip().lower()

        for entry in (audit_data.get("audit_log_entries") or []):
            eid = str(entry.get("id") or "")
            ts = snowflake_to_datetime(eid)
            if ts is not None and ts < cutoff:
                continue
            atype = int(entry.get("action_type") or 0)
            aname = AUDIT_ACTION_NAMES.get(atype, f"ACTION_{atype}")
            actor_id = str(entry.get("user_id") or "")
            target_id = str(entry.get("target_id") or "")
            actor_tag = users_by_id.get(actor_id, actor_id or "unknown")
            target_tag = users_by_id.get(target_id, target_id or "unknown")
            reason = str(entry.get("reason") or "")
            changes = entry.get("changes") or []
            options = entry.get("options") or {}

            if action_filter and action_filter not in aname:
                continue
            if user_filter and not (
                user_filter in actor_id.lower()
                or user_filter in target_id.lower()
                or user_filter in actor_tag.lower()
                or user_filter in target_tag.lower()
            ):
                continue

            entries_out.append({
                "id": eid,
                "timestamp": ts.isoformat() if ts else None,
                "action_type": atype,
                "action": aname,
                "actor_id": actor_id,
                "actor_tag": actor_tag,
                "target_id": target_id,
                "target_tag": target_tag,
                "reason": reason,
                "changes": changes,
                "options": options,
            })

    bans_count = len(bans_data) if (bans_status == 200 and isinstance(bans_data, list)) else None
    return {
        "guild_id": guild_id,
        "guild_name": guild_label(guild_id),
        "hours": hours,
        "audit_status": audit_status,
        "audit_note": audit_note,
        "audit_entries": entries_out,
        "bans_status": bans_status,
        "bans_count": bans_count,
        "active_timeouts": active_timeouts,
    }


async def mod_brief(
    fluxer: Any,
    guild_id: str,
    *,
    hours: float = 12.0,
    memory: Any = None,
) -> dict[str, Any]:
    """Generate a morning / N-hour incident briefing across readable channels, joins, timeouts, and audit logs."""
    now = datetime.datetime.now(datetime.timezone.utc)
    cutoff = now - datetime.timedelta(hours=max(0.5, float(hours)))

    tl_task = asyncio.create_task(mod_timeline(fluxer, guild_id, hours=hours, max_per_channel=120))
    audit_task = asyncio.create_task(mod_audit(fluxer, guild_id, hours=hours, limit=50))
    members_task = asyncio.create_task(fluxer.list_all_members(guild_id))
    tl, audit, members = await asyncio.gather(tl_task, audit_task, members_task)

    events = tl.get("events") or []
    by_channel: Counter[str] = Counter()
    by_author: Counter[str] = Counter()
    flagged_events: list[dict[str, Any]] = []
    repo_mentions: Counter[str] = Counter()

    for ev in events:
        ch = ev["channel_name"]
        by_channel[ch] += 1
        by_author[ev["author_tag"]] += 1
        for rurl in ev.get("repo_urls") or []:
            repo_mentions[rurl] += 1
        if _INCIDENT_KEYWORDS_RE.search(ev.get("content") or ""):
            flagged_events.append(ev)

    recent_joins = []
    for m in members:
        jt = parse_iso_ts(m.get("joined_at"))
        if jt is not None and jt >= cutoff:
            uid = _member_uid(m)
            ct = snowflake_to_datetime(uid)
            age_days = ((now - ct).total_seconds() / 86400.0) if ct else None
            recent_joins.append({
                "user_id": uid,
                "tag": _member_tag(m),
                "joined_at": jt.isoformat(),
                "account_age_days": round(age_days, 1) if age_days is not None else None,
            })
    recent_joins.sort(key=lambda x: x["joined_at"], reverse=True)

    return {
        "guild_id": guild_id,
        "guild_name": guild_label(guild_id),
        "hours": hours,
        "total_messages": len(events),
        "channels_scanned": tl.get("channels_scanned", 0),
        "top_channels": by_channel.most_common(8),
        "top_authors": by_author.most_common(8),
        "active_timeouts": audit.get("active_timeouts") or [],
        "audit_note": audit.get("audit_note") or "",
        "audit_entries_count": len(audit.get("audit_entries") or []),
        "audit_entries": (audit.get("audit_entries") or [])[:10],
        "recent_joins_count": len(recent_joins),
        "new_accounts_joined": [j for j in recent_joins if j["account_age_days"] is not None and j["account_age_days"] <= 7.0][:10],
        "flagged_incident_count": len(flagged_events),
        "flagged_samples": flagged_events[-12:],
        "top_repos_mentioned": repo_mentions.most_common(8),
    }


def format_timeline(data: dict[str, Any], *, max_lines: int = 25) -> str:
    if data.get("error"):
        return f"**Timeline error ({data.get('guild_name')}):** {data['error']}"
    evs = data.get("events") or []
    hdr = (
        f"**Mod Timeline — {data['guild_name']}** (last {data['hours']:g}h | "
        f"{data['event_count']} match(es) across {data['channels_scanned']} channels)"
    )
    if not evs:
        return hdr + "\nNo matching messages found."
    lines = [hdr]
    for ev in evs[-max_lines:]:
        ts = _fmt_dt(parse_iso_ts(ev["timestamp"]))
        txt = ev["content"].replace("\n", " ")[:180]
        lines.append(f"- `{ts}` **#{ev['channel_name']}** `{ev['author_tag']}`: {txt}")
    if len(evs) > max_lines:
        lines.append(f"*(showing latest {max_lines} of {len(evs)} messages)*")
    return "\n".join(lines)


def format_dossier(data: dict[str, Any]) -> str:
    lines = [
        f"**Mod Dossier — {data['tag']}** (`{data['user_id'] or 'unknown'}`) in **{data['guild_name']}**",
        f"- **In server:** {'yes' if data['found_in_guild'] else 'no (left/banned or not found)'} | "
        f"**Created:** {_fmt_dt(parse_iso_ts(data['account_created_at']))} | "
        f"**Joined:** {_fmt_dt(parse_iso_ts(data['joined_at']))}",
    ]
    if data.get("active_timeout_until"):
        lines.append(f"- **ACTIVE TIMEOUT until:** `{_fmt_dt(parse_iso_ts(data['active_timeout_until']))}`")
    if data.get("roles"):
        lines.append(f"- **Roles:** {', '.join(data['roles'][:10])}")
    lines.append(f"- **Messages (last {data['hours_scanned']:g}h):** {data['message_count']}")
    if data.get("channels_active"):
        ch_s = ", ".join(f"#{k} ({v})" for k, v in list(data["channels_active"].items())[:6])
        lines.append(f"- **Active channels:** {ch_s}")
    if data.get("repo_urls"):
        lines.append(f"- **Repo URLs posted:** {', '.join(data['repo_urls'][:5])}")
    if data.get("ledger_matches"):
        lm = "; ".join(f"`{m['repo_key']}` ({m['status']}, {m['verdict']}, {m['novel_pct']}% novel)" for m in data["ledger_matches"][:5])
        lines.append(f"- **Validator ledger:** {lm}")
    if data.get("alt_signals"):
        lines.append("- **Potential alt/join-burst signals:**")
        for sig in data["alt_signals"][:5]:
            lines.append(f"  - {sig}")
    if data.get("recent_messages"):
        lines.append("- **Recent messages:**")
        for ev in data["recent_messages"][-8:]:
            ts = _fmt_dt(parse_iso_ts(ev["timestamp"]))
            txt = ev["content"].replace("\n", " ")[:140]
            lines.append(f"  - `{ts}` **#{ev['channel_name']}**: {txt}")
    return "\n".join(lines)


def format_audit(data: dict[str, Any], *, max_lines: int = 20) -> str:
    lines = [f"**Mod Audit — {data['guild_name']}** (last {data['hours']:g}h)"]
    if data.get("audit_note"):
        lines.append(f"- *Note:* {data['audit_note']}")
    if data.get("bans_count") is not None:
        lines.append(f"- **Total active bans:** {data['bans_count']}")
    timeouts = data.get("active_timeouts") or []
    if timeouts:
        t_str = ", ".join(f"`{t['tag']}` (until {_fmt_dt(parse_iso_ts(t['until']))})" for t in timeouts[:8])
        lines.append(f"- **Active timeouts ({len(timeouts)}):** {t_str}")
    else:
        lines.append("- **Active timeouts:** 0")
    entries = data.get("audit_entries") or []
    if entries:
        lines.append(f"- **Audit entries ({len(entries)}):**")
        for e in entries[:max_lines]:
            ts = _fmt_dt(parse_iso_ts(e.get("timestamp")))
            rsn = f" — *{e['reason']}*" if e.get("reason") else ""
            lines.append(f"  - `{ts}` **{e['action']}**: `{e['actor_tag']}` → `{e['target_tag']}`{rsn}")
    return "\n".join(lines)


def format_brief(data: dict[str, Any]) -> str:
    lines = [
        f"**Mod Briefing — {data['guild_name']}** (last {data['hours']:g}h | "
        f"{data['total_messages']} msgs across {data['channels_scanned']} channels)",
    ]
    if data.get("top_channels"):
        ch_s = ", ".join(f"#{k} ({v})" for k, v in data["top_channels"][:6])
        lines.append(f"- **Busiest channels:** {ch_s}")
    if data.get("active_timeouts"):
        t_s = ", ".join(f"`{t['tag']}`" for t in data["active_timeouts"][:6])
        lines.append(f"- **Active timeouts ({len(data['active_timeouts'])}):** {t_s}")
    if data.get("audit_note"):
        lines.append(f"- **Audit log:** {data['audit_note']}")
    elif data.get("audit_entries_count"):
        lines.append(f"- **Audit actions:** {data['audit_entries_count']} recorded")
        for e in (data.get("audit_entries") or [])[:5]:
            lines.append(f"  - `{_fmt_dt(parse_iso_ts(e.get('timestamp')))}` **{e['action']}** `{e['actor_tag']}` → `{e['target_tag']}`")
    if data.get("new_accounts_joined"):
        na = ", ".join(f"`{j['tag']}` (age {j['account_age_days']}d)" for j in data["new_accounts_joined"][:6])
        lines.append(f"- **New accounts joined (<7d old):** {na}")
    if data.get("top_repos_mentioned"):
        rp = ", ".join(f"{u} ({c}x)" for u, c in data["top_repos_mentioned"][:5])
        lines.append(f"- **Top repos mentioned:** {rp}")
    flagged = data.get("flagged_samples") or []
    lines.append(f"- **Flagged mod/dispute/alt mentions:** {data.get('flagged_incident_count', 0)}")
    for ev in flagged[-8:]:
        ts = _fmt_dt(parse_iso_ts(ev["timestamp"]))
        txt = ev["content"].replace("\n", " ")[:140]
        lines.append(f"  - `{ts}` **#{ev['channel_name']}** `{ev['author_tag']}`: {txt}")
    return "\n".join(lines)
