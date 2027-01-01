"""
Entrypoint for the Axion Fluxer Moderation, Memory & Intelligent Agent Bot.

Pipeline on MESSAGE_CREATE / MESSAGE_UPDATE:
1. Ignore bots & system messages.
2. Handle #verify (!verify grants Verified role and cleans up).
3. Handle staff utility commands (!modstatus, !strikes <user_id>, !docs).
4. Layer 1 (deterministic, <1ms): block magnets, warez domains, shorteners,
   dangerous attachments, and untrusted public links; detect gray-area triggers.
5. Layer 2 (DeepSeek V4.1): classify gray-area messages into SAFE / THIN_LINE /
   VIOLATION. THIN_LINE posts a Legal Caution (no strike); VIOLATION deletes +
   applies the strike escalation ladder (with Muted role fallback) and logs to #mod-log.
6. Layer 3 (assistant). Who gets what is decided by access.py:
   - the server owner: anything, in DMs or the server, including server changes;
   - staff: moderation and Axion questions; contributors: Axion questions;
   - verified members: Axion questions in the server, no DMs;
   - everyone else: nothing.
   Risky actions are held until the same person replies "yes" (see `_answer_pending`).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import signal
import time
from collections import defaultdict, deque
from pathlib import Path
from dataclasses import dataclass
from typing import Any, Iterable

from bot.access import TIER_LABEL, Tier, resolve_tier
from bot.admin_tools import Action, AdminTools, names_private_repo, redact_private_repo
from bot.agent_tools import ToolContext, ToolExecutor, tools_for
from bot.attachments import attachment_prompt_block, file_blocks, image_blocks, prepare_attachments
from bot.config import Config
from bot.deepseek import DeepSeekClient
from bot.fluxer_client import FluxerClient
from bot.memory import MemoryStore
from bot.provenance.db import ProvenanceStore
from bot.repo_knowledge import RepoKnowledge
from bot.portwatch_answer import (
    ANSWER_REACTION_EMOJI,
    PORTWATCH_GUILD_ID,
    PortWatchFeedCache,
    RepoReadmeCache,
    build_answer_reply,
    build_self_invoke_roast,
    get_effective_macros,
    harvest_portwatch_qa,
    is_roast_exempt,
    parse_answer_command,
)
from bot.repo_ledger import (
    VALID_STATUSES,
    backfill_ledger_from_cache,
    canonical_key_from_parts,
    canonical_repo_identity,
    format_ledger_entry_embed,
    format_ledger_list_embed,
    is_dmca_takedown_error,
    normalize_status,
    parse_ledger_command,
    seed_curated_ledger_entries,
)
from bot.repo_merger import review_merge_candidates
from bot.repo_validator import (
    LINEAGE_PICKER_EMOJIS,
    MAX_CUSTOM_ANCHORS,
    REFERENCE_REPOS,
    PublicRepoValidator,
    format_help_embed,
    format_lineage_embed,
    format_lineage_picker_message,
    fits_one_card,
    format_validation_details,
    format_validation_embed,
    format_validation_short,
    has_anchor_admin_role,
    has_validator_role,
    is_help_command,
    match_lineage_candidates,
    parse_anchor_args,
    parse_lineage_command,
    parse_validate_options,
    upstream_specs_from_report,
)
from bot.rules import (
    ACTION_CHECK_AI,
    ACTION_DELETE_SEVERE,
    ACTION_DELETE_STRIKE,
    evaluate_message,
)
from bot.source_sanitize import strip_repo_source_label
from bot.strikes import StrikeStore

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("axion.main")

CONFIRM_SECS = 900
YES = frozenset({"yes", "y", "confirm", "yes please"})
NO = frozenset({"no", "n", "cancel", "stop"})
# Hourly AI replies; contributors use HELPDESK_MAX_PER_HOUR and the owner has no limit.
AI_REPLIES_PER_HOUR = {Tier.MEMBER: 5, Tier.MODERATOR: 40, Tier.MAINTAINER: 40}
DM_REFUSAL = (
    "I only take questions by DM from contributors and staff. For help with Axion, ask in the server's help forum.\n"
    "These work here: `!link <github_username>`, `!whoami`, `!mystrikes`."
)


@dataclass
class Pending:
    """Actions shown to one person in one channel, waiting for their yes."""

    actions: list[Action]
    prompt_id: int
    tier: Tier
    expires: float
    # Carried into the next step, so text read before the yes still counts as read after it.
    read_outside_text: bool


class AxionBot:
    """Coordinates Fluxer events, moderation layers, memory, repo knowledge, and tools."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.fluxer = FluxerClient(cfg.fluxer_bot_token, cfg.fluxer_api_base)
        self.deepseek = DeepSeekClient(
            cfg.deepseek_api_key,
            cfg.deepseek_base_url,
            cfg.deepseek_model,
        )
        self.strikes = StrikeStore(cfg.strike_db_path)
        self.memory = MemoryStore(cfg.memory_db_path)
        backfill_ledger_from_cache(self.memory)
        self.provenance = ProvenanceStore(cfg.memory_db_path, cfg.provenance_db_path)
        self.provenance.backfill_from_legacy_ledger(Path(__file__).with_name("seed_reports"))
        self.validator = PublicRepoValidator(
            cache_store=self.memory,
            provenance_store=self.provenance,
            own_repos=cfg.validate_own_repos,
            own_token=cfg.github_token,
        )
        self._seed_local_reports()
        seed_curated_ledger_entries(self.memory)
        self.validator.backfill_offline_cache_metadata()
        self.repo = RepoKnowledge(cfg.docs_dir, cfg.github_repo, cfg.github_token)
        self.admin = AdminTools(self.fluxer, self.strikes, self.memory, cfg)
        self.tools = ToolExecutor(
            self.fluxer, self.memory, self.repo, self.admin, cfg.github_repo, cfg.github_token,
            self.deepseek.search_web,
            validator=self.validator,
            deepseek=self.deepseek,
        )
        # Keyed by (channel, person): nobody can confirm someone else's request.
        self._pending: dict[tuple[str, str], Pending] = {}
        # One request at a time per person and channel, so replies and confirmations stay in order.
        self._locks: dict[tuple[str, str], asyncio.Lock] = defaultdict(asyncio.Lock)
        self._last_notice: dict[str, float] = {}
        self._help_usage: dict[str, deque[float]] = defaultdict(deque)
        self._answered_threads: set[str] = set()
        # Silent background queue for upstream / reference repos that have not been validated yet.
        self._upstream_queue: asyncio.Queue[str] = asyncio.Queue()
        self._upstream_queued_keys: set[str] = set()
        self._upstream_worker_task: asyncio.Task[None] | None = None
        # Reaction-based `!lineage` disambiguation pickers keyed by bot message_id (5-min TTL).
        self._lineage_pickers: dict[str, dict[str, Any]] = {}
        # Live PortWatch JSON feed cache, README cache, shared validation submitter, & cooldown map.
        self.pw_feeds = PortWatchFeedCache()
        self.readme_cache = RepoReadmeCache()
        self.submitter: Any = None
        self._answer_cooldowns: dict[str, float] = {}

    async def close(self) -> None:
        if self._upstream_worker_task is not None and not self._upstream_worker_task.done():
            self._upstream_worker_task.cancel()
            try:
                await self._upstream_worker_task
            except asyncio.CancelledError:
                pass
        await self.tools.close()
        await self.pw_feeds.close()
        await self.readme_cache.close()
        await self.repo.close()
        await self.fluxer.close()
        await self.deepseek.close()
        self.provenance.close()
        self.memory.close()
        self.strikes.close()

    def _member_roles(self, msg: dict[str, Any]) -> set[str]:
        member = msg.get("member") or {}
        return {str(r) for r in (member.get("roles") or [])}

    def _is_staff(self, roles: set[str]) -> bool:
        return bool(roles & self.cfg.staff_role_ids)

    def _is_contributor(self, roles: set[str]) -> bool:
        return self._is_staff(roles) or bool(roles & self.cfg.contributor_role_ids)

    async def _log_mod(self, text: str) -> None:
        if self.cfg.mod_log_channel_id:
            await self.fluxer.send_message(self.cfg.mod_log_channel_id, text)

    async def _enforce_violation(
        self,
        *,
        guild_id: str,
        channel_id: str,
        message_id: str,
        author_id: str,
        author_name: str,
        rule: str,
        reason: str,
        severity: str,
        public_notice: str,
        excerpt: str,
    ) -> None:
        await self.fluxer.delete_message(channel_id, message_id)
        esc = self.strikes.record_strike(author_id, rule, reason, severity=severity)

        action_note = f"Strike {esc.strike_count}"
        if esc.action == "TIMEOUT_1H" and guild_id:
            ok = await self.fluxer.timeout_member(guild_id, author_id, minutes=60, reason=f"{rule}: {reason}")
            if ok:
                action_note += " + 1h timeout"
            elif self.cfg.muted_role_id:
                m_ok = await self.fluxer.add_member_role(guild_id, author_id, self.cfg.muted_role_id)
                action_note += " + Muted role" if m_ok else " (mute failed)"
        elif esc.action == "BAN" and guild_id:
            ok = await self.fluxer.ban_member(guild_id, author_id, reason=f"{rule}: {reason}")
            action_note += " + BANNED" if ok else " (ban failed)"

        if public_notice:
            await self.fluxer.send_message(
                channel_id,
                f"<@{author_id}> {public_notice}\n*(Action: **{action_note}** — see `#welcome` rules.)*",
            )

        safe_excerpt = excerpt.replace("`", "'")[:180]
        await self._log_mod(
            f"**[MOD VIOLATION]** `{action_note}` | User: <@{author_id}> (`{author_name}` / `{author_id}`) "
            f"| Channel: <#{channel_id}>\n"
            f"- **Rule:** {rule} (`severity={severity}`)\n"
            f"- **Reason:** {reason}\n"
            f"- **Excerpt:** `{safe_excerpt}`"
        )

    def _helpdesk_rate_ok(self, user_id: str, tier: Tier) -> bool:
        if tier >= Tier.OWNER:
            return True
        now = time.time()
        q = self._help_usage[user_id]
        while q and now - q[0] > 3600:
            q.popleft()
        if len(q) >= AI_REPLIES_PER_HOUR.get(tier, self.cfg.helpdesk_max_per_hour):
            return False
        q.append(now)
        return True

    async def _notice(self, channel_id: str, user_id: str, text: str) -> None:
        """Send a fixed reply, at most once every ten minutes per person."""
        now = time.time()
        if now - self._last_notice.get(user_id, 0.0) > 600:
            self._last_notice[user_id] = now
            await self.fluxer.send_message(channel_id, text)

    async def _tier(self, guild_id: str, user_id: str) -> Tier:
        """
        Current access of a member, read from Fluxer rather than from the event.

        INVARIANT: any failed lookup lowers access; it never raises it.
        """
        if not guild_id:
            return Tier.NONE
        if not self.admin.owner_id:
            self.admin.owner_id = await self.fluxer.get_owner_id(guild_id)
        member = await self.fluxer.get_member(guild_id, user_id)
        if not member:
            return Tier.NONE
        roles = {str(r) for r in member.get("roles") or []}
        return resolve_tier(self.cfg, self.admin.owner_id, user_id, roles)

    async def _can_validate(
        self,
        guild_id: str,
        author_id: str,
        data: dict[str, Any],
        is_dm: bool,
        *,
        admin_only: bool = False,
    ) -> bool:
        """True if `author_id` is the bot owner or holds an allowed validator/anchor role in `guild_id`."""
        # Always allow the home guild owner (maintainer) in any server or DM.
        if not self.admin.owner_id and self.cfg.guild_id:
            self.admin.owner_id = await self.fluxer.get_owner_id(self.cfg.guild_id)
        if self.admin.owner_id and author_id == self.admin.owner_id:
            return True
        # Allow explicitly allowlisted validator user IDs (via VALIDATE_ALLOWED_USER_IDS)
        # to use the full validate suite (!validate, !help, !anchor) in DMs and any server
        # without granting guild moderation or admin assistant tiers.
        if author_id in self.cfg.validate_allowed_user_ids:
            return True
        if is_dm or not guild_id:
            return False

        member_roles = self._member_roles(data)
        if not member_roles:
            member = await self.fluxer.get_member(guild_id, author_id)
            if member:
                member_roles = {str(r) for r in (member.get("roles") or [])}
        if not member_roles:
            return False

        try:
            guild_roles = await self.fluxer.list_guild_roles(guild_id)
        except Exception as exc:
            logger.warning("Failed to list roles for guild %s: %s", guild_id, exc)
            return False
        role_map = {str(r["id"]): str(r.get("name") or "") for r in guild_roles if isinstance(r, dict) and r.get("id")}
        return has_anchor_admin_role(member_roles, role_map) if admin_only else has_validator_role(member_roles, role_map)

    async def _answer_pending(self, guild_id: str, channel_id: str, message_id: str, author_id: str, author_name: str, content: str) -> bool:
        """
        Handle a yes or no to actions waiting for this person. True when `content` was one.

        INVARIANT: only a yes sent after the prompt, by the same person, in the same channel,
        while they still have the same access, runs anything. Any other message drops the
        request, so a later "yes" to something else can't set it off.
        """
        waiting = self._pending.get((channel_id, author_id))
        if not waiting:
            return False
        word = re.sub(r"<@!?\d+>", "", content).strip().lower().rstrip(".!")
        # Message IDs grow with time: a "yes" typed before the prompt appeared isn't for it.
        if word in YES and int(message_id) <= waiting.prompt_id:
            return False
        del self._pending[(channel_id, author_id)]
        if word not in YES | NO:
            return False
        if word in NO:
            text = "Cancelled. Nothing was changed."
        elif time.time() > waiting.expires:
            text = "That request has expired, so nothing was changed. Please ask again."
        elif await self._tier(guild_id, author_id) < waiting.tier:
            text = "Your access has changed, so nothing was done."
        else:
            text = "\n".join([await self.tools.perform(a, f"{author_name} ({author_id})") for a in waiting.actions])
            if waiting.tier >= Tier.MAINTAINER:
                # A task can have steps that depended on this one, such as posting in a channel
                # that now exists. They pass through the same checks as any other request.
                await self.fluxer.send_message(channel_id, text, reply_to_message_id=message_id)
                await self._answer(
                    guild_id, channel_id, message_id, author_id, author_name, waiting.tier,
                    f"[System: the user said yes. Results:\n{text}\nIf their request has steps left, carry on with them now. "
                    "If everything is finished, reply with only the word DONE.]",
                    read_outside_text=waiting.read_outside_text,
                )
                return True
        # Remembered so the assistant knows what really happened.
        self.memory.append_turn(self._history_key(channel_id, author_id, waiting.tier), "assistant", "Axion", text)
        await self.fluxer.send_message(channel_id, text, reply_to_message_id=message_id)
        return True

    @staticmethod
    def _history_key(channel_id: str, author_id: str, tier: Tier) -> str:
        """
        Conversation to continue. Staff get their own thread in each channel, so what other
        people said to the bot is never in front of it while it can change the server.
        """
        return f"{channel_id}:{author_id}" if tier >= Tier.MODERATOR else channel_id

    def _build_lineage_embed_for_repo(self, mat: dict[str, Any], fallback_key: str = "") -> dict[str, Any]:
        """Build a `!lineage` embed enriched with ledger metadata and relocation links."""
        resolved_key = str(mat.get("repo_id") or fallback_key)
        resolved_display = resolved_key.split("/", 1)[1] if "/" in resolved_key else resolved_key
        resolved_url = ""
        ledger_entry = self.memory.get_ledger_entry(resolved_key) or (
            self.memory.get_ledger_entry(fallback_key) if fallback_key else None
        )
        if ledger_entry is not None:
            resolved_key = ledger_entry.repo_key
            resolved_display = ledger_entry.display_repo or resolved_display
            resolved_url = ledger_entry.url or resolved_url
        preds, succs = self.memory.get_repo_lineage(resolved_key) if resolved_key else ([], [])
        from bot.web_dashboard import build_report_url

        public_base = os.environ.get("WEB_DASHBOARD_PUBLIC_URL", "https://builds.dumawtf.com").strip()
        report_url = build_report_url(public_base, resolved_key) if (public_base and resolved_key) else ""
        return format_lineage_embed(
            mat,
            display_repo=resolved_display,
            repo_url=resolved_url,
            report_url=report_url,
            preds=preds,
            succs=succs,
        )

    def _prune_lineage_pickers(self) -> None:
        now = time.monotonic()
        expired = [mid for mid, p in self._lineage_pickers.items() if now - float(p.get("created_at", 0.0)) > 300.0]
        for mid in expired:
            self._lineage_pickers.pop(mid, None)
        while len(self._lineage_pickers) > 100:
            oldest = min(self._lineage_pickers, key=lambda k: float(self._lineage_pickers[k].get("created_at", 0.0)))
            self._lineage_pickers.pop(oldest, None)

    async def _handle_lineage_reaction(self, data: dict[str, Any], *, removed: bool = False) -> None:
        """Handle reaction add/remove on `!lineage` disambiguation pickers (invoker-only).

        // INVARIANT (lineage-picker-owner): only the user who invoked `!lineage` may select or
        // unselect options on that picker; unselecting resets back to the query screen.
        """
        user_id = str(data.get("user_id") or "")
        if not user_id or user_id == (self.fluxer.bot_user_id or ""):
            return
        message_id = str(data.get("message_id") or "")
        if not message_id:
            return
        self._prune_lineage_pickers()
        picker = self._lineage_pickers.get(message_id)
        if not picker:
            return
        # Strictly respond ONLY to the person who invoked `!lineage`.
        if user_id != str(picker.get("author_id") or ""):
            return
        emoji_obj = data.get("emoji") or {}
        emoji_name = str(emoji_obj.get("name") or "") if isinstance(emoji_obj, dict) else str(emoji_obj)
        emoji_norm = emoji_name.replace("\ufe0f", "")
        options = picker.get("options") or {}
        matched_emoji = emoji_name if emoji_name in options else (emoji_norm if emoji_norm in options else "")
        if not matched_emoji:
            return
        ch_id = str(data.get("channel_id") or picker.get("channel_id") or "")
        if not ch_id:
            return

        selected: list[str] = picker.setdefault("selected", [])
        if removed:
            if matched_emoji in selected:
                selected.remove(matched_emoji)
            if not selected:
                # Reset back to the original query picker screen.
                await self.fluxer.replace_with_card(ch_id, message_id, None, content=str(picker.get("content") or ""))
                return
            target_emoji = selected[-1]
        else:
            if matched_emoji in selected:
                selected.remove(matched_emoji)
            selected.append(matched_emoji)
            target_emoji = matched_emoji

        chosen_rid = options.get(target_emoji)
        if not chosen_rid:
            return
        mat = self.provenance.load_materialized_build(chosen_rid)
        if not mat:
            return
        embed = self._build_lineage_embed_for_repo(mat, fallback_key=chosen_rid)
        header = f"Showing {target_emoji} — unselect {target_emoji} to return to matches, or click another letter to switch."
        replaced = await self.fluxer.replace_with_card(ch_id, message_id, embed, content=header)
        if not replaced:
            await self.fluxer.send_message(ch_id, "", embeds=[embed], reply_to_message_id=message_id)

    async def _gather_answer_context(
        self,
        channel_id: str,
        target_msg: dict[str, Any] | None,
        *,
        target_msg_id: str = "",
        exclude_ids: set[str] | None = None,
    ) -> list[str]:
        """Collect multi-turn, target-anchored conversation context for `!a` / `📘`:
        1. Walk `message_reference` backwards up to 6 hops (oldest -> newest), preserving
           BOTH user messages and Axion's own previous replies so multi-turn follow-ups and
           corrections have full thread memory.
        2. Fetch preceding messages immediately `before=target_msg_id` (including Axion's own
           recent replies, labeled `Axion (you)`) so fast-moving `#general` chatter posted
           after the question never crowds out the actual exchange.
        """
        ctx_lines: list[str] = []
        skip = set(exclude_ids or set())
        if target_msg_id:
            skip.add(target_msg_id)
        bot_uid = str(self.fluxer.bot_user_id or "")

        def _fmt_author(msg_obj: dict[str, Any]) -> str:
            a = msg_obj.get("author") or {}
            uid = str(a.get("id") or "")
            if (bot_uid and uid == bot_uid) or a.get("bot"):
                return "Axion (your previous reply)"
            return str(a.get("username") or "user")

        # 1. Walk the explicit reply chain up to 6 hops back (oldest -> newest)
        chain: list[dict[str, Any]] = []
        cur = target_msg if isinstance(target_msg, dict) else None
        visited: set[str] = set(skip)
        for _ in range(6):
            if not isinstance(cur, dict):
                break
            parent_obj = cur.get("referenced_message") if isinstance(cur.get("referenced_message"), dict) else None
            parent_ref = cur.get("message_reference") if isinstance(cur.get("message_reference"), dict) else None
            parent_id = str((parent_obj or {}).get("id") or (parent_ref or {}).get("message_id") or "")
            if not parent_id or parent_id in visited:
                break
            visited.add(parent_id)
            if not (parent_obj and str(parent_obj.get("content") or "").strip()):
                try:
                    fetched_parent = await self.fluxer.read(f"/channels/{channel_id}/messages/{parent_id}")
                    if isinstance(fetched_parent, dict):
                        parent_obj = fetched_parent
                except Exception:
                    parent_obj = None
            if not isinstance(parent_obj, dict):
                break
            chain.append(parent_obj)
            cur = parent_obj

        for idx, node in enumerate(reversed(chain), 1):
            p_txt = str(node.get("content") or "").strip()
            p_att = [str(a.get("filename") or "") for a in (node.get("attachments") or []) if isinstance(a, dict) and a.get("filename")]
            if p_att:
                p_txt = f"{p_txt} [attachments: {', '.join(p_att[:3])}]".strip()
            if p_txt:
                label = "[Replied-to message]" if idx == len(chain) else f"[Earlier in reply thread #{idx}]"
                ctx_lines.append(f"{label} {_fmt_author(node)}: {p_txt[:450]}")
                nid = str(node.get("id") or "")
                if nid:
                    skip.add(nid)

        # 2. Immediately preceding messages before `target_msg_id` (keep Axion's own recent replies too)
        try:
            recent = await self.fluxer.get_recent_messages(channel_id, limit=10, before=target_msg_id)
            preceding: list[str] = []
            for m in reversed(recent):
                mid = str(m.get("id") or "")
                if mid in skip:
                    continue
                a = m.get("author") or {}
                uid = str(a.get("id") or "")
                is_self_bot = bool(bot_uid and uid == bot_uid)
                if a.get("bot") and not is_self_bot:
                    continue
                mc = str(m.get("content") or "").strip()
                if mc:
                    who = "Axion (your previous reply)" if is_self_bot else str(a.get("username") or "user")
                    preceding.append(f"{who}: {mc[:320 if is_self_bot else 200]}")
            ctx_lines.extend(preceding[-6:])
        except Exception:
            pass
        return ctx_lines

    async def _handle_answer_reaction(self, data: dict[str, Any]) -> None:
        """1-click moderator quick-answer trigger when an authorized user reacts with `📘`."""
        user_id = str(data.get("user_id") or "")
        if not user_id or user_id == self.fluxer.bot_user_id:
            return
        emoji_obj = data.get("emoji") or {}
        emoji_name = str(emoji_obj.get("name") or "") if isinstance(emoji_obj, dict) else str(emoji_obj)
        if emoji_name != ANSWER_REACTION_EMOJI:
            return
        ch_id = str(data.get("channel_id") or "")
        msg_id = str(data.get("message_id") or "")
        raw_gid = str(data.get("guild_id") or "")
        if not ch_id or not msg_id:
            return
        if raw_gid and raw_gid in self.cfg.disabled_guild_ids:
            return
        # Strictly authorized roles / bot owner only.
        if not await self._can_validate(raw_gid or self.cfg.guild_id, user_id, {}, is_dm=not raw_gid, admin_only=False):
            return

        cd_key = f"rx:{ch_id}:{msg_id}"
        now = time.monotonic()
        if (now - self._answer_cooldowns.get(cd_key, 0.0)) < 120.0:
            return
        self._answer_cooldowns[cd_key] = now

        target = await self.fluxer.read(f"/channels/{ch_id}/messages/{msg_id}")
        if not isinstance(target, dict):
            return
        target_author = target.get("author") or {}
        if target_author.get("bot"):
            return
        q_text = str(target.get("content") or "").strip()
        target_attachments = [a for a in (target.get("attachments") or []) if isinstance(a, dict)]
        if not q_text and not target_attachments:
            return
        target_author_id = str(target_author.get("id") or "")
        target_author_name = str(target_author.get("username") or "")
        if target_author_id and target_author_id == user_id and not is_roast_exempt(target_author_name):
            roast = await build_self_invoke_roast(target_author_name, q_text, self.deepseek, trigger="📘")
            await self.fluxer.send_message(ch_id, roast, reply_to_message_id=msg_id, suppress_embeds=True)
            return

        ctx_lines = await self._gather_answer_context(ch_id, target, target_msg_id=msg_id)

        reply_text = await build_answer_reply(
            question_text=q_text,
            context_lines=ctx_lines,
            raw_attachments=target_attachments,
            fluxer=self.fluxer,
            pw_cache=self.pw_feeds,
            memory=self.memory,
            provenance=self.provenance,
            deepseek=self.deepseek,
            submitter=self.submitter,
            readme_cache=self.readme_cache,
        )
        if reply_text:
            await self.fluxer.send_message(ch_id, reply_text, reply_to_message_id=msg_id, suppress_embeds=True)

    async def handle_event(self, event_name: str, data: dict[str, Any]) -> None:
        if event_name == "MESSAGE_REACTION_ADD":
            await self._handle_lineage_reaction(data, removed=False)
            await self._handle_answer_reaction(data)
            return
        if event_name == "MESSAGE_REACTION_REMOVE":
            await self._handle_lineage_reaction(data, removed=True)
            return
        if event_name not in ("MESSAGE_CREATE", "MESSAGE_UPDATE"):
            return

        author = data.get("author") or {}
        if author.get("bot") or not author.get("id"):
            return
        author_id = str(author["id"])
        if author_id == self.fluxer.bot_user_id:
            return

        raw_guild_id = data.get("guild_id")
        is_dm = not raw_guild_id
        guild_id = str(raw_guild_id or self.cfg.guild_id)
        is_external_guild = (not is_dm) and bool(self.cfg.guild_id) and bool(guild_id) and (guild_id != self.cfg.guild_id)

        channel_id = str(data.get("channel_id", ""))
        message_id = str(data.get("id", ""))
        content = str(data.get("content") or "")
        author_name = str(author.get("username") or author_id)

        # --- Disabled Guilds: refuse any bot command or mention and exit immediately ---
        if (not is_dm) and guild_id in self.cfg.disabled_guild_ids:
            if event_name == "MESSAGE_CREATE":
                bot_id = self.fluxer.bot_user_id or ""
                invoked = bool(
                    (bot_id and (f"<@{bot_id}>" in content or f"<@!{bot_id}>" in content))
                    or re.search(r"(?:^|\s)(?:@axion\b|!(?:validate|lineage|anchor|ledger|help)\b)", content, re.IGNORECASE)
                )
                if invoked:
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Axion Validator is currently disabled in this server.",
                        reply_to_message_id=message_id,
                    )
            return

        # --- Help Command (`@Axion !help` in external guilds, `!help` in home guild/DMs) ---
        if event_name == "MESSAGE_CREATE" and is_help_command(
            content,
            self.fluxer.bot_user_id or "",
            require_mention=is_external_guild,
        ):
            if not await self._can_validate(guild_id, author_id, data, is_dm):
                await self.fluxer.send_message(
                    channel_id,
                    f"<@{author_id}> `!help` is restricted to Helper, Moderator, Admin, Lead Dev, Veteran Tester, or the bot owner.",
                    reply_to_message_id=message_id,
                )
                return
            if not self.admin.owner_id and self.cfg.guild_id:
                self.admin.owner_id = await self.fluxer.get_owner_id(self.cfg.guild_id)
            help_is_owner = bool(self.admin.owner_id and author_id == self.admin.owner_id)
            help_roles = self._member_roles(data) if not is_dm else set()
            help_is_staff = help_is_owner or ((not is_dm) and (not is_external_guild) and self._is_staff(help_roles))
            help_can_anchors = await self._can_manage_anchors(guild_id, author_id, data, is_dm)
            await self.fluxer.send_message(
                channel_id,
                "",
                embeds=[
                    format_help_embed(
                        is_external_guild=is_external_guild,
                        is_dm=is_dm,
                        is_owner=help_is_owner,
                        is_staff=help_is_staff,
                        can_manage_anchors=help_can_anchors,
                    )
                ],
                reply_to_message_id=message_id,
            )
            return

        # --- Anchor Repo Management (`@bot !anchor <list|add|remove>`) ---
        if event_name == "MESSAGE_CREATE":
            parsed_anchor = parse_anchor_args(
                content,
                self.fluxer.bot_user_id or "",
                require_mention=is_external_guild,
            )
            if parsed_anchor is not None:
                action, label, repo_slug = parsed_anchor
                if action in ("list", "help"):
                    if not await self._can_validate(guild_id, author_id, data, is_dm):
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> `!anchor` is restricted to authorized validator roles or the bot owner.",
                            reply_to_message_id=message_id,
                        )
                        return
                    if action == "help":
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage:\n"
                            "• `!anchor list` — show built-in and custom anchor repos\n"
                            "• `!anchor add <label> <owner/repo>` (or `!anchor add <owner/repo>`) — add a GitHub anchor repo\n"
                            "• `!anchor remove <label>` — remove a custom anchor repo",
                            reply_to_message_id=message_id,
                        )
                        return
                    built_in = ", ".join(f"**{lbl}** (`{slug}`)" for lbl, slug in REFERENCE_REPOS)
                    custom = self.memory.list_anchors()
                    custom_str = (
                        ", ".join(f"**{lbl}** (`{slug}`)" for lbl, slug in custom)
                        if custom
                        else "*none*"
                    )
                    await self.fluxer.send_message(
                        channel_id,
                        f"**Validator Anchor Repos**\n• **Built-in:** {built_in}\n• **Custom ({len(custom)}/{MAX_CUSTOM_ANCHORS}):** {custom_str}",
                        reply_to_message_id=message_id,
                    )
                    return

                # `add` / `remove` require Moderator, Admin, Lead Dev, or bot owner
                if not await self._can_validate(guild_id, author_id, data, is_dm, admin_only=True):
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Adding or removing anchor repos requires Moderator, Admin, Lead Dev, or the bot owner.",
                        reply_to_message_id=message_id,
                    )
                    return
                if action == "add":
                    if not label or not repo_slug:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage: `!anchor add <label> <owner/repo>` (example: `!anchor add MiniXS KevRojo/MiniXS`)",
                            reply_to_message_id=message_id,
                        )
                        return
                    existing = self.memory.list_anchors()
                    is_update = any(lbl.lower() == label.lower() for lbl, _ in existing)
                    if not is_update and len(existing) >= MAX_CUSTOM_ANCHORS:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Maximum of `{MAX_CUSTOM_ANCHORS}` custom anchors reached; remove one with `!anchor remove <label>` first.",
                            reply_to_message_id=message_id,
                        )
                        return
                    self.memory.upsert_anchor(label, repo_slug, f"{author_name} ({author_id})")
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Anchor **{label}** (`{repo_slug}`) {'updated' if is_update else 'added'}. Future `!validate` runs will compare shared LOC against it.",
                        reply_to_message_id=message_id,
                    )
                    return
                if action == "remove":
                    if not label:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage: `!anchor remove <label>`",
                            reply_to_message_id=message_id,
                        )
                        return
                    if any(lbl.lower() == label.lower() for lbl, _ in REFERENCE_REPOS):
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> `{label}` is a built-in anchor and cannot be removed.",
                            reply_to_message_id=message_id,
                        )
                        return
                    removed = self.memory.remove_anchor(label)
                    msg = (
                        f"<@{author_id}> Removed custom anchor **{label}**."
                        if removed
                        else f"<@{author_id}> No custom anchor named `{label}` found."
                    )
                    await self.fluxer.send_message(channel_id, msg, reply_to_message_id=message_id)
                    return

        # --- Repository Validation Ledger & Relocation Linking (`!ledger`) ---
        if event_name == "MESSAGE_CREATE":
            parsed_ledger = parse_ledger_command(
                content,
                self.fluxer.bot_user_id or "",
                require_mention=is_external_guild,
            )
            if parsed_ledger is not None:
                is_write = parsed_ledger.action in ("status", "link", "unlink")
                if not await self._can_validate(guild_id, author_id, data, is_dm, admin_only=is_write):
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> `!ledger{' ' + parsed_ledger.action if is_write else ''}` is restricted to authorized validator roles or the bot owner.",
                        reply_to_message_id=message_id,
                    )
                    return
                if parsed_ledger.action == "help":
                    await self.fluxer.send_message(
                        channel_id,
                        (
                            f"<@{author_id}> **Ledger commands:**\n"
                            "• `!ledger [list [status]]` — list tracked repos & last validation\n"
                            "• `!ledger show <repo_or_url>` — view repo state & full relocation lineage\n"
                            "• `!ledger status <repo> <active|dmca|relocated|archived|private|unreachable> [notes]` — update state\n"
                            "• `!ledger link <old_repo> <new_repo> [reason]` — link relocated / DMCA-moved repo\n"
                            "• `!ledger unlink <old_repo> <new_repo>` — remove a relocation link"
                        ),
                        reply_to_message_id=message_id,
                    )
                    return
                if parsed_ledger.action == "list":
                    status_filter = ""
                    if parsed_ledger.args:
                        status_filter = normalize_status(parsed_ledger.args[0])
                        if not status_filter:
                            await self.fluxer.send_message(
                                channel_id,
                                f"<@{author_id}> Unknown status `{parsed_ledger.args[0]}`. Use one of: `active`, `dmca`, `relocated`, `archived`, `private`, `unreachable`.",
                                reply_to_message_id=message_id,
                            )
                            return
                    entries = self.memory.list_ledger_entries(status=status_filter)
                    rel_map = self.memory.list_relocations_map()
                    await self.fluxer.send_message(
                        channel_id,
                        "",
                        embeds=[format_ledger_list_embed(entries, rel_map, status_filter=status_filter)],
                        reply_to_message_id=message_id,
                    )
                    return
                if parsed_ledger.action == "show":
                    if not parsed_ledger.args:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage: `!ledger show <repo_or_url>`",
                            reply_to_message_id=message_id,
                        )
                        return
                    ident = canonical_repo_identity(parsed_ledger.args[0])
                    if not ident:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Could not parse repository `{parsed_ledger.args[0]}`.",
                            reply_to_message_id=message_id,
                        )
                        return
                    entry = self.memory.get_ledger_entry(ident[0])
                    if entry is None:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> `{ident[0]}` is not in the ledger yet. Run `!validate` or `!ledger status` first.",
                            reply_to_message_id=message_id,
                        )
                        return
                    preds, succs = self.memory.get_repo_lineage(entry.repo_key)
                    await self.fluxer.send_message(
                        channel_id,
                        "",
                        embeds=[format_ledger_entry_embed(entry, predecessors=preds, successors=succs)],
                        reply_to_message_id=message_id,
                    )
                    return
                if parsed_ledger.action == "status":
                    if len(parsed_ledger.args) < 2:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage: `!ledger status <repo_or_url> <active|dmca|relocated|archived|private|unreachable> [notes]`",
                            reply_to_message_id=message_id,
                        )
                        return
                    ident = canonical_repo_identity(parsed_ledger.args[0])
                    status_val = normalize_status(parsed_ledger.args[1])
                    if not ident or status_val not in VALID_STATUSES:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Invalid repo or status. Valid statuses: `active`, `dmca`, `relocated`, `archived`, `private`, `unreachable`.",
                            reply_to_message_id=message_id,
                        )
                        return
                    notes = " ".join(parsed_ledger.args[2:]).strip()
                    self.memory.set_ledger_status(
                        repo_key=ident[0], display_repo=ident[1], host=ident[2], url=ident[3],
                        status=status_val, notes=notes,
                    )
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Ledger updated: `{ident[0]}` → **`{status_val}`**" + (f" ({notes})" if notes else "."),
                        reply_to_message_id=message_id,
                    )
                    return
                if parsed_ledger.action == "link":
                    if len(parsed_ledger.args) < 2:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage: `!ledger link <old_repo_or_url> <new_repo_or_url> [reason]` (e.g. `dmca`, `moved`, `mirror`)",
                            reply_to_message_id=message_id,
                        )
                        return
                    old_ident = canonical_repo_identity(parsed_ledger.args[0])
                    new_ident = canonical_repo_identity(parsed_ledger.args[1])
                    if not old_ident or not new_ident or old_ident[0] == new_ident[0]:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Provide two distinct valid repository specs/URLs to link.",
                            reply_to_message_id=message_id,
                        )
                        return
                    reason = " ".join(parsed_ledger.args[2:]).strip() or "relocated"
                    self.memory.link_repo_relocation(
                        from_key=old_ident[0], from_display=old_ident[1], from_host=old_ident[2], from_url=old_ident[3],
                        to_key=new_ident[0], to_display=new_ident[1], to_host=new_ident[2], to_url=new_ident[3],
                        reason=reason, added_by=f"{author_name} ({author_id})",
                    )
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Linked relocation: `{old_ident[0]}` → `{new_ident[0]}` (*{reason}*).",
                        reply_to_message_id=message_id,
                    )
                    return
                if parsed_ledger.action == "unlink":
                    if len(parsed_ledger.args) < 2:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage: `!ledger unlink <old_repo_or_url> <new_repo_or_url>`",
                            reply_to_message_id=message_id,
                        )
                        return
                    old_ident = canonical_repo_identity(parsed_ledger.args[0])
                    new_ident = canonical_repo_identity(parsed_ledger.args[1])
                    if not old_ident or not new_ident:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Could not parse one of those repository specs.",
                            reply_to_message_id=message_id,
                        )
                        return
                    removed = self.memory.unlink_repo_relocation(old_ident[0], new_ident[0])
                    msg = (
                        f"<@{author_id}> Removed relocation link `{old_ident[0]}` → `{new_ident[0]}`."
                        if removed
                        else f"<@{author_id}> No relocation link found from `{old_ident[0]}` to `{new_ident[0]}`."
                    )
                    await self.fluxer.send_message(channel_id, msg, reply_to_message_id=message_id)
                    return

        # --- Deterministic Provenance & Lineage Lookup (`!lineage <repo>`) ---
        if event_name == "MESSAGE_CREATE":
            lineage_arg = parse_lineage_command(
                content,
                self.fluxer.bot_user_id or "",
                require_mention=is_external_guild,
            )
            if lineage_arg is not None:
                if not await self._can_validate(guild_id, author_id, data, is_dm, admin_only=False):
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> `!lineage` is restricted to authorized validator roles or the bot owner.",
                        reply_to_message_id=message_id,
                    )
                    return
                if not lineage_arg:
                    prefix_hint = "@Axion " if is_external_guild else ""
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Usage: `{prefix_hint}!lineage <repo_or_url>` (instant deterministic lineage lookup, no rescan).",
                        reply_to_message_id=message_id,
                    )
                    return
                from bot.provenance.constants import canonical_repo_id

                ident = canonical_repo_identity(lineage_arg)
                canonical_hint = ""
                if ident:
                    canonical_hint = canonical_repo_id(ident[2], ident[1], url=ident[3])
                all_mat = self.provenance.load_materialized_builds()
                matched_rids, _is_exact = match_lineage_candidates(
                    lineage_arg,
                    all_mat,
                    canonical_hint=canonical_hint,
                    limit=len(LINEAGE_PICKER_EMOJIS),
                )
                if not matched_rids:
                    prefix_hint = "@Axion " if is_external_guild else ""
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> No materialized lineage found for `{lineage_arg}` yet. Run `{prefix_hint}!validate {lineage_arg}` first to index it.",
                        reply_to_message_id=message_id,
                    )
                    return

                if len(matched_rids) == 1:
                    rid = matched_rids[0]
                    embed = self._build_lineage_embed_for_repo(all_mat[rid], fallback_key=rid)
                    await self.fluxer.send_message(
                        channel_id,
                        "",
                        embeds=[embed],
                        reply_to_message_id=message_id,
                    )
                    return

                # Multiple matches: send reaction-selectable picker and pre-click every listed emoji.
                picker_items: list[tuple[str, str, str, dict[str, Any]]] = []
                options_map: dict[str, str] = {}
                for emoji, rid in zip(LINEAGE_PICKER_EMOJIS, matched_rids):
                    entry = self.memory.get_ledger_entry(rid)
                    disp = entry.display_repo if (entry and entry.display_repo) else ""
                    picker_items.append((emoji, rid, disp, all_mat[rid]))
                    options_map[emoji] = rid
                picker_text = format_lineage_picker_message(lineage_arg, author_id, picker_items)
                sent = await self.fluxer.send_message(
                    channel_id,
                    picker_text,
                    reply_to_message_id=message_id,
                )
                picker_msg_id = str(sent.get("id") or "") if isinstance(sent, dict) else ""
                if picker_msg_id:
                    self._prune_lineage_pickers()
                    self._lineage_pickers[picker_msg_id] = {
                        "author_id": author_id,
                        "channel_id": channel_id,
                        "options": options_map,
                        "content": picker_text,
                        "selected": [],
                        "created_at": time.monotonic(),
                    }
                    for emoji, _, _, _ in picker_items:
                        await self.fluxer.add_reaction(channel_id, picker_msg_id, emoji)
                return

        # --- Public Repo Validation (`@bot !validate owner/repo`) ---
        # Allowed in BOTH external Fluxer servers (requiring @mention) and the home guild/DMs.
        # INVARIANT (external-guild-isolation): external guilds may ONLY invoke `!validate` / `!anchor`;
        # they never trigger Axion moderation, strikes, `#verify`, `!link`, or Axion admin/memory tools.
        if event_name == "MESSAGE_CREATE":
            parsed_val = parse_validate_options(
                content,
                self.fluxer.bot_user_id or "",
                require_mention=is_external_guild,
            )
            if parsed_val is not None:
                val_repo, _is_deep, val_mode, is_dev = parsed_val.repo, parsed_val.deep, parsed_val.mode, parsed_val.dev
                if not await self._can_validate(guild_id, author_id, data, is_dm):
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> `!validate` is restricted to Helper, Moderator, Admin, Lead Dev, Veteran Tester, or the bot owner.",
                        reply_to_message_id=message_id,
                    )
                    return
                if not val_repo:
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Usage: `@Axion !validate [--dev] [--mod|--runner] <repo_or_url>` (shorthand: `!v`; supports GitHub, GitLab, Forgejo/Codeberg, or Radicle — e.g. `!v CaullenOmdahl/Axion`)",
                        reply_to_message_id=message_id,
                    )
                    return
                rem = self.validator.check_cooldown(channel_id)
                if rem > 0:
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Please wait `{int(rem) + 1}s` before running another `!validate` in this channel.",
                        reply_to_message_id=message_id,
                    )
                    return
                # Reading the launch settings takes minutes, so say that it is running.
                waiting = await self.fluxer.send_message(
                    channel_id,
                    f"Checking `{val_repo}`. This can take several minutes; the result will replace this message.",
                    reply_to_message_id=message_id,
                )
                waiting_id = str(waiting["id"]) if waiting and waiting.get("id") else ""
                if waiting_id:
                    self.memory.add_pending_validation(
                        message_id=waiting_id,
                        channel_id=channel_id,
                        guild_id=guild_id,
                        repo_spec=val_repo,
                        mode=val_mode or "",
                        dev_mode=is_dev,
                    )
                try:
                    await self._complete_validation(
                        channel_id=channel_id,
                        guild_id=guild_id,
                        is_dm=is_dm,
                        val_repo=val_repo,
                        val_mode=val_mode,
                        is_dev=is_dev,
                        waiting_id=waiting_id,
                        reply_to_message_id=message_id,
                    )
                finally:
                    if waiting_id:
                        self.memory.remove_pending_validation(waiting_id)
                return

        # --- Moderator Quick-Answer Helper (`@Axion !a [topic]` / `@Axion !answer [topic]`) ---
        # INVARIANT (mod-invoked-only): never auto-responds in external guilds; only fires when
        # explicitly invoked by an authorized moderator/helper or the bot owner.
        if event_name == "MESSAGE_CREATE":
            parsed_ans = parse_answer_command(
                content,
                self.fluxer.bot_user_id or "",
                require_mention=is_external_guild,
            )
            if parsed_ans is not None:
                is_write_macro = parsed_ans.action in ("set", "del", "harvest", "qa_del")
                if not await self._can_validate(guild_id, author_id, data, is_dm, admin_only=is_write_macro):
                    if is_external_guild:
                        # Keep external channels clean: react with 🔒 instead of posting public refusal spam.
                        await self.fluxer.add_reaction(channel_id, message_id, "🔒")
                    else:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> `!answer` is restricted to authorized moderators/helpers or the bot owner.",
                            reply_to_message_id=message_id,
                        )
                    return

                prefix_hint = "@Axion " if is_external_guild else ""
                if parsed_ans.action == "help":
                    await self.fluxer.send_message(
                        channel_id,
                        f"**Quick-Answer Helper (`!a` / `!answer`):**\n"
                        f"• Reply to a question with `{prefix_hint}!a` — DeepSeek crafts a clean, neutral answer grounded in live PortWatch JSON, Axion provenance DB, saved topics, and learned mod Q&A\n"
                        f"• Reply with `{prefix_hint}!a <topic_or_build>` — instant topic card or fused PortWatch+Axion build summary\n"
                        f"• React with {ANSWER_REACTION_EMOJI} on any question — 1-click DeepSeek quick-answer\n"
                        f"• `{prefix_hint}!a list` / `{prefix_hint}!a set <slug> <text>` / `{prefix_hint}!a del <slug>` — manage saved topics live\n"
                        f"• `{prefix_hint}!a harvest [hours]` / `{prefix_hint}!a qa list` / `{prefix_hint}!a qa del <id>` — harvest & manage toxicity-filtered mod Q&A (also runs automatically every 24h)",
                        reply_to_message_id=message_id,
                    )
                    return

                if parsed_ans.action == "harvest":
                    try:
                        hrs = float(parsed_ans.slug or "24")
                    except ValueError:
                        hrs = 24.0
                    hrs = max(1.0, min(hrs, 72.0))
                    await self.fluxer.send_message(
                        channel_id,
                        f"Scanning the last `{hrs:.0f}h` of PortWatch mod/staff replies with the anti-toxicity & shitpost filter...",
                        reply_to_message_id=message_id,
                    )
                    stats = await harvest_portwatch_qa(
                        fluxer=self.fluxer,
                        memory=self.memory,
                        deepseek=self.deepseek,
                        guild_id=PORTWATCH_GUILD_ID,
                        hours=hrs,
                        owner_id=self.admin.owner_id or "",
                    )
                    if stats.get("error"):
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Harvest failed: `{stats['error']}`",
                            reply_to_message_id=message_id,
                        )
                    else:
                        rej = stats.get("rejected") or {}
                        rej_str = ", ".join(f"{k}={v}" for k, v in rej.items() if v) or "0"
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> **24h Q&A Harvest Complete:** scanned `{stats['scanned_msgs']}` msgs · "
                            f"`{stats['staff_candidates']}` staff candidates · learned **`{stats['accepted']}`** clean Q&A entries "
                            f"(filtered out: `{rej_str}`; pruned `{stats['pruned']}` stale).",
                            reply_to_message_id=message_id,
                        )
                    return

                if parsed_ans.action == "qa_list":
                    rows = self.memory.list_learned_qa(PORTWATCH_GUILD_ID, limit=15)
                    if not rows:
                        await self.fluxer.send_message(
                            channel_id,
                            f"No learned moderator Q&A entries yet. Run `{prefix_hint}!a harvest 24` to populate.",
                            reply_to_message_id=message_id,
                        )
                        return
                    lines = [f"**Learned Moderator Q&A ({len(rows)} most recent):**"]
                    for r in rows:
                        lines.append(f"• `#{r['id']}` [`{r['topic']}`] **{r['question'][:70]}** — {r['answer'][:110]}")
                    lines.append(f"\nDelete any entry with `{prefix_hint}!a qa del <id>`.")
                    await self.fluxer.send_message(channel_id, "\n".join(lines), reply_to_message_id=message_id)
                    return

                if parsed_ans.action == "qa_del":
                    if not parsed_ans.slug.isdigit():
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage: `{prefix_hint}!a qa del <id>`",
                            reply_to_message_id=message_id,
                        )
                        return
                    ok = self.memory.delete_learned_qa(int(parsed_ans.slug))
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Deleted learned Q&A `#{parsed_ans.slug}`." if ok else f"<@{author_id}> No learned Q&A entry `#{parsed_ans.slug}`.",
                        reply_to_message_id=message_id,
                    )
                    return

                if parsed_ans.action == "list":
                    macros = get_effective_macros(self.memory)
                    custom_slugs = {r["slug"].lower() for r in self.memory.list_answer_macros()}
                    lines = [f"**Saved Quick-Answer Topics ({len(macros)}):**"]
                    for k in sorted(macros.keys()):
                        tag = " *(custom)*" if k in custom_slugs else ""
                        lines.append(f"• `{k}` — {macros[k][0]}{tag}")
                    lines.append(f"\nInvoke by replying with `{prefix_hint}!a <topic>` (or bare `{prefix_hint}!a` / {ANSWER_REACTION_EMOJI} reaction).")
                    await self.fluxer.send_message(channel_id, "\n".join(lines), reply_to_message_id=message_id)
                    return

                if parsed_ans.action == "set":
                    if not parsed_ans.slug or not parsed_ans.text:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage: `{prefix_hint}!a set <slug> <answer text>` (optional `Title | Body` format).",
                            reply_to_message_id=message_id,
                        )
                        return
                    if "|" in parsed_ans.text:
                        raw_title, raw_body = parsed_ans.text.split("|", 1)
                        m_title = raw_title.strip() or parsed_ans.slug.title()
                        m_body = raw_body.strip()
                    else:
                        m_title = parsed_ans.slug.replace("_", " ").replace("-", " ").title()
                        m_body = parsed_ans.text.strip()
                    self.memory.upsert_answer_macro(parsed_ans.slug, m_title, m_body, updated_by=author_name)
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Saved quick-answer topic **`{parsed_ans.slug}`** (`{m_title}`). Use `{prefix_hint}!a {parsed_ans.slug}` anytime.",
                        reply_to_message_id=message_id,
                    )
                    return

                if parsed_ans.action == "del":
                    if not parsed_ans.slug:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Usage: `{prefix_hint}!a del <slug>`",
                            reply_to_message_id=message_id,
                        )
                        return
                    removed_ok = self.memory.delete_answer_macro(parsed_ans.slug)
                    msg_out = (
                        f"<@{author_id}> Removed custom topic override **`{parsed_ans.slug}`**."
                        if removed_ok
                        else f"<@{author_id}> No custom override found for `{parsed_ans.slug}`."
                    )
                    await self.fluxer.send_message(channel_id, msg_out, reply_to_message_id=message_id)
                    return

                # action == "answer": resolve replied-to message if present so we ping the asker directly.
                ref_msg = data.get("referenced_message") if isinstance(data.get("referenced_message"), dict) else None
                ref_obj = data.get("message_reference") if isinstance(data.get("message_reference"), dict) else None
                target_msg_id = str((ref_msg or {}).get("id") or (ref_obj or {}).get("message_id") or "")
                target_text = str((ref_msg or {}).get("content") or "").strip()
                target_author_id = str(((ref_msg or {}).get("author") or {}).get("id") or "")
                target_attachments = [a for a in ((ref_msg or {}).get("attachments") or []) if isinstance(a, dict)]

                target_msg_obj = ref_msg
                if target_msg_id and (not target_text or not target_author_id or not target_attachments or not target_msg_obj):
                    fetched = await self.fluxer.read(f"/channels/{channel_id}/messages/{target_msg_id}")
                    if isinstance(fetched, dict):
                        target_msg_obj = fetched
                        if not target_text:
                            target_text = str(fetched.get("content") or "").strip()
                        if not target_author_id:
                            target_author_id = str((fetched.get("author") or {}).get("id") or "")
                        if not target_attachments:
                            target_attachments = [a for a in (fetched.get("attachments") or []) if isinstance(a, dict)]

                # Easter egg: if a non-exempt moderator invokes `!a` on their own message, roast them.
                if target_msg_id and target_author_id == author_id and not is_roast_exempt(author_name):
                    roast = await build_self_invoke_roast(author_name, target_text, self.deepseek, trigger="!a")
                    await self.fluxer.send_message(
                        channel_id,
                        roast,
                        reply_to_message_id=target_msg_id,
                        suppress_embeds=True,
                    )
                    return

                # If the moderator typed a custom question/prompt after `!a` while replying to another
                # message, honor the moderator's explicit prompt as `question_text` and pass the
                # replied-to message in `context_lines` instead of silently discarding `parsed_ans.text`.
                has_custom_prompt = bool(parsed_ans.text and parsed_ans.text.strip())
                if has_custom_prompt:
                    question_text = parsed_ans.text.strip()
                    reply_target_id = message_id
                else:
                    question_text = target_text
                    reply_target_id = target_msg_id or message_id

                cd_key = f"ans:{channel_id}:{parsed_ans.slug or reply_target_id}"
                now = time.monotonic()
                if (now - self._answer_cooldowns.get(cd_key, 0.0)) < 30.0:
                    return
                self._answer_cooldowns[cd_key] = now

                ctx_lines: list[str] = []
                if not parsed_ans.slug:
                    ctx_lines = await self._gather_answer_context(
                        channel_id,
                        target_msg_obj,
                        target_msg_id=target_msg_id or message_id,
                        exclude_ids={message_id, target_msg_id},
                    )
                    if has_custom_prompt and target_text:
                        t_user = str(((target_msg_obj or {}).get("author") or {}).get("username") or "user")
                        ctx_lines.insert(0, f"[Replied-to message] {t_user}: {target_text[:450]}")

                reply_text = await build_answer_reply(
                    slug=parsed_ans.slug,
                    question_text=question_text,
                    context_lines=ctx_lines,
                    raw_attachments=target_attachments,
                    fluxer=self.fluxer,
                    pw_cache=self.pw_feeds,
                    memory=self.memory,
                    provenance=self.provenance,
                    deepseek=self.deepseek,
                    submitter=self.submitter,
                    readme_cache=self.readme_cache,
                    guild_id=guild_id or PORTWATCH_GUILD_ID,
                )
                if reply_text:
                    await self.fluxer.send_message(
                        channel_id,
                        reply_text,
                        reply_to_message_id=reply_target_id,
                        suppress_embeds=True,
                    )
                return

        if is_external_guild:
            return

        raw_attachments = [a for a in (data.get("attachments") or []) if isinstance(a, dict)]
        attachments = [str(a.get("filename", "")) for a in raw_attachments if a.get("filename")]

        roles = self._member_roles(data) if not is_dm else set()
        if not self.admin.owner_id and self.cfg.guild_id:
            self.admin.owner_id = await self.fluxer.get_owner_id(self.cfg.guild_id)
        is_owner = bool(self.admin.owner_id and author_id == self.admin.owner_id)
        # These two only steer the message filter and the ! commands below. What the assistant
        # may do is decided by `_tier`, which also works in DMs.
        is_staff = is_owner or ((not is_dm) and self._is_staff(roles))
        is_contributor = (not is_dm) and self._is_contributor(roles)

        # --- #verify self-verification flow ---
        if (
            not is_dm
            and event_name == "MESSAGE_CREATE"
            and self.cfg.verify_channel_id
            and channel_id == self.cfg.verify_channel_id
            and not is_staff
        ):
            await self.fluxer.delete_message(channel_id, message_id)
            if content.strip().lower() == "!verify" and self.cfg.verified_role_id and guild_id:
                ok = await self.fluxer.add_member_role(guild_id, author_id, self.cfg.verified_role_id)
                if ok:
                    await self._log_mod(f"**[VERIFIED]** <@{author_id}> (`{author_name}`) accepted `#welcome` rules and unlocked community channels.")
            return

        # --- Contributor Kit <-> Fluxer Member Linking (!link / !whoami / !mystrikes) ---
        if event_name == "MESSAGE_CREATE":
            stripped_cmd = content.strip()
            if stripped_cmd.lower().startswith("!link "):
                gh_handle = stripped_cmd.split(None, 1)[1].strip().lstrip("@")
                if not gh_handle or " " in gh_handle or len(gh_handle) > 40:
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Usage: `!link <github_username>` (example: `!link octocat`)",
                        reply_to_message_id=message_id,
                    )
                    return
                try:
                    link, raw_code = self.memory.create_or_rotate_link(author_id, author_name, gh_handle)
                except Exception as exc:
                    await self.fluxer.send_message(
                        channel_id,
                        f"<@{author_id}> Could not link `{gh_handle}` (that GitHub handle may already be linked to another member).",
                        reply_to_message_id=message_id,
                    )
                    logger.warning("Contributor link error for %s: %s", author_id, exc)
                    return

                secret_msg = (
                    f"Linked your Fluxer account to GitHub **`{link.github_username}`**.\n"
                    f"- **Private Contributor Kit Code:** `{raw_code}`\n"
                    f"- Put this in your kit's `.env` as `AXION_LINK_CODE={raw_code}`.\n"
                    f"- Run `!link {link.github_username}` in DM anytime to rotate it."
                )
                if is_dm:
                    await self.fluxer.send_message(channel_id, secret_msg, reply_to_message_id=message_id)
                else:
                    # INVARIANT: Never print secret AXION_LINK_CODE in a public server channel
                    dm_ok = await self.fluxer.send_dm(author_id, secret_msg)
                    if dm_ok:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Linked to GitHub **`{link.github_username}`** — I sent your private Contributor Kit code via DM.",
                            reply_to_message_id=message_id,
                        )
                    else:
                        await self.fluxer.send_message(
                            channel_id,
                            f"<@{author_id}> Linked to GitHub **`{link.github_username}`**, but I couldn't DM you. Send `!link {link.github_username}` to me in a **DM** to receive your kit code privately.",
                            reply_to_message_id=message_id,
                        )
                await self._log_mod(
                    f"**[CONTRIBUTOR LINKED]** <@{author_id}> (`{author_name}`) ↔ GitHub `https://github.com/{link.github_username}` (kit `{link.link_code_prefix}`)"
                )
                return

            if stripped_cmd.lower() == "!whoami":
                link = self.memory.get_link_by_fluxer(author_id)
                if not link:
                    msg_text = "Not linked yet. Send `!link <github_username>` (best in DM) to bind your Fluxer account and mint an Axion Contributor Kit code."
                else:
                    msg_text = f"Linked to GitHub **`{link.github_username}`** (kit code `{link.link_code_prefix}`)."
                await self.fluxer.send_message(
                    channel_id,
                    msg_text if is_dm else f"<@{author_id}> {msg_text}",
                    reply_to_message_id=message_id,
                )
                return

            if stripped_cmd.lower() == "!mystrikes":
                count = self.strikes.recent_strike_count(author_id)
                msg_text = f"You currently have **{count}** strike(s) in the last 30 days."
                if is_dm:
                    await self.fluxer.send_message(channel_id, msg_text, reply_to_message_id=message_id)
                else:
                    if not await self.fluxer.send_dm(author_id, msg_text):
                        await self.fluxer.send_message(channel_id, f"<@{author_id}> {msg_text}", reply_to_message_id=message_id)
                return

        # --- Staff utility commands ---
        if is_staff and event_name == "MESSAGE_CREATE":
            stripped = content.strip()
            if stripped == "!modstatus":
                ai_state = f"enabled (`{self.cfg.deepseek_model}`)" if self.deepseek.enabled else "disabled"
                docs_count = len(self.repo.list_docs())
                await self.fluxer.send_message(
                    channel_id,
                    f"Axion Bot online.\n"
                    f"- **Layer 1 Filter:** active\n"
                    f"- **DeepSeek Agent + Legal Guard:** {ai_state}\n"
                    f"- **Indexed Public Docs:** {docs_count} (`{', '.join(self.repo.list_docs())}`)\n"
                    f"- **Persistent Memory & Continuity:** active (`/data`)",
                    reply_to_message_id=message_id,
                )
                return
            if stripped.startswith("!strikes "):
                target = stripped.split(None, 1)[1].strip("<@!> ")
                count = self.strikes.recent_strike_count(target)
                await self.fluxer.send_message(
                    channel_id,
                    f"User `{target}` has **{count}** strike(s) in the last 30 days.",
                    reply_to_message_id=message_id,
                )
                return
            if stripped.startswith(("!modbrief", "!moddossier", "!modtimeline", "!modaudit")):
                from .mod_investigate import (
                    format_audit,
                    format_brief,
                    format_dossier,
                    format_timeline,
                    mod_audit,
                    mod_brief,
                    mod_dossier,
                    mod_timeline,
                    resolve_guild_id,
                )

                parts = stripped.split()
                cmd = parts[0].lower()
                args = parts[1:]
                target_gid = guild_id or self.cfg.guild_id

                def _pop_guild_and_hours(tokens: list[str], default_h: float) -> tuple[str, float, list[str]]:
                    gid_out = target_gid
                    hrs_out = default_h
                    rest: list[str] = []
                    for tok in tokens:
                        tl = tok.lower()
                        # Only the bot owner may target external guilds (e.g. portwatch); non-owner staff stay scoped to Axion.
                        if is_owner and (tl in ("portwatch", "pw", "axion") or (tl.isdigit() and len(tl) >= 17 and gid_out == target_gid)):
                            gid_out = resolve_guild_id(tl, default_guild_id=target_gid)
                        elif tl.endswith("h") and tl[:-1].replace(".", "", 1).isdigit():
                            hrs_out = max(0.5, min(168.0, float(tl[:-1])))
                        elif tl.replace(".", "", 1).isdigit() and len(tl) <= 4:
                            hrs_out = max(0.5, min(168.0, float(tl)))
                        else:
                            rest.append(tok)
                    return gid_out, hrs_out, rest

                try:
                    if cmd == "!modbrief":
                        g_id, hrs, _ = _pop_guild_and_hours(args, 12.0)
                        rep = await mod_brief(self.fluxer, g_id, hours=hrs, memory=self.memory)
                        text_out = format_brief(rep)
                    elif cmd == "!modaudit":
                        g_id, hrs, rest = _pop_guild_and_hours(args, 48.0)
                        act = rest[0] if rest else None
                        rep = await mod_audit(self.fluxer, g_id, hours=hrs, action=act)
                        text_out = format_audit(rep)
                    elif cmd == "!moddossier":
                        g_id, hrs, rest = _pop_guild_and_hours(args, 72.0)
                        if not rest:
                            guild_hint = " [portwatch|axion]" if is_owner else ""
                            text_out = f"Usage: `!moddossier <username_or_id> [hours]{guild_hint}`"
                        else:
                            rep = await mod_dossier(self.fluxer, g_id, rest[0], hours=hrs, memory=self.memory)
                            text_out = format_dossier(rep)
                    else:  # !modtimeline
                        g_id, hrs, rest = _pop_guild_and_hours(args, 24.0)
                        if not rest:
                            guild_hint = " [portwatch|axion]" if is_owner else ""
                            text_out = f"Usage: `!modtimeline <user_or_keyword> [hours]{guild_hint}`"
                        else:
                            q_str = " ".join(rest)
                            rep = await mod_timeline(self.fluxer, g_id, query=q_str, hours=hrs)
                            if not rep.get("events"):
                                rep = await mod_timeline(self.fluxer, g_id, user=q_str, hours=hrs)
                            text_out = format_timeline(rep, max_lines=15)
                except Exception as exc:
                    text_out = f"Mod investigation failed: `{type(exc).__name__}: {exc}`"
                if len(text_out) > 1900:
                    text_out = text_out[:1890] + "\n*(truncated)*"
                await self.fluxer.send_message(channel_id, text_out, reply_to_message_id=message_id)
                return

        # --- Layer 1: Deterministic anti-warez, link & attachment filter (server channels only) ---
        l1 = (
            evaluate_message(
                content,
                attachments,
                is_staff=is_staff,
                is_contributor=is_contributor,
            )
            if not is_dm
            else None
        )
        if l1 and l1.action in (ACTION_DELETE_STRIKE, ACTION_DELETE_SEVERE):
            severity = "high" if l1.action == ACTION_DELETE_SEVERE else "medium"
            await self._enforce_violation(
                guild_id=guild_id,
                channel_id=channel_id,
                message_id=message_id,
                author_id=author_id,
                author_name=author_name,
                rule=l1.rule,
                reason=l1.reason,
                severity=severity,
                public_notice=l1.public_notice,
                excerpt=content or ", ".join(attachments),
            )
            return

        # --- Layer 2: DeepSeek V4.1 "Thin Line" legal & clean-room classifier (server channels only) ---
        if l1 and l1.action == ACTION_CHECK_AI and self.deepseek.enabled:
            ch_info = await self.fluxer.get_channel(channel_id)
            ch_name = str(ch_info.get("name", channel_id))
            verdict = await self.deepseek.classify_message(ch_name, content)

            if verdict.verdict == "VIOLATION":
                await self._enforce_violation(
                    guild_id=guild_id,
                    channel_id=channel_id,
                    message_id=message_id,
                    author_id=author_id,
                    author_name=author_name,
                    rule=verdict.rule,
                    reason=verdict.mod_note or "AI policy violation",
                    severity=verdict.severity,
                    public_notice=verdict.public_reply
                    or "Your message was removed for violating Axion's community rules.",
                    excerpt=content,
                )
                return

            if verdict.verdict == "THIN_LINE":
                caution = verdict.public_reply or (
                    "Heads up—this is getting close to Axion's legal/clean-room boundary. "
                    "Please keep discussion strictly clean-room and avoid proprietary dumps, bypasses, or third-party assets."
                )
                await self.fluxer.send_message(
                    channel_id,
                    f"**[Legal Caution]** <@{author_id}> {caution}",
                    reply_to_message_id=message_id,
                )
                safe_excerpt = content.replace("`", "'")[:180]
                await self._log_mod(
                    f"**[THIN-LINE CAUTION]** User: <@{author_id}> (`{author_name}`) | Channel: <#{channel_id}>\n"
                    f"- **Rule:** {verdict.rule}\n"
                    f"- **Note:** {verdict.mod_note}\n"
                    f"- **Excerpt:** `{safe_excerpt}`"
                )
                return

        # --- Layer 3: assistant (DMs, help forums, @mention, !ask, !poll) ---
        if event_name != "MESSAGE_CREATE" or (not content.strip() and not raw_attachments):
            return
        key = (channel_id, author_id)
        async with self._locks[key]:
            if await self._answer_pending(guild_id, channel_id, message_id, author_id, author_name, content):
                return
            if self.deepseek.enabled:
                await self._assist(
                    guild_id, channel_id, message_id, author_id, author_name, content, is_dm,
                    raw_attachments,
                )

    async def _assist(
        self, guild_id: str, channel_id: str, message_id: str, author_id: str, author_name: str,
        content: str, is_dm: bool, attachments: list[dict[str, Any]] | None = None,
    ) -> None:
        """Answer one message with the AI, if it is meant for the bot and its sender may ask."""
        ch_info = await self.fluxer.get_channel(channel_id) if not is_dm else {"name": "dm", "parent_id": ""}
        is_help_forum_post = (
            not is_dm
            and str(ch_info.get("parent_id") or "") in self.cfg.help_forum_ids
            and channel_id not in self._answered_threads
        )
        is_mentioned = bool(self.fluxer.bot_user_id and re.search(rf"<@!?{self.fluxer.bot_user_id}>", content))
        is_cmd = content.strip().lower().startswith(("!ask ", "!poll "))
        if not (is_dm or is_help_forum_post or is_mentioned or is_cmd):
            return

        tier = await self._tier(guild_id, author_id)
        # Fixed replies below cost no AI call.
        if is_dm and tier < Tier.CONTRIBUTOR:
            await self._notice(channel_id, author_id, DM_REFUSAL)
            return
        if tier < Tier.MEMBER:
            return
        if not self._helpdesk_rate_ok(author_id, tier):
            await self._notice(channel_id, author_id, "You've reached the hourly limit for questions. Please try again later.")
            return
        if is_help_forum_post:
            self._answered_threads.add(channel_id)

        await self._answer(
            guild_id, channel_id, message_id, author_id, author_name, tier, content,
            attachments=attachments,
        )

    async def _answer(
        self,
        guild_id: str,
        channel_id: str,
        message_id: str,
        author_id: str,
        author_name: str,
        tier: Tier,
        content: str,
        *,
        read_outside_text: bool = False,
        attachments: list[dict[str, Any]] | None = None,
    ) -> None:
        """Run the AI for a sender whose access was already checked, and send its reply."""
        ch_info = await self.fluxer.get_channel(channel_id)
        is_dm = ch_info.get("type") == 1  # Unknown counts as public, the careful direction.
        history = self._history_key(channel_id, author_id, tier)
        prepared = await prepare_attachments(
            self.fluxer,
            attachments or [],
            max_images=6 if tier >= Tier.OWNER else 4,
            max_text_chars=24_000 if tier >= Tier.OWNER else 8_000,
            max_total_text_chars=40_000 if tier >= Tier.OWNER else 12_000,
            deepseek=self.deepseek,
            rich_layout=tier >= Tier.OWNER,
        )
        ctx = ToolContext(
            guild_id=guild_id,
            channel_id=channel_id,
            message_id=message_id,
            author_id=author_id,
            author_name=author_name,
            tier=tier,
            read_outside_text=read_outside_text,
        )
        recent = self.memory.get_recent_turns(history, limit=20 if tier >= Tier.OWNER else 12)
        if is_dm and not recent and history != channel_id:
            # DMs from before staff conversations had their own key; only one person writes there.
            recent = self.memory.get_recent_turns(channel_id, limit=12)
        uploaded_ids = [a.file_id for a in prepared if a.kind == "file" and a.file_id]
        try:
            reply = await self.deepseek.run_agent(
                channel_name="dm" if is_dm else str(ch_info.get("name") or "general"),
                author_name=author_name,
                access=TIER_LABEL[tier],
                is_owner=tier >= Tier.OWNER,
                user_message=content,
                recent_turns=recent,
                community_memory_block=self.memory.format_community_memory_block(),
                tools=tools_for(tier),
                execute_tool=lambda fn, args: self.tools.execute(fn, args, ctx),
                attachment_text=attachment_prompt_block(prepared),
                images=image_blocks(prepared),
                file_blocks=file_blocks(prepared),
            )
        finally:
            for file_id in uploaded_ids:
                if hasattr(self.deepseek, "delete_file"):
                    await self.deepseek.delete_file(file_id)
        # INVARIANT: only the owner, in private, can be shown a private repository's name.
        if names_private_repo(reply) and not (is_dm and tier >= Tier.OWNER):
            reply = redact_private_repo(reply)

        if ctx.pending:
            # Written by code from the queued actions, so it shows exactly what a yes will do.
            listed = "\n".join(f"{i}. {a.summary}" if len(ctx.pending) > 1 else a.summary for i, a in enumerate(ctx.pending, 1))
            reply = f"{reply}\n\n**Please confirm:**\n{listed}\n\nReply **yes** to go ahead or **no** to cancel (within 15 minutes).".strip()

        stored = content.strip()
        if prepared:
            names = ", ".join(a.filename for a in prepared)
            stored = f"{stored}\n[Attachments: {names}]".strip()
        self.memory.append_turn(history, "user", author_name, stored or content)
        if not reply or (content.startswith("[System:") and reply.strip(" .*") == "DONE"):
            return  # The results were already sent.
        self.memory.append_turn(history, "assistant", "Axion", reply)
        sent = await self.fluxer.send_message(channel_id, reply, reply_to_message_id=message_id)
        # Without a visible prompt there is nothing to say yes to.
        if ctx.pending and sent:
            self._pending[(channel_id, author_id)] = Pending(ctx.pending, int(sent["id"]), tier, time.time() + CONFIRM_SECS, ctx.read_outside_text)

    async def _complete_validation(
        self,
        *,
        channel_id: str,
        guild_id: str,
        is_dm: bool,
        val_repo: str,
        val_mode: str | None,
        is_dev: bool,
        waiting_id: str,
        reply_to_message_id: str | None = None,
    ) -> None:
        """Run repository validation and replace the placeholder message with the result card."""
        queue_job_id = ""
        progress_cb = None
        queue_finished = False
        if self.submitter is not None and hasattr(self.submitter, "begin_external_job"):
            queue_job_id, progress_cb = self.submitter.begin_external_job(val_repo, source="chat")
        try:
            report = await self.validator.validate(
                val_repo,
                channel_id=channel_id,
                deep=True,
                deepseek=self.deepseek,
                extra_anchors=self.memory.list_anchors(),
                mode=val_mode or None,
                allow_mod_scans=(is_dm or guild_id not in self.cfg.mod_scans_disabled_guild_ids),
                dev_mode=is_dev,
                progress_cb=progress_cb,
            )
            # Surface cross-repo relocation lineage (e.g. DMCA takedown -> new host) on cards.
            repo_key, display_repo, norm_host, norm_url = canonical_key_from_parts(report.host, report.repo, report.url)
            preds, succs = self.memory.get_repo_lineage(repo_key)
            if report.error:
                existing_entry = self.memory.get_ledger_entry(repo_key)
                if is_dmca_takedown_error(report.error):
                    # INVARIANT (reject-nonexistent-only-accept-dmca): confirmed DMCA/HTTP 451 takedowns
                    # are accepted into the ledger as `dmca_removed`; nonexistent 404/private repos are rejected.
                    self.memory.set_ledger_status(
                        repo_key=repo_key,
                        display_repo=display_repo,
                        host=norm_host,
                        url=norm_url,
                        status="dmca_removed",
                        notes="Repository unavailable due to a DMCA / legal takedown (HTTP 451).",
                    )
                elif existing_entry and existing_entry.status == "active" and "not found" in report.error.lower():
                    if existing_entry.validation_count > 0:
                        self.memory.set_ledger_status(
                            repo_key=repo_key, display_repo=display_repo, host=norm_host, url=norm_url,
                            status="unreachable",
                        )
                if succs:
                    rel_lines = ", ".join(
                        f"`{strip_repo_source_label(e.to_repo_key)}` ({e.reason})" for e, _ in succs[:3]
                    )
                    report.error = f"{report.error}\n\n**Relocated →** {rel_lines}"
            # Shown as it is, also for our own repositories: editing a result would defeat its purpose.
            # When the public web dashboard URL is configured (default https://builds.dumawtf.com),
            # send only a brief overview card with a direct link to the exact full audit report page
            # instead of spawning a multi-message thread in chat.
            from bot.web_dashboard import build_report_url

            public_base = os.environ.get("WEB_DASHBOARD_PUBLIC_URL", "https://builds.dumawtf.com").strip()
            report_url = build_report_url(public_base, repo_key) if (public_base and not report.error) else ""
            details = [] if report_url else (format_validation_details(report) if not report.error else [])
            threaded = False
            if waiting_id and not is_dm and not report.error and not report_url:
                thread = await self.fluxer.start_thread(channel_id, waiting_id, f"Full report: {report.repo}")
                if thread:
                    threaded = True
                    for part in details:
                        threaded = bool(await self.fluxer.send_message(thread, "", embeds=[part])) and threaded
            if report_url:
                card = format_validation_short(report, threaded=False, report_url=report_url)
            else:
                card = format_validation_short(report) if threaded else format_validation_embed(report)
            if not report.error and (preds or succs) and isinstance(card.get("fields"), list):
                lineage_parts: list[str] = []
                if preds:
                    lineage_parts.append("Prior: " + ", ".join(f"`{strip_repo_source_label(e.from_repo_key)}` ({e.reason})" for e, _ in preds[:3]))
                if succs:
                    lineage_parts.append("Moved → " + ", ".join(f"`{strip_repo_source_label(e.to_repo_key)}` ({e.reason})" for e, _ in succs[:3]))
                card["fields"].append({"name": "Cross-Repo Lineage", "value": "\n".join(lineage_parts)[:1024], "inline": False})
            below = []
            if not report_url and not fits_one_card(card):
                card, below = format_validation_short(report, threaded=False), details
            if not (waiting_id and await self.fluxer.replace_with_card(channel_id, waiting_id, card)):
                await self.fluxer.send_message(channel_id, "", embeds=[card], reply_to_message_id=reply_to_message_id)
            for part in below:
                await self.fluxer.send_message(channel_id, "", embeds=[part])
            if not report.error or is_dmca_takedown_error(report.error):
                if progress_cb is not None:
                    progress_cb("Reviewing merges", 97)
                try:
                    await review_merge_candidates(
                        self.memory,
                        self.deepseek,
                        only_repo_key=repo_key,
                        facts_dir=getattr(self.validator, "_facts_dir", None),
                    )
                except Exception:
                    logger.exception("AI merge review failed after validating %s", repo_key)
            if queue_job_id and self.submitter is not None and hasattr(self.submitter, "finish_external_job"):
                if report.error and not is_dmca_takedown_error(report.error):
                    self.submitter.finish_external_job(queue_job_id, error=str(report.error))
                else:
                    verdict_val = "FAIL" if is_dmca_takedown_error(report.error or "") else str(getattr(report, "verdict", None) or getattr(report, "overall_status", "") or "")
                    self.submitter.finish_external_job(
                        queue_job_id,
                        repo_key=repo_key,
                        verdict=verdict_val,
                    )
                queue_finished = True
            if not report.error:
                self.enqueue_missing_upstreams(upstream_specs_from_report(report))
        except BaseException as exc:
            if queue_job_id and not queue_finished and self.submitter is not None and hasattr(self.submitter, "finish_external_job"):
                err_msg = "Scan cancelled" if isinstance(exc, asyncio.CancelledError) else f"Validation failed: {exc}"
                self.submitter.finish_external_job(queue_job_id, error=err_msg)
                queue_finished = True
            raise
        finally:
            if queue_job_id and not queue_finished and self.submitter is not None and hasattr(self.submitter, "finish_external_job"):
                self.submitter.finish_external_job(queue_job_id, error="Scan interrupted")

    def enqueue_missing_upstreams(self, specs: Iterable[str]) -> list[str]:
        """Queue any identified upstream/reference repositories that have not been run yet.

        // INVARIANT (bounded-upstream-queue): deduplicates by canonical `repo_key` against both
        // the persistent ledger and `_upstream_queued_keys`, so a repo already audited (or already
        // marked `dmca_removed` / `unreachable` / `private`) is never re-queued in a loop.
        """
        existing_entries = self.memory.list_ledger_entries(limit=500)
        known_radicle_rids = {
            m.group(1).lower()
            for e in existing_entries
            for m in [re.search(r"rad:([a-z0-9]{10,64})", f"{e.repo_key} {e.display_repo}", re.IGNORECASE)]
            if m and e.validation_count > 0
        }
        queued: list[str] = []
        for raw in specs:
            spec = (raw or "").strip()
            if not spec:
                continue
            ident = canonical_repo_identity(spec)
            if ident is None:
                continue
            repo_key, _display, _host, _url = ident
            norm_key = self.memory._norm_repo_key(repo_key)
            if norm_key in self._upstream_queued_keys:
                continue
            # A bare Radicle RID (`rad:<rid>`) defaults to `seed.radicle.xyz`; skip if this RID
            # is already validated on another seed host (e.g. `oak.radicle.garden`).
            rad_m = re.search(r"(?:radicle://[^/]+/|rad:)([a-z0-9]{10,64})", repo_key, re.IGNORECASE)
            if rad_m and rad_m.group(1).lower() in known_radicle_rids:
                continue
            existing = self.memory.get_ledger_entry(repo_key)
            if existing is not None and not (existing.validation_count == 0 and existing.status == "active"):
                continue
            self._upstream_queued_keys.add(norm_key)
            self._upstream_queue.put_nowait(spec)
            queued.append(spec)
        if queued:
            logger.info("Queued %d unvalidated upstream repo(s): %s", len(queued), ", ".join(queued))
            self._ensure_upstream_worker()
        return queued

    def _ensure_upstream_worker(self) -> None:
        """Start the single background worker draining `_upstream_queue` when an event loop is running."""
        if self._upstream_worker_task is not None and not self._upstream_worker_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._upstream_worker_task = loop.create_task(self._upstream_queue_worker(), name="upstream-validation-queue")

    async def _process_queued_upstream(self, spec: str) -> None:
        """Validate one queued upstream repo silently; accept DMCA (HTTP 451) and reject nonexistent repos."""
        from . import anchor_snapshot

        extra_anchors = self.memory.list_anchors()
        report = await self.validator.validate(
            spec,
            channel_id="",
            deep=True,
            deepseek=self.deepseek,
            extra_anchors=extra_anchors,
            allow_mod_scans=False,
        )
        if not report.error:
            logger.info(
                "Queued upstream validation done for %s: verdict=%s dmca=%d source=%d",
                spec, report.overall_status, report.dmca_risk_score, report.source_files,
            )
            rk, _, _, _ = canonical_key_from_parts(report.host, report.repo or spec, report.url)
            try:
                await review_merge_candidates(
                    self.memory,
                    self.deepseek,
                    only_repo_key=rk,
                    facts_dir=getattr(self.validator, "_facts_dir", None),
                )
            except Exception:
                logger.exception("AI merge review failed for queued upstream %s", rk)
            self.enqueue_missing_upstreams(upstream_specs_from_report(report))
            return

        ident = canonical_repo_identity(spec)
        if ident is None:
            return
        repo_key, display_repo, norm_host, norm_url = ident
        has_snapshot = anchor_snapshot.load(display_repo) is not None
        snap_note = " (anchor snapshot archived for lineage comparison)" if has_snapshot else ""
        # INVARIANT (reject-nonexistent-only-accept-dmca): only confirmed DMCA/HTTP 451 takedowns
        # are recorded as unavailable ledger entries. Nonexistent/404/private repos are rejected.
        if is_dmca_takedown_error(report.error):
            self.memory.set_ledger_status(
                repo_key=repo_key, display_repo=display_repo, host=norm_host, url=norm_url,
                status="dmca_removed",
                notes=f"Upstream repo removed via DMCA / HTTP 451{snap_note}.",
            )
            logger.info("Queued upstream %s marked dmca_removed%s", repo_key, snap_note)
            try:
                await review_merge_candidates(
                    self.memory,
                    self.deepseek,
                    only_repo_key=repo_key,
                    facts_dir=getattr(self.validator, "_facts_dir", None),
                )
            except Exception:
                logger.exception("AI merge review failed for dmca upstream %s", repo_key)
        else:
            logger.info("Rejected nonexistent/unavailable queued upstream %s: %s", repo_key, report.error)

    async def _upstream_queue_worker(self) -> None:
        """Drain `_upstream_queue` sequentially in the background with gentle pacing."""
        try:
            while True:
                spec = await self._upstream_queue.get()
                try:
                    await self._process_queued_upstream(spec)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Queued upstream validation failed for %s", spec)
                finally:
                    self._upstream_queue.task_done()
                await asyncio.sleep(1.0)
        except asyncio.CancelledError:
            return

    def queue_all_known_upstreams(self) -> list[str]:
        """Collect all built-in `REFERENCE_REPOS`, custom anchors, and cached upstream links, and queue any not yet run."""
        from .lineage import BACKBONE_NODES

        known_host_specs: dict[str, str] = {}
        for _label, ref_spec in REFERENCE_REPOS:
            ident = canonical_repo_identity(ref_spec)
            if ident:
                known_host_specs[ident[1].lower()] = ref_spec
        for node in BACKBONE_NODES:
            slug = str(node.get("slug") or "").strip()
            host = str(node.get("host") or "").strip().lower()
            if slug and host and host != "github.com" and "rad:" not in slug.lower():
                known_host_specs.setdefault(slug.lower(), f"https://{host}/{slug}")

        specs: list[str] = [slug for _label, slug in REFERENCE_REPOS]
        specs.extend(slug for _label, slug in self.memory.list_anchors())
        for _host, _repo, _branch, _sha, payload, _stored_at in self.memory.iter_validation_cache_rows():
            try:
                data = json.loads(payload)
                rep = data.get("report") if isinstance(data, dict) else None
                if not isinstance(rep, dict) or rep.get("error"):
                    continue
                parent = str(rep.get("parent_spec") or "").strip()
                if parent:
                    specs.append(parent)
                for m in rep.get("overlap_matches") or []:
                    if isinstance(m, list) and len(m) >= 2 and m[1]:
                        raw_ref = str(m[1]).strip()
                        # Preserve canonical non-GitHub hosts (e.g. git.gtahub.st/TrustNo1/Darner)
                        # so bare overlap slugs never turn into nonexistent github.com/* probes.
                        specs.append(known_host_specs.get(raw_ref.lower(), raw_ref))
            except Exception:
                continue
        return self.enqueue_missing_upstreams(specs)

    async def resume_pending_validations(self) -> None:
        """Resume any `!validate` placeholders interrupted by a container restart."""
        try:
            # Optional one-shot recovery via `RESUME_VALIDATION_ONCE=guild_id:channel_id:message_id:repo_spec`
            once = os.environ.get("RESUME_VALIDATION_ONCE", "").strip()
            if once:
                parts = once.split(":", 3)
                if len(parts) == 4:
                    g_id, c_id, m_id, spec = parts
                    if self.memory.claim_resumed_once(m_id):
                        self.memory.add_pending_validation(
                            message_id=m_id, channel_id=c_id, guild_id=g_id, repo_spec=spec
                        )

            pending = self.memory.list_pending_validations()
            if not pending:
                return
            logger.info("Resuming %d interrupted validation(s) from prior run", len(pending))
            for item in pending:
                try:
                    await self._complete_validation(
                        channel_id=item["channel_id"],
                        guild_id=item["guild_id"],
                        is_dm=not bool(item["guild_id"]),
                        val_repo=item["repo_spec"],
                        val_mode=item["mode"] or None,
                        is_dev=item["dev_mode"],
                        waiting_id=item["message_id"],
                    )
                    logger.info("Resumed validation complete for %s (msg=%s)", item["repo_spec"], item["message_id"])
                except Exception:
                    logger.exception("Failed to resume validation for %s (msg=%s)", item["repo_spec"], item["message_id"])
                finally:
                    self.memory.remove_pending_validation(item["message_id"])
        except Exception:
            logger.exception("resume_pending_validations failed")
        finally:
            purged = self.memory.purge_nonexistent_ledger_entries()
            if purged:
                logger.info("Purged %d nonexistent/unvalidated ledger stub(s): %s", len(purged), ", ".join(purged))
            self._seed_local_reports()
            self.validator.backfill_offline_cache_metadata()
            self.validator.reprice_cached_fidelity()
            self.validator.repair_custom_license_warnings()
            await self.validator.recompute_all_from_facts_async()
            try:
                await review_merge_candidates(
                    self.memory,
                    self.deepseek,
                    facts_dir=getattr(self.validator, "_facts_dir", None),
                )
            except Exception:
                logger.exception("Startup AI merge candidate review failed")
            await self.validator.repair_failed_deep_summaries(self.deepseek)
            await self.validator.backfill_active_repo_metadata()
            await self.backfill_missing_anchors()
            await self.backfill_fidelity_16gb()
            self.queue_all_known_upstreams()

    def _seed_local_reports(self) -> None:
        """Import any one-shot pre-audited local report JSONs from `bot/seed_reports/`.

        Used for archived/DMCA-removed repositories whose source can no longer be fetched online;
        only the sanitized ValidationReport JSON is deployed via `railway up --no-gitignore`.
        """
        try:
            seed_dir = Path(__file__).with_name("seed_reports")
            if not seed_dir.is_dir():
                return
            import hashlib

            for path in sorted(seed_dir.glob("*.json")):
                try:
                    raw_text = path.read_text(encoding="utf-8")
                    data = json.loads(raw_text)
                    ledger = data.get("ledger") or {}
                    repo_key = str(ledger["repo_key"])
                    head_sha = str(data.get("head_sha") or "")
                    content_hash = hashlib.sha256(raw_text.encode("utf-8", "replace")).hexdigest()[:8]
                    claim_key = f"seed-report:{path.name}:{head_sha[:12]}:{content_hash}"
                    # INVARIANT (dmca-seed-upgrade): always upgrade a frozen `dmca_removed` ledger
                    # row that still has `validation_count == 0` (even if a prior claim existed),
                    # while keeping `status = "dmca_removed"` frozen and never re-fetching online.
                    existing = self.memory.get_ledger_entry(repo_key)
                    missing_cache = self.memory.get_validation_cache(str(data["cache_key"])) is None
                    needs_dmca_upgrade = (
                        existing is not None
                        and existing.status == "dmca_removed"
                        and existing.validation_count == 0
                    )
                    if not needs_dmca_upgrade and not self.memory.claim_resumed_once(claim_key):
                        if missing_cache:
                            self.memory.put_validation_cache(
                                cache_key=str(data["cache_key"]),
                                scope_key=str(data["scope_key"]),
                                host=str(data["host"]),
                                repo=str(data["repo"]),
                                branch=str(data["branch"]),
                                head_sha=head_sha,
                                payload=str(data["payload"]),
                                max_entries=1024,
                            )
                        continue
                    if needs_dmca_upgrade:
                        self.memory.claim_resumed_once(claim_key)
                    self.memory.put_validation_cache(
                        cache_key=str(data["cache_key"]),
                        scope_key=str(data["scope_key"]),
                        host=str(data["host"]),
                        repo=str(data["repo"]),
                        branch=str(data["branch"]),
                        head_sha=head_sha,
                        payload=str(data["payload"]),
                        max_entries=1024,
                    )
                    from .repo_validator import _validation_report_from_dict
                    seeded_status = str(ledger.get("status") or "").strip()
                    rep_payload = json.loads(str(data["payload"])).get("report")
                    rep_obj = _validation_report_from_dict(rep_payload) if isinstance(rep_payload, dict) else None
                    seeded_verdict = "FAIL" if seeded_status == "dmca_removed" else str(ledger["verdict"])
                    seeded_fid = (
                        None
                        if (rep_obj is not None and (rep_obj.is_mod or rep_obj.fidelity_unverified))
                        else ledger.get("fidelity")
                    )
                    self.memory.record_ledger_validation(
                        repo_key=repo_key,
                        display_repo=str(ledger["display_repo"]),
                        host=str(ledger["host"]),
                        url=str(ledger["url"]),
                        verdict=seeded_verdict,
                        fidelity=seeded_fid,
                        dmca_risk=ledger.get("dmca_risk"),
                        novel_pct=ledger.get("novel_pct"),
                        license_spdx=str(ledger.get("license_spdx") or ""),
                        branch=str(ledger.get("branch") or ""),
                        head_sha=str(ledger.get("head_sha") or head_sha),
                        validated_at=ledger.get("validated_at"),
                    )
                    status = seeded_status
                    notes = str(ledger.get("notes") or "").strip()
                    if status and status != "active":
                        self.memory.set_ledger_status(
                            repo_key=str(ledger["repo_key"]),
                            display_repo=str(ledger["display_repo"]),
                            host=str(ledger["host"]),
                            url=str(ledger["url"]),
                            status=status,
                            notes=notes,
                        )
                    logger.info("Seeded archived validation report %s (%s)", ledger.get("repo_key"), status or "active")
                except Exception:
                    logger.exception("Failed to seed report %s", path.name)
        except Exception:
            logger.exception("_seed_local_reports failed")

    async def backfill_missing_anchors(self) -> None:
        """Silently refresh cached ledger entries missing a newly restored anchor snapshot.

        Reuses `_SavedRun`'s cached `default_settings` LLM scan so only deterministic overlap,
        novelty, and (when overlap changed) the brief summary are recomputed, with zero chat spam.
        """
        try:
            from . import anchor_snapshot

            snapshots: list[tuple[str, str, str]] = []
            for label, slug in REFERENCE_REPOS:
                snap = anchor_snapshot.load(slug)
                if snap is not None and snap.commit:
                    snapshots.append((label, slug, snap.commit))
            if not snapshots:
                return

            # Run at most once per snapshot + rubric/lineage revision across container restarts.
            claim_key = "anchor-backfill-v5-risk-tiers:" + ",".join(f"{slug}@{c[:12]}" for _, slug, c in snapshots)
            if not self.memory.claim_resumed_once(claim_key):
                return

            # Refresh all non-mod active entries once for this claim_key so new DMCA
            # WARN-grouping/precedent citations and v2 per-layer ancestry apply everywhere.
            covered: set[str] = set()
            seen: set[str] = set()
            for host, repo, _branch, _sha, payload, _stored_at in self.memory.iter_validation_cache_rows():
                try:
                    data = json.loads(payload)
                    rep = data.get("report") if isinstance(data, dict) else None
                    if not isinstance(rep, dict) or rep.get("error"):
                        continue
                    rk, _, _, _ = canonical_key_from_parts(
                        host or str(rep.get("host") or ""),
                        str(rep.get("repo") or repo),
                        str(rep.get("url") or ""),
                    )
                    norm_key = self.memory._norm_repo_key(rk)
                    if norm_key in seen:
                        continue
                    seen.add(norm_key)
                    if rep.get("is_mod"):
                        covered.add(norm_key)
                except Exception:
                    continue

            entries = self.memory.list_ledger_entries(status="active", limit=200)
            targets = [e for e in entries if self.memory._norm_repo_key(e.repo_key) not in covered]
            if not targets:
                return

            logger.info(
                "Anchor backfill (%s): refreshing %d/%d active ledger entries",
                claim_key,
                len(targets),
                len(entries),
            )
            extra_anchors = self.memory.list_anchors()
            for entry in targets:
                spec = (entry.url or entry.display_repo or "").strip()
                if not spec:
                    continue
                try:
                    report = await self.validator.validate(
                        spec,
                        channel_id="",
                        deep=True,
                        deepseek=self.deepseek,
                        extra_anchors=extra_anchors,
                        allow_mod_scans=False,
                    )
                    logger.info(
                        "Anchor backfill done for %s: novel=%s overlaps=%d err=%s",
                        entry.repo_key,
                        report.novel_code_pct,
                        len(report.overlap_matches or []),
                        bool(report.error),
                    )
                except Exception:
                    logger.exception("Anchor backfill failed for %s", entry.repo_key)
                await asyncio.sleep(0.5)
        except Exception:
            logger.exception("backfill_missing_anchors failed")

    async def backfill_fidelity_16gb(self) -> None:
        """One-shot resumable full refresh of all active non-mod builds for the 16 GB rubric.

        Populates the 18-kind fidelity audit (16 GB card target), deterministic replacement-asset
        penalties, and raw numeric `DefaultSetting.value` fields so all future weight changes run
        instantly offline in `reprice_cached_fidelity()` with zero LLM calls.
        """
        try:
            if not self.deepseek.enabled:
                return

            priority_order = (
                "vodka-continued",
                "pengvin",
                "internalexe/coroq",
                "axionruntime/axion",
                "wingvin",
                "larpcity/larp",
                "larp-more-better",
                "kelvaroq",
                "tequila",
                "eternalexe/coroq",
            )
            claim_prefix = "fidelity-v3-16gb"
            # Skip known mod entries using cached report metadata so we only refresh runtimes/emulators.
            mod_keys: set[str] = set()
            for host, repo, _branch, _sha, payload, _stored_at in self.memory.iter_validation_cache_rows():
                try:
                    data = json.loads(payload)
                    rep = data.get("report") if isinstance(data, dict) else None
                    if isinstance(rep, dict) and rep.get("is_mod"):
                        rk, _, _, _ = canonical_key_from_parts(
                            host or str(rep.get("host") or ""),
                            str(rep.get("repo") or repo),
                            str(rep.get("url") or ""),
                        )
                        mod_keys.add(self.memory._norm_repo_key(rk))
                except Exception:
                    continue

            entries = self.memory.list_ledger_entries(status="active", limit=300)
            targets = [
                e for e in entries
                if self.memory._norm_repo_key(e.repo_key) not in mod_keys
                and not self.memory.has_resumed_once(f"{claim_prefix}:{e.repo_key}")
            ]
            if not targets:
                return

            def _prio(entry: Any) -> tuple[int, str]:
                rk = (entry.repo_key or "").lower()
                for idx, needle in enumerate(priority_order):
                    if needle in rk:
                        return (idx, rk)
                return (len(priority_order), rk)

            targets.sort(key=_prio)
            logger.info(
                "Full 16GB fidelity-v3 backfill (%s): refreshing %d/%d active non-mod ledger entries (concurrency=4)",
                claim_prefix,
                len(targets),
                len(entries),
            )
            extra_anchors = self.memory.list_anchors()
            sem = asyncio.Semaphore(4)

            async def _run_one(entry: Any) -> None:
                spec = (entry.url or entry.display_repo or "").strip()
                if not spec:
                    return
                # INVARIANT: claim per-repo AFTER validation completes so a mid-batch redeploy
                # resumes remaining repos instead of silently skipping the batch.
                repo_claim = f"{claim_prefix}:{entry.repo_key}"
                async with sem:
                    try:
                        report = await self.validator.validate(
                            spec,
                            channel_id="",
                            deep=True,
                            deepseek=self.deepseek,
                            extra_anchors=extra_anchors,
                            allow_mod_scans=False,
                        )
                        self.memory.claim_resumed_once(repo_claim)
                        logger.info(
                            "16GB fidelity-v3 backfill done for %s: fidelity=%s settings=%d err=%s",
                            entry.repo_key,
                            report.fidelity_score,
                            len(report.default_settings or []),
                            bool(report.error),
                        )
                    except Exception:
                        logger.exception("16GB fidelity-v3 backfill failed for %s", entry.repo_key)

            await asyncio.gather(*(_run_one(entry) for entry in targets))
        except Exception:
            logger.exception("backfill_fidelity_16gb failed")


    async def qa_harvest_loop(self) -> None:
        """Daily background task harvesting toxicity-filtered PortWatch mod Q&A into `learned_qa`."""
        try:
            await asyncio.sleep(90.0)
            while True:
                try:
                    last_ts = self.memory.latest_learned_qa_ts(PORTWATCH_GUILD_ID)
                    age_hours = (time.time() - last_ts) / 3600.0 if last_ts else 999.0
                    if age_hours >= 12.0 and self.deepseek.enabled:
                        stats = await harvest_portwatch_qa(
                            fluxer=self.fluxer,
                            memory=self.memory,
                            deepseek=self.deepseek,
                            guild_id=PORTWATCH_GUILD_ID,
                            hours=24.0,
                            owner_id=self.admin.owner_id or "",
                        )
                        logger.info("Scheduled 24h PortWatch Q&A harvest finished: %s", stats)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Scheduled 24h PortWatch Q&A harvest failed")
                await asyncio.sleep(24 * 3600.0)
        except asyncio.CancelledError:
            pass


async def _amain() -> None:
    cfg = Config.from_env()
    bot = AxionBot(cfg)
    me = await bot.fluxer.get_me()
    logger.info(
        "Authenticated as %s (%s) | guild=%s | deepseek=%s | docs=%d",
        me.get("username"),
        me.get("id"),
        cfg.guild_id or "any",
        "enabled" if bot.deepseek.enabled else "disabled",
        len(bot.repo.list_docs()),
    )

    if cfg.guild_id:
        # Read once here; `_tier` tries again if this fails.
        bot.admin.owner_id = await bot.fluxer.get_owner_id(cfg.guild_id)
    logger.info("Server owner %s", "known" if bot.admin.owner_id else "NOT KNOWN: nobody has owner access yet")

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    from .web_dashboard import SubmissionManager, start_web_dashboard

    bot.submitter = SubmissionManager(bot.memory, bot.validator, bot.deepseek)
    web_server = None
    if os.environ.get("WEB_DASHBOARD_ENABLED", "1").strip().lower() not in ("0", "false", "no", "off"):
        web_server = await start_web_dashboard(
            bot.memory,
            validator=bot.validator,
            deepseek=bot.deepseek,
            fluxer=bot.fluxer,
            mod_log_channel_id=cfg.mod_log_channel_id,
            provenance=bot.provenance,
            submitter=bot.submitter,
        )

    resume_task = asyncio.create_task(bot.resume_pending_validations())
    qa_harvest_task = asyncio.create_task(bot.qa_harvest_loop())
    gw_task = asyncio.create_task(bot.fluxer.run_gateway(bot.handle_event))
    stop_task = asyncio.create_task(stop_event.wait())
    done, pending = await asyncio.wait({gw_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
    resume_task.cancel()
    qa_harvest_task.cancel()
    for task in pending:
        task.cancel()
    if web_server is not None:
        web_server.close()
        await web_server.wait_closed()
    await bot.close()


if __name__ == "__main__":
    asyncio.run(_amain())
