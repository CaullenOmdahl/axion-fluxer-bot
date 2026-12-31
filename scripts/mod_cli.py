#!/usr/bin/env python3
"""Read-only moderation investigation CLI for Portwatch & Axion.

Usage:
    python3 -m scripts.mod_cli brief --guild portwatch --hours 12
    python3 -m scripts.mod_cli dossier --guild portwatch --user EngineHook --hours 72
    python3 -m scripts.mod_cli timeline --guild portwatch --query EngineHook --hours 48
    python3 -m scripts.mod_cli audit --guild axion --hours 48

Reads `FLUXER_BOT_TOKEN` (and optional `FLUXER_API_BASE`, `MEMORY_DB_PATH`) from env.
Can be run locally or inside Railway via `railway ssh --service axion-fluxer-bot -- python3 -m scripts.mod_cli ...`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

from bot.fluxer_client import FluxerClient
from bot.memory import MemoryStore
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
)


async def _run(args: argparse.Namespace) -> int:
    token = os.environ.get("FLUXER_BOT_TOKEN", "").strip()
    if not token:
        print("Error: FLUXER_BOT_TOKEN environment variable is required.", file=sys.stderr)
        return 2
    api_base = os.environ.get("FLUXER_API_BASE", "https://api.fluxer.app/v1").rstrip("/")
    guild_id = resolve_guild_id(args.guild, default_guild_id=os.environ.get("FLUXER_GUILD_ID", ""))

    mem = None
    mem_path = os.environ.get("MEMORY_DB_PATH", "").strip()
    if mem_path and os.path.exists(mem_path):
        try:
            mem = MemoryStore(mem_path)
        except Exception:
            mem = None

    fluxer = FluxerClient(token, api_base)
    try:
        if args.cmd == "timeline":
            data = await mod_timeline(
                fluxer,
                guild_id,
                user=args.user,
                query=args.query,
                hours=args.hours,
                channel_filter=args.channel,
            )
            out = json.dumps(data, indent=2) if args.json else format_timeline(data, max_lines=args.limit)
        elif args.cmd == "dossier":
            data = await mod_dossier(fluxer, guild_id, args.user, hours=args.hours, memory=mem)
            out = json.dumps(data, indent=2) if args.json else format_dossier(data)
        elif args.cmd == "audit":
            data = await mod_audit(
                fluxer,
                guild_id,
                hours=args.hours,
                action=args.action,
                user=args.user,
                limit=args.limit,
            )
            out = json.dumps(data, indent=2) if args.json else format_audit(data, max_lines=args.limit)
        elif args.cmd == "brief":
            data = await mod_brief(fluxer, guild_id, hours=args.hours, memory=mem)
            out = json.dumps(data, indent=2) if args.json else format_brief(data)
        else:
            print(f"Unknown command: {args.cmd}", file=sys.stderr)
            return 2
        print(out)
        return 0
    finally:
        await fluxer.close()
        if mem is not None:
            mem.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only moderation investigation CLI (Portwatch + Axion)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name, help_text in (
        ("brief", "Morning / N-hour incident briefing"),
        ("dossier", "Full user dossier, message history, repos, and alt signals"),
        ("timeline", "Cross-channel chronological message timeline"),
        ("audit", "Guild audit log & active timeouts"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--guild", "-g", default="portwatch", help="portwatch | pw | axion | <guild_id>")
        p.add_argument("--hours", type=float, default=24.0 if name != "dossier" else 72.0, help="Lookback window in hours")
        p.add_argument("--json", action="store_true", help="Emit structured JSON")
        p.add_argument("--limit", type=int, default=30, help="Max lines/entries to display")
        if name == "dossier":
            p.add_argument("--user", "-u", required=True, help="User ID, username, or display name")
        elif name == "timeline":
            p.add_argument("--user", "-u", default=None, help="Filter by author ID/username")
            p.add_argument("--query", "-q", default=None, help="Substring/keyword/repo filter")
            p.add_argument("--channel", "-c", default=None, help="Optional channel name or ID filter")
        elif name == "audit":
            p.add_argument("--action", "-a", default=None, help="Filter by action name (e.g. BAN, KICK, DELETE)")
            p.add_argument("--user", "-u", default=None, help="Filter by actor or target user")

    args = parser.parse_args(argv)
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())
