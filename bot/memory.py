"""
Persistent memory & per-channel conversation continuity store (SQLite).

Stored on the Railway persistent volume (/data/axion-memory.db) so the bot:
- Maintains multi-turn conversation continuity per channel/thread across restarts.
- Remembers durable community facts, decisions, and per-user preferences.
- Produces a deterministic, sorted community-memory prefix for DeepSeek prompt caching.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class ContributorLink:
    fluxer_user_id: str
    fluxer_username: str
    github_username: str
    link_code_prefix: str
    linked_at: int


@dataclass(frozen=True)
class MemoryEntry:
    scope: str
    key: str
    content: str
    author_id: str
    updated_at: int


class MemoryStore:
    """SQLite-backed long-term memory and conversation history."""

    def __init__(self, db_path: str) -> None:
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS memories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scope TEXT NOT NULL,
                key TEXT NOT NULL,
                content TEXT NOT NULL,
                author_id TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(scope, key)
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS conversation_turns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                channel_id TEXT NOT NULL,
                role TEXT NOT NULL,
                author_name TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_turns_channel_id ON conversation_turns (channel_id, id)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS contributor_links (
                fluxer_user_id TEXT PRIMARY KEY,
                fluxer_username TEXT NOT NULL,
                github_username TEXT NOT NULL UNIQUE,
                link_code_hash TEXT NOT NULL,
                link_code_prefix TEXT NOT NULL,
                linked_at INTEGER NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # --- Conversation Continuity ---

    def append_turn(self, channel_id: str, role: str, author_name: str, content: str) -> None:
        """Persist a single user or assistant turn and prune older turns beyond 40/channel."""
        now = int(time.time())
        self._conn.execute(
            "INSERT INTO conversation_turns (channel_id, role, author_name, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (channel_id, role, author_name[:80], content[:8000], now),
        )
        self._conn.execute(
            """
            DELETE FROM conversation_turns
            WHERE channel_id = ?
              AND id NOT IN (
                  SELECT id FROM conversation_turns
                  WHERE channel_id = ?
                  ORDER BY id DESC
                  LIMIT 40
              )
            """,
            (channel_id, channel_id),
        )
        self._conn.commit()

    def get_recent_turns(self, channel_id: str, limit: int = 12) -> list[dict[str, str]]:
        """Return recent conversation turns in chronological order for LLM context."""
        rows = self._conn.execute(
            """
            SELECT role, author_name, content FROM (
                SELECT id, role, author_name, content
                FROM conversation_turns
                WHERE channel_id = ?
                ORDER BY id DESC
                LIMIT ?
            ) ORDER BY id ASC
            """,
            (channel_id, limit),
        ).fetchall()
        turns: list[dict[str, str]] = []
        for role, author_name, content in rows:
            if role == "user":
                turns.append({"role": "user", "content": f"[{author_name}]: {content}"})
            else:
                turns.append({"role": "assistant", "content": content})
        return turns

    # --- Durable Long-Term Memory ---

    def remember(self, scope: str, key: str, content: str, author_id: str) -> None:
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO memories (scope, key, content, author_id, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(scope, key) DO UPDATE SET
                content = excluded.content,
                author_id = excluded.author_id,
                updated_at = excluded.updated_at
            """,
            (scope.strip().lower(), key.strip().lower()[:100], content.strip()[:1200], author_id, now),
        )
        self._conn.commit()

    def forget(self, scope: str, key: str) -> bool:
        cur = self._conn.execute(
            "DELETE FROM memories WHERE scope = ? AND key = ?",
            (scope.strip().lower(), key.strip().lower()),
        )
        self._conn.commit()
        return cur.rowcount > 0

    def recall(self, query: str = "", scope: str | None = None, limit: int = 8) -> list[MemoryEntry]:
        """Search memories by keyword across key and content."""
        terms = [t.lower() for t in query.split() if len(t) >= 2]
        if scope:
            rows = self._conn.execute(
                "SELECT scope, key, content, author_id, updated_at FROM memories WHERE scope = ? ORDER BY updated_at DESC",
                (scope.strip().lower(),),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT scope, key, content, author_id, updated_at FROM memories ORDER BY updated_at DESC"
            ).fetchall()

        results: list[tuple[int, MemoryEntry]] = []
        for r in rows:
            entry = MemoryEntry(*r)
            if not terms:
                results.append((1, entry))
                continue
            hay = f"{entry.key} {entry.content}".lower()
            score = sum(1 for t in terms if t in hay)
            if score > 0:
                results.append((score, entry))
        results.sort(key=lambda item: (-item[0], -item[1].updated_at))
        return [e for _, e in results[:limit]]

    def format_community_memory_block(self, limit: int = 12) -> str:
        """
        Return a deterministically sorted block of community-scoped memories.
        Sorting by key stabilizes the prompt prefix to maximize DeepSeek token caching.
        """
        rows = self._conn.execute(
            "SELECT key, content FROM memories WHERE scope = 'community' ORDER BY key ASC LIMIT ?",
            (limit,),
        ).fetchall()
        if not rows:
            return "(no saved community facts yet)"
        return "\n".join(f"- **{k}**: {v}" for k, v in rows)

    # --- Contributor Kit <-> Fluxer Member Linking ---

    def create_or_rotate_link(
        self, fluxer_user_id: str, fluxer_username: str, github_username: str
    ) -> tuple[ContributorLink, str]:
        """
        Bind a Fluxer server member to a GitHub username and mint a fresh
        AXION-XXXX-XXXX Contributor Kit link code (only the SHA-256 hash is stored).
        """
        gh = github_username.strip().lstrip("@")
        raw_code = f"AXION-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        prefix = raw_code[:10] + "…"
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO contributor_links
                (fluxer_user_id, fluxer_username, github_username, link_code_hash, link_code_prefix, linked_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(fluxer_user_id) DO UPDATE SET
                fluxer_username = excluded.fluxer_username,
                github_username = excluded.github_username,
                link_code_hash = excluded.link_code_hash,
                link_code_prefix = excluded.link_code_prefix,
                linked_at = excluded.linked_at
            """,
            (fluxer_user_id, fluxer_username[:80], gh[:60], code_hash, prefix, now),
        )
        self._conn.commit()
        return ContributorLink(fluxer_user_id, fluxer_username[:80], gh[:60], prefix, now), raw_code

    def get_link_by_fluxer(self, fluxer_user_id: str) -> ContributorLink | None:
        row = self._conn.execute(
            "SELECT fluxer_user_id, fluxer_username, github_username, link_code_prefix, linked_at "
            "FROM contributor_links WHERE fluxer_user_id = ?",
            (fluxer_user_id,),
        ).fetchone()
        return ContributorLink(*row) if row else None

    def get_link_by_github(self, github_username: str) -> ContributorLink | None:
        gh = github_username.strip().lstrip("@")
        row = self._conn.execute(
            "SELECT fluxer_user_id, fluxer_username, github_username, link_code_prefix, linked_at "
            "FROM contributor_links WHERE LOWER(github_username) = LOWER(?)",
            (gh,),
        ).fetchone()
        return ContributorLink(*row) if row else None

    def list_contributor_links(self, limit: int = 30) -> list[ContributorLink]:
        rows = self._conn.execute(
            "SELECT fluxer_user_id, fluxer_username, github_username, link_code_prefix, linked_at "
            "FROM contributor_links ORDER BY linked_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [ContributorLink(*r) for r in rows]
