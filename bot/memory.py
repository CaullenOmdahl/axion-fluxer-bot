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
from typing import Any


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
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path, timeout=5.0)
        # INVARIANT (sqlite-wal-durability): enable WAL + busy_timeout so concurrent readers
        # and Railway restarts never fail with `database is locked` or corrupt the rollback journal.
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._conn.execute("PRAGMA busy_timeout = 5000")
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
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS validator_anchors (
                label TEXT PRIMARY KEY COLLATE NOCASE,
                repo_slug TEXT NOT NULL,
                added_by TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS validation_cache (
                cache_key TEXT PRIMARY KEY,
                scope_key TEXT NOT NULL,
                host TEXT NOT NULL,
                repo TEXT NOT NULL,
                branch TEXT NOT NULL,
                head_sha TEXT NOT NULL,
                payload TEXT NOT NULL,
                stored_at INTEGER NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_validation_cache_scope "
            "ON validation_cache (scope_key, stored_at DESC)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS repo_ledger (
                repo_key TEXT PRIMARY KEY,
                display_repo TEXT NOT NULL,
                host TEXT NOT NULL,
                url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                last_verdict TEXT NOT NULL DEFAULT '',
                last_fidelity INTEGER,
                last_dmca_risk INTEGER,
                last_novel_pct REAL,
                last_license TEXT NOT NULL DEFAULT '',
                last_branch TEXT NOT NULL DEFAULT '',
                last_head_sha TEXT NOT NULL DEFAULT '',
                last_validated_at INTEGER NOT NULL DEFAULT 0,
                validation_count INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS repo_relocations (
                from_repo_key TEXT NOT NULL,
                to_repo_key TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT 'relocated',
                added_by TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                PRIMARY KEY (from_repo_key, to_repo_key)
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_repo_relocations_to ON repo_relocations (to_repo_key)"
        )
        # Durable queue of in-flight `!validate` placeholder messages so a container restart
        # automatically resumes and replaces them instead of leaving stranded "Checking..." text.
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_validations (
                message_id TEXT PRIMARY KEY,
                channel_id TEXT NOT NULL,
                guild_id TEXT NOT NULL DEFAULT '',
                repo_spec TEXT NOT NULL,
                mode TEXT NOT NULL DEFAULT '',
                dev_mode INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )
            """
        )
        # Cached AI merge/keep-separate decisions for same-name / same-developer repo pairs.
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS repo_merge_decisions (
                pair_key TEXT PRIMARY KEY,
                repo_a TEXT NOT NULL,
                repo_b TEXT NOT NULL,
                sha_a TEXT NOT NULL DEFAULT '',
                sha_b TEXT NOT NULL DEFAULT '',
                match_kind TEXT NOT NULL,
                decision TEXT NOT NULL,
                canonical_key TEXT NOT NULL DEFAULT '',
                merged_key TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                decided_at INTEGER NOT NULL
            )
            """
        )
        # Live-editable quick-answer macros (`!answer` / `!a`) so moderators can add or update
        # recurring FAQ/policy responses without redeploying the bot.
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS answer_macros (
                slug TEXT PRIMARY KEY COLLATE NOCASE,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            )
            """
        )
        # Self-reinforcing Q&A knowledge base harvested every 24h from verified moderator/staff
        # replies (passed through a DeepSeek anti-toxicity & shitpost filter before storage).
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS learned_qa (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id TEXT NOT NULL,
                topic TEXT NOT NULL,
                question TEXT NOT NULL,
                answer TEXT NOT NULL,
                source_author TEXT NOT NULL DEFAULT '',
                source_msg_id TEXT NOT NULL UNIQUE,
                confidence TEXT NOT NULL DEFAULT 'medium',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_learned_qa_guild_updated ON learned_qa (guild_id, updated_at DESC)"
        )
        # Human-reviewed web report disputes (comments never enter any scoring LLM prompt).
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS repo_disputes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repo_key TEXT NOT NULL,
                display_repo TEXT NOT NULL,
                category TEXT NOT NULL,
                location TEXT NOT NULL DEFAULT '',
                comment TEXT NOT NULL,
                ip_hash TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                recheck_job_id TEXT NOT NULL DEFAULT '',
                recheck_summary TEXT NOT NULL DEFAULT '',
                resolution_note TEXT NOT NULL DEFAULT '',
                resolved_by TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                resolved_at INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_repo_disputes_status ON repo_disputes (status, created_at DESC)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_repo_disputes_repo ON repo_disputes (repo_key, status)"
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # --- Durable In-Flight Validation Recovery ---

    def add_pending_validation(
        self,
        *,
        message_id: str,
        channel_id: str,
        guild_id: str,
        repo_spec: str,
        mode: str = "",
        dev_mode: bool = False,
    ) -> None:
        """Record an in-flight `!validate` placeholder so restarts can finish replacing it."""
        self._conn.execute(
            """
            INSERT OR REPLACE INTO pending_validations
                (message_id, channel_id, guild_id, repo_spec, mode, dev_mode, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (message_id, channel_id, guild_id or "", repo_spec, mode or "", int(bool(dev_mode)), int(time.time())),
        )
        self._conn.commit()

    def has_resumed_once(self, message_id: str) -> bool:
        """Return True if a one-shot recovery marker has already been recorded."""
        row = self._conn.execute(
            "SELECT 1 FROM memories WHERE scope = 'system' AND key = ?",
            (f"resumed_once:{message_id}",),
        ).fetchone()
        return row is not None

    def claim_resumed_once(self, message_id: str) -> bool:
        """Atomically record a one-shot recovery marker; returns True only on the first call."""
        cur = self._conn.execute(
            """
            INSERT OR IGNORE INTO memories (scope, key, content, author_id, updated_at)
            VALUES ('system', ?, '1', 'system', ?)
            """,
            (f"resumed_once:{message_id}", int(time.time())),
        )
        self._conn.commit()
        return cur.rowcount > 0

    def remove_pending_validation(self, message_id: str) -> None:
        """Clear a completed or abandoned pending validation row."""
        self._conn.execute("DELETE FROM pending_validations WHERE message_id = ?", (message_id,))
        self._conn.commit()

    def list_pending_validations(self, *, max_age_secs: int = 3600) -> list[dict[str, Any]]:
        """Return recent pending validations (pruning stale entries older than `max_age_secs`)."""
        cutoff = int(time.time()) - max_age_secs
        self._conn.execute("DELETE FROM pending_validations WHERE created_at < ?", (cutoff,))
        self._conn.commit()
        rows = self._conn.execute(
            """
            SELECT message_id, channel_id, guild_id, repo_spec, mode, dev_mode, created_at
            FROM pending_validations
            ORDER BY created_at ASC
            """
        ).fetchall()
        return [
            {
                "message_id": str(r[0]),
                "channel_id": str(r[1]),
                "guild_id": str(r[2]),
                "repo_spec": str(r[3]),
                "mode": str(r[4]),
                "dev_mode": bool(r[5]),
                "created_at": int(r[6]),
            }
            for r in rows
        ]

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

    # --- Validator Anchor Repos ---

    def list_anchors(self) -> list[tuple[str, str]]:
        """Return custom `(label, repo_slug)` anchor repos sorted by label."""
        rows = self._conn.execute(
            "SELECT label, repo_slug FROM validator_anchors ORDER BY LOWER(label)"
        ).fetchall()
        return [(str(r[0]), str(r[1])) for r in rows]

    def upsert_anchor(self, label: str, repo_slug: str, added_by: str) -> None:
        """Add or update a custom validator anchor repository."""
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO validator_anchors (label, repo_slug, added_by, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(label) DO UPDATE SET
                repo_slug = excluded.repo_slug,
                added_by = excluded.added_by,
                created_at = excluded.created_at
            """,
            (label.strip()[:32], repo_slug.strip()[:140], added_by[:80], now),
        )
        self._conn.commit()

    def remove_anchor(self, label: str) -> bool:
        """Remove a custom anchor by label (case-insensitive). Returns True if deleted."""
        cur = self._conn.execute(
            "DELETE FROM validator_anchors WHERE LOWER(label) = LOWER(?)",
            (label.strip(),),
        )
        self._conn.commit()
        return cur.rowcount > 0

    # --- Validator Result Cache ---

    # Rows never expire: the validator decides from their content whether they still apply.
    # `stored_at` is the time of last use, so the size limit drops results nobody asks for.

    def get_validation_cache(self, cache_key: str) -> str | None:
        """Return the payload for one exact cache key and mark it as used."""
        row = self._conn.execute(
            "SELECT payload FROM validation_cache WHERE cache_key = ?", (cache_key,)
        ).fetchone()
        if not row:
            return None
        self._conn.execute(
            "UPDATE validation_cache SET stored_at = ? WHERE cache_key = ?", (int(time.time()), cache_key)
        )
        self._conn.commit()
        return str(row[0])

    def get_latest_validation_cache(self, scope_key: str, *, exclude_head_sha: str) -> tuple[str, str] | None:
        """Return the last used `(head_sha, payload)` for another commit of the same repo and options."""
        row = self._conn.execute(
            """
            SELECT head_sha, payload
            FROM validation_cache
            WHERE scope_key = ? AND head_sha <> ?
            ORDER BY stored_at DESC, rowid DESC
            LIMIT 1
            """,
            (scope_key, exclude_head_sha.lower()),
        ).fetchone()
        return (str(row[0]), str(row[1])) if row else None

    def put_validation_cache(
        self,
        *,
        cache_key: str,
        scope_key: str,
        host: str,
        repo: str,
        branch: str,
        head_sha: str,
        payload: str,
        max_entries: int,
    ) -> None:
        """Store a validation result and drop the least recently used ones above the limit."""
        self._conn.execute(
            """
            INSERT INTO validation_cache
                (cache_key, scope_key, host, repo, branch, head_sha, payload, stored_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                branch = excluded.branch,
                payload = excluded.payload,
                stored_at = excluded.stored_at
            """,
            (cache_key, scope_key, host, repo, branch, head_sha, payload, int(time.time())),
        )
        self._conn.execute(
            """
            DELETE FROM validation_cache
            WHERE cache_key NOT IN (
                SELECT cache_key FROM (
                    SELECT
                        cache_key,
                        stored_at,
                        rowid,
                        ROW_NUMBER() OVER (
                            PARTITION BY LOWER(host), LOWER(repo)
                            ORDER BY stored_at DESC, rowid DESC
                        ) AS rn
                    FROM validation_cache
                )
                ORDER BY (rn = 1) DESC, stored_at DESC, rowid DESC
                LIMIT ?
            )
            """,
            (max_entries,),
        )
        self._conn.commit()

    def iter_validation_cache_rows(self) -> list[tuple[str, str, str, str, str, int]]:
        """Return `(host, repo, branch, head_sha, payload, stored_at)` newest-first for ledger backfill."""
        rows = self._conn.execute(
            """
            SELECT host, repo, branch, head_sha, payload, stored_at
            FROM validation_cache
            ORDER BY stored_at DESC, rowid DESC
            """
        ).fetchall()
        return [(str(r[0]), str(r[1]), str(r[2]), str(r[3]), str(r[4]), int(r[5])) for r in rows]

    def iter_validation_cache_entries(self) -> list[tuple[str, str, str, str, str, str, int]]:
        """Return `(cache_key, host, repo, branch, head_sha, payload, stored_at)` newest-first.

        Used by lightweight metadata backfills that enrich cached `ValidationReport` payloads in
        place without changing `stored_at`, `validation_count`, or `last_validated_at`.
        """
        rows = self._conn.execute(
            """
            SELECT cache_key, host, repo, branch, head_sha, payload, stored_at
            FROM validation_cache
            ORDER BY stored_at DESC, rowid DESC
            """
        ).fetchall()
        return [
            (str(r[0]), str(r[1]), str(r[2]), str(r[3]), str(r[4]), str(r[5]), int(r[6]))
            for r in rows
        ]

    def update_validation_cache_payload(self, cache_key: str, payload: str) -> bool:
        """Overwrite `payload` for an existing `cache_key` while preserving `stored_at` and LRU order."""
        cur = self._conn.execute(
            "UPDATE validation_cache SET payload = ? WHERE cache_key = ?",
            (payload, cache_key),
        )
        self._conn.commit()
        return bool(cur.rowcount)

    # --- Repository Validation Ledger & Cross-Repo Relocations ---

    @staticmethod
    def _norm_repo_key(repo_key: str) -> str:
        """Lowercase host/slug keys while preserving case-sensitive Base58 Radicle RIDs."""
        key = (repo_key or "").strip()
        if key.lower().startswith("radicle://"):
            rest = key[len("radicle://"):]
            seed, _, rid = rest.partition("/")
            return f"radicle://{seed.lower()}/{rid.removeprefix('rad:')}"
        return key.lower()

    @staticmethod
    def _row_to_ledger(row: tuple) -> Any:
        from .repo_ledger import LedgerEntry
        return LedgerEntry(
            repo_key=str(row[0]),
            display_repo=str(row[1]),
            host=str(row[2]),
            url=str(row[3]),
            status=str(row[4]),
            last_verdict=str(row[5]),
            last_fidelity=int(row[6]) if row[6] is not None else None,
            last_dmca_risk=int(row[7]) if row[7] is not None else None,
            last_novel_pct=float(row[8]) if row[8] is not None else None,
            last_license=str(row[9]),
            last_branch=str(row[10]),
            last_head_sha=str(row[11]),
            last_validated_at=int(row[12]),
            validation_count=int(row[13]),
            notes=str(row[14]),
            updated_at=int(row[15]),
        )

    def record_ledger_validation(
        self,
        *,
        repo_key: str,
        display_repo: str,
        host: str,
        url: str,
        verdict: str,
        fidelity: int | None,
        dmca_risk: int | None,
        novel_pct: float | None,
        license_spdx: str,
        branch: str,
        head_sha: str,
        validated_at: int | None = None,
    ) -> None:
        """Upsert a repository into `repo_ledger` after a completed validation."""
        now = int(time.time())
        ts = int(validated_at) if validated_at is not None else now
        self._conn.execute(
            """
            INSERT INTO repo_ledger (
                repo_key, display_repo, host, url, status,
                last_verdict, last_fidelity, last_dmca_risk, last_novel_pct,
                last_license, last_branch, last_head_sha,
                last_validated_at, validation_count, notes, updated_at
            ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, 1, '', ?)
            ON CONFLICT(repo_key) DO UPDATE SET
                display_repo = excluded.display_repo,
                host = excluded.host,
                url = CASE WHEN excluded.url <> '' THEN excluded.url ELSE repo_ledger.url END,
                status = CASE
                    WHEN repo_ledger.status IN ('dmca_removed', 'relocated', 'archived') THEN repo_ledger.status
                    ELSE 'active'
                END,
                last_verdict = excluded.last_verdict,
                last_fidelity = excluded.last_fidelity,
                last_dmca_risk = excluded.last_dmca_risk,
                last_novel_pct = excluded.last_novel_pct,
                last_license = excluded.last_license,
                last_branch = excluded.last_branch,
                last_head_sha = excluded.last_head_sha,
                last_validated_at = excluded.last_validated_at,
                validation_count = repo_ledger.validation_count + 1,
                updated_at = excluded.updated_at
            """,
            (
                self._norm_repo_key(repo_key), display_repo, host.lower(), url,
                verdict, fidelity, dmca_risk, novel_pct,
                license_spdx, branch, head_sha, ts, now,
            ),
        )
        self._conn.commit()

    def set_ledger_status(
        self,
        *,
        repo_key: str,
        display_repo: str,
        host: str,
        url: str,
        status: str,
        notes: str = "",
    ) -> None:
        """Create or update a repository's lifecycle state in `repo_ledger` without erasing past scores."""
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO repo_ledger (
                repo_key, display_repo, host, url, status, notes, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(repo_key) DO UPDATE SET
                display_repo = CASE WHEN excluded.display_repo <> '' THEN excluded.display_repo ELSE repo_ledger.display_repo END,
                url = CASE WHEN excluded.url <> '' THEN excluded.url ELSE repo_ledger.url END,
                status = excluded.status,
                notes = CASE WHEN excluded.notes <> '' THEN excluded.notes ELSE repo_ledger.notes END,
                updated_at = excluded.updated_at
            """,
            (self._norm_repo_key(repo_key), display_repo, host.lower(), url, status, notes[:1000], now),
        )
        self._conn.commit()

    def get_ledger_entry(self, repo_key: str) -> Any | None:
        """Return one `LedgerEntry` by canonical `repo_key`, or `None`."""
        row = self._conn.execute(
            """
            SELECT repo_key, display_repo, host, url, status,
                   last_verdict, last_fidelity, last_dmca_risk, last_novel_pct,
                   last_license, last_branch, last_head_sha,
                   last_validated_at, validation_count, notes, updated_at
            FROM repo_ledger WHERE repo_key = ?
            """,
            (self._norm_repo_key(repo_key),),
        ).fetchone()
        return self._row_to_ledger(row) if row else None

    def list_ledger_entries(self, *, status: str = "", limit: int = 50) -> list[Any]:
        """List tracked repos newest-updated first, optionally filtered by `status`."""
        if status:
            rows = self._conn.execute(
                """
                SELECT repo_key, display_repo, host, url, status,
                       last_verdict, last_fidelity, last_dmca_risk, last_novel_pct,
                       last_license, last_branch, last_head_sha,
                       last_validated_at, validation_count, notes, updated_at
                FROM repo_ledger WHERE status = ?
                ORDER BY updated_at DESC LIMIT ?
                """,
                (status, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT repo_key, display_repo, host, url, status,
                       last_verdict, last_fidelity, last_dmca_risk, last_novel_pct,
                       last_license, last_branch, last_head_sha,
                       last_validated_at, validation_count, notes, updated_at
                FROM repo_ledger
                ORDER BY updated_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [self._row_to_ledger(r) for r in rows]

    def purge_nonexistent_ledger_entries(self) -> list[str]:
        """Remove unvalidated nonexistent/unreachable/private stub rows from `repo_ledger`.

        INVARIANT (reject-nonexistent-only-accept-dmca): repositories that never existed or were
        never successfully validated must not sit in the ledger unless they are `dmca_removed`.
        """
        rows = self._conn.execute(
            """
            SELECT repo_key FROM repo_ledger
            WHERE status IN ('unreachable', 'private')
              AND validation_count = 0
              AND last_validated_at = 0
            """
        ).fetchall()
        keys = [str(r[0]) for r in rows if r and r[0]]
        if not keys:
            return []
        placeholders = ",".join("?" for _ in keys)
        self._conn.execute(f"DELETE FROM repo_ledger WHERE repo_key IN ({placeholders})", keys)
        self._conn.execute(
            f"DELETE FROM repo_relocations WHERE from_repo_key IN ({placeholders}) OR to_repo_key IN ({placeholders})",
            [*keys, *keys],
        )
        self._conn.commit()
        return keys

    def get_merge_decision(self, pair_key: str) -> dict[str, Any] | None:
        """Return a cached AI merge decision for `pair_key`, or `None`."""
        row = self._conn.execute(
            """
            SELECT pair_key, repo_a, repo_b, sha_a, sha_b, match_kind,
                   decision, canonical_key, merged_key, reason, decided_at
            FROM repo_merge_decisions WHERE pair_key = ?
            """,
            ((pair_key or "").strip().lower(),),
        ).fetchone()
        if not row:
            return None
        return {
            "pair_key": str(row[0]),
            "repo_a": str(row[1]),
            "repo_b": str(row[2]),
            "sha_a": str(row[3]),
            "sha_b": str(row[4]),
            "match_kind": str(row[5]),
            "decision": str(row[6]),
            "canonical_key": str(row[7]),
            "merged_key": str(row[8]),
            "reason": str(row[9]),
            "decided_at": int(row[10]),
        }

    def save_merge_decision(
        self,
        *,
        pair_key: str,
        repo_a: str,
        repo_b: str,
        sha_a: str,
        sha_b: str,
        match_kind: str,
        decision: str,
        canonical_key: str = "",
        merged_key: str = "",
        reason: str = "",
    ) -> None:
        """Persist an AI merge / keep-separate decision for one repo pair."""
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO repo_merge_decisions (
                pair_key, repo_a, repo_b, sha_a, sha_b, match_kind,
                decision, canonical_key, merged_key, reason, decided_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(pair_key) DO UPDATE SET
                sha_a = excluded.sha_a,
                sha_b = excluded.sha_b,
                match_kind = excluded.match_kind,
                decision = excluded.decision,
                canonical_key = excluded.canonical_key,
                merged_key = excluded.merged_key,
                reason = excluded.reason,
                decided_at = excluded.decided_at
            """,
            (
                (pair_key or "").strip().lower(),
                self._norm_repo_key(repo_a),
                self._norm_repo_key(repo_b),
                sha_a,
                sha_b,
                match_kind,
                decision,
                self._norm_repo_key(canonical_key) if canonical_key else "",
                self._norm_repo_key(merged_key) if merged_key else "",
                reason[:500],
                now,
            ),
        )
        self._conn.commit()

    # --- Public Report Disputes (Zero-LLM Comment Queue) ---

    @staticmethod
    def _row_to_dispute(row: tuple[Any, ...]) -> dict[str, Any]:
        return {
            "id": int(row[0]),
            "repo_key": str(row[1]),
            "display_repo": str(row[2]),
            "category": str(row[3]),
            "location": str(row[4]),
            "comment": str(row[5]),
            "ip_hash": str(row[6]),
            "status": str(row[7]),
            "recheck_job_id": str(row[8]),
            "recheck_summary": str(row[9]),
            "resolution_note": str(row[10]),
            "resolved_by": str(row[11]),
            "created_at": int(row[12]),
            "resolved_at": int(row[13]),
        }

    def create_dispute(
        self,
        *,
        repo_key: str,
        display_repo: str,
        category: str,
        location: str,
        comment: str,
        ip_hash: str,
        recheck_job_id: str = "",
        created_at: int | None = None,
    ) -> int:
        """Persist a new public report dispute and return its integer ID."""
        ts = int(created_at) if created_at is not None else int(time.time())
        cur = self._conn.execute(
            """
            INSERT INTO repo_disputes (
                repo_key, display_repo, category, location, comment, ip_hash,
                status, recheck_job_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)
            """,
            (
                self._norm_repo_key(repo_key),
                display_repo[:200],
                category[:40],
                location[:180],
                comment[:500],
                ip_hash[:64],
                recheck_job_id[:64],
                ts,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def has_open_dispute(self, repo_key: str, ip_hash: str) -> bool:
        """True when `ip_hash` already has an open dispute for `repo_key`."""
        row = self._conn.execute(
            "SELECT 1 FROM repo_disputes WHERE repo_key = ? AND ip_hash = ? AND status = 'open' LIMIT 1",
            (self._norm_repo_key(repo_key), ip_hash[:64]),
        ).fetchone()
        return row is not None

    def last_dispute_recheck_at(self, repo_key: str) -> int:
        """Timestamp of the most recent blind re-check triggered by a dispute for `repo_key`, or 0."""
        row = self._conn.execute(
            """
            SELECT MAX(created_at) FROM repo_disputes
            WHERE repo_key = ? AND recheck_job_id <> ''
            """,
            (self._norm_repo_key(repo_key),),
        ).fetchone()
        return int(row[0] or 0) if row else 0

    def get_dispute(self, dispute_id: int) -> dict[str, Any] | None:
        """Return one dispute by ID, or `None`."""
        row = self._conn.execute(
            """
            SELECT id, repo_key, display_repo, category, location, comment, ip_hash,
                   status, recheck_job_id, recheck_summary, resolution_note,
                   resolved_by, created_at, resolved_at
            FROM repo_disputes WHERE id = ?
            """,
            (int(dispute_id),),
        ).fetchone()
        return self._row_to_dispute(row) if row else None

    def list_disputes(
        self,
        *,
        status: str = "open",
        repo_key: str = "",
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """List stored disputes newest-first, optionally filtered by status and/or repo_key."""
        clauses: list[str] = []
        params: list[Any] = []
        if status and status.lower() != "all":
            clauses.append("status = ?")
            params.append(status.lower())
        if repo_key:
            clauses.append("repo_key = ?")
            params.append(self._norm_repo_key(repo_key))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 100)))
        rows = self._conn.execute(
            f"""
            SELECT id, repo_key, display_repo, category, location, comment, ip_hash,
                   status, recheck_job_id, recheck_summary, resolution_note,
                   resolved_by, created_at, resolved_at
            FROM repo_disputes {where}
            ORDER BY created_at DESC, id DESC LIMIT ?
            """,
            params,
        ).fetchall()
        return [self._row_to_dispute(r) for r in rows]

    def update_dispute_recheck(self, dispute_id: int, *, recheck_job_id: str = "", recheck_summary: str = "") -> None:
        """Attach blind re-check job ID and/or outcome summary to a dispute."""
        self._conn.execute(
            """
            UPDATE repo_disputes
            SET recheck_job_id = CASE WHEN ? <> '' THEN ? ELSE recheck_job_id END,
                recheck_summary = CASE WHEN ? <> '' THEN ? ELSE recheck_summary END
            WHERE id = ?
            """,
            (recheck_job_id[:64], recheck_job_id[:64], recheck_summary[:500], recheck_summary[:500], int(dispute_id)),
        )
        self._conn.commit()

    def resolve_dispute(
        self,
        dispute_id: int,
        *,
        status: str,
        resolved_by: str,
        resolution_note: str = "",
    ) -> bool:
        """Mark a dispute `resolved`, `dismissed`, or `open`. Returns True if a row was updated."""
        st = status.strip().lower()
        if st not in ("open", "resolved", "dismissed"):
            return False
        now = int(time.time()) if st != "open" else 0
        cur = self._conn.execute(
            """
            UPDATE repo_disputes
            SET status = ?, resolved_by = ?, resolution_note = ?, resolved_at = ?
            WHERE id = ?
            """,
            (st, resolved_by[:120], resolution_note[:500], now, int(dispute_id)),
        )
        self._conn.commit()
        return cur.rowcount > 0

    def link_repo_relocation(
        self,
        *,
        from_key: str,
        from_display: str,
        from_host: str,
        from_url: str,
        to_key: str,
        to_display: str,
        to_host: str,
        to_url: str,
        reason: str,
        added_by: str,
    ) -> None:
        """Record a directed cross-repo relocation edge and ensure both repos exist in `repo_ledger`."""
        now = int(time.time())
        existing_from = self.get_ledger_entry(from_key)
        is_dmca = "dmca" in reason.lower() or (
            existing_from is not None and str(getattr(existing_from, "status", "")).lower() == "dmca_removed"
        )
        old_status = "dmca_removed" if is_dmca else "relocated"
        self.set_ledger_status(
            repo_key=from_key, display_repo=from_display, host=from_host, url=from_url,
            status=old_status, notes=f"Relocated to {to_key} ({reason})",
        )
        if self.get_ledger_entry(to_key) is None:
            self.set_ledger_status(
                repo_key=to_key, display_repo=to_display, host=to_host, url=to_url,
                status="active", notes=f"Relocated from {from_key} ({reason})",
            )
        self._conn.execute(
            """
            INSERT INTO repo_relocations (from_repo_key, to_repo_key, reason, added_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(from_repo_key, to_repo_key) DO UPDATE SET
                reason = excluded.reason,
                added_by = excluded.added_by,
                created_at = excluded.created_at
            """,
            (self._norm_repo_key(from_key), self._norm_repo_key(to_key), reason[:80], added_by, now),
        )
        self._conn.commit()

    def unlink_repo_relocation(self, from_key: str, to_key: str) -> bool:
        """Remove a directed cross-repo relocation edge. Returns True if deleted."""
        cur = self._conn.execute(
            "DELETE FROM repo_relocations WHERE from_repo_key = ? AND to_repo_key = ?",
            (self._norm_repo_key(from_key), self._norm_repo_key(to_key)),
        )
        self._conn.commit()
        return cur.rowcount > 0

    def list_relocations_map(self) -> dict[str, list[Any]]:
        """Return `{from_repo_key: [RelocationEdge, ...]}` for all recorded relocations."""
        from .repo_ledger import RelocationEdge
        rows = self._conn.execute(
            "SELECT from_repo_key, to_repo_key, reason, added_by, created_at FROM repo_relocations ORDER BY created_at DESC"
        ).fetchall()
        out: dict[str, list[Any]] = {}
        for r in rows:
            edge = RelocationEdge(str(r[0]), str(r[1]), str(r[2]), str(r[3]), int(r[4]))
            out.setdefault(edge.from_repo_key, []).append(edge)
        return out

    def get_repo_lineage(self, repo_key: str) -> tuple[list[tuple[Any, Any | None]], list[tuple[Any, Any | None]]]:
        """Return `(predecessors, successors)` across transitive relocation chains (cycle-safe)."""
        from .repo_ledger import RelocationEdge
        key = self._norm_repo_key(repo_key)

        def _walk(direction: str) -> list[tuple[Any, Any | None]]:
            visited = {key}
            queue = [key]
            found: list[tuple[Any, Any | None]] = []
            while queue:
                cur = queue.pop(0)
                if direction == "prev":
                    rows = self._conn.execute(
                        "SELECT from_repo_key, to_repo_key, reason, added_by, created_at FROM repo_relocations WHERE to_repo_key = ?",
                        (cur,),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        "SELECT from_repo_key, to_repo_key, reason, added_by, created_at FROM repo_relocations WHERE from_repo_key = ?",
                        (cur,),
                    ).fetchall()
                for r in rows:
                    edge = RelocationEdge(str(r[0]), str(r[1]), str(r[2]), str(r[3]), int(r[4]))
                    nxt = edge.from_repo_key if direction == "prev" else edge.to_repo_key
                    if nxt in visited:
                        continue
                    visited.add(nxt)
                    found.append((edge, self.get_ledger_entry(nxt)))
                    queue.append(nxt)
            return found

        return _walk("prev"), _walk("next")

    # ------------------------------------------------------------------
    # Quick-answer macros (`!answer` / `!a`)
    # ------------------------------------------------------------------

    def upsert_answer_macro(self, slug: str, title: str, body: str, updated_by: str = "") -> None:
        """Create or update a live quick-answer macro by slug."""
        clean_slug = slug.strip().lower()
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO answer_macros (slug, title, body, updated_by, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(slug) DO UPDATE SET
                title = excluded.title,
                body = excluded.body,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at
            """,
            (clean_slug, title.strip()[:120], body.strip()[:1800], updated_by, now),
        )
        self._conn.commit()

    def delete_answer_macro(self, slug: str) -> bool:
        """Delete a custom/override quick-answer macro. Returns True if a row was deleted."""
        cur = self._conn.execute(
            "DELETE FROM answer_macros WHERE slug = ? COLLATE NOCASE",
            (slug.strip().lower(),),
        )
        self._conn.commit()
        return cur.rowcount > 0

    def list_answer_macros(self) -> list[dict[str, Any]]:
        """List all custom/override quick-answer macros stored in SQLite."""
        rows = self._conn.execute(
            "SELECT slug, title, body, updated_by, updated_at FROM answer_macros ORDER BY slug ASC"
        ).fetchall()
        return [
            {
                "slug": str(r[0]),
                "title": str(r[1]),
                "body": str(r[2]),
                "updated_by": str(r[3]),
                "updated_at": int(r[4]),
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Harvested moderator Q&A knowledge base (`learned_qa`)
    # ------------------------------------------------------------------

    def upsert_learned_qa(
        self,
        *,
        guild_id: str,
        topic: str,
        question: str,
        answer: str,
        source_author: str,
        source_msg_id: str,
        confidence: str = "medium",
    ) -> None:
        """Insert or update a distilled, toxicity-filtered moderator Q&A entry."""
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO learned_qa (
                guild_id, topic, question, answer, source_author, source_msg_id, confidence, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(source_msg_id) DO UPDATE SET
                topic = excluded.topic,
                question = excluded.question,
                answer = excluded.answer,
                confidence = excluded.confidence,
                updated_at = excluded.updated_at
            """,
            (
                guild_id,
                topic.strip().lower()[:60],
                question.strip()[:400],
                answer.strip()[:800],
                source_author.strip()[:80],
                source_msg_id.strip(),
                confidence.strip().lower()[:16],
                now,
                now,
            ),
        )
        self._conn.commit()

    def list_learned_qa(self, guild_id: str = "", *, limit: int = 40) -> list[dict[str, Any]]:
        """List recent distilled moderator Q&A entries (newest first)."""
        if guild_id:
            rows = self._conn.execute(
                """
                SELECT id, guild_id, topic, question, answer, source_author, source_msg_id, confidence, updated_at
                FROM learned_qa
                WHERE guild_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (guild_id, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT id, guild_id, topic, question, answer, source_author, source_msg_id, confidence, updated_at
                FROM learned_qa
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": int(r[0]),
                "guild_id": str(r[1]),
                "topic": str(r[2]),
                "question": str(r[3]),
                "answer": str(r[4]),
                "source_author": str(r[5]),
                "source_msg_id": str(r[6]),
                "confidence": str(r[7]),
                "updated_at": int(r[8]),
            }
            for r in rows
        ]

    def delete_learned_qa(self, qa_id: int) -> bool:
        """Delete one learned Q&A entry by ID."""
        cur = self._conn.execute("DELETE FROM learned_qa WHERE id = ?", (int(qa_id),))
        self._conn.commit()
        return cur.rowcount > 0

    def prune_stale_learned_qa(self, max_age_days: int = 14) -> int:
        """Remove learned Q&A entries older than `max_age_days` so stale drama expires."""
        cutoff = int(time.time()) - max(1, max_age_days) * 86400
        cur = self._conn.execute("DELETE FROM learned_qa WHERE updated_at < ?", (cutoff,))
        self._conn.commit()
        return int(cur.rowcount or 0)

    def latest_learned_qa_ts(self, guild_id: str = "") -> int:
        """Timestamp of the most recent learned_qa update (0 if empty)."""
        if guild_id:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(updated_at), 0) FROM learned_qa WHERE guild_id = ?", (guild_id,)
            ).fetchone()
        else:
            row = self._conn.execute("SELECT COALESCE(MAX(updated_at), 0) FROM learned_qa").fetchone()
        return int(row[0] or 0) if row else 0
