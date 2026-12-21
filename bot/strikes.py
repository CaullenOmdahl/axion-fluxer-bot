"""
SQLite strike & moderation audit store for the Axion Fluxer Bot.

Tracks per-user strikes within a rolling 30-day window so repeat offenses
escalate predictably (Strike 1 warn -> Strike 2 1-hour timeout -> Strike 3 ban),
while severe warez offenses escalate immediately.
"""

from __future__ import annotations

import os
import sqlite3
import time
from dataclasses import dataclass

ROLLING_WINDOW_SECS = 30 * 24 * 3600


@dataclass(frozen=True)
class Escalation:
    """Computed enforcement action after recording a strike."""

    strike_count: int
    action: str  # "WARN" | "TIMEOUT_1H" | "BAN"


class StrikeStore:
    """Lightweight SQLite store for user strikes and moderation history."""

    def __init__(self, db_path: str) -> None:
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS strikes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                rule TEXT NOT NULL,
                reason TEXT NOT NULL,
                severity TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_strikes_user_time ON strikes (user_id, created_at)"
        )
        self._conn.commit()

    def record_strike(self, user_id: str, rule: str, reason: str, severity: str = "medium") -> Escalation:
        """Record a strike and return the resulting enforcement action."""
        now = int(time.time())
        self._conn.execute(
            "INSERT INTO strikes (user_id, rule, reason, severity, created_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, rule, reason[:500], severity, now),
        )
        self._conn.commit()

        count = self.recent_strike_count(user_id)
        if severity == "high" and count >= 2:
            return Escalation(strike_count=count, action="BAN")
        if severity == "high":
            return Escalation(strike_count=count, action="TIMEOUT_1H")
        if count >= 3:
            return Escalation(strike_count=count, action="BAN")
        if count == 2:
            return Escalation(strike_count=count, action="TIMEOUT_1H")
        return Escalation(strike_count=count, action="WARN")

    def recent_strike_count(self, user_id: str) -> int:
        cutoff = int(time.time()) - ROLLING_WINDOW_SECS
        row = self._conn.execute(
            "SELECT COUNT(*) FROM strikes WHERE user_id = ? AND created_at >= ?",
            (user_id, cutoff),
        ).fetchone()
        return int(row[0]) if row else 0

    def close(self) -> None:
        self._conn.close()
