"""Repository validation ledger & cross-repo relocation linking (`!ledger`).

Tracks every validated repository's canonical key, lifecycle status (`active`, `dmca_removed`,
`relocated`, `archived`, `private`, `unreachable`), last validation summary, and directed
cross-repo relocation edges (e.g. GitHub -> Forgejo/Codeberg -> Radicle after a DMCA takedown).
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .repo_validator import _validation_report_from_dict, parse_validate_args

logger = logging.getLogger("axion.repo_ledger")

_LEDGER_CMD_RE = re.compile(r"(?:^|\s)!ledger(?:\s+(.*))?$", re.IGNORECASE)

VALID_STATUSES: frozenset[str] = frozenset({
    "active",
    "dmca_removed",
    "relocated",
    "archived",
    "private",
    "unreachable",
})

_STATUS_ALIASES: dict[str, str] = {
    "active": "active",
    "ok": "active",
    "live": "active",
    "dmca": "dmca_removed",
    "dmca_removed": "dmca_removed",
    "takedown": "dmca_removed",
    "removed": "dmca_removed",
    "relocated": "relocated",
    "moved": "relocated",
    "archived": "archived",
    "dead": "archived",
    "private": "private",
    "unreachable": "unreachable",
    "404": "unreachable",
    "missing": "unreachable",
}

_STATUS_BADGE: dict[str, str] = {
    "active": "🟢 active",
    "dmca_removed": "🔴 dmca_removed",
    "relocated": "🔀 relocated",
    "archived": "📦 archived",
    "private": "🔒 private",
    "unreachable": "⚠️ unreachable",
}


@dataclass(frozen=True)
class LedgerEntry:
    """One tracked repository row from `repo_ledger`."""

    repo_key: str
    display_repo: str
    host: str
    url: str
    status: str
    last_verdict: str
    last_fidelity: int | None
    last_dmca_risk: int | None
    last_novel_pct: float | None
    last_license: str
    last_branch: str
    last_head_sha: str
    last_validated_at: int
    validation_count: int
    notes: str
    updated_at: int


@dataclass(frozen=True)
class RelocationEdge:
    """A directed relocation link from `from_repo_key` to `to_repo_key`."""

    from_repo_key: str
    to_repo_key: str
    reason: str
    added_by: str
    created_at: int


def normalize_status(raw: str) -> str:
    """Map user-friendly status aliases (`dmca`, `moved`, `404`) to canonical ledger statuses."""
    return _STATUS_ALIASES.get((raw or "").strip().lower(), "")


def is_dmca_takedown_error(error: str) -> bool:
    """Return True iff a validation error reports an HTTP 451 / DMCA legal takedown.

    INVARIANT (reject-nonexistent-only-accept-dmca): nonexistent/404/private repositories are
    rejected and never inserted into `repo_ledger`; ONLY confirmed DMCA takedowns are accepted as
    unavailable `dmca_removed` entries.
    """
    err_l = (error or "").strip().lower()
    if not err_l:
        return False
    return "451" in err_l or "dmca" in err_l or "legal takedown" in err_l


def canonical_repo_identity(raw_spec: str) -> tuple[str, str, str, str] | None:
    """Normalize any GitHub/GitLab/Forgejo/Radicle repo spec into `(repo_key, display_repo, host, url)`.

    INVARIANT: strips `@branch` so ledger identity stays stable across branch changes, and
    lowercases `repo_key` so GitHub/Forgejo casing differences never create duplicate rows.
    """
    parsed = parse_validate_args(f"!validate {(raw_spec or '').strip()}")
    if not parsed:
        return None
    spec, _deep = parsed
    if not spec:
        return None
    # Strip optional `@branch` suffix (Radicle specs may have `@ref` after the RID).
    base = spec.rsplit("@", 1)[0] if "@" in spec else spec
    if base.lower().startswith("radicle://"):
        rest = base[len("radicle://"):]
        seed, _, raw_rid = rest.partition("/")
        seed_l = seed.lower()
        rid = raw_rid.removeprefix("rad:").removeprefix("RAD:")
        repo_key = f"radicle://{seed_l}/{rid}"
        display = f"rad:{rid}" if rid else base
        url = f"https://app.radicle.xyz/nodes/{seed_l}/rad:{rid}" if rid else ""
        return (repo_key, display, seed_l, url)
    if base.lower().startswith(("https://", "http://")):
        stripped = re.sub(r"^https?://", "", base, flags=re.IGNORECASE).rstrip("/")
        host, _, slug = stripped.partition("/")
        host_l = host.lower()
        repo_key = f"{host_l}/{slug.lower()}"
        url = f"https://{host_l}/{slug}"
        return (repo_key, slug, host_l, url)
    slug = base.strip("/")
    repo_key = f"github.com/{slug.lower()}"
    return (repo_key, slug, "github.com", f"https://github.com/{slug}")


def canonical_key_from_parts(host: str, repo: str, url: str = "") -> tuple[str, str, str, str]:
    """Build `(repo_key, display_repo, host, url)` directly from validator `(host, repo, url)`."""
    host_l = (host or "github.com").strip().lower()
    display = (repo or "").strip().rstrip("/")
    if display.lower().startswith("radicle://"):
        ident = canonical_repo_identity(display)
        if ident:
            return ident
    if display.lower().startswith("rad:"):
        rid = display[4:]
        return (f"radicle://{host_l}/{rid}", display, host_l, url or f"https://app.radicle.xyz/nodes/{host_l}/{display}")
    clean_slug = re.sub(r"^https?://[^/]+/", "", display, flags=re.IGNORECASE).strip("/")
    repo_key = f"{host_l}/{clean_slug.lower()}"
    resolved_url = url or (f"https://{host_l}/{clean_slug}" if clean_slug else "")
    return (repo_key, clean_slug or display, host_l, resolved_url)


CURATED_LEDGER_ENTRIES: tuple[dict[str, Any], ...] = (
    {
        "repo_key": "direct/cnf",
        "display_repo": "CNF",
        "host": "direct",
        "url": "",
        "status": "active",
        "verdict": "UNVALIDATED",
        "notes": (
            "Closed-source direct binary build by CNF — no repository. Files/source are distributed only "
            "via CNF's Fluxer server; Axion Validator cannot fetch, inspect, or validate the source, so this "
            "is recorded as UNVALIDATED with no fidelity, DMCA-risk, or novel-code score. No trustworthy "
            "download link exists and no exception is made for unverifiable sources — PortWatch has no issue "
            "with CNF, but users find and try it at their own risk. This entry records availability only, not endorsement."
        ),
        "registry_notes": (
            "Curated: CNF — closed-source direct binary distributed via CNF's Fluxer only; no repo/source; unvalidated."
        ),
        "reason": (
            "Curated entry: CNF is a closed-source direct binary distributed only via CNF's Fluxer server; "
            "no repo/source; cannot validate; no trustworthy link; find and try at own risk."
        ),
    },
)


def seed_curated_ledger_entries(memory: Any) -> None:
    """Ensure curated non-repository build entries exist in the durable ledger + registry.

    `INSERT OR IGNORE` keeps manual operator edits authoritative once a row exists.
    """
    now = int(time.time())
    conn = memory._conn
    tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    for entry in CURATED_LEDGER_ENTRIES:
        conn.execute(
            """
            INSERT OR IGNORE INTO repo_ledger (
                repo_key, display_repo, host, url, status, last_verdict,
                last_fidelity, last_dmca_risk, last_novel_pct, last_license,
                last_branch, last_head_sha, last_validated_at, validation_count, notes, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL, '', '', '', 0, 0, ?, ?)
            """,
            (
                entry["repo_key"], entry["display_repo"], entry["host"], entry["url"],
                entry["status"], entry["verdict"], entry["notes"], now,
            ),
        )
        if "repo_registry" in tables:
            conn.execute(
                """
                INSERT OR IGNORE INTO repo_registry (
                    repo_id, display_repo, primary_host, primary_url,
                    discovered_via, quarantined, repo_created_at, first_seen_at, notes, updated_at
                ) VALUES (?, ?, ?, ?, 'curated', 0, NULL, ?, ?, ?)
                """,
                (
                    entry["repo_key"], entry["display_repo"], entry["host"], entry["url"],
                    now, entry["registry_notes"], now,
                ),
            )
        if "repo_status_overrides" in tables:
            conn.execute(
                """
                INSERT OR IGNORE INTO repo_status_overrides (
                    repo_id, status, is_manual_lock, reason, set_by, updated_at
                ) VALUES (?, ?, 1, ?, 'curated', ?)
                """,
                (entry["repo_key"], entry["status"], entry["reason"], now),
            )
    conn.commit()


@dataclass(frozen=True)
class LedgerCommand:
    """Parsed `!ledger` subcommand."""

    action: str  # list | show | status | link | unlink | help
    args: tuple[str, ...] = ()


def parse_ledger_command(
    content: str,
    bot_user_id: str = "",
    *,
    require_mention: bool = False,
) -> LedgerCommand | None:
    """Parse `!ledger [list|show|status|link|unlink|help] ...`."""
    text = (content or "").strip()
    if not text:
        return None
    mentioned = bool(
        (bot_user_id and (f"<@{bot_user_id}>" in text or f"<@!{bot_user_id}>" in text))
        or re.match(r"^@axion\b", text, re.IGNORECASE)
    )
    if require_mention and not mentioned:
        return None
    cleaned = re.sub(r"<@!?\d+>", "", text)
    cleaned = re.sub(r"^@axion\b[:,]?\s*", "", cleaned.strip(), flags=re.IGNORECASE).strip()
    m = _LEDGER_CMD_RE.search(cleaned)
    if not m:
        return None
    tokens = [tok.strip().strip("<>`\"'") for tok in (m.group(1) or "").split() if tok.strip()]
    if not tokens:
        return LedgerCommand("list", ())
    sub = tokens[0].lower()
    if sub in ("list", "ls"):
        return LedgerCommand("list", tuple(tokens[1:]))
    if sub in ("show", "info", "get"):
        return LedgerCommand("show", tuple(tokens[1:]))
    if sub in ("status", "state", "mark"):
        return LedgerCommand("status", tuple(tokens[1:]))
    if sub in ("link", "relocate", "move"):
        return LedgerCommand("link", tuple(tokens[1:]))
    if sub in ("unlink", "unrelocate"):
        return LedgerCommand("unlink", tuple(tokens[1:]))
    if sub in ("help", "?"):
        return LedgerCommand("help", ())
    # Shorthand: `!ledger owner/repo` -> show that repo
    return LedgerCommand("show", tuple(tokens))


def _fmt_age(ts: int) -> str:
    if not ts:
        return "never"
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def _fmt_scores(entry: LedgerEntry) -> str:
    parts: list[str] = []
    if entry.last_verdict:
        parts.append(f"**{entry.last_verdict}**")
    if entry.last_fidelity is not None:
        parts.append(f"Fid `{entry.last_fidelity}`")
    if entry.last_dmca_risk is not None:
        parts.append(f"DMCA `{entry.last_dmca_risk}`")
    if entry.last_novel_pct is not None:
        parts.append(f"Novel `{entry.last_novel_pct:.0f}%`")
    return " · ".join(parts) if parts else "unvalidated"


def format_ledger_list_embed(
    entries: list[LedgerEntry],
    relocations: dict[str, list[RelocationEdge]],
    *,
    status_filter: str = "",
) -> dict[str, Any]:
    """Render tracked repositories as a compact Fluxer embed."""
    title = f"Repository Ledger ({status_filter})" if status_filter else "Repository Ledger"
    if not entries:
        desc = "No repositories recorded yet. Run `!validate <repo>` or `!ledger status <repo> <state>` to populate it."
    else:
        lines: list[str] = []
        for e in entries[:25]:
            badge = _STATUS_BADGE.get(e.status, e.status)
            label = f"[`{e.repo_key}`]({e.url})" if e.url else f"`{e.repo_key}`"
            line = f"• {label} — {badge} · {_fmt_scores(e)} · {_fmt_age(e.last_validated_at)}"
            outs = relocations.get(e.repo_key) or []
            if outs:
                dests = ", ".join(f"`{edge.to_repo_key}` ({edge.reason})" for edge in outs[:2])
                line += f"\n  ↳ relocated → {dests}"
            lines.append(line)
        if len(entries) > 25:
            lines.append(f"*…and {len(entries) - 25} more tracked repo(s).*")
        desc = "\n".join(lines)[:3900]
    return {
        "author": {"name": "Axion Validator Ledger"},
        "title": title,
        "description": desc,
        "color": 0x3498DB,
        "timestamp": datetime.fromtimestamp(time.time(), tz=timezone.utc).isoformat(),
        "footer": {"text": f"{len(entries)} tracked repo(s) · !ledger show <repo> for full lineage"},
    }


def format_ledger_entry_embed(
    entry: LedgerEntry,
    *,
    predecessors: list[tuple[RelocationEdge, LedgerEntry | None]],
    successors: list[tuple[RelocationEdge, LedgerEntry | None]],
) -> dict[str, Any]:
    """Render one repository's full ledger state and cross-repo relocation chain."""
    badge = _STATUS_BADGE.get(entry.status, entry.status)
    fields: list[dict[str, Any]] = [
        {"name": "State", "value": badge, "inline": True},
        {"name": "Last Validation", "value": f"{_fmt_scores(entry)}\n{_fmt_age(entry.last_validated_at)}", "inline": True},
        {
            "name": "Metadata",
            "value": (
                f"Branch: `{entry.last_branch or 'n/a'}` · Commit: `{entry.last_head_sha[:12] if entry.last_head_sha else 'n/a'}`\n"
                f"License: `{entry.last_license or 'NONE'}` · Runs: `{entry.validation_count}`"
            ),
            "inline": False,
        },
    ]
    if entry.notes:
        fields.append({"name": "Notes", "value": entry.notes[:1000], "inline": False})
    if predecessors:
        prev_lines = []
        for edge, prev_entry in predecessors[:10]:
            extra = f" ({_STATUS_BADGE.get(prev_entry.status, prev_entry.status)}, {_fmt_scores(prev_entry)})" if prev_entry else ""
            prev_lines.append(f"• `{edge.from_repo_key}` — *{edge.reason}*{extra}")
        fields.append({"name": "Prior Location(s) / Relocated From", "value": "\n".join(prev_lines)[:1024], "inline": False})
    if successors:
        next_lines = []
        for edge, next_entry in successors[:10]:
            extra = f" ({_STATUS_BADGE.get(next_entry.status, next_entry.status)}, {_fmt_scores(next_entry)})" if next_entry else ""
            next_lines.append(f"• `{edge.to_repo_key}` — *{edge.reason}*{extra}")
        fields.append({"name": "New Location(s) / Relocated To", "value": "\n".join(next_lines)[:1024], "inline": False})

    return {
        "author": {"name": "Axion Validator Ledger"},
        "title": f"{entry.display_repo} ({entry.host})",
        "url": entry.url or None,
        "color": 0xE74C3C if entry.status == "dmca_removed" else (0xF39C12 if entry.status == "relocated" else 0x2ECC71),
        "fields": fields,
        "timestamp": datetime.fromtimestamp(time.time(), tz=timezone.utc).isoformat(),
        "footer": {"text": f"Key: {entry.repo_key}"},
    }


def backfill_ledger_from_cache(memory: Any) -> int:
    """Idempotently seed `repo_ledger` from historical `validation_cache` rows not yet in the ledger.

    Uses the newest cached validation per canonical `repo_key` and preserves its original
    `stored_at` timestamp. Existing `repo_ledger` rows (including manual statuses) are never overwritten.
    """
    rows = memory.iter_validation_cache_rows()
    added = 0
    seen_keys: set[str] = set()
    for host, repo, branch, head_sha, payload, stored_at in rows:
        try:
            data = json.loads(payload)
            rep_dict = data.get("report") if isinstance(data, dict) else None
            if not isinstance(rep_dict, dict):
                continue
            report = _validation_report_from_dict(rep_dict)
            if report.error:
                continue
        except Exception:
            continue
        repo_key, display_repo, norm_host, norm_url = canonical_key_from_parts(
            host or report.host, report.repo or repo, report.url
        )
        norm_key = memory._norm_repo_key(repo_key)
        if norm_key in seen_keys:
            continue
        seen_keys.add(norm_key)
        if memory.get_ledger_entry(norm_key) is not None:
            continue
        fidelity = None if (report.is_mod or report.fidelity_unverified) else report.fidelity_score
        memory.record_ledger_validation(
            repo_key=norm_key,
            display_repo=display_repo,
            host=norm_host,
            url=norm_url,
            verdict=report.overall_status,
            fidelity=fidelity,
            dmca_risk=report.dmca_risk_score,
            novel_pct=None if report.is_mod else report.novel_code_pct,
            license_spdx=report.license_spdx,
            branch=branch or report.default_branch,
            head_sha=head_sha,
            validated_at=int(stored_at),
        )
        added += 1
    if added:
        logger.info("Backfilled %d repo(s) into repo_ledger from validation_cache", added)
    return added
