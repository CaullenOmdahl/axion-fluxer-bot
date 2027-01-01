"""SQLite WAL storage layer for `/data/axion-provenance.db` and `/data/axion-memory.db` extensions.

Implements SPEC §1.1–1.5 (v6 consensus):
- Strict durable vs disposable split in `axion-provenance.db`:
  - Durable ingestion tables: `commits`, `repo_commit_heads`, `commit_tree_paths`, `blobs`,
    `blob_occurrences`, `blob_scan_findings`.
  - Disposable/rebuildable derived tables: `kgram_index`, `idf_clusters`, `idf_stoplist`,
    `provenance_edges`, `materialized_builds`, `materialized_lineage`.
- Authoritative durable extensions in `axion-memory.db`:
  - `repo_registry`, `repo_endpoints`, `repo_status_overrides`, `anchor_pins`,
    `witness_receipts` (`observed_at` + `host_push_ts`), `ai_results`, `discovery_queue`.
- Dedicated single-thread writer queue (`SQLiteWriterActor`) + read-only reader helpers (`asyncio.to_thread`).
- WAL + `synchronous=NORMAL` + `busy_timeout=5000` + 64 MiB free-space guard + `VACUUM INTO` backups.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import threading
import time
import zlib
from pathlib import Path
from typing import Any, Callable, TypeVar

from .constants import (
    FP_VERSION,
    MIN_FREE_DISK_BYTES,
    SYNTHETIC_ARCHIVE_COMMITS,
    TIER0_CURATED_PRIORS,
    canonical_repo_id,
    tier0_priors_digest,
)

logger = logging.getLogger("axion.provenance.db")
T = TypeVar("T")

_PRAGMAS = (
    "PRAGMA journal_mode = WAL",
    "PRAGMA synchronous = NORMAL",
    "PRAGMA foreign_keys = ON",
    "PRAGMA busy_timeout = 5000",
    "PRAGMA temp_store = MEMORY",
    "PRAGMA cache_size = -32768",
    "PRAGMA wal_autocheckpoint = 1000",
    "PRAGMA journal_size_limit = 16777216",
)

_MEMORY_EXTENSIONS_DDL = """
CREATE TABLE IF NOT EXISTS repo_registry (
    repo_id          TEXT PRIMARY KEY,
    display_repo     TEXT NOT NULL,
    primary_host     TEXT NOT NULL,
    primary_url      TEXT NOT NULL,
    discovered_via   TEXT NOT NULL DEFAULT 'submit'
                     CHECK (discovered_via IN ('submit', 'curated', 'quarantined_parent', 'quarantined_mirror')),
    quarantined      INTEGER NOT NULL DEFAULT 0 CHECK (quarantined IN (0, 1)),
    repo_created_at  INTEGER,
    first_seen_at    INTEGER NOT NULL,
    notes            TEXT NOT NULL DEFAULT '',
    updated_at       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_endpoints (
    repo_id          TEXT NOT NULL REFERENCES repo_registry(repo_id) ON DELETE CASCADE,
    host             TEXT NOT NULL,
    url              TEXT NOT NULL,
    last_seen_at     INTEGER NOT NULL,
    PRIMARY KEY (repo_id, host)
);

CREATE TABLE IF NOT EXISTS repo_status_overrides (
    repo_id          TEXT PRIMARY KEY REFERENCES repo_registry(repo_id) ON DELETE CASCADE,
    status           TEXT NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active', 'dmca_removed', 'relocated', 'archived', 'private', 'unreachable')),
    is_manual_lock   INTEGER NOT NULL DEFAULT 0 CHECK (is_manual_lock IN (0, 1)),
    reason           TEXT NOT NULL DEFAULT '',
    set_by           TEXT NOT NULL DEFAULT 'system',
    updated_at       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS anchor_pins (
    anchor_id           TEXT PRIMARY KEY,
    repo_id             TEXT NOT NULL REFERENCES repo_registry(repo_id),
    oid_algo            TEXT NOT NULL DEFAULT 'sha1' CHECK (oid_algo IN ('sha1', 'sha256', 'snap_v1')),
    pinned_commit_sha   TEXT NOT NULL,
    source_file_count   INTEGER NOT NULL CHECK (source_file_count >= 0),
    total_tokens        INTEGER NOT NULL CHECK (total_tokens >= 0),
    gutted_floor_ratio  REAL NOT NULL DEFAULT 0.50 CHECK (gutted_floor_ratio > 0.0 AND gutted_floor_ratio <= 1.0),
    pinned_by           TEXT NOT NULL DEFAULT 'system',
    pinned_at           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS witness_receipts (
    repo_id               TEXT NOT NULL,
    oid_algo              TEXT NOT NULL DEFAULT 'sha1',
    object_kind           TEXT NOT NULL DEFAULT 'commit' CHECK (object_kind IN ('commit', 'blob')),
    object_sha            TEXT NOT NULL,
    earliest_observed_at  INTEGER NOT NULL,
    host_push_ts          INTEGER,
    witness_source        TEXT NOT NULL DEFAULT 'live_fetch'
                          CHECK (witness_source IN ('live_fetch', 'host_push_api', 'seed_report', 'cache_backfill', 'curated')),
    PRIMARY KEY (repo_id, oid_algo, object_kind, object_sha)
);

CREATE TABLE IF NOT EXISTS ai_results (
    kind                   TEXT NOT NULL CHECK (kind IN ('default_settings', 'novel_features', 'deep_audit', 'dev_remediation')),
    model_id               TEXT NOT NULL,
    prompt_schema_version  TEXT NOT NULL,
    parent_content_digest  TEXT NOT NULL DEFAULT '',
    diff_digest            TEXT NOT NULL,
    result_json            TEXT NOT NULL,
    created_at             INTEGER NOT NULL,
    PRIMARY KEY (kind, model_id, prompt_schema_version, parent_content_digest, diff_digest)
);

CREATE TABLE IF NOT EXISTS discovery_queue (
    repo_id           TEXT PRIMARY KEY,
    url               TEXT NOT NULL,
    source_repo_id    TEXT NOT NULL,
    discovered_via    TEXT NOT NULL CHECK (discovered_via IN ('quarantined_parent', 'quarantined_mirror')),
    status            TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ingested', 'rejected', 'dmca_paused')),
    attempts          INTEGER NOT NULL DEFAULT 0,
    enqueued_at       INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
"""

_PROVENANCE_DDL = """
CREATE TABLE IF NOT EXISTS provenance_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commits (
    oid_algo              TEXT NOT NULL DEFAULT 'sha1' CHECK (oid_algo IN ('sha1', 'sha256', 'snap_v1')),
    commit_sha            TEXT NOT NULL,
    parents_json          TEXT NOT NULL DEFAULT '[]',
    tree_sha              TEXT NOT NULL DEFAULT '',
    author_ts             INTEGER NOT NULL DEFAULT 0,
    commit_ts             INTEGER NOT NULL DEFAULT 0,
    is_synthetic_archive  INTEGER NOT NULL DEFAULT 0 CHECK (is_synthetic_archive IN (0, 1)),
    PRIMARY KEY (oid_algo, commit_sha)
);

CREATE TABLE IF NOT EXISTS repo_commits (
    repo_id     TEXT NOT NULL,
    oid_algo    TEXT NOT NULL DEFAULT 'sha1',
    commit_sha  TEXT NOT NULL,
    PRIMARY KEY (repo_id, oid_algo, commit_sha)
);
CREATE INDEX IF NOT EXISTS idx_repo_commits_sha ON repo_commits (oid_algo, commit_sha);

CREATE TABLE IF NOT EXISTS repo_commit_heads (
    repo_id                    TEXT NOT NULL,
    branch                     TEXT NOT NULL,
    oid_algo                   TEXT NOT NULL DEFAULT 'sha1',
    head_sha                   TEXT NOT NULL,
    is_default_branch          INTEGER NOT NULL DEFAULT 1 CHECK (is_default_branch IN (0, 1)),
    history_complete           INTEGER NOT NULL DEFAULT 0 CHECK (history_complete IN (0, 1)),
    ancestor_closure_complete  INTEGER NOT NULL DEFAULT 0 CHECK (ancestor_closure_complete IN (0, 1)),
    commit_horizon             INTEGER NOT NULL DEFAULT 0,
    observed_at                INTEGER NOT NULL,
    host_push_ts               INTEGER,
    validation_count           INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (repo_id, branch)
);
CREATE INDEX IF NOT EXISTS idx_repo_heads_sha ON repo_commit_heads (oid_algo, head_sha);

CREATE TABLE IF NOT EXISTS repo_scan_snapshots (
    repo_id      TEXT NOT NULL,
    oid_algo     TEXT NOT NULL DEFAULT 'sha1',
    commit_sha   TEXT NOT NULL,
    observed_at  INTEGER NOT NULL,
    PRIMARY KEY (repo_id, oid_algo, commit_sha)
);
CREATE INDEX IF NOT EXISTS idx_scan_snaps_repo_obs ON repo_scan_snapshots (repo_id, observed_at);

CREATE TABLE IF NOT EXISTS commit_tree_paths (
    repo_id       TEXT NOT NULL,
    oid_algo      TEXT NOT NULL DEFAULT 'sha1',
    commit_sha    TEXT NOT NULL,
    paths_zjson   BLOB NOT NULL,
    PRIMARY KEY (repo_id, oid_algo, commit_sha)
);

CREATE TABLE IF NOT EXISTS blobs (
    blob_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    oid_algo          TEXT NOT NULL DEFAULT 'sha1',
    blob_sha          TEXT NOT NULL,
    fp_version        INTEGER NOT NULL,
    byte_len          INTEGER NOT NULL,
    lang              TEXT NOT NULL,
    is_denom_source   INTEGER NOT NULL CHECK (is_denom_source IN (0, 1)),
    token_count       INTEGER NOT NULL CHECK (token_count >= 0),
    raw_winnow_spans  BLOB NOT NULL,
    norm_winnow_spans BLOB NOT NULL,
    line_spans        BLOB NOT NULL,
    UNIQUE (oid_algo, blob_sha, fp_version)
);

CREATE TABLE IF NOT EXISTS blob_scan_findings (
    oid_algo        TEXT NOT NULL DEFAULT 'sha1',
    blob_sha        TEXT NOT NULL,
    scanner_version INTEGER NOT NULL,
    detector        TEXT NOT NULL,
    start_token     INTEGER NOT NULL DEFAULT 0,
    end_token       INTEGER NOT NULL DEFAULT 0,
    finding_json    TEXT NOT NULL,
    PRIMARY KEY (oid_algo, blob_sha, scanner_version, detector, start_token, end_token)
);

CREATE TABLE IF NOT EXISTS blob_occurrences (
    repo_id       TEXT NOT NULL,
    oid_algo      TEXT NOT NULL DEFAULT 'sha1',
    commit_sha    TEXT NOT NULL,
    path          TEXT NOT NULL,
    blob_sha      TEXT NOT NULL,
    observed_at   INTEGER NOT NULL,
    host_push_ts  INTEGER,
    trust_tier    INTEGER NOT NULL DEFAULT 1 CHECK (trust_tier IN (0, 1, 2)),
    PRIMARY KEY (repo_id, oid_algo, commit_sha, path)
);
CREATE INDEX IF NOT EXISTS idx_blob_occ_sha ON blob_occurrences (oid_algo, blob_sha, trust_tier, observed_at);
CREATE INDEX IF NOT EXISTS idx_blob_occ_repo_commit ON blob_occurrences (repo_id, oid_algo, commit_sha);

CREATE TABLE IF NOT EXISTS kgram_index (
    fp_version  INTEGER NOT NULL,
    channel     INTEGER NOT NULL CHECK (channel IN (0, 1)),
    hash64      INTEGER NOT NULL,
    blob_id     INTEGER NOT NULL,
    PRIMARY KEY (fp_version, channel, hash64, blob_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS idf_clusters (
    idf_cluster_epoch TEXT NOT NULL,
    repo_id           TEXT NOT NULL,
    cluster_id        TEXT NOT NULL,
    evidence_source   TEXT NOT NULL CHECK (evidence_source IN ('curated', 'dag', 'host_fork', 'singleton')),
    PRIMARY KEY (idf_cluster_epoch, repo_id)
);

CREATE TABLE IF NOT EXISTS idf_stoplist (
    idf_cluster_epoch TEXT NOT NULL,
    channel           INTEGER NOT NULL CHECK (channel IN (0, 1)),
    hash64            INTEGER NOT NULL,
    cluster_df        INTEGER NOT NULL,
    reason            TEXT NOT NULL CHECK (reason IN ('cross_cluster_df', 'intra_repo_boilerplate')),
    PRIMARY KEY (idf_cluster_epoch, channel, hash64)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS provenance_edges (
    provenance_epoch              TEXT NOT NULL,
    child_repo_id                 TEXT NOT NULL,
    child_commit_sha              TEXT NOT NULL,
    parent_repo_id                TEXT NOT NULL,
    parent_commit_sha             TEXT NOT NULL,
    role                          TEXT NOT NULL
                                  CHECK (role IN ('primary', 'horizontal', 'mirror', 'co_origin', 'indeterminate')),
    evidence_class                TEXT NOT NULL
                                  CHECK (evidence_class IN ('curated', 'host_fork', 'dag', 'blob_exact', 'kgram_dual', 'line_multiset')),
    scope_annotation              TEXT NOT NULL DEFAULT ''
                                  CHECK (scope_annotation IN ('', 'contained_in', 'partial_component')),
    shared_tokens                 INTEGER NOT NULL,
    denom_tokens                  INTEGER NOT NULL,
    shared_pct                    REAL NOT NULL,
    exclusive_tokens              INTEGER NOT NULL,
    exclusive_pct                 REAL NOT NULL,
    shared_files                  INTEGER NOT NULL,
    denom_files                   INTEGER NOT NULL,
    containment_child_in_parent   REAL,
    containment_parent_in_child   REAL,
    merge_base_shas_json          TEXT NOT NULL DEFAULT '[]',
    backdated_commits             INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provenance_epoch, child_repo_id, parent_repo_id, role)
);

CREATE TABLE IF NOT EXISTS materialized_builds (
    repo_id            TEXT PRIMARY KEY,
    provenance_epoch   TEXT NOT NULL,
    status             TEXT NOT NULL,
    verdict            TEXT NOT NULL,
    is_mod             INTEGER NOT NULL DEFAULT 0,
    quarantined        INTEGER NOT NULL DEFAULT 0,
    collapsed_into     TEXT,
    fidelity           INTEGER,
    dmca_risk          INTEGER,
    novel_pct          REAL,
    primary_family     TEXT NOT NULL,
    parent_node        TEXT,
    lineage_state      TEXT NOT NULL,
    last_validated_at  INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    summary_json       TEXT NOT NULL,
    detail_json        TEXT NOT NULL,
    etag               TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mat_builds_list
    ON materialized_builds (quarantined, collapsed_into, last_validated_at DESC, repo_id ASC);
CREATE INDEX IF NOT EXISTS idx_mat_builds_family
    ON materialized_builds (primary_family, novel_pct DESC);

CREATE TABLE IF NOT EXISTS materialized_lineage (
    provenance_epoch  TEXT PRIMARY KEY,
    generated_at      TEXT NOT NULL,
    payload_json      TEXT NOT NULL,
    etag              TEXT NOT NULL
);
"""


def _connect(path: str, *, read_only: bool = False) -> sqlite3.Connection:
    if read_only:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5.0, check_same_thread=False)
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA cache_size = -32768")
    else:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        conn = sqlite3.connect(path, timeout=5.0, check_same_thread=False)
        for pragma in _PRAGMAS:
            conn.execute(pragma)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_free_disk(path: str, *, min_bytes: int = MIN_FREE_DISK_BYTES) -> None:
    """Fail closed before bulk writes if free disk space falls below `min_bytes`."""
    target = os.path.dirname(os.path.abspath(path)) or "/"
    if os.path.exists(target):
        free = shutil.disk_usage(target).free
        if free < min_bytes:
            raise OSError(f"Low disk space on {target}: {free} bytes free < {min_bytes} bytes required")


class ProvenanceStore:
    """Thread-safe dual-DB coordinator for durable `axion-memory.db` extensions and `axion-provenance.db`."""

    def __init__(self, memory_db_path: str, provenance_db_path: str) -> None:
        self.memory_db_path = memory_db_path
        self.provenance_db_path = provenance_db_path
        self._write_lock = threading.RLock()
        self._write_tx_count = 0

        self._mem_conn = _connect(memory_db_path, read_only=False)
        self._mem_conn.executescript(_MEMORY_EXTENSIONS_DDL)
        self._mem_conn.commit()

        self._prov_conn = _connect(provenance_db_path, read_only=False)
        # Self-healing schema/fp_version migration:
        # INVARIANT (never-drop-durable-at-scale): ONLY wipe durable tables during early shadow
        # rollout (`head_count <= 5`). Once `head_count > 5`, NEVER drop durable ingestion tables;
        # only prune disposable `kgram_index` rows from older `fp_version`s + `idf_stoplist`.
        existing_kgram_cols = {
            str(r[1]) for r in self._prov_conn.execute("PRAGMA table_info(kgram_index)").fetchall()
        }
        stored_fp = 0
        try:
            fp_row = self._prov_conn.execute(
                "SELECT value FROM provenance_meta WHERE key = 'fp_version'"
            ).fetchone()
            stored_fp = int(fp_row[0]) if fp_row else 0
        except sqlite3.OperationalError:
            stored_fp = 0
        head_count = 0
        try:
            hc_row = self._prov_conn.execute("SELECT COUNT(*) FROM repo_commit_heads").fetchone()
            head_count = int(hc_row[0]) if hc_row else 0
        except sqlite3.OperationalError:
            head_count = 0

        needs_schema_upgrade = bool(existing_kgram_cols and "blob_id" not in existing_kgram_cols)
        needs_fp_bump = 0 < stored_fp < FP_VERSION
        if (needs_schema_upgrade or needs_fp_bump) and head_count <= 5:
            logger.warning(
                "Migrating early shadow provenance store (stored_fp=%s -> fp_version=%s, heads=%s)",
                stored_fp, FP_VERSION, head_count,
            )
            self._prov_conn.executescript(
                """
                DROP TABLE IF EXISTS kgram_index;
                DROP TABLE IF EXISTS blobs;
                DROP TABLE IF EXISTS blob_occurrences;
                DROP TABLE IF EXISTS repo_commit_heads;
                DROP TABLE IF EXISTS commits;
                DROP TABLE IF EXISTS repo_commits;
                DROP TABLE IF EXISTS commit_tree_paths;
                DROP TABLE IF EXISTS idf_clusters;
                DROP TABLE IF EXISTS idf_stoplist;
                DROP TABLE IF EXISTS provenance_edges;
                DROP TABLE IF EXISTS materialized_builds;
                DROP TABLE IF EXISTS materialized_lineage;
                """
            )
            try:
                ensure_free_disk(provenance_db_path)
                self._prov_conn.execute("VACUUM")
            except OSError as exc:
                logger.warning("Skipping VACUUM during provenance migration due to low disk: %s", exc)
            self._prov_conn.execute(
                "INSERT OR REPLACE INTO provenance_meta(key, value) VALUES ('corpus_seq', '0')"
            )
            self._prov_conn.execute(
                "INSERT OR REPLACE INTO provenance_meta(key, value) VALUES ('fp_version', ?)",
                (str(FP_VERSION),),
            )
            self._prov_conn.commit()
            self._prov_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        elif needs_fp_bump:
            logger.warning(
                "Pruning disposable kgram_index/idf_stoplist on fp_version bump (%s -> %s, heads=%s; durable tables preserved)",
                stored_fp, FP_VERSION, head_count,
            )
            self._prov_conn.execute("DELETE FROM kgram_index WHERE fp_version != ?", (FP_VERSION,))
            self._prov_conn.execute("DELETE FROM idf_stoplist")
            self._prov_conn.execute(
                "INSERT OR REPLACE INTO provenance_meta(key, value) VALUES ('fp_version', ?)",
                (str(FP_VERSION),),
            )
            self._prov_conn.commit()
            self._prov_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self._prov_conn.executescript(_PROVENANCE_DDL)
        self._prov_conn.execute(
            "INSERT OR IGNORE INTO provenance_meta(key, value) VALUES ('corpus_seq', '0')"
        )
        self._prov_conn.execute(
            "INSERT OR REPLACE INTO provenance_meta(key, value) VALUES ('fp_version', ?)",
            (str(FP_VERSION),),
        )
        self._prov_conn.commit()

    def close(self) -> None:
        with self._write_lock:
            self._mem_conn.close()
            self._prov_conn.close()

    def run_write(self, fn: Callable[[sqlite3.Connection, sqlite3.Connection], T]) -> T:
        """Execute a serialized write transaction under `_write_lock` (never call from event loop directly)."""
        with self._write_lock:
            ensure_free_disk(self.provenance_db_path)
            ensure_free_disk(self.memory_db_path)
            try:
                result = fn(self._mem_conn, self._prov_conn)
                self._prov_conn.commit()
                self._mem_conn.commit()
                self._write_tx_count += 1
                if self._write_tx_count % 50 == 0:
                    self._prov_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    self._mem_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                return result
            except Exception:
                self._prov_conn.rollback()
                self._mem_conn.rollback()
                raise

    async def async_write(self, fn: Callable[[sqlite3.Connection, sqlite3.Connection], T]) -> T:
        """Async off-loop wrapper around `run_write`."""
        return await asyncio.to_thread(self.run_write, fn)

    def run_read_provenance(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Run a read-only query against `axion-provenance.db` using an isolated RO connection."""
        conn = _connect(self.provenance_db_path, read_only=True)
        try:
            return fn(conn)
        finally:
            conn.close()

    async def async_read_provenance(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Async off-loop read-only query against `axion-provenance.db`."""
        return await asyncio.to_thread(self.run_read_provenance, fn)

    def backup_to(self, backup_dir: str) -> tuple[str, str]:
        """Safe online SQLite backup via parameterized `VACUUM INTO ?` + atomic rename."""
        os.makedirs(backup_dir, exist_ok=True)
        total_size = 0
        for base in (self.memory_db_path, self.provenance_db_path):
            for suffix in ("", "-wal"):
                p = base + suffix
                if os.path.exists(p):
                    total_size += os.path.getsize(p)
        ensure_free_disk(backup_dir, min_bytes=2 * total_size + MIN_FREE_DISK_BYTES)
        mem_bak = os.path.join(backup_dir, "axion-memory.db.bak")
        prov_bak = os.path.join(backup_dir, "axion-provenance.db.bak")
        mem_tmp = mem_bak + ".tmp"
        prov_tmp = prov_bak + ".tmp"
        for p in (mem_tmp, prov_tmp):
            if os.path.exists(p):
                os.remove(p)
        with self._write_lock:
            self._mem_conn.execute("VACUUM INTO ?", (mem_tmp,))
            self._prov_conn.execute("VACUUM INTO ?", (prov_tmp,))
        os.replace(mem_tmp, mem_bak)
        os.replace(prov_tmp, prov_bak)
        return mem_bak, prov_bak

    def authoritative_inputs_digest(self) -> str:
        """Compute deterministic 16-hex SHA-256 over Tier 0 priors + authoritative `memory.db` tables."""
        with self._write_lock:
            overrides = [
                tuple(r) for r in self._mem_conn.execute(
                    "SELECT repo_id, status, is_manual_lock FROM repo_status_overrides ORDER BY repo_id"
                )
            ]
            pins = [
                tuple(r) for r in self._mem_conn.execute(
                    "SELECT anchor_id, repo_id, oid_algo, pinned_commit_sha FROM anchor_pins ORDER BY anchor_id"
                )
            ]
            # Optional legacy tables may not exist in fresh unit-test DBs.
            def _opt(sql: str) -> list[tuple[Any, ...]]:
                try:
                    return [tuple(r) for r in self._mem_conn.execute(sql)]
                except sqlite3.OperationalError:
                    return []

            relocs = _opt("SELECT from_repo_key, to_repo_key, reason FROM repo_relocations ORDER BY from_repo_key, to_repo_key")
            merges = _opt("SELECT pair_key, decision, canonical_key, merged_key FROM repo_merge_decisions ORDER BY pair_key")
            anchors = _opt("SELECT lower(label), repo_slug FROM validator_anchors ORDER BY lower(label)")

        payload = {
            "tier0": tier0_priors_digest(),
            "overrides": overrides,
            "pins": pins,
            "relocs": relocs,
            "merges": merges,
            "anchors": anchors,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:16]

    def current_epoch(self) -> str:
        """Return `{corpus_seq}:{fp_version}:{authoritative_inputs_digest}`."""
        with self._write_lock:
            row = self._prov_conn.execute(
                "SELECT value FROM provenance_meta WHERE key = 'corpus_seq'"
            ).fetchone()
            seq = int(row[0]) if row else 0
        return f"{seq}:{FP_VERSION}:{self.authoritative_inputs_digest()}"

    def bump_corpus_seq(self) -> int:
        """Increment `corpus_seq` and update `provenance_epoch` inside `provenance_meta`."""
        def _tx(_m: sqlite3.Connection, p: sqlite3.Connection) -> int:
            row = p.execute("SELECT value FROM provenance_meta WHERE key = 'corpus_seq'").fetchone()
            nxt = (int(row[0]) if row else 0) + 1
            p.execute(
                "INSERT OR REPLACE INTO provenance_meta(key, value) VALUES ('corpus_seq', ?)",
                (str(nxt),),
            )
            epoch = f"{nxt}:{FP_VERSION}:{self.authoritative_inputs_digest()}"
            p.execute(
                "INSERT OR REPLACE INTO provenance_meta(key, value) VALUES ('provenance_epoch', ?)",
                (epoch,),
            )
            return nxt
        return self.run_write(_tx)

    def register_repo(
        self,
        *,
        repo_id: str,
        display_repo: str,
        host: str,
        url: str,
        discovered_via: str = "submit",
        quarantined: bool = False,
        repo_created_at: int | None = None,
        now: int | None = None,
    ) -> None:
        ts = int(time.time()) if now is None else int(now)

        def _tx(m: sqlite3.Connection, _p: sqlite3.Connection) -> None:
            m.execute(
                """
                INSERT INTO repo_registry(
                    repo_id, display_repo, primary_host, primary_url,
                    discovered_via, quarantined, repo_created_at, first_seen_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(repo_id) DO UPDATE SET
                    display_repo = excluded.display_repo,
                    primary_host = excluded.primary_host,
                    primary_url = excluded.primary_url,
                    quarantined = MAX(repo_registry.quarantined, excluded.quarantined),
                    repo_created_at = COALESCE(repo_registry.repo_created_at, excluded.repo_created_at),
                    first_seen_at = MIN(repo_registry.first_seen_at, excluded.first_seen_at),
                    updated_at = excluded.updated_at
                """,
                (
                    repo_id, display_repo, host.lower(), url,
                    discovered_via, 1 if quarantined else 0, repo_created_at, ts, ts,
                ),
            )
            m.execute(
                """
                INSERT INTO repo_endpoints(repo_id, host, url, last_seen_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(repo_id, host) DO UPDATE SET
                    url = excluded.url, last_seen_at = excluded.last_seen_at
                """,
                (repo_id, host.lower(), url, ts),
            )

        self.run_write(_tx)

    def record_witness_receipt(
        self,
        *,
        repo_id: str,
        oid_algo: str,
        object_kind: str,
        object_sha: str,
        observed_at: int,
        host_push_ts: int | None = None,
        witness_source: str = "live_fetch",
    ) -> None:
        """Record durable earliest `(observed_at, host_push_ts)` receipt in `axion-memory.db`."""
        if object_kind == "commit" and object_sha in SYNTHETIC_ARCHIVE_COMMITS:
            return

        def _tx(m: sqlite3.Connection, _p: sqlite3.Connection) -> None:
            m.execute(
                """
                INSERT INTO witness_receipts(
                    repo_id, oid_algo, object_kind, object_sha,
                    earliest_observed_at, host_push_ts, witness_source
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(repo_id, oid_algo, object_kind, object_sha) DO UPDATE SET
                    earliest_observed_at = MIN(witness_receipts.earliest_observed_at, excluded.earliest_observed_at),
                    host_push_ts = CASE
                        WHEN witness_receipts.host_push_ts IS NULL THEN excluded.host_push_ts
                        WHEN excluded.host_push_ts IS NULL THEN witness_receipts.host_push_ts
                        ELSE MIN(witness_receipts.host_push_ts, excluded.host_push_ts)
                    END
                """,
                (repo_id, oid_algo, object_kind, object_sha, int(observed_at), host_push_ts, witness_source),
            )

        self.run_write(_tx)

    def save_ai_result(
        self,
        *,
        kind: str,
        model_id: str,
        prompt_schema_version: str,
        parent_content_digest: str,
        diff_digest: str,
        result: Any,
        now: int | None = None,
    ) -> None:
        ts = int(time.time()) if now is None else int(now)
        raw = json.dumps(result, separators=(",", ":"))

        def _tx(m: sqlite3.Connection, _p: sqlite3.Connection) -> None:
            m.execute(
                """
                INSERT OR REPLACE INTO ai_results(
                    kind, model_id, prompt_schema_version, parent_content_digest,
                    diff_digest, result_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (kind, model_id, prompt_schema_version, parent_content_digest, diff_digest, raw, ts),
            )

        self.run_write(_tx)

    def load_ai_result(
        self,
        *,
        kind: str,
        model_id: str,
        prompt_schema_version: str,
        parent_content_digest: str,
        diff_digest: str,
    ) -> Any | None:
        with self._write_lock:
            row = self._mem_conn.execute(
                """
                SELECT result_json FROM ai_results
                WHERE kind = ? AND model_id = ? AND prompt_schema_version = ?
                  AND parent_content_digest = ? AND diff_digest = ?
                """,
                (kind, model_id, prompt_schema_version, parent_content_digest, diff_digest),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def store_commit_tree_paths(
        self,
        *,
        repo_id: str,
        oid_algo: str,
        commit_sha: str,
        tree_paths: list[str],
    ) -> None:
        packed = zlib.compress(json.dumps(sorted(tree_paths), separators=(",", ":")).encode("utf-8"), level=6)

        def _tx(_m: sqlite3.Connection, p: sqlite3.Connection) -> None:
            p.execute(
                """
                INSERT OR REPLACE INTO commit_tree_paths(repo_id, oid_algo, commit_sha, paths_zjson)
                VALUES (?, ?, ?, ?)
                """,
                (repo_id, oid_algo, commit_sha, packed),
            )

        self.run_write(_tx)

    def backfill_from_legacy_ledger(self, seed_reports_dir: Path | None = None) -> int:
        """Idempotent zero-loss first-boot backfill from `seed_reports/` and legacy `repo_ledger` (SPEC §1.5)."""
        now = int(time.time())
        imported = 0

        def _tx(m: sqlite3.Connection, _p: sqlite3.Connection) -> int:
            nonlocal imported
            # 1. Seed Tier 0 curated repos
            for prior in TIER0_CURATED_PRIORS:
                host = "oak.radicle.garden" if prior.repo_id.startswith("rad:") else prior.repo_id.split("/", 1)[0]
                url = (
                    f"https://radicle.network/nodes/{host}/{prior.repo_id}"
                    if prior.repo_id.startswith("rad:")
                    else f"https://{prior.repo_id}"
                )
                display = prior.repo_id if prior.repo_id.startswith("rad:") else prior.repo_id.split("/", 1)[1]
                m.execute(
                    """
                    INSERT OR IGNORE INTO repo_registry(
                        repo_id, display_repo, primary_host, primary_url,
                        discovered_via, quarantined, first_seen_at, notes, updated_at
                    ) VALUES (?, ?, ?, ?, 'curated', 0, ?, ?, ?)
                    """,
                    (prior.repo_id, display, host, url, now, prior.source_note, now),
                )

            # 2. Import seed_reports/*.json witness receipts
            if seed_reports_dir and seed_reports_dir.is_dir():
                for sp in sorted(seed_reports_dir.glob("*.json")):
                    try:
                        data = json.loads(sp.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        continue
                    host = str(data.get("host") or "github.com")
                    repo = str(data.get("repo") or "")
                    url = str(data.get("url") or f"https://{host}/{repo}")
                    head_sha = str(data.get("head_sha") or "")
                    if not repo:
                        continue
                    rid = canonical_repo_id(host, repo, url=url)
                    ts = int(data.get("validated_at") or now)
                    m.execute(
                        """
                        INSERT OR IGNORE INTO repo_registry(
                            repo_id, display_repo, primary_host, primary_url,
                            discovered_via, quarantined, first_seen_at, updated_at
                        ) VALUES (?, ?, ?, ?, 'curated', 0, ?, ?)
                        """,
                        (rid, repo, host.lower(), url, ts, now),
                    )
                    if head_sha and head_sha not in SYNTHETIC_ARCHIVE_COMMITS:
                        m.execute(
                            """
                            INSERT OR IGNORE INTO witness_receipts(
                                repo_id, oid_algo, object_kind, object_sha,
                                earliest_observed_at, witness_source
                            ) VALUES (?, 'sha1', 'commit', ?, ?, 'seed_report')
                            """,
                            (rid, head_sha, ts),
                        )
                    imported += 1

            # 3. Import legacy `repo_ledger` rows if table exists
            try:
                rows = m.execute(
                    "SELECT repo_key, display_repo, host, url, status, last_head_sha, last_validated_at, notes FROM repo_ledger"
                ).fetchall()
            except sqlite3.OperationalError:
                rows = []
            for row in rows:
                rid = canonical_repo_id(str(row["host"] or ""), str(row["display_repo"] or row["repo_key"]), url=str(row["url"] or ""))
                ts = int(row["last_validated_at"] or now)
                m.execute(
                    """
                    INSERT OR IGNORE INTO repo_registry(
                        repo_id, display_repo, primary_host, primary_url,
                        discovered_via, quarantined, first_seen_at, notes, updated_at
                    ) VALUES (?, ?, ?, ?, 'submit', 0, ?, ?, ?)
                    """,
                    (rid, str(row["display_repo"]), str(row["host"]).lower(), str(row["url"]), ts, str(row["notes"] or ""), now),
                )
                status = str(row["status"] or "active")
                locked = 1 if status in ("dmca_removed", "relocated") else 0
                m.execute(
                    """
                    INSERT OR IGNORE INTO repo_status_overrides(repo_id, status, is_manual_lock, set_by, updated_at)
                    VALUES (?, ?, ?, 'backfill', ?)
                    """,
                    (rid, status, locked, now),
                )
                sha = str(row["last_head_sha"] or "")
                if sha and sha not in SYNTHETIC_ARCHIVE_COMMITS:
                    m.execute(
                        """
                        INSERT OR IGNORE INTO witness_receipts(
                            repo_id, oid_algo, object_kind, object_sha,
                            earliest_observed_at, witness_source
                        ) VALUES (?, 'sha1', 'commit', ?, ?, 'cache_backfill')
                        """,
                        (rid, sha, ts),
                    )
                imported += 1
            return imported

        return self.run_write(_tx)

    def load_frozen_stoplist(self) -> tuple[str, frozenset[int], frozenset[int]]:
        """Load the latest persisted Phase A IDF stoplist (`(epoch, raw_stop, norm_stop)`) in <5ms."""
        from .fingerprint import i64_to_u64

        def _ro(p: sqlite3.Connection) -> tuple[str, frozenset[int], frozenset[int]]:
            row = p.execute("SELECT value FROM provenance_meta WHERE key = 'idf_cluster_epoch'").fetchone()
            if row is None or not row[0]:
                return "", frozenset(), frozenset()
            ep = str(row[0])
            raw_s: set[int] = set()
            norm_s: set[int] = set()
            for ch, h in p.execute(
                "SELECT channel, hash64 FROM idf_stoplist WHERE idf_cluster_epoch = ?",
                (ep,),
            ):
                (raw_s if int(ch) == 0 else norm_s).add(i64_to_u64(int(h)))
            return ep, frozenset(raw_s), frozenset(norm_s)

        return self.run_read_provenance(_ro)

    def save_materialized_build(
        self,
        report: Any,
        *,
        status: str = "active",
        verdict: str = "UNVALIDATED",
        last_validated_at: int | None = None,
    ) -> None:
        """Upsert one `AttributionReport` into `materialized_builds` for fast (<5ms) dashboard reads."""
        now = int(time.time())
        val_ts = int(last_validated_at) if last_validated_at is not None else now
        primary_fam = "independent"
        if report.primary_parent_repo_id:
            from .constants import TIER0_BY_REPO_ID

            prior = TIER0_BY_REPO_ID.get(report.primary_parent_repo_id)
            primary_fam = prior.family if prior else report.primary_parent_repo_id
        summary = {
            "repo_id": report.repo_id,
            "commit_sha": report.commit_sha,
            "provenance_epoch": report.provenance_epoch,
            "fp_version": FP_VERSION,
            "denom_tokens": int(report.denom_tokens),
            "novel_tokens": int(report.novel_tokens),
            "novel_pct": round(float(report.novel_pct), 1),
            "lineage_state": str(report.lineage_state),
            "primary_parent_repo_id": report.primary_parent_repo_id,
            "dag_fork_parent_repo_id": getattr(report, "dag_fork_parent_repo_id", None),
            "dag_shared_commits": int(getattr(report, "dag_shared_commits", 0) or 0),
            "slices": list(report.slices),
        }
        summary_raw = json.dumps(summary, separators=(",", ":"))
        etag = hashlib.sha256(summary_raw.encode("utf-8")).hexdigest()[:16]

        def _tx(_m: sqlite3.Connection, p: sqlite3.Connection) -> None:
            p.execute(
                """
                INSERT INTO materialized_builds(
                    repo_id, provenance_epoch, status, verdict, is_mod, quarantined,
                    novel_pct, primary_family, parent_node, lineage_state,
                    last_validated_at, updated_at, summary_json, detail_json, etag
                ) VALUES (?, ?, ?, ?, 0, 0, ?, ?, ?, ?, ?, ?, ?, '{}', ?)
                ON CONFLICT(repo_id) DO UPDATE SET
                    provenance_epoch = excluded.provenance_epoch,
                    status = excluded.status,
                    verdict = excluded.verdict,
                    novel_pct = excluded.novel_pct,
                    primary_family = excluded.primary_family,
                    parent_node = excluded.parent_node,
                    lineage_state = excluded.lineage_state,
                    last_validated_at = MAX(materialized_builds.last_validated_at, excluded.last_validated_at),
                    updated_at = excluded.updated_at,
                    summary_json = excluded.summary_json,
                    etag = excluded.etag
                """,
                (
                    report.repo_id,
                    report.provenance_epoch,
                    status,
                    verdict,
                    round(float(report.novel_pct), 1),
                    primary_fam,
                    report.primary_parent_repo_id,
                    report.lineage_state,
                    val_ts,
                    now,
                    summary_raw,
                    etag,
                ),
            )

        self.run_write(_tx)

    def load_materialized_build(self, repo_id: str) -> dict[str, Any] | None:
        """Read one materialized deterministic provenance summary by canonical `repo_id`."""
        rid = (repo_id or "").strip().lower()
        if not rid:
            return None

        def _ro(p: sqlite3.Connection) -> dict[str, Any] | None:
            row = p.execute(
                "SELECT summary_json FROM materialized_builds WHERE repo_id = ? AND quarantined = 0",
                (rid,),
            ).fetchone()
            if not row:
                return None
            try:
                data = json.loads(str(row[0]))
                return data if isinstance(data, dict) else None
            except (ValueError, TypeError):
                return None

        return self.run_read_provenance(_ro)

    def load_materialized_builds(self) -> dict[str, dict[str, Any]]:
        """Read all materialized deterministic provenance summaries in a single fast RO query."""
        def _ro(p: sqlite3.Connection) -> dict[str, dict[str, Any]]:
            out: dict[str, dict[str, Any]] = {}
            for row in p.execute(
                "SELECT repo_id, summary_json FROM materialized_builds WHERE quarantined = 0"
            ):
                try:
                    out[str(row[0])] = json.loads(str(row[1]))
                except (ValueError, TypeError):
                    continue
            return out

        return self.run_read_provenance(_ro)

    def load_pairwise_shared_files(
        self,
        target_repo_id: str,
        peer_repo_id: str,
        *,
        limit: int = 25,
    ) -> dict[str, Any]:
        """Return forensic file-level overlap evidence between `target_repo_id` and `peer_repo_id`.

        Zero raw source code is returned — strictly file paths, match types (`blob_exact` or
        `kgram_dual`), token counts, match percentages, and verifiable 12-char git blob SHAs.
        """
        from .constants import FP_VERSION, is_denom_source_path
        from .fingerprint import interval_length, match_colinear_spans, merge_intervals, unpack_spans

        # Expand peer_repo_id across any `repo_relocations` aliases so merged slices show all matches.
        peer_ids: set[str] = {peer_repo_id}
        try:
            with self._write_lock:
                rel_rows = self._mem_conn.execute("SELECT from_repo_key, to_repo_key FROM repo_relocations").fetchall()
            adj: dict[str, set[str]] = {}
            for src, dst in rel_rows:
                a, b = str(src).strip(), str(dst).strip()
                if a and b:
                    adj.setdefault(a, set()).add(b)
                    adj.setdefault(b, set()).add(a)
                    adj.setdefault(a.lower(), set()).add(b.lower())
                    adj.setdefault(b.lower(), set()).add(a.lower())
            stack = [peer_repo_id, peer_repo_id.lower()]
            visited: set[str] = set()
            while stack:
                cur = stack.pop()
                if cur in visited:
                    continue
                visited.add(cur)
                peer_ids.add(cur)
                stack.extend(adj.get(cur, ()))
        except sqlite3.OperationalError:
            pass

        def _ro(p: sqlite3.Connection) -> dict[str, Any]:
            th = p.execute(
                "SELECT oid_algo, head_sha FROM repo_commit_heads WHERE repo_id = ? ORDER BY is_default_branch DESC, observed_at DESC LIMIT 1",
                (target_repo_id,),
            ).fetchone()
            if th is None:
                return {"target_repo_id": target_repo_id, "peer_repo_id": peer_repo_id, "exact_count": 0, "files": []}
            t_algo, t_head = str(th[0]), str(th[1])

            # Resolve active head(s) for peer_ids
            q_pids = ",".join("?" * len(peer_ids))
            p_heads = p.execute(
                f"SELECT repo_id, oid_algo, head_sha FROM repo_commit_heads WHERE repo_id IN ({q_pids}) ORDER BY is_default_branch DESC, observed_at DESC",
                list(peer_ids),
            ).fetchall()
            active_peers: dict[str, tuple[str, str]] = {}
            for pr_id, pr_algo, pr_sha in p_heads:
                s_pr = str(pr_id)
                if s_pr not in active_peers:
                    active_peers[s_pr] = (str(pr_algo), str(pr_sha))
            if not active_peers:
                return {"target_repo_id": target_repo_id, "peer_repo_id": peer_repo_id, "exact_count": 0, "files": []}

            # 1. Exact blob_sha matches (single fast SQL join, deduplicated by target path)
            exact_by_tpath: dict[str, dict[str, Any]] = {}
            for pr_id, (pr_algo, pr_sha) in active_peers.items():
                rows = p.execute(
                    """
                    SELECT bo1.path, bo2.path, bo1.blob_sha, b.token_count
                    FROM blob_occurrences bo1
                    JOIN blob_occurrences bo2
                      ON bo2.oid_algo = bo1.oid_algo AND bo2.blob_sha = bo1.blob_sha
                    JOIN blobs b
                      ON b.oid_algo = bo1.oid_algo AND b.blob_sha = bo1.blob_sha AND b.fp_version = ?
                    WHERE bo1.repo_id = ? AND bo1.oid_algo = ? AND bo1.commit_sha = ?
                      AND bo2.repo_id = ? AND bo2.oid_algo = ? AND bo2.commit_sha = ?
                      AND b.token_count > 0
                    ORDER BY b.token_count DESC
                    """,
                    (FP_VERSION, target_repo_id, t_algo, t_head, pr_id, pr_algo, pr_sha),
                ).fetchall()
                for tp, pp, bsha, tok in rows:
                    tp_s, pp_s = str(tp), str(pp)
                    if not is_denom_source_path(tp_s):
                        continue
                    tok_i = int(tok)
                    prev = exact_by_tpath.get(tp_s)
                    if prev is None or tok_i > prev["matched_tokens"]:
                        exact_by_tpath[tp_s] = {
                            "target_path": tp_s,
                            "peer_path": pp_s,
                            "match_type": "blob_exact",
                            "matched_tokens": tok_i,
                            "target_tokens": tok_i,
                            "matched_pct": 100.0,
                            "blob_sha": str(bsha)[:12],
                        }

            results = sorted(exact_by_tpath.values(), key=lambda x: (-x["matched_tokens"], x["target_path"]))
            exact_count = len(results)

            # 2. If fewer than `limit` exact matches, check top non-exact k-gram matches (bounded for <80ms latency)
            if len(results) < limit:
                peer_blobs: list[tuple[str, str, Any, Any]] = []
                seen_p_shas: set[str] = set()
                for pr_id, (pr_algo, pr_sha) in active_peers.items():
                    for pp, bsha, raw_b, norm_b in p.execute(
                        """
                        SELECT bo.path, bo.blob_sha, b.raw_winnow_spans, b.norm_winnow_spans
                        FROM blob_occurrences bo
                        JOIN blobs b ON b.oid_algo = bo.oid_algo AND b.blob_sha = bo.blob_sha AND b.fp_version = ?
                        WHERE bo.repo_id = ? AND bo.oid_algo = ? AND bo.commit_sha = ? AND b.token_count >= 40
                        ORDER BY b.token_count DESC
                        LIMIT 120
                        """,
                        (FP_VERSION, pr_id, pr_algo, pr_sha),
                    ).fetchall():
                        bs = str(bsha)
                        if bs in seen_p_shas or not is_denom_source_path(str(pp)):
                            continue
                        seen_p_shas.add(bs)
                        peer_blobs.append((str(pp), bs, unpack_spans(raw_b), unpack_spans(norm_b)))

                if peer_blobs:
                    # Index peer blobs by basename / tail for fast pairing, plus top-30 fallback
                    by_base: dict[str, list[tuple[str, str, Any, Any]]] = {}
                    for pb in peer_blobs:
                        base = pb[0].rsplit("/", 1)[-1].lower()
                        by_base.setdefault(base, []).append(pb)

                    kgram_hits: list[dict[str, Any]] = []
                    for tp, bsha, tok, raw_b, norm_b in p.execute(
                        """
                        SELECT bo.path, bo.blob_sha, b.token_count, b.raw_winnow_spans, b.norm_winnow_spans
                        FROM blob_occurrences bo
                        JOIN blobs b ON b.oid_algo = bo.oid_algo AND b.blob_sha = bo.blob_sha AND b.fp_version = ?
                        WHERE bo.repo_id = ? AND bo.oid_algo = ? AND bo.commit_sha = ? AND b.token_count >= 40
                        ORDER BY b.token_count DESC
                        LIMIT 80
                        """,
                        (FP_VERSION, target_repo_id, t_algo, t_head),
                    ).fetchall():
                        tp_s = str(tp)
                        if tp_s in exact_by_tpath or not is_denom_source_path(tp_s):
                            continue
                        tok_i = int(tok)
                        t_raw = unpack_spans(raw_b)
                        t_norm = unpack_spans(norm_b)
                        base = tp_s.rsplit("/", 1)[-1].lower()
                        cands = by_base.get(base) or peer_blobs[:25]
                        best_len = 0
                        best_pp = ""
                        for pp_s, _pb_sha, p_raw, p_norm in cands[:12]:
                            iv = merge_intervals(
                                match_colinear_spans(t_raw, p_raw) + match_colinear_spans(t_norm, p_norm),
                                max_len=tok_i,
                            )
                            mlen = interval_length(iv)
                            if mlen > best_len:
                                best_len = mlen
                                best_pp = pp_s
                        if best_len >= 40 and (100.0 * best_len / tok_i) >= 10.0:
                            kgram_hits.append({
                                "target_path": tp_s,
                                "peer_path": best_pp,
                                "match_type": "kgram_dual",
                                "matched_tokens": best_len,
                                "target_tokens": tok_i,
                                "matched_pct": round(100.0 * best_len / tok_i, 1),
                                "blob_sha": str(bsha)[:12],
                            })
                    kgram_hits.sort(key=lambda x: (-x["matched_tokens"], x["target_path"]))
                    results.extend(kgram_hits[: max(0, limit - len(results))])

            return {
                "target_repo_id": target_repo_id,
                "peer_repo_id": peer_repo_id,
                "exact_count": exact_count,
                "files": results[:limit],
            }

        return self.run_read_provenance(_ro)
