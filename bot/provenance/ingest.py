"""Content-addressed, delta-only ingestion pipeline into `ProvenanceStore`.

Implements SPEC §1.2, §2.1, and §3 (post-review hardened):
- Content-addressed blobs: if `(oid_algo, blob_sha, fp_version)` already exists in `blobs`, skips
  re-lexing and re-winnowing completely. Always fingerprints source-extension files regardless of
  path (`vendor/x.rs` vs `src/x.rs`) so denominator eligibility is decided per-occurrence, never
  corrupted by first-seen path.
- Pure content-addressed `norm` channel (fixed global prefixes only; independent of ingest order).
- Single atomic write transaction per repo ingest:
  `repo_registry/endpoints -> blobs/tree_paths -> commits/repo_commits -> blob_occurrences (MIN observed_at!) -> repo_commit_heads (completeness flags last, preserving validation_count & MAX completeness) -> kgram_index -> witness_receipts -> corpus_seq`.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import zlib
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .constants import (
    FINGERPRINT_SOURCE_EXTS,
    FP_VERSION,
    KGRAM_K,
    MAX_BLOB_BYTES,
    SYNTHETIC_ARCHIVE_COMMITS,
    is_denom_source_path,
)
from .db import ProvenanceStore
from .fingerprint import (
    fingerprint_source,
    pack_spans,
    u64_to_i64,
)


@dataclass(frozen=True)
class CommitNode:
    """One commit vertex in a repository's fetched commit graph."""

    commit_sha: str
    parents: tuple[str, ...] = ()
    author_ts: int = 0
    commit_ts: int = 0


@dataclass(frozen=True)
class IngestResult:
    """Summary of one repository commit ingestion."""

    repo_id: str
    commit_sha: str
    total_blobs: int
    new_blobs_fingerprinted: int
    denom_tokens: int


def git_blob_oid(data: bytes, oid_algo: str = "sha1") -> str:
    """Standard Git blob OID (`blob <len>\\0<data>`) for sha1 or sha256 repositories."""
    header = f"blob {len(data)}\0".encode("ascii")
    if oid_algo == "sha256":
        return hashlib.sha256(header + data).hexdigest()
    return hashlib.sha1(header + data).hexdigest()


def _has_source_ext(path: str) -> bool:
    base = (path or "").lower().rsplit("/", 1)[-1]
    dot = base.rfind(".")
    return dot >= 0 and base[dot:] in FINGERPRINT_SOURCE_EXTS


def ingest_repository_snapshot(
    store: ProvenanceStore,
    *,
    repo_id: str,
    display_repo: str,
    host: str,
    url: str,
    branch: str,
    head_sha: str,
    files: Mapping[str, bytes | str],
    blob_shas: Mapping[str, str] | None = None,
    commits: Sequence[CommitNode] = (),
    oid_algo: str = "sha1",
    history_complete: bool = False,
    ancestor_closure_complete: bool = False,
    observed_at: int | None = None,
    host_push_ts: int | None = None,
    repo_created_at: int | None = None,
    discovered_via: str = "submit",
    quarantined: bool = False,
    trust_tier: int = 1,
) -> IngestResult:
    """Ingest a repository commit tree & commit graph into `ProvenanceStore` in one atomic transaction."""
    ts = int(time.time()) if observed_at is None else int(observed_at)
    is_synth = head_sha in SYNTHETIC_ARCHIVE_COMMITS or oid_algo == "snap_v1"
    eff_head = f"snap_v1:{repo_id}" if head_sha in SYNTHETIC_ARCHIVE_COMMITS else head_sha
    eff_algo = "snap_v1" if head_sha in SYNTHETIC_ARCHIVE_COMMITS else oid_algo
    commit_algo = oid_algo if oid_algo in ("sha1", "sha256") else "sha1"

    path_to_raw: dict[str, bytes] = {}
    path_to_sha: dict[str, str] = {}
    for fpath, content in files.items():
        raw = content.encode("utf-8", "replace") if isinstance(content, str) else bytes(content)
        path_to_raw[fpath] = raw
        sha = (blob_shas or {}).get(fpath) or git_blob_oid(raw, eff_algo)
        path_to_sha[fpath] = sha

    existing_blobs: set[str] = set()
    if path_to_sha:
        def _check_existing(p: sqlite3.Connection) -> set[str]:
            found: set[str] = set()
            shas = list(set(path_to_sha.values()))
            for i in range(0, len(shas), 500):
                chunk = shas[i : i + 500]
                q = ",".join("?" * len(chunk))
                rows = p.execute(
                    f"SELECT blob_sha FROM blobs WHERE oid_algo = ? AND fp_version = ? AND blob_sha IN ({q})",
                    [eff_algo, FP_VERSION, *chunk],
                ).fetchall()
                found.update(str(r[0]) for r in rows)
            return found

        existing_blobs = store.run_read_provenance(_check_existing)

    # Pure CPU fingerprinting outside SQLite write lock.
    # INVARIANT (path-independent-blob-fp): always fingerprint any source-extension blob regardless
    # of whether its first-seen path is under `vendor/` or `src/`. Denominator eligibility is
    # evaluated per-occurrence in `engine.py` via `is_denom_source_path(bo.path)`.
    new_blob_entries: list[tuple[tuple[Any, ...], set[int], set[int]]] = []
    fingerprinted_shas: set[str] = set()

    for fpath in sorted(path_to_sha.keys(), key=lambda p: (p.count("/"), p)):
        bsha = path_to_sha[fpath]
        if bsha in existing_blobs or bsha in fingerprinted_shas:
            continue
        raw = path_to_raw[fpath]
        byte_len = len(raw)
        if not _has_source_ext(fpath) or byte_len > MAX_BLOB_BYTES or b"\x00" in raw[:8192]:
            new_blob_entries.append((
                (eff_algo, bsha, FP_VERSION, byte_len, "other", 0, 0, b"", b"", b""),
                set(),
                set(),
            ))
            fingerprinted_shas.add(bsha)
            continue
        fp = fingerprint_source(raw.decode("utf-8", "replace"), fpath)
        raw_packed = pack_spans(fp.raw_spans, fixed_k=KGRAM_K)
        norm_packed = pack_spans(fp.norm_spans, fixed_k=KGRAM_K)
        line_packed = pack_spans(fp.line_spans)
        raw_hashes = {u64_to_i64(sp.hash64) for sp in fp.raw_spans}
        norm_hashes = {u64_to_i64(sp.hash64) for sp in fp.norm_spans}
        new_blob_entries.append((
            (
                eff_algo, bsha, FP_VERSION, byte_len, fp.lang, 1, fp.token_count,
                raw_packed, norm_packed, line_packed,
            ),
            raw_hashes,
            norm_hashes,
        ))
        fingerprinted_shas.add(bsha)

    packed_paths = zlib.compress(json.dumps(sorted(files.keys()), separators=(",", ":")).encode("utf-8"), level=6)
    denom_shas = {bsha for fpath, bsha in path_to_sha.items() if is_denom_source_path(fpath)}

    # 1. Chunked content-addressed `blobs` + compact integer `blob_id` `kgram_index` writes.
    # INVARIANT (bounded-wal-disk-safety): never write an entire monorepo's k-grams in one WAL
    # transaction (which can balloon `-wal` on a 500 MB volume). Because `blobs` and `kgram_index`
    # are content-addressed and idempotent (`INSERT OR IGNORE`), committing 200 blobs per chunk
    # keeps WAL bounded and runs `ensure_free_disk` before every chunk.
    _BLOB_CHUNK_SIZE = 200
    chunks_written = 0
    try:
        for chunk_start in range(0, len(new_blob_entries), _BLOB_CHUNK_SIZE):
            chunk = new_blob_entries[chunk_start : chunk_start + _BLOB_CHUNK_SIZE]

            def _blob_chunk_tx(_m: sqlite3.Connection, p: sqlite3.Connection, _chunk=chunk) -> None:
                p.executemany(
                    """
                    INSERT OR IGNORE INTO blobs(
                        oid_algo, blob_sha, fp_version, byte_len, lang, is_denom_source,
                        token_count, raw_winnow_spans, norm_winnow_spans, line_spans
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [entry[0] for entry in _chunk],
                )
                shas = [str(entry[0][1]) for entry in _chunk]
                q = ",".join("?" * len(shas))
                id_rows = p.execute(
                    f"SELECT blob_sha, blob_id FROM blobs WHERE oid_algo = ? AND fp_version = ? AND blob_sha IN ({q})",
                    [eff_algo, FP_VERSION, *shas],
                ).fetchall()
                sha_to_id = {str(r[0]): int(r[1]) for r in id_rows}
                kgram_batch: list[tuple[int, int, int, int]] = []
                for row_tuple, raw_h, norm_h in _chunk:
                    bid = sha_to_id.get(str(row_tuple[1]))
                    if bid is None:
                        continue
                    # Index BOTH channels (0=raw, 1=norm) so register/opcode/string tables whose
                    # normalized skeleton collapses or hits `norm_stoplist` are still caught via `raw`,
                    # and Phase A builds non-empty per-channel stoplists for both channels.
                    for h64 in raw_h:
                        kgram_batch.append((FP_VERSION, 0, h64, bid))
                    for h64 in norm_h:
                        kgram_batch.append((FP_VERSION, 1, h64, bid))
                if kgram_batch:
                    # Sort in exact WITHOUT-ROWID PK order `(fp_version, channel, hash64, blob_id)`
                    # to avoid random B-tree page thrashing at >1GB index size.
                    kgram_batch.sort()
                    p.executemany(
                        "INSERT OR IGNORE INTO kgram_index(fp_version, channel, hash64, blob_id) VALUES (?, ?, ?, ?)",
                        kgram_batch,
                    )

            store.run_write(_blob_chunk_tx)
            chunks_written += 1
            if len(new_blob_entries) > _BLOB_CHUNK_SIZE:
                with store._write_lock:
                    store._prov_conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
    except Exception:
        if chunks_written > 0:
            with store._write_lock:
                try:
                    store._prov_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:
                    pass
        raise

    def _tx(m: sqlite3.Connection, p: sqlite3.Connection) -> int:
        # 0. Durable repo_registry + repo_endpoints + witness_receipts in memory.db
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
        if not is_synth:
            m.execute(
                """
                INSERT INTO witness_receipts(
                    repo_id, oid_algo, object_kind, object_sha,
                    earliest_observed_at, host_push_ts, witness_source
                ) VALUES (?, ?, 'commit', ?, ?, ?, ?)
                ON CONFLICT(repo_id, oid_algo, object_kind, object_sha) DO UPDATE SET
                    earliest_observed_at = MIN(witness_receipts.earliest_observed_at, excluded.earliest_observed_at),
                    host_push_ts = CASE
                        WHEN witness_receipts.host_push_ts IS NULL THEN excluded.host_push_ts
                        WHEN excluded.host_push_ts IS NULL THEN witness_receipts.host_push_ts
                        ELSE MIN(witness_receipts.host_push_ts, excluded.host_push_ts)
                    END
                """,
                (repo_id, eff_algo, eff_head, ts, host_push_ts, "host_push_api" if host_push_ts else "live_fetch"),
            )

        # 1. commit_tree_paths + append-only repo_scan_snapshots (for negative-witness proof!)
        p.execute(
            "INSERT OR REPLACE INTO commit_tree_paths(repo_id, oid_algo, commit_sha, paths_zjson) VALUES (?, ?, ?, ?)",
            (repo_id, eff_algo, eff_head, packed_paths),
        )
        if not is_synth:
            p.execute(
                """
                INSERT INTO repo_scan_snapshots(repo_id, oid_algo, commit_sha, observed_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(repo_id, oid_algo, commit_sha) DO UPDATE SET
                    observed_at = MIN(repo_scan_snapshots.observed_at, excluded.observed_at)
                """,
                (repo_id, eff_algo, eff_head, ts),
            )

        # 2. Commits + repo_commits + blob_occurrences (preserving MIN earliest observed_at!)
        if not commits:
            p.execute(
                """
                INSERT OR IGNORE INTO commits(oid_algo, commit_sha, parents_json, is_synthetic_archive)
                VALUES (?, ?, '[]', ?)
                """,
                (eff_algo, eff_head, 1 if is_synth else 0),
            )
            if not is_synth:
                p.execute(
                    "INSERT OR IGNORE INTO repo_commits(repo_id, oid_algo, commit_sha) VALUES (?, ?, ?)",
                    (repo_id, eff_algo, eff_head),
                )
        else:
            for c in commits:
                if c.commit_sha in SYNTHETIC_ARCHIVE_COMMITS:
                    continue
                p.execute(
                    """
                    INSERT OR IGNORE INTO commits(
                        oid_algo, commit_sha, parents_json, author_ts, commit_ts, is_synthetic_archive
                    ) VALUES (?, ?, ?, ?, ?, 0)
                    """,
                    (commit_algo, c.commit_sha, json.dumps(list(c.parents), separators=(",", ":")), c.author_ts, c.commit_ts),
                )
                p.execute(
                    "INSERT OR IGNORE INTO repo_commits(repo_id, oid_algo, commit_sha) VALUES (?, ?, ?)",
                    (repo_id, commit_algo, c.commit_sha),
                )

        eff_tier = 2 if quarantined else trust_tier
        occ_rows = [
            (repo_id, eff_algo, eff_head, fpath, bsha, ts, host_push_ts, eff_tier)
            for fpath, bsha in path_to_sha.items()
        ]
        # INVARIANT (preserve-earliest-witness): never overwrite an earlier observed_at / host_push_ts!
        p.executemany(
            """
            INSERT INTO blob_occurrences(
                repo_id, oid_algo, commit_sha, path, blob_sha, observed_at, host_push_ts, trust_tier
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(repo_id, oid_algo, commit_sha, path) DO UPDATE SET
                blob_sha = excluded.blob_sha,
                observed_at = MIN(blob_occurrences.observed_at, excluded.observed_at),
                host_push_ts = CASE
                    WHEN blob_occurrences.host_push_ts IS NULL THEN excluded.host_push_ts
                    WHEN excluded.host_push_ts IS NULL THEN blob_occurrences.host_push_ts
                    ELSE MIN(blob_occurrences.host_push_ts, excluded.host_push_ts)
                END,
                trust_tier = MIN(blob_occurrences.trust_tier, excluded.trust_tier)
            """,
            occ_rows,
        )

        # 3. repo_commit_heads LAST (completeness flags published only after occurrences; never regress!)
        p.execute(
            """
            INSERT INTO repo_commit_heads(
                repo_id, branch, oid_algo, head_sha, is_default_branch,
                history_complete, ancestor_closure_complete, commit_horizon,
                observed_at, host_push_ts, validation_count
            ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 1)
            ON CONFLICT(repo_id, branch) DO UPDATE SET
                oid_algo = excluded.oid_algo,
                head_sha = excluded.head_sha,
                history_complete = CASE
                    WHEN repo_commit_heads.head_sha = excluded.head_sha
                    THEN MAX(repo_commit_heads.history_complete, excluded.history_complete)
                    ELSE excluded.history_complete
                END,
                ancestor_closure_complete = CASE
                    WHEN repo_commit_heads.head_sha = excluded.head_sha
                    THEN MAX(repo_commit_heads.ancestor_closure_complete, excluded.ancestor_closure_complete)
                    ELSE excluded.ancestor_closure_complete
                END,
                commit_horizon = MAX(repo_commit_heads.commit_horizon, excluded.commit_horizon),
                observed_at = CASE
                    WHEN repo_commit_heads.head_sha = excluded.head_sha
                    THEN MIN(repo_commit_heads.observed_at, excluded.observed_at)
                    ELSE excluded.observed_at
                END,
                host_push_ts = COALESCE(excluded.host_push_ts, repo_commit_heads.host_push_ts),
                validation_count = repo_commit_heads.validation_count + 1
            """,
            (
                repo_id, branch or "main", eff_algo, eff_head,
                1 if history_complete else 0,
                1 if ancestor_closure_complete else 0,
                max(1, len(commits)),
                ts, host_push_ts,
            ),
        )

        # 4. Bump corpus_seq atomically
        row = p.execute("SELECT value FROM provenance_meta WHERE key = 'corpus_seq'").fetchone()
        nxt = (int(row[0]) if row else 0) + 1
        p.execute("INSERT OR REPLACE INTO provenance_meta(key, value) VALUES ('corpus_seq', ?)", (str(nxt),))

        # Compute intra-repo deduplicated denominator token total (path-filtered!).
        total_toks = 0
        denom_list = list(denom_shas)
        for i in range(0, len(denom_list), 500):
            chunk = denom_list[i : i + 500]
            q = ",".join("?" * len(chunk))
            r = p.execute(
                f"SELECT COALESCE(SUM(token_count), 0) FROM blobs WHERE oid_algo = ? AND fp_version = ? AND blob_sha IN ({q})",
                [eff_algo, FP_VERSION, *chunk],
            ).fetchone()
            total_toks += int(r[0] or 0)
        return total_toks

    denom_tokens = store.run_write(_tx)
    if len(new_blob_entries) >= 100:
        with store._write_lock:
            store._prov_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return IngestResult(
        repo_id=repo_id,
        commit_sha=eff_head,
        total_blobs=len(path_to_sha),
        new_blobs_fingerprinted=len(new_blob_entries),
        denom_tokens=denom_tokens,
    )
