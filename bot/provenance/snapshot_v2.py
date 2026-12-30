"""Snapshot v2 (`.snap2.json.gz`) builder/loader and legacy v1 `anchor_snapshots` adapter.

// INVARIANT (no-synthetic-dag-collision): v1 snapshots containing `SYNTHETIC_ARCHIVE_COMMITS`
// (`73afd1de054b6b00f0b637fc9bb53c6fb2ebde62`) are NEVER inserted as shared git commits in `commits`.
// Instead, we substitute the attested commit from `TIER0_BY_STEM` or assign `snap_v1:<repo_id>` with
// `oid_algo = 'snap_v1'` and `is_synthetic_archive = 1`.
// INVARIANT (zero-raw-code-persisted): Snapshot v2 stores only paths, blob SHAs, commit metadata,
// and packed `<QII` 64-bit fingerprint hashes — zero raw third-party source text.
"""

from __future__ import annotations

import base64
import gzip
import json
import logging
import sqlite3
import subprocess
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .constants import (
    FP_VERSION,
    MAX_BLOB_BYTES,
    SYNTHETIC_ARCHIVE_COMMITS,
    TIER0_BY_STEM,
    canonical_repo_id,
    is_denom_source_path,
)
from .db import ProvenanceStore
from .fingerprint import (
    fingerprint_source,
    pack_spans,
    u64_to_i64,
    unpack_spans,
)

logger = logging.getLogger("axion.provenance.snapshot_v2")


@dataclass(frozen=True)
class LoadedV1Snapshot:
    """Normalized representation of a legacy v1 `anchor_snapshots/*.json.gz` file."""

    repo_id: str
    slug: str
    oid_algo: str
    commit_sha: str
    is_synthetic: bool
    blob_shas: dict[str, str]             # path -> blob_sha
    line_counts: dict[str, Counter[int]]  # path -> Counter[u64_line_digest]


def _safe_filename(repo_id: str) -> str:
    return repo_id.replace("/", "__").replace(":", "__")


def load_v1_snapshot_file(path: Path) -> LoadedV1Snapshot | None:
    """Load one legacy v1 `.json.gz` snapshot, applying the `73afd1de...` synthetic-commit guard."""
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        logger.warning("Failed to read v1 snapshot %s: %s", path.name, exc)
        return None
    if data.get("version") != 1:
        return None

    stem = path.name.removesuffix(".json.gz")
    prior = TIER0_BY_STEM.get(stem)
    slug = str(data.get("slug") or stem)
    raw_commit = str(data.get("commit") or "").strip()

    if prior is not None:
        repo_id = prior.repo_id
        oid_algo = prior.oid_algo
        if raw_commit in SYNTHETIC_ARCHIVE_COMMITS or not raw_commit:
            commit_sha = prior.attested_commit or f"snap_v1:{repo_id}"
            is_synthetic = (oid_algo == "snap_v1") or (commit_sha.startswith("snap_v1:"))
        else:
            commit_sha = raw_commit
            is_synthetic = False
    else:
        repo_id = canonical_repo_id("", slug)
        if raw_commit in SYNTHETIC_ARCHIVE_COMMITS or not raw_commit:
            oid_algo = "snap_v1"
            commit_sha = f"snap_v1:{repo_id}"
            is_synthetic = True
        else:
            oid_algo = "sha256" if len(raw_commit) == 64 else "sha1"
            commit_sha = raw_commit
            is_synthetic = False

    blob_shas: dict[str, str] = {}
    line_counts: dict[str, Counter[int]] = {}
    for fpath, entry in (data.get("files") or {}).items():
        if not isinstance(entry, list) or not entry:
            continue
        sha = str(entry[0] or "")
        if sha:
            blob_shas[fpath] = sha
        joined = str(entry[1] or "") if len(entry) > 1 else ""
        if joined and is_denom_source_path(fpath):
            counts: Counter[int] = Counter()
            for i in range(0, len(joined) - 15, 16):
                try:
                    counts[int(joined[i : i + 16], 16)] += 1
                except ValueError:
                    continue
            if counts:
                line_counts[fpath] = counts

    return LoadedV1Snapshot(
        repo_id=repo_id,
        slug=slug,
        oid_algo=oid_algo,
        commit_sha=commit_sha,
        is_synthetic=is_synthetic,
        blob_shas=blob_shas,
        line_counts=line_counts,
    )


def ingest_v1_snapshot_into_store(
    store: ProvenanceStore,
    snap: LoadedV1Snapshot,
    *,
    observed_at: int | None = None,
) -> int:
    """Ingest a legacy v1 snapshot's commit, blob_occurrences, and tree_paths into `ProvenanceStore`.

    Returns number of blob occurrences recorded.
    """
    ts = int(time.time()) if observed_at is None else int(observed_at)
    host = "oak.radicle.garden" if snap.repo_id.startswith("rad:") else snap.repo_id.split("/", 1)[0]
    url = (
        f"https://radicle.network/nodes/{host}/{snap.repo_id}"
        if snap.repo_id.startswith("rad:")
        else f"https://{snap.repo_id}"
    )
    store.register_repo(
        repo_id=snap.repo_id,
        display_repo=snap.slug,
        host=host,
        url=url,
        discovered_via="curated",
        quarantined=False,
        now=ts,
    )
    store.store_commit_tree_paths(
        repo_id=snap.repo_id,
        oid_algo=snap.oid_algo,
        commit_sha=snap.commit_sha,
        tree_paths=list(snap.blob_shas.keys()),
    )

    def _tx(_m: sqlite3.Connection, p: sqlite3.Connection) -> int:
        p.execute(
            """
            INSERT OR IGNORE INTO commits(oid_algo, commit_sha, parents_json, is_synthetic_archive)
            VALUES (?, ?, '[]', ?)
            """,
            (snap.oid_algo, snap.commit_sha, 1 if snap.is_synthetic else 0),
        )
        if not snap.is_synthetic:
            p.execute(
                "INSERT OR IGNORE INTO repo_commits(repo_id, oid_algo, commit_sha) VALUES (?, ?, ?)",
                (snap.repo_id, snap.oid_algo, snap.commit_sha),
            )
        occ_count = 0
        for fpath, bsha in snap.blob_shas.items():
            p.execute(
                """
                INSERT INTO blob_occurrences(
                    repo_id, oid_algo, commit_sha, path, blob_sha, observed_at, trust_tier
                ) VALUES (?, ?, ?, ?, ?, ?, 0)
                ON CONFLICT(repo_id, oid_algo, commit_sha, path) DO UPDATE SET
                    observed_at = MIN(blob_occurrences.observed_at, excluded.observed_at)
                """,
                (snap.repo_id, snap.oid_algo, snap.commit_sha, fpath, bsha, ts),
            )
            occ_count += 1
        # Commit repo_commit_heads LAST (completeness flags 0 for v1 snapshots).
        p.execute(
            """
            INSERT OR REPLACE INTO repo_commit_heads(
                repo_id, branch, oid_algo, head_sha, is_default_branch,
                history_complete, ancestor_closure_complete, commit_horizon, observed_at
            ) VALUES (?, 'HEAD', ?, ?, 1, 0, 0, 1, ?)
            """,
            (snap.repo_id, snap.oid_algo, snap.commit_sha, ts),
        )
        return occ_count

    return store.run_write(_tx)


def build_snapshot_v2_from_clone(
    clone_dir: str | Path,
    *,
    repo_id: str,
    slug: str,
    host: str,
    output_dir: str | Path,
    max_commits: int = 10_000,
) -> Path:
    """Build a zero-raw-code `.snap2.json.gz` snapshot from a local git clone."""
    git = ["git", "-C", str(clone_dir)]
    head_commit = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    oid_algo = "sha256" if len(head_commit) == 64 else "sha1"
    shallow_file = Path(clone_dir) / ".git" / "shallow"
    history_complete = not (shallow_file.exists() and shallow_file.stat().st_size > 0)

    # Bounded commit graph (sha, parents, author_ts, commit_ts)
    log_out = subprocess.check_output(
        [*git, "rev-list", f"--max-count={max_commits}", "--format=%H\t%P\t%at\t%ct", "HEAD"],
        text=True,
    )
    commits: list[list[Any]] = []
    for line in log_out.splitlines():
        if line.startswith("commit ") or "\t" not in line:
            continue
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        c_sha, parents_s, a_ts, c_ts = parts
        commits.append([c_sha, parents_s.split() if parents_s else [], int(a_ts), int(c_ts)])

    listing = subprocess.check_output([*git, "ls-tree", "-r", "-z", "-l", head_commit]).decode("utf-8", "replace")
    source_blobs: list[dict[str, Any]] = []
    other_blobs: list[list[Any]] = []
    seen_shas: set[str] = set()

    for entry in filter(None, listing.split("\0")):
        meta, fpath = entry.split("\t", 1)
        mode, kind, bsha, size_s = meta.split()
        if kind != "blob" or mode == "120000":
            continue
        byte_len = int(size_s) if size_s.isdigit() else 0
        if not is_denom_source_path(fpath):
            other_blobs.append([fpath, bsha, byte_len])
            continue
        if byte_len > MAX_BLOB_BYTES or bsha in seen_shas:
            other_blobs.append([fpath, bsha, byte_len])
            continue
        raw = subprocess.check_output([*git, "cat-file", "blob", bsha])
        if b"\x00" in raw[:8192]:
            other_blobs.append([fpath, bsha, byte_len])
            continue
        seen_shas.add(bsha)
        fp = fingerprint_source(raw.decode("utf-8", "replace"), fpath)
        source_blobs.append({
            "path": fpath,
            "blob_sha": bsha,
            "byte_len": byte_len,
            "lang": fp.lang,
            "token_count": fp.token_count,
            "raw_winnow_b64": base64.b64encode(pack_spans(fp.raw_spans)).decode("ascii"),
            "norm_winnow_b64": base64.b64encode(pack_spans(fp.norm_spans)).decode("ascii"),
            "line_spans_b64": base64.b64encode(pack_spans(fp.line_spans)).decode("ascii"),
        })

    payload = {
        "version": 2,
        "fp_version": FP_VERSION,
        "oid_algo": oid_algo,
        "repo_id": repo_id,
        "slug": slug,
        "host": host,
        "head_commit": head_commit,
        "captured_at": int(time.time()),
        "history_complete": history_complete,
        "commits": commits,
        "spaced_anchors": [],
        "source_blobs": source_blobs,
        "other_blobs": other_blobs,
    }
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{_safe_filename(repo_id)}__{head_commit[:12]}.snap2.json.gz"
    with gzip.open(target, "wt", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"))
    return target


def ingest_snapshot_v2_file(store: ProvenanceStore, path: Path) -> int:
    """Ingest a `.snap2.json.gz` snapshot into `ProvenanceStore` in strict atomic write order."""
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("version") != 2:
        raise ValueError(f"Unsupported snapshot v2 version in {path}")

    repo_id = str(data["repo_id"])
    slug = str(data.get("slug") or repo_id)
    host = str(data.get("host") or "github.com")
    oid_algo = str(data.get("oid_algo") or "sha1")
    raw_head = str(data["head_commit"])
    head_commit = f"snap_v1:{repo_id}" if raw_head in SYNTHETIC_ARCHIVE_COMMITS else raw_head
    if raw_head in SYNTHETIC_ARCHIVE_COMMITS:
        oid_algo = "snap_v1"
    fp_ver = int(data.get("fp_version") or FP_VERSION)
    ts = int(data.get("captured_at") or time.time())
    hist_complete = 1 if data.get("history_complete") else 0

    url = (
        f"https://radicle.network/nodes/{host}/{repo_id}"
        if repo_id.startswith("rad:")
        else f"https://{repo_id}"
    )
    store.register_repo(repo_id=repo_id, display_repo=slug, host=host, url=url, discovered_via="curated", now=ts)
    all_paths = [b["path"] for b in data.get("source_blobs", [])] + [b[0] for b in data.get("other_blobs", [])]
    store.store_commit_tree_paths(repo_id=repo_id, oid_algo=oid_algo, commit_sha=head_commit, tree_paths=all_paths)

    # 1. Chunked content-addressed blobs + dual-channel kgram_index (only when fp_ver == FP_VERSION)
    source_blobs = list(data.get("source_blobs", []))
    _CHUNK_SIZE = 200
    chunks_written = 0
    try:
        for i in range(0, len(source_blobs), _CHUNK_SIZE):
            chunk = source_blobs[i : i + _CHUNK_SIZE]

            def _blob_chunk(_m: sqlite3.Connection, p: sqlite3.Connection, _chunk=chunk) -> None:
                for b in _chunk:
                    bsha = str(b["blob_sha"])
                    raw_bytes = base64.b64decode(b.get("raw_winnow_b64") or "")
                    norm_bytes = base64.b64decode(b.get("norm_winnow_b64") or "")
                    line_bytes = base64.b64decode(b.get("line_spans_b64") or "")
                    p.execute(
                        """
                        INSERT OR IGNORE INTO blobs(
                            oid_algo, blob_sha, fp_version, byte_len, lang, is_denom_source,
                            token_count, raw_winnow_spans, norm_winnow_spans, line_spans
                        ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                        """,
                        (oid_algo, bsha, fp_ver, int(b["byte_len"]), str(b["lang"]), int(b["token_count"]), raw_bytes, norm_bytes, line_bytes),
                    )
                    if fp_ver != FP_VERSION:
                        continue
                    bid_row = p.execute(
                        "SELECT blob_id FROM blobs WHERE oid_algo = ? AND blob_sha = ? AND fp_version = ?",
                        (oid_algo, bsha, fp_ver),
                    ).fetchone()
                    if bid_row is not None:
                        bid = int(bid_row[0])
                        p.executemany(
                            "INSERT OR IGNORE INTO kgram_index(fp_version, channel, hash64, blob_id) VALUES (?, 0, ?, ?)",
                            [(fp_ver, u64_to_i64(sp.hash64), bid) for sp in unpack_spans(raw_bytes)],
                        )
                        p.executemany(
                            "INSERT OR IGNORE INTO kgram_index(fp_version, channel, hash64, blob_id) VALUES (?, 1, ?, ?)",
                            [(fp_ver, u64_to_i64(sp.hash64), bid) for sp in unpack_spans(norm_bytes)],
                        )

            store.run_write(_blob_chunk)
            chunks_written += 1
            if len(source_blobs) > _CHUNK_SIZE:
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

    def _tx(_m: sqlite3.Connection, p: sqlite3.Connection) -> int:
        # 2. Commits + blob_occurrences
        for c in data.get("commits", []):
            c_sha, parents, a_ts, c_ts = c[0], c[1], int(c[2]), int(c[3])
            if c_sha in SYNTHETIC_ARCHIVE_COMMITS:
                continue
            p.execute(
                """
                INSERT OR IGNORE INTO commits(oid_algo, commit_sha, parents_json, author_ts, commit_ts, is_synthetic_archive)
                VALUES (?, ?, ?, ?, ?, 0)
                """,
                (oid_algo, c_sha, json.dumps(parents, separators=(",", ":")), a_ts, c_ts),
            )
            p.execute(
                "INSERT OR IGNORE INTO repo_commits(repo_id, oid_algo, commit_sha) VALUES (?, ?, ?)",
                (repo_id, oid_algo, c_sha),
            )
        occ_count = 0
        for b in data.get("source_blobs", []):
            p.execute(
                """
                INSERT OR IGNORE INTO blob_occurrences(
                    repo_id, oid_algo, commit_sha, path, blob_sha, observed_at, trust_tier
                ) VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (repo_id, oid_algo, head_commit, str(b["path"]), str(b["blob_sha"]), ts),
            )
            occ_count += 1
        for o in data.get("other_blobs", []):
            p.execute(
                """
                INSERT OR IGNORE INTO blob_occurrences(
                    repo_id, oid_algo, commit_sha, path, blob_sha, observed_at, trust_tier
                ) VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (repo_id, oid_algo, head_commit, str(o[0]), str(o[1]), ts),
            )
            occ_count += 1

        # 3. repo_commit_heads LAST (completeness flags published only after occurrences!)
        p.execute(
            """
            INSERT OR REPLACE INTO repo_commit_heads(
                repo_id, branch, oid_algo, head_sha, is_default_branch,
                history_complete, ancestor_closure_complete, commit_horizon, observed_at
            ) VALUES (?, 'HEAD', ?, ?, 1, ?, ?, ?, ?)
            """,
            (repo_id, oid_algo, head_commit, hist_complete, hist_complete, len(data.get("commits", [])), ts),
        )
        return occ_count

    count = store.run_write(_tx)
    store.record_witness_receipt(
        repo_id=repo_id,
        oid_algo=oid_algo,
        object_kind="commit",
        object_sha=head_commit,
        observed_at=ts,
        witness_source="curated",
    )
    return count
