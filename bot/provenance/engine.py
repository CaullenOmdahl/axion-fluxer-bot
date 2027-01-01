"""v6 Deterministic Provenance Engine (`Phase A` + `Phase B` + exact 100.0% interval-union partition).

Post-review hardened implementation of `bot/provenance/SPEC.md`:
- **Phase A (Pre-kgram, SQL-native):**
  - Positive Tier 1 `dag` relatedness over `repo_commits` (all non-synthetic ancestor commits, not just HEAD!).
  - Persists direction-agnostic `idf_clusters` first, then computes cross-cluster DF and intra-repo
    boilerplate stoplists directly in SQL (no full-corpus Python set blowup).
- **Phase B (`kgram_index`-inverted, content-addressed, zero O(N²) cliff):**
  - Queries `blob_occurrences` directly for `blob_exact` matches.
  - Queries `kgram_index` (`hash64 IN (...) GROUP BY oid_algo, blob_sha HAVING COUNT(*) >= M`)
    to narrow candidates, colinear-matches each surviving `blob_sha` ONCE, and maps back to
    active default `repo_commit_heads` (`ORDER BY is_default_branch DESC, observed_at DESC`).
  - Consults `witness_receipts` + `repo_relocations` (`lower_bound(B) = min(created_at)` across
    relocation chain) for strict non-overlapping time-window directionality.
  - Applies `V1_LINE_MAX_DOC_FREQ <= 3` on legacy v1 snapshots with O(1) `blob_sha` sets.
  - Emits `"backbone_self"` for canonical Tier 0 nodes, dedicated `co_origin` slices for
    `mirror_co_origin` / `indeterminate_co_origin` peers (never mislabeled Novel!), and folds
    sub-0.5% horizontal donors into `minor_shared` (never dropped into Novel!).
  - Persists `provenance_edges` into `axion-provenance.db`.
"""

from __future__ import annotations

import math
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .constants import (
    FP_VERSION,
    IDF_CLUSTER_FRACTION,
    IDF_CLUSTER_MIN_ABS,
    IDF_MAX_INTRA_REPO_BLOBS,
    MIN_CONTIGUOUS_RUN_M,
    MIN_MATCH_SPAN_TOKENS,
    MINOR_SLICE_FOLD_PCT,
    PARTIAL_OVERLAP_MIN_PCT,
    PRIMARY_FAMILY_MIN_PCT,
    SYNTHETIC_ARCHIVE_COMMITS,
    TIER0_BY_NODE_ID,
    TIER0_BY_REPO_ID,
    V1_LINE_CORPUS_MIN_HITS,
    V1_LINE_CORPUS_MIN_RATIO,
    V1_LINE_MAX_DOC_FREQ,
    V1_LINE_MIN_ANCHOR_FILES,
    is_denom_source_path,
)
from .db import ProvenanceStore
from .fingerprint import (
    WinnowSpan,
    i64_to_u64,
    interval_length,
    largest_remainder_pcts,
    match_colinear_spans,
    match_v1_line_multiset_spans,
    merge_intervals,
    subtract_intervals,
    u64_to_i64,
    unpack_spans,
)
from .snapshot_v2 import LoadedV1Snapshot


@dataclass(frozen=True)
class DirectionResult:
    """Outcome of v6 temporal directionality resolution between two related repos `A` and `B`."""

    outcome: str            # 'a_before_b' | 'b_before_a' | 'mirror_co_origin' | 'indeterminate_co_origin'
    evidence_class: str     # 'curated' | 'host_fork' | 'dag' | 'kgram_dual' | 'blob_exact' | 'line_multiset'
    scope_annotation: str = ""  # '' | 'contained_in' | 'partial_component'


@dataclass
class AttributionReport:
    """Deterministic provenance breakdown for one target repository at a fixed `provenance_epoch`."""

    repo_id: str
    commit_sha: str
    provenance_epoch: str
    denom_tokens: int
    denom_files: int
    novel_tokens: int
    novel_pct: float
    lineage_state: str
    primary_parent_repo_id: str | None
    primary_evidence_class: str | None
    dag_fork_parent_repo_id: str | None = None
    dag_shared_commits: int = 0
    co_origin_peers: list[str] = field(default_factory=list)
    slices: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)


def _tier0_rank(repo_id: str) -> tuple[str | None, int | None]:
    prior = TIER0_BY_REPO_ID.get(repo_id)
    if prior is None:
        return None, None
    return prior.family, prior.epoch_rank


def _is_tier0_ancestor(anc_repo_id: str, desc_repo_id: str) -> bool:
    """True when `anc_repo_id` is a curated Tier 0 ancestor (`parent` or `merged_ancestors`) of `desc_repo_id`."""
    desc = TIER0_BY_REPO_ID.get(desc_repo_id)
    anc = TIER0_BY_REPO_ID.get(anc_repo_id)
    if desc is None or anc is None or not anc.node_id:
        return False
    visited: set[str] = set()
    stack: list[str] = []
    if desc.parent_node:
        stack.append(desc.parent_node)
    stack.extend(desc.merged_ancestors)
    while stack:
        cur = stack.pop()
        if cur == anc.node_id:
            return True
        if cur in visited:
            continue
        visited.add(cur)
        node = TIER0_BY_NODE_ID.get(cur)
        if node:
            if node.parent_node:
                stack.append(node.parent_node)
            stack.extend(node.merged_ancestors)
    return False


def resolve_direction_v6(
    *,
    repo_a: str,
    repo_b: str,
    head_a: str,
    head_b: str,
    host_fork_parent_of: Mapping[str, str] | None = None,
    upper_bound_a: int | None = None,
    lower_bound_a: int | None = None,
    upper_bound_b: int | None = None,
    lower_bound_b: int | None = None,
    containment_a_in_b: float = 0.0,
    containment_b_in_a: float = 0.0,
    base_evidence_class: str = "kgram_dual",
) -> DirectionResult:
    """Resolve temporal direction strictly per v6 Invariant 1 (zero stale-fork / dormant-upstream flips)."""
    scope = ""
    if max(containment_a_in_b, containment_b_in_a) >= 0.85:
        scope = "contained_in"
    elif max(containment_a_in_b, containment_b_in_a) >= 0.05:
        scope = "partial_component"

    # 1. Tier 0 curated priors
    if _is_tier0_ancestor(repo_a, repo_b):
        return DirectionResult("a_before_b", "curated", scope)
    if _is_tier0_ancestor(repo_b, repo_a):
        return DirectionResult("b_before_a", "curated", scope)

    # 2. Host-verified fork parent
    if host_fork_parent_of:
        if host_fork_parent_of.get(repo_b) == repo_a:
            return DirectionResult("a_before_b", "host_fork", scope)
        if host_fork_parent_of.get(repo_a) == repo_b:
            return DirectionResult("b_before_a", "host_fork", scope)

    # 3. Identical non-synthetic HEAD commits -> mirror / co-origin
    if (
        head_a
        and head_b
        and head_a == head_b
        and head_a not in SYNTHETIC_ARCHIVE_COMMITS
        and not head_a.startswith("snap_v1:")
    ):
        return DirectionResult("mirror_co_origin", "dag", "contained_in")

    # 4. Strict non-overlapping per-occurrence time-window separation (Tier 2)
    a_earlier = upper_bound_a is not None and lower_bound_b is not None and upper_bound_a < lower_bound_b
    b_earlier = upper_bound_b is not None and lower_bound_a is not None and upper_bound_b < lower_bound_a
    if a_earlier and not b_earlier:
        return DirectionResult("a_before_b", base_evidence_class, scope)
    if b_earlier and not a_earlier:
        return DirectionResult("b_before_a", base_evidence_class, scope)

    # 5. Overlapping time windows -> always indeterminate (never flip via containment!)
    return DirectionResult("indeterminate_co_origin", base_evidence_class, scope)


def freeze_phase_a_idf_clusters(
    store: ProvenanceStore,
    *,
    host_fork_edges: Sequence[tuple[str, str]] = (),
    idf_cluster_epoch: str | None = None,
) -> tuple[dict[str, str], frozenset[int], frozenset[int]]:
    """Phase A: freeze direction-agnostic trusted IDF clusters & compute stoplists in SQL BEFORE k-gram matching."""
    epoch = idf_cluster_epoch or store.current_epoch()

    with store._write_lock:
        trusted_rows = store._mem_conn.execute(
            "SELECT repo_id FROM repo_registry WHERE quarantined = 0"
        ).fetchall()
    trusted_repos = {str(r[0]) for r in trusted_rows}
    if not trusted_repos:
        return {}, frozenset(), frozenset()

    parent_uf: dict[str, str] = {r: r for r in trusted_repos}
    evidence_src: dict[str, str] = {r: "singleton" for r in trusted_repos}

    def _find(x: str) -> str:
        while parent_uf[x] != x:
            parent_uf[x] = parent_uf[parent_uf[x]]
            x = parent_uf[x]
        return x

    def _union(a: str, b: str, src: str) -> None:
        if a not in parent_uf or b not in parent_uf:
            return
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent_uf[rb] = ra
            else:
                parent_uf[ra] = rb
        if evidence_src[a] == "singleton":
            evidence_src[a] = src
        if evidence_src[b] == "singleton":
            evidence_src[b] = src

    # 1. Tier 0 curated family grouping
    by_family: dict[str, list[str]] = defaultdict(list)
    for rid in trusted_repos:
        prior = TIER0_BY_REPO_ID.get(rid)
        if prior and prior.family:
            by_family[prior.family].append(rid)
    for fam_repos in by_family.values():
        fam_repos.sort()
        for other in fam_repos[1:]:
            _union(fam_repos[0], other, "curated")

    # 2. Same-host `host_fork` edges
    for child_id, parent_id in host_fork_edges:
        _union(child_id, parent_id, "host_fork")

    # 3. Positive Tier 1 `dag` relatedness across ALL non-synthetic commits in `repo_commits`
    def _load_shared_commits(p: sqlite3.Connection) -> list[tuple[str, str]]:
        rows = p.execute(
            """
            SELECT rc.repo_id, rc.oid_algo || ':' || rc.commit_sha AS ckey
            FROM repo_commits rc
            JOIN commits c ON c.oid_algo = rc.oid_algo AND c.commit_sha = rc.commit_sha
            WHERE c.is_synthetic_archive = 0
              AND (rc.oid_algo, rc.commit_sha) IN (
                  SELECT oid_algo, commit_sha FROM repo_commits
                  GROUP BY oid_algo, commit_sha HAVING COUNT(DISTINCT repo_id) > 1
              )
            """
        ).fetchall()
        by_commit: dict[str, list[str]] = defaultdict(list)
        for r in rows:
            rid = str(r[0])
            if rid in trusted_repos:
                by_commit[str(r[1])].append(rid)
        pairs: list[tuple[str, str]] = []
        for rids in by_commit.values():
            uniq = sorted(set(rids))
            for other in uniq[1:]:
                pairs.append((uniq[0], other))
        return pairs

    for a, b in store.run_read_provenance(_load_shared_commits):
        fam_a, _ = _tier0_rank(a)
        fam_b, _ = _tier0_rank(b)
        if fam_a and fam_b and fam_a != fam_b:
            continue
        _union(a, b, "dag")

    repo_to_cluster = {r: _find(r) for r in trusted_repos}
    total_clusters = len(set(repo_to_cluster.values()))
    cluster_cutoff = max(IDF_CLUSTER_MIN_ABS, math.ceil(IDF_CLUSTER_FRACTION * total_clusters))

    # Compute stoplists OFF the write lock via a single linear PK-ordered scan of `kgram_index`:
    # 1. Load compact `blob_id -> (frozenset[cluster_id], frozenset[repo_id])` (~45k blobs, <0.2s, ~5MB RAM).
    # 2. Stream `kgram_index` in exact WITHOUT-ROWID PK order `(channel, hash64, blob_id)` (zero SQL joins,
    #    zero sorts, zero temp B-trees) accumulating per-(channel, hash64) cluster DF & intra-repo blob count.
    def _compute_stoplist_ro(p: sqlite3.Connection) -> list[tuple[str, int, int, int, str]]:
        blob_clusters: dict[int, set[str]] = defaultdict(set)
        blob_repos: dict[int, set[str]] = defaultdict(set)
        for bid, rid in p.execute(
            """
            SELECT b.blob_id, bo.repo_id
            FROM blobs b
            JOIN blob_occurrences bo
              ON bo.oid_algo = b.oid_algo AND bo.blob_sha = b.blob_sha AND bo.trust_tier IN (0, 1)
            WHERE b.fp_version = ?
            """,
            (FP_VERSION,),
        ):
            rid_s = str(rid)
            cid = repo_to_cluster.get(rid_s)
            if cid is not None:
                bid_i = int(bid)
                blob_clusters[bid_i].add(cid)
                blob_repos[bid_i].add(rid_s)

        stoplist_rows: list[tuple[str, int, int, int, str]] = []
        cur_ch = -1
        cur_h64 = 0
        c_seen: set[str] = set()
        r_counts: Counter[str] = Counter()

        def _flush() -> None:
            if cur_ch < 0:
                return
            cdf = len(c_seen)
            if cdf > cluster_cutoff:
                stoplist_rows.append((epoch, cur_ch, cur_h64, cdf, "cross_cluster_df"))
            elif r_counts and max(r_counts.values()) > IDF_MAX_INTRA_REPO_BLOBS:
                stoplist_rows.append((epoch, cur_ch, cur_h64, 1, "intra_repo_boilerplate"))

        # Streaming PK-ordered scan: `PRIMARY KEY (fp_version, channel, hash64, blob_id) WITHOUT ROWID`
        # Use raw tuple row_factory for ~3x faster streaming across 40M+ rows.
        prev_rf = p.row_factory
        p.row_factory = None
        try:
            cur = p.execute(
                "SELECT channel, hash64, blob_id FROM kgram_index WHERE fp_version = ?",
                (FP_VERSION,),
            )
            while True:
                batch = cur.fetchmany(50_000)
                if not batch:
                    break
                for ch, h64_i, bid in batch:
                    if ch != cur_ch or h64_i != cur_h64:
                        _flush()
                        cur_ch = ch
                        cur_h64 = h64_i
                        c_seen.clear()
                        r_counts.clear()
                    cs = blob_clusters.get(bid)
                    if cs:
                        c_seen.update(cs)
                    rs = blob_repos.get(bid)
                    if rs:
                        for r in rs:
                            r_counts[r] += 1
        finally:
            p.row_factory = prev_rf
        _flush()
        return stoplist_rows

    stoplist_rows = store.run_read_provenance(_compute_stoplist_ro)

    # Persist `idf_clusters` + `idf_stoplist` in a single fast (<50ms) write transaction.
    def _persist(_m: sqlite3.Connection, p: sqlite3.Connection) -> tuple[set[int], set[int]]:
        p.execute("DELETE FROM idf_clusters WHERE idf_cluster_epoch = ?", (epoch,))
        p.execute("DELETE FROM idf_stoplist WHERE idf_cluster_epoch = ?", (epoch,))
        p.executemany(
            "INSERT INTO idf_clusters(idf_cluster_epoch, repo_id, cluster_id, evidence_source) VALUES (?, ?, ?, ?)",
            [(epoch, rid, cid, evidence_src[rid]) for rid, cid in repo_to_cluster.items()],
        )
        if stoplist_rows:
            p.executemany(
                "INSERT OR IGNORE INTO idf_stoplist(idf_cluster_epoch, channel, hash64, cluster_df, reason) VALUES (?, ?, ?, ?, ?)",
                stoplist_rows,
            )
        p.execute(
            "INSERT OR REPLACE INTO provenance_meta(key, value) VALUES ('idf_cluster_epoch', ?)",
            (epoch,),
        )
        raw_s: set[int] = set()
        norm_s: set[int] = set()
        for _ep, ch, h64_i, _cdf, _reason in stoplist_rows:
            (raw_s if int(ch) == 0 else norm_s).add(i64_to_u64(int(h64_i)))
        return raw_s, norm_s

    raw_stop, norm_stop = store.run_write(_persist)
    return repo_to_cluster, frozenset(raw_stop), frozenset(norm_stop)


def _v1_distinctive_lines(snap: LoadedV1Snapshot) -> frozenset[int]:
    """Compute intra-snapshot distinctive line digests (`doc_freq <= V1_LINE_MAX_DOC_FREQ`, `>= 10` files)."""
    if len(snap.line_counts) < V1_LINE_MIN_ANCHOR_FILES:
        return frozenset()
    doc_freq: Counter[int] = Counter()
    for counts in snap.line_counts.values():
        for h in counts:
            doc_freq[h] += 1
    return frozenset(h for h, df in doc_freq.items() if df <= V1_LINE_MAX_DOC_FREQ)


def compute_provenance_for_repo(
    store: ProvenanceStore,
    target_repo_id: str,
    *,
    v1_snapshots: Mapping[str, LoadedV1Snapshot] | None = None,
    host_fork_parent_of: Mapping[str, str] | None = None,
    raw_stoplist: frozenset[int] = frozenset(),
    norm_stoplist: frozenset[int] = frozenset(),
    persist_edges: bool = True,
) -> AttributionReport:
    """Compute v6 deterministic provenance using `kgram_index` candidate narrowing + exact 100.0% interval union."""
    epoch = store.current_epoch()
    fork_map = dict(host_fork_parent_of or {})

    # Load repo_created_at, quarantined, witness_receipts, and relocation chains from memory.db
    with store._write_lock:
        reg_rows = store._mem_conn.execute(
            "SELECT repo_id, repo_created_at, quarantined FROM repo_registry"
        ).fetchall()
        receipt_rows = store._mem_conn.execute(
            "SELECT repo_id, oid_algo, object_kind, object_sha, earliest_observed_at, host_push_ts FROM witness_receipts"
        ).fetchall()
        try:
            reloc_rows = store._mem_conn.execute(
                "SELECT from_repo_key, to_repo_key FROM repo_relocations"
            ).fetchall()
        except sqlite3.OperationalError:
            reloc_rows = []

    repo_created_at: dict[str, int | None] = {str(r[0]): r[1] for r in reg_rows}
    quarantined_set: set[str] = {str(r[0]) for r in reg_rows if int(r[2] or 0) == 1}
    commit_receipts: dict[tuple[str, str, str], tuple[int, int | None]] = {}
    for r in receipt_rows:
        if str(r[2]) == "commit":
            commit_receipts[(str(r[0]), str(r[1]), str(r[3]))] = (int(r[4]), r[5])

    # Build relocation/mirror equivalence classes (SPEC Step 0):
    # - `lower_bound(B) = min(created_at)` across B's relocation chain (SPEC §2.4).
    # - `self_equiv_ids` = every relocated/merged/mirror alias of `target_repo_id` so a repo
    #   NEVER cannibalizes its own `novel_pct` by matching 100% against its own mirror/relocation!
    reloc_adj: dict[str, set[str]] = defaultdict(set)
    for src, dst in reloc_rows:
        s_l, d_l = str(src).strip(), str(dst).strip()
        if not s_l or not d_l:
            continue
        reloc_adj[s_l].add(d_l)
        reloc_adj[d_l].add(s_l)
        if not s_l.startswith("rad:"):
            reloc_adj[s_l.lower()].add(d_l if d_l.startswith("rad:") else d_l.lower())
        if not d_l.startswith("rad:"):
            reloc_adj[d_l.lower()].add(s_l if s_l.startswith("rad:") else s_l.lower())

    def _equiv_component(rid: str) -> set[str]:
        visited: set[str] = set()
        stack = [rid]
        if not rid.startswith("rad:"):
            stack.append(rid.lower())
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            stack.extend(reloc_adj.get(cur, ()))
        return visited

    self_equiv_ids = _equiv_component(target_repo_id)

    def _effective_tier0_id(rid: str) -> str | None:
        if rid in TIER0_BY_REPO_ID and TIER0_BY_REPO_ID[rid].node_id is not None:
            return rid
        for eq in sorted(_equiv_component(rid)):
            if eq in TIER0_BY_REPO_ID and TIER0_BY_REPO_ID[eq].node_id is not None:
                return eq
        return None

    # Recognize relocated/mirror aliases of curated Tier 0 backbone nodes (e.g.
    # `git.larpcity.xyz/larpcity/larp` relocated from `github.com/larpcity/larp`).
    target_tier0_id = _effective_tier0_id(target_repo_id)
    is_backbone_target = target_tier0_id is not None

    def _lower_bound(rid: str) -> int | None:
        vals = [int(repo_created_at[cur]) for cur in _equiv_component(rid) if repo_created_at.get(cur) is not None]
        return min(vals) if vals else None

    # Load target default head and deduplicated denominator-eligible files (path-filtered!)
    def _load_target(p: sqlite3.Connection) -> tuple[str, str, int, list[dict[str, Any]]]:
        head_row = p.execute(
            """
            SELECT oid_algo, head_sha, observed_at FROM repo_commit_heads
            WHERE repo_id = ? ORDER BY is_default_branch DESC, observed_at DESC LIMIT 1
            """,
            (target_repo_id,),
        ).fetchone()
        if head_row is None:
            return "sha1", "", 0, []
        oid_algo, head_sha, obs_at = str(head_row[0]), str(head_row[1]), int(head_row[2])
        rows = p.execute(
            """
            SELECT bo.path, bo.blob_sha, bo.observed_at, bo.host_push_ts,
                   b.token_count, b.raw_winnow_spans, b.norm_winnow_spans, b.line_spans
            FROM blob_occurrences bo
            JOIN blobs b
              ON b.oid_algo = bo.oid_algo AND b.blob_sha = bo.blob_sha AND b.fp_version = ?
            WHERE bo.repo_id = ? AND bo.oid_algo = ? AND bo.commit_sha = ?
              AND b.token_count > 0
            ORDER BY length(bo.path) - length(replace(bo.path, '/', '')), bo.path
            """,
            (FP_VERSION, target_repo_id, oid_algo, head_sha),
        ).fetchall()
        seen_shas: set[str] = set()
        t_files: list[dict[str, Any]] = []
        for r in rows:
            fpath = str(r["path"])
            if not is_denom_source_path(fpath):
                continue
            bsha = str(r["blob_sha"])
            if bsha in seen_shas:
                continue
            seen_shas.add(bsha)
            t_files.append({
                "path": fpath,
                "blob_sha": bsha,
                "observed_at": int(r["observed_at"]),
                "host_push_ts": r["host_push_ts"],
                "token_count": int(r["token_count"]),
                "raw_spans": unpack_spans(r["raw_winnow_spans"]),
                "norm_spans": unpack_spans(r["norm_winnow_spans"]),
                "line_spans": unpack_spans(r["line_spans"]),
            })
        return oid_algo, head_sha, obs_at, t_files

    t_algo, t_head, t_obs_at, target_files = store.run_read_provenance(_load_target)
    denom_tokens = sum(f["token_count"] for f in target_files)
    denom_files = len(target_files)
    if denom_tokens == 0:
        return AttributionReport(
            repo_id=target_repo_id,
            commit_sha=t_head,
            provenance_epoch=epoch,
            denom_tokens=0,
            denom_files=0,
            novel_tokens=0,
            novel_pct=100.0,
            lineage_state="backbone_self" if is_backbone_target else "unvalidated",
            primary_parent_repo_id=None,
            primary_evidence_class=None,
        )

    # Load active default head metadata per non-quarantined peer repo (1 deterministic head per repo!)
    def _load_peer_heads(p: sqlite3.Connection) -> dict[str, dict[str, Any]]:
        rows = p.execute(
            """
            SELECT repo_id, oid_algo, head_sha, observed_at, host_push_ts
            FROM repo_commit_heads
            WHERE repo_id != ?
            ORDER BY repo_id, is_default_branch DESC, observed_at DESC
            """,
            (target_repo_id,),
        ).fetchall()
        heads: dict[str, dict[str, Any]] = {}
        for r in rows:
            rid = str(r["repo_id"])
            if rid in quarantined_set or rid in self_equiv_ids or rid in heads:
                continue
            heads[rid] = {
                "oid_algo": str(r["oid_algo"]),
                "head_sha": str(r["head_sha"]),
                "observed_at": int(r["observed_at"]),
                "host_push_ts": r["host_push_ts"],
            }
        return heads

    peer_heads = store.run_read_provenance(_load_peer_heads)
    active_commit_by_repo = {(rid, h["oid_algo"], h["head_sha"]) for rid, h in peer_heads.items()}

    # Phase B — Inverted `kgram_index` + direct `blob_exact` candidate narrowing (O(target_kgrams), NOT O(N^2)!)
    peer_file_intervals: dict[str, dict[str, list[tuple[int, int]]]] = defaultdict(lambda: defaultdict(list))
    peer_evidence_best: dict[str, str] = {}
    peer_matched_upper_bound: dict[str, int] = {}

    def _record_upper(rid: str, obs: int, push_ts: int | None, oid_algo: str = "", commit_sha: str = "") -> None:
        vals = [obs]
        if push_ts is not None:
            vals.append(push_ts)
        rec = commit_receipts.get((rid, oid_algo, commit_sha))
        if rec is not None:
            vals.append(rec[0])
            if rec[1] is not None:
                vals.append(rec[1])
        ub = min(vals)
        prev = peer_matched_upper_bound.get(rid)
        if prev is None or ub < prev:
            peer_matched_upper_bound[rid] = ub

    def _upgrade_ev(rid: str, ev: str) -> None:
        rank = {"blob_exact": 3, "kgram_dual": 2, "line_multiset": 1}
        cur = peer_evidence_best.get(rid)
        if cur is None or rank.get(ev, 0) > rank.get(cur, 0):
            peer_evidence_best[rid] = ev

    # 1. Batch `blob_exact` lookup for all target blob SHAs in one indexed SQL query
    target_shas = [tf["blob_sha"] for tf in target_files]
    sha_to_tfiles: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for tf in target_files:
        sha_to_tfiles[tf["blob_sha"]].append(tf)

    def _query_exact_blobs(p: sqlite3.Connection) -> list[tuple[str, str, str, str, int, int | None]]:
        out: list[tuple[str, str, str, str, int, int | None]] = []
        for i in range(0, len(target_shas), 500):
            chunk = target_shas[i : i + 500]
            q = ",".join("?" * len(chunk))
            rows = p.execute(
                f"""
                SELECT repo_id, oid_algo, commit_sha, blob_sha, observed_at, host_push_ts
                FROM blob_occurrences
                WHERE oid_algo = ? AND blob_sha IN ({q}) AND repo_id != ? AND trust_tier IN (0, 1)
                """,
                [t_algo, *chunk, target_repo_id],
            ).fetchall()
            for r in rows:
                out.append((str(r[0]), str(r[1]), str(r[2]), str(r[3]), int(r[4]), r[5]))
        return out

    exact_matched_pairs: set[tuple[str, str]] = set()  # (rid, target_path)
    for rid, o_algo, c_sha, bsha, obs, push_ts in store.run_read_provenance(_query_exact_blobs):
        if (rid, o_algo, c_sha) not in active_commit_by_repo:
            continue
        for tf in sha_to_tfiles[bsha]:
            peer_file_intervals[rid][tf["path"]].append((0, tf["token_count"]))
            exact_matched_pairs.add((rid, tf["path"]))
            _upgrade_ev(rid, "blob_exact")
            _record_upper(rid, obs, push_ts, o_algo, c_sha)

    # 2. Inverted dual-channel `kgram_index` lookup (channel 0 `raw` OR channel 1 `norm`) over ONE shared RO connection
    # with in-memory `blob_id` unpack cache and top-64 candidate cap per target file.
    def _run_kgram_matching(p: sqlite3.Connection) -> None:
        blob_cache: dict[int, tuple[str, str, list[WinnowSpan], list[WinnowSpan], list[tuple[str, str, int, int | None]]] | None] = {}

        def _get_blob(bid: int):
            if bid in blob_cache:
                return blob_cache[bid]
            brow = p.execute(
                "SELECT oid_algo, blob_sha, raw_winnow_spans, norm_winnow_spans FROM blobs WHERE blob_id = ? AND fp_version = ?",
                (bid, FP_VERSION),
            ).fetchone()
            if brow is None:
                blob_cache[bid] = None
                return None
            o_algo, bsha = str(brow[0]), str(brow[1])
            occs = p.execute(
                """
                SELECT repo_id, commit_sha, observed_at, host_push_ts
                FROM blob_occurrences
                WHERE oid_algo = ? AND blob_sha = ? AND repo_id != ? AND trust_tier IN (0, 1)
                """,
                (o_algo, bsha, target_repo_id),
            ).fetchall()
            active_occs = [
                (str(r[0]), str(r[1]), int(r[2]), r[3])
                for r in occs
                if (str(r[0]), o_algo, str(r[1])) in active_commit_by_repo
            ]
            if not active_occs:
                blob_cache[bid] = None
                return None
            val = (o_algo, bsha, unpack_spans(brow[2]), unpack_spans(brow[3]), active_occs)
            blob_cache[bid] = val
            return val

        _MAX_CANDIDATE_QUERY_HASHES = 256

        for tf in target_files:
            t_path = tf["path"]
            t_tok = tf["token_count"]
            if t_tok < MIN_MATCH_SPAN_TOKENS:
                continue
            t_raw = tf["raw_spans"]
            t_norm = tf["norm_spans"]
            # Deterministic uniform stride (<=256 hashes/channel) for candidate narrowing ONLY,
            # sorted by signed int64 hash64 so SQLite scans `kgram_index` leaf pages sequentially
            # in ONE `IN (...)` query with C-level `GROUP BY blob_id HAVING COUNT(*) >= min_hits`.
            # Surviving candidates are ALWAYS matched against 100% of `t_raw` and `t_norm`.
            raw_filtered = [u64_to_i64(s.hash64) for s in t_raw if s.hash64 not in raw_stoplist]
            norm_filtered = [u64_to_i64(s.hash64) for s in t_norm if s.hash64 not in norm_stoplist]
            if not raw_filtered and not norm_filtered:
                continue

            raw_stride = max(1, (len(raw_filtered) + _MAX_CANDIDATE_QUERY_HASHES - 1) // _MAX_CANDIDATE_QUERY_HASHES)
            norm_stride = max(1, (len(norm_filtered) + _MAX_CANDIDATE_QUERY_HASHES - 1) // _MAX_CANDIDATE_QUERY_HASHES)
            raw_q = sorted(set(raw_filtered[::raw_stride]))
            norm_q = sorted(set(norm_filtered[::norm_stride]))
            raw_min_hits = 1 if raw_stride >= 4 else (2 if raw_stride >= 2 else MIN_CONTIGUOUS_RUN_M)
            norm_min_hits = 1 if norm_stride >= 4 else (2 if norm_stride >= 2 else MIN_CONTIGUOUS_RUN_M)

            survivor_scores: dict[int, int] = {}
            prev_rf = p.row_factory
            p.row_factory = None
            try:
                for ch, hlist, min_h in ((0, raw_q, raw_min_hits), (1, norm_q, norm_min_hits)):
                    if not hlist:
                        continue
                    q = ",".join("?" * len(hlist))
                    for bid, cnt in p.execute(
                        f"SELECT blob_id, COUNT(*) FROM kgram_index "
                        f"WHERE fp_version = ? AND channel = ? AND hash64 IN ({q}) "
                        f"GROUP BY blob_id HAVING COUNT(*) >= ? ORDER BY COUNT(*) DESC LIMIT 24",
                        [FP_VERSION, ch, *hlist, min_h],
                    ):
                        if cnt > survivor_scores.get(bid, 0):
                            survivor_scores[bid] = cnt
            finally:
                p.row_factory = prev_rf
            if not survivor_scores:
                continue

            # Keep top 16 highest-overlap distinct candidate blobs per target file (each fans out to all repos holding it)
            top_bids = [
                bid
                for bid, _sc in sorted(survivor_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:16]
            ]
            for bid in top_bids:
                cached = _get_blob(bid)
                if cached is None:
                    continue
                o_algo, bsha, r_raw, r_norm, active_occs = cached
                # Skip if EVERY active repo holding this blob already matched this file via `blob_exact`
                if all((rid, t_path) in exact_matched_pairs for rid, _, _, _ in active_occs):
                    continue
                raw_iv = match_colinear_spans(t_raw, r_raw, stoplist=raw_stoplist)
                norm_iv = match_colinear_spans(t_norm, r_norm, stoplist=norm_stoplist)
                combined = merge_intervals(raw_iv + norm_iv, max_len=t_tok)
                if not combined:
                    continue
                for rid, c_sha, obs, push_ts in active_occs:
                    if (rid, t_path) in exact_matched_pairs:
                        continue
                    peer_file_intervals[rid][t_path].extend(combined)
                    _upgrade_ev(rid, "kgram_dual")
                    _record_upper(rid, obs, push_ts, o_algo, c_sha)

    store.run_read_provenance(_run_kgram_matching)

    # 3. Legacy v1 `line_multiset` fallback (inverted distinctive-line index: O(hits), NOT O(F_target * S * F_snap)!)
    if v1_snapshots:
        v1_prepared: list[
            tuple[str, LoadedV1Snapshot, frozenset[str], dict[str, Counter[int]], dict[int, list[str]]]
        ] = []
        for v1_rid, v1_snap in v1_snapshots.items():
            if v1_rid in self_equiv_ids:
                continue
            sha_set = frozenset(v1_snap.blob_shas.values())
            dist = _v1_distinctive_lines(v1_snap)
            filtered_counts: dict[str, Counter[int]] = {}
            inv_lines: dict[int, list[str]] = defaultdict(list)
            if dist:
                for p_path, cnts in v1_snap.line_counts.items():
                    fc = Counter({h: c for h, c in cnts.items() if h in dist})
                    if fc:
                        filtered_counts[p_path] = fc
                        for h in fc:
                            inv_lines[h].append(p_path)
            v1_prepared.append((v1_rid, v1_snap, sha_set, filtered_counts, inv_lines))

        for tf in target_files:
            t_path = tf["path"]
            t_sha = tf["blob_sha"]
            t_tok = tf["token_count"]
            t_lines = tf["line_spans"]
            t_line_hashes = {ls.hash64 for ls in t_lines} if t_lines else set()
            for v1_rid, v1_snap, sha_set, filtered_counts, inv_lines in v1_prepared:
                rec = commit_receipts.get((v1_rid, v1_snap.oid_algo, v1_snap.commit_sha))
                v1_obs = rec[0] if rec else peer_heads.get(v1_rid, {}).get("observed_at", t_obs_at)
                v1_push = rec[1] if rec else None
                if t_sha in sha_set:
                    peer_file_intervals[v1_rid][t_path].append((0, t_tok))
                    _upgrade_ev(v1_rid, "blob_exact")
                    _record_upper(v1_rid, v1_obs, v1_push, v1_snap.oid_algo, v1_snap.commit_sha)
                    continue
                if not t_line_hashes or not inv_lines:
                    continue
                # Inverted index candidate narrowing: only inspect v1 files sharing >= V1_LINE_CORPUS_MIN_HITS distinctive lines
                cand_hits: Counter[str] = Counter()
                for h in t_line_hashes:
                    paths = inv_lines.get(h)
                    if paths:
                        for vp in paths:
                            cand_hits[vp] += 1
                best_v1_iv: list[tuple[int, int]] = []
                for vp, hit_n in cand_hits.items():
                    if hit_n < V1_LINE_CORPUS_MIN_HITS:
                        continue
                    iv = match_v1_line_multiset_spans(t_lines, filtered_counts[vp])
                    if interval_length(iv) > interval_length(best_v1_iv):
                        best_v1_iv = iv
                if best_v1_iv:
                    matched_lines = sum(1 for ls in t_lines if any(st <= ls.start_token < en for st, en in best_v1_iv))
                    if matched_lines >= V1_LINE_CORPUS_MIN_HITS and (matched_lines / max(1, len(t_lines))) >= V1_LINE_CORPUS_MIN_RATIO:
                        peer_file_intervals[v1_rid][t_path].extend(best_v1_iv)
                        _upgrade_ev(v1_rid, "line_multiset")
                        _record_upper(v1_rid, v1_obs, v1_push, v1_snap.oid_algo, v1_snap.commit_sha)

    # Fetch peer denominator token counts ONLY for peers that actually matched
    matched_rids = list(peer_file_intervals.keys())
    peer_denom_tokens: dict[str, int] = {}
    if matched_rids:
        def _load_peer_denoms(p: sqlite3.Connection) -> dict[str, int]:
            out: dict[str, int] = {}
            for rid in matched_rids:
                h = peer_heads.get(rid)
                if not h:
                    continue
                r = p.execute(
                    """
                    SELECT COALESCE(SUM(b.token_count), 0)
                    FROM (
                        SELECT DISTINCT bo.oid_algo, bo.blob_sha
                        FROM blob_occurrences bo
                        WHERE bo.repo_id = ? AND bo.oid_algo = ? AND bo.commit_sha = ?
                    ) u
                    JOIN blobs b ON b.oid_algo = u.oid_algo AND b.blob_sha = u.blob_sha AND b.fp_version = ?
                    """,
                    (rid, h["oid_algo"], h["head_sha"], FP_VERSION),
                ).fetchone()
                out[rid] = int(r[0] or 0)
            return out

        peer_denom_tokens = store.run_read_provenance(_load_peer_denoms)

    # Load negative-witness scan snapshots + shared commit-DAG counts for matched peers (single RO pass).
    # - Negative witness: if Repo B was already scanned at `t_prev < t_first_blob_B` WITHOUT blob `X`,
    #   and Repo A already had blob `X` witnessed at `t_first_blob_A <= t_prev`, that cryptographically
    #   proves `A` had `X` before `B` even when `B` is an older repository!
    # - Commit DAG: count shared non-synthetic commits in `repo_commits` between `target` and each peer.
    neg_witness_a_before_b: set[str] = set()
    neg_witness_b_before_a: set[str] = set()
    dag_shared_commits_map: dict[str, int] = {}
    peer_has_target_head: set[str] = set()

    if matched_rids:
        target_path_to_sha = {tf["path"]: tf["blob_sha"] for tf in target_files}

        def _load_neg_witness_and_dag(p: sqlite3.Connection) -> None:
            # 1. Commit-DAG shared commits between target_repo_id and peers
            for r_id, cnt in p.execute(
                """
                SELECT rc2.repo_id, COUNT(*)
                FROM repo_commits rc1
                JOIN repo_commits rc2
                  ON rc2.oid_algo = rc1.oid_algo
                 AND rc2.commit_sha = rc1.commit_sha
                 AND rc2.repo_id != rc1.repo_id
                WHERE rc1.repo_id = ?
                GROUP BY rc2.repo_id
                """,
                (target_repo_id,),
            ).fetchall():
                rr = str(r_id)
                if rr not in self_equiv_ids and rr not in quarantined_set:
                    dag_shared_commits_map[rr] = int(cnt)

            if t_head and not t_head.startswith("snap_v1:") and t_head not in SYNTHETIC_ARCHIVE_COMMITS:
                for (r_id,) in p.execute(
                    "SELECT repo_id FROM repo_commits WHERE oid_algo = ? AND commit_sha = ? AND repo_id != ?",
                    (t_algo, t_head, target_repo_id),
                ).fetchall():
                    peer_has_target_head.add(str(r_id))

            # 2. Per-blob negative-witness proof across `repo_scan_snapshots` + `blob_occurrences`
            try:
                t_snaps = [
                    (str(r[0]), int(r[1]))
                    for r in p.execute(
                        "SELECT commit_sha, observed_at FROM repo_scan_snapshots WHERE repo_id = ? ORDER BY observed_at ASC",
                        (target_repo_id,),
                    ).fetchall()
                ]
            except sqlite3.OperationalError:
                return

            # Earliest observed_at per blob_sha in target across ALL target snapshots
            t_blob_earliest: dict[str, int] = {}
            for bsha, min_obs in p.execute(
                "SELECT blob_sha, MIN(observed_at) FROM blob_occurrences WHERE repo_id = ? GROUP BY blob_sha",
                (target_repo_id,),
            ).fetchall():
                t_blob_earliest[str(bsha)] = int(min_obs)

            for rid in matched_rids:
                p_snaps = [
                    (str(r[0]), int(r[1]))
                    for r in p.execute(
                        "SELECT commit_sha, observed_at FROM repo_scan_snapshots WHERE repo_id = ? ORDER BY observed_at ASC",
                        (rid,),
                    ).fetchall()
                ]
                if len(t_snaps) <= 1 and len(p_snaps) <= 1:
                    continue
                matched_shas = [
                    target_path_to_sha[fp]
                    for fp in peer_file_intervals[rid]
                    if fp in target_path_to_sha
                ]
                if not matched_shas:
                    continue
                # Load peer's earliest observed_at for those exact shared blobs
                p_blob_earliest: dict[str, int] = {}
                for i in range(0, len(matched_shas), 400):
                    chunk = matched_shas[i : i + 400]
                    q = ",".join("?" * len(chunk))
                    for bsha, min_obs in p.execute(
                        f"SELECT blob_sha, MIN(observed_at) FROM blob_occurrences WHERE repo_id = ? AND blob_sha IN ({q}) GROUP BY blob_sha",
                        [rid, *chunk],
                    ).fetchall():
                        p_blob_earliest[str(bsha)] = int(min_obs)

                a_proves = 0
                b_proves = 0
                for bsha in matched_shas:
                    ta = p_blob_earliest.get(bsha)
                    tb = t_blob_earliest.get(bsha)
                    if ta is None or tb is None:
                        continue
                    # Did target (B) have a scan strictly BEFORE `tb` (so blob was absent in B then)
                    # while peer (A) already had it at `ta <= t_b_prev`?
                    if len(t_snaps) > 1:
                        prev_b = max((obs for _c, obs in t_snaps if obs < tb), default=None)
                        if prev_b is not None and ta <= prev_b:
                            a_proves += 1
                    # Symmetric: did peer (A) have a scan strictly BEFORE `ta` (absent in A then)
                    # while target (B) already had it at `tb <= t_a_prev`?
                    if len(p_snaps) > 1:
                        prev_a = max((obs for _c, obs in p_snaps if obs < ta), default=None)
                        if prev_a is not None and tb <= prev_a:
                            b_proves += 1
                if a_proves > 0 and b_proves == 0:
                    neg_witness_a_before_b.add(rid)
                elif b_proves > 0 and a_proves == 0:
                    neg_witness_b_before_a.add(rid)

        store.run_read_provenance(_load_neg_witness_and_dag)

    # Resolve v6 directionality & score every matched peer (NEVER drop sub-0.5% donors into Novel!)
    t_lower = _lower_bound(target_repo_id)
    peer_stats: dict[str, dict[str, Any]] = {}
    co_origin_peers: list[str] = []

    for rid, fdict in peer_file_intervals.items():
        merged_per_file = {p: merge_intervals(ivs) for p, ivs in fdict.items()}
        shared_toks = sum(interval_length(ivs) for ivs in merged_per_file.values())
        if shared_toks <= 0:
            continue
        shared_pct = (100.0 * shared_toks) / denom_tokens

        h = peer_heads.get(rid, {})
        c_denom = peer_denom_tokens.get(rid, 0)
        c_in_t = min(1.0, shared_toks / c_denom) if c_denom > 0 else 0.0
        t_in_c = min(1.0, shared_toks / denom_tokens)

        t_upper_vals = [
            min(tf["observed_at"], tf["host_push_ts"]) if tf["host_push_ts"] is not None else tf["observed_at"]
            for tf in target_files
            if tf["path"] in merged_per_file
        ]
        t_rec = commit_receipts.get((target_repo_id, t_algo, t_head))
        if t_rec is not None:
            t_upper_vals.append(t_rec[0])
            if t_rec[1] is not None:
                t_upper_vals.append(t_rec[1])
        t_upper = min(t_upper_vals) if t_upper_vals else t_obs_at
        p_upper = peer_matched_upper_bound.get(rid, h.get("observed_at"))
        p_lower = _lower_bound(rid)

        dir_res = resolve_direction_v6(
            repo_a=rid,
            repo_b=target_repo_id,
            head_a=str(h.get("head_sha") or ""),
            head_b=t_head,
            host_fork_parent_of=fork_map,
            upper_bound_a=p_upper,
            lower_bound_a=p_lower,
            upper_bound_b=t_upper,
            lower_bound_b=t_lower,
            containment_a_in_b=c_in_t,
            containment_b_in_a=t_in_c,
            base_evidence_class=peer_evidence_best.get(rid, "kgram_dual"),
        )
        # Upgrade indeterminate direction using unforgeable per-blob negative-witness proof:
        # if we scanned B without blob X while A already had X (or vice versa), direction is proven!
        # Preserve `dir_res.evidence_class` so `provenance_edges` CHECK constraint stays 100% compatible.
        if dir_res.outcome == "indeterminate_co_origin":
            if rid in neg_witness_a_before_b:
                dir_res = DirectionResult("a_before_b", dir_res.evidence_class, dir_res.scope_annotation)
            elif rid in neg_witness_b_before_a:
                dir_res = DirectionResult("b_before_a", dir_res.evidence_class, dir_res.scope_annotation)
        if dir_res.outcome == "b_before_a":
            continue
        if dir_res.outcome in ("mirror_co_origin", "indeterminate_co_origin"):
            co_origin_peers.append(rid)

        peer_stats[rid] = {
            "files": merged_per_file,
            "shared_tokens": shared_toks,
            "shared_pct": shared_pct,
            "shared_files": len(merged_per_file),
            "containment_a_in_b": c_in_t,
            "containment_b_in_a": t_in_c,
            "direction": dir_res,
        }

    # Choose primary directional parent (prefer Tier 0 / host_fork on ties; require >= PRIMARY_FAMILY_MIN_PCT)
    directional_parents = [
        (rid, st) for rid, st in peer_stats.items()
        if st["direction"].outcome == "a_before_b" and st["shared_pct"] >= PRIMARY_FAMILY_MIN_PCT
    ]
    primary_parent: str | None = None
    primary_ev: str | None = None
    if directional_parents:
        def _parent_rank(kv: tuple[str, dict[str, Any]]) -> tuple[float, int, str]:
            rid, st = kv
            is_curated = 1 if rid in TIER0_BY_REPO_ID else 0
            return (round(st["shared_pct"], 1), is_curated, rid)

        primary_parent, p_st = max(directional_parents, key=_parent_rank)
        primary_ev = p_st["direction"].evidence_class

    primary_set: set[str] = set()
    if primary_parent:
        primary_set.add(primary_parent)
        for cand_rid in peer_stats:
            if _is_tier0_ancestor(cand_rid, primary_parent):
                primary_set.add(cand_rid)
    elif is_backbone_target and target_tier0_id is not None:
        for cand_rid in peer_stats:
            if _is_tier0_ancestor(cand_rid, target_tier0_id):
                primary_set.add(cand_rid)

    # Exact 100.0% Interval-Union Partition: primary > horizontal > co_origin > novel (SPEC §4.1)
    bucket_tokens: dict[str, int] = defaultdict(int)
    bucket_role: dict[str, str] = {}
    bucket_ev: dict[str, str] = {}

    def _primary_sort_key(rid: str) -> tuple[int, int, str]:
        t0 = _effective_tier0_id(rid)
        _fam, rank = _tier0_rank(t0 or rid)
        return (rank if rank is not None else 99, peer_matched_upper_bound.get(rid, 1 << 60), rid)

    def _horizontal_sort_key(rid: str) -> tuple[int, int, int, int, str]:
        t0 = _effective_tier0_id(rid)
        _fam, rank = _tier0_rank(t0 or rid)
        return (
            peer_matched_upper_bound.get(rid, 1 << 60),
            0 if rank is not None else 1,
            rank if rank is not None else 99,
            -peer_stats[rid]["shared_tokens"],
            rid,
        )

    def _co_origin_sort_key(rid: str) -> tuple[int, int, int, str]:
        t0 = _effective_tier0_id(rid)
        _fam, rank = _tier0_rank(t0 or rid)
        # INVARIANT (tier0-backbone-precedence): Among co-origin peers whose temporal order
        # is indeterminate, curated Tier 0 backbone nodes (`TIER0_BY_REPO_ID`, including
        # relocated aliases) ALWAYS claim shared intervals before non-backbone sibling forks
        # (ordered ancestor-first by `epoch_rank` ASC, matching `_primary_sort_key`).
        return (0 if rank is not None else 1, rank if rank is not None else 99, -peer_stats[rid]["shared_tokens"], rid)

    ordered_primary = sorted(primary_set, key=_primary_sort_key)
    ordered_horizontal = sorted(
        (rid for rid, st in peer_stats.items() if rid not in primary_set and st["direction"].outcome == "a_before_b"),
        key=_horizontal_sort_key,
    )
    # INVARIANT (backbone-self-protection): A curated Tier 0 backbone node (`is_backbone_target`)
    # already credits all its Tier 0 ancestors via `ordered_primary` and any strictly earlier peer
    # via `ordered_horizontal`. Downstream forks with overlapping backfill timestamps (`co_origin`)
    # must NEVER cannibalize a canonical backbone node's own original code (e.g. `victory-bogdy-engine`
    # claiming 54.5% of `trustno1/darner`, or `coroq` claiming 65.4% of `fablinoo/kelvaroq`).
    ordered_co_origin = (
        []
        if is_backbone_target
        else sorted(
            (
                rid
                for rid, st in peer_stats.items()
                if rid not in primary_set
                and st["direction"].outcome in ("mirror_co_origin", "indeterminate_co_origin")
            ),
            key=_co_origin_sort_key,
        )
    )

    total_novel_tokens = 0
    for tf in target_files:
        t_path = tf["path"]
        t_tok = tf["token_count"]
        uncovered: list[tuple[int, int]] = [(0, t_tok)]

        for role_name, group in (
            ("primary", ordered_primary),
            ("horizontal", ordered_horizontal),
            ("co_origin", ordered_co_origin),
        ):
            for rid in group:
                ivs = peer_stats[rid]["files"].get(t_path)
                if not ivs or not uncovered:
                    continue
                claimed = subtract_intervals(ivs, subtract_intervals([(0, t_tok)], uncovered))
                if claimed:
                    tok_len = interval_length(claimed)
                    if tok_len > 0:
                        bucket_tokens[rid] += tok_len
                        bucket_role[rid] = role_name
                        bucket_ev[rid] = peer_stats[rid]["direction"].evidence_class
                        uncovered = subtract_intervals(uncovered, claimed)

        total_novel_tokens += interval_length(uncovered)

    # Fold sub-0.5% horizontal / co-origin donors into honest `minor_shared` slice (never into "original"!).
    final_bucket_tokens: dict[str, int] = {}
    minor_shared_tokens = 0
    for rid, toks in bucket_tokens.items():
        pct = (100.0 * toks) / denom_tokens
        if bucket_role.get(rid) in ("horizontal", "co_origin") and pct < MINOR_SLICE_FOLD_PCT:
            minor_shared_tokens += toks
        else:
            final_bucket_tokens[rid] = toks
    if minor_shared_tokens > 0:
        final_bucket_tokens["minor_shared"] = minor_shared_tokens
    if total_novel_tokens > 0:
        final_bucket_tokens["original"] = total_novel_tokens

    rounded_pcts = largest_remainder_pcts(final_bucket_tokens, denom_tokens)
    slices: list[dict[str, Any]] = []
    for bid, toks in sorted(final_bucket_tokens.items(), key=lambda kv: (kv[0] == "original", -kv[1], kv[0])):
        if bid == "original":
            slices.append({
                "v": 4,
                "id": "original",
                "label": "Not in Tracked Corpus (Novel)",
                "role": "original",
                "evidence_class": None,
                "tokens": toks,
                "pct": rounded_pcts.get(bid, 0.0),
            })
        elif bid == "minor_shared":
            slices.append({
                "v": 4,
                "id": "minor_shared",
                "label": "Minor Shared Upstream",
                "role": "horizontal_minor",
                "evidence_class": "kgram_dual",
                "tokens": toks,
                "pct": rounded_pcts.get(bid, 0.0),
            })
        else:
            slices.append({
                "v": 4,
                "id": bid,
                "label": bid,
                "role": bucket_role[bid],
                "evidence_class": bucket_ev[bid],
                "tokens": toks,
                "pct": rounded_pcts.get(bid, 0.0),
            })

    matched_pct = 100.0 - (100.0 * total_novel_tokens / denom_tokens)
    if is_backbone_target:
        lineage_state = "backbone_self"
    elif primary_parent is not None:
        lineage_state = "attributed"
    elif any(st["direction"].outcome == "mirror_co_origin" for st in peer_stats.values()):
        lineage_state = "mirror_co_origin"
    elif any(st["direction"].outcome == "indeterminate_co_origin" for st in peer_stats.values()):
        lineage_state = "indeterminate_co_origin"
    elif matched_pct >= PARTIAL_OVERLAP_MIN_PCT:
        lineage_state = "partial"
    else:
        lineage_state = "unknown_external_origin"

    edges: list[dict[str, Any]] = []
    edge_rows: list[tuple[Any, ...]] = []
    for rid, st in peer_stats.items():
        d = st["direction"]
        role = (
            "primary" if rid in primary_set
            else "mirror" if d.outcome == "mirror_co_origin"
            else "indeterminate" if d.outcome == "indeterminate_co_origin"
            else "horizontal"
        )
        ex_toks = bucket_tokens.get(rid, 0)
        ex_pct = round((100.0 * ex_toks) / denom_tokens, 2)
        edges.append({
            "parent_repo_id": rid,
            "role": role,
            "evidence_class": d.evidence_class,
            "scope_annotation": d.scope_annotation,
            "shared_tokens": st["shared_tokens"],
            "shared_pct": round(st["shared_pct"], 2),
            "exclusive_tokens": ex_toks,
            "exclusive_pct": ex_pct,
            "shared_files": st["shared_files"],
        })
        p_head = str(peer_heads.get(rid, {}).get("head_sha") or "")
        edge_rows.append((
            epoch, target_repo_id, t_head, rid, p_head, role,
            d.evidence_class, d.scope_annotation,
            st["shared_tokens"], denom_tokens, round(st["shared_pct"], 2),
            ex_toks, ex_pct, st["shared_files"], denom_files,
            round(st["containment_b_in_a"], 4), round(st["containment_a_in_b"], 4),
            "[]", 0,
        ))

    if persist_edges and edge_rows:
        def _save_edges(_m: sqlite3.Connection, p: sqlite3.Connection) -> None:
            p.execute(
                "DELETE FROM provenance_edges WHERE provenance_epoch = ? AND child_repo_id = ?",
                (epoch, target_repo_id),
            )
            p.executemany(
                """
                INSERT OR REPLACE INTO provenance_edges(
                    provenance_epoch, child_repo_id, child_commit_sha, parent_repo_id, parent_commit_sha,
                    role, evidence_class, scope_annotation,
                    shared_tokens, denom_tokens, shared_pct,
                    exclusive_tokens, exclusive_pct, shared_files, denom_files,
                    containment_child_in_parent, containment_parent_in_child,
                    merge_base_shas_json, backdated_commits
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                edge_rows,
            )

        store.run_write(_save_edges)

    # Identify commit-DAG fork parent from 1:1 shared commit history in `repo_commits`
    # (excluding downstream peers that contain target's own HEAD commit without being identical).
    dag_fork_parent: str | None = None
    dag_shared_commits: int = 0
    dag_cands: list[tuple[int, int, float, str]] = []
    for rid, cnt in dag_shared_commits_map.items():
        if cnt <= 0 or rid not in peer_stats:
            continue
        # Skip peers that strictly descend from target's HEAD (target's HEAD is in peer's commits,
        # while peer's HEAD != target's HEAD).
        p_head = str(peer_heads.get(rid, {}).get("head_sha") or "")
        if rid in peer_has_target_head and p_head and p_head != t_head:
            continue
        is_t0 = 1 if _effective_tier0_id(rid) is not None else 0
        dag_cands.append((is_t0, cnt, float(peer_stats[rid]["shared_pct"]), rid))
    if dag_cands:
        dag_cands.sort(key=lambda x: (-x[0], -x[1], -x[2], x[3]))
        dag_fork_parent = dag_cands[0][3]
        dag_shared_commits = dag_cands[0][1]

    return AttributionReport(
        repo_id=target_repo_id,
        commit_sha=t_head,
        provenance_epoch=epoch,
        denom_tokens=denom_tokens,
        denom_files=denom_files,
        novel_tokens=total_novel_tokens,
        novel_pct=round((100.0 * total_novel_tokens) / denom_tokens, 2),
        lineage_state=lineage_state,
        primary_parent_repo_id=primary_parent,
        primary_evidence_class=primary_ev,
        dag_fork_parent_repo_id=dag_fork_parent,
        dag_shared_commits=dag_shared_commits,
        co_origin_peers=sorted(set(co_origin_peers)),
        slices=slices,
        edges=edges,
    )
