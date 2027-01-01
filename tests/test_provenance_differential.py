"""Offline differential harness & adversarial test suite for `bot/provenance/` (v6 SPEC)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from bot.provenance.constants import (
    FP_VERSION,
    SYNTHETIC_ARCHIVE_COMMITS,
    canonical_repo_id,
)
from bot.provenance.db import ProvenanceStore
from bot.provenance.engine import (
    compute_provenance_for_repo,
    freeze_phase_a_idf_clusters,
    resolve_direction_v6,
)
from bot.provenance.fingerprint import fingerprint_source, match_colinear_spans
from bot.provenance.ingest import CommitNode, ingest_repository_snapshot
from bot.provenance.lexer import lex_source
from bot.provenance.snapshot_v2 import (
    build_snapshot_v2_from_clone,
    ingest_snapshot_v2_file,
    ingest_v1_snapshot_into_store,
    load_v1_snapshot_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT_DIR = REPO_ROOT / "bot" / "anchor_snapshots"
SEED_REPORTS_DIR = REPO_ROOT / "bot" / "seed_reports"


def _sample_gpu_rust(prefix: str = "victory", var_suffix: str = "") -> str:
    """Realistic multi-function Rust module with D3D12/Vulkan/RDNA2 tokens."""
    return f"""
// Header comment with nested /* /* comment */ */
use ash::vk;

pub struct {prefix.capitalize()}CommandQueue {{
    pub device_handle: u64,
    pub ring_base_addr: u64,
    pub doorbell_offset: u32,
}}

impl {prefix.capitalize()}CommandQueue {{
    pub fn {prefix}_submit_draw_indirect(&mut self, cmd_buf{var_suffix}: u64, draw_count{var_suffix}: u32) -> Result<u64, u32> {{
        let mut cursor{var_suffix}: u64 = self.ring_base_addr + 0x1000_0000;
        let stride{var_suffix}: u64 = 0x40;
        if draw_count{var_suffix} == 0 {{
            return Ok(0);
        }}
        for idx{var_suffix} in 0..draw_count{var_suffix} {{
            let packet_addr{var_suffix} = cursor{var_suffix} + (idx{var_suffix} as u64) * stride{var_suffix};
            let header{var_suffix}: u32 = 0xC003_2D00 | (idx{var_suffix} & 0xFF);
            if header{var_suffix} == 0xDEAD_BEEF {{
                return Err(0x8007_0057);
            }}
            cursor{var_suffix} = packet_addr{var_suffix}.wrapping_add(0x20);
        }}
        self.doorbell_offset = self.doorbell_offset.wrapping_add(draw_count{var_suffix});
        Ok(cursor{var_suffix})
    }}
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn test_char_literal_does_not_desync() {{
        let quote = '"';
        let brace = '{{';
        let raw = r#"not a real closing brace }}"#;
        assert_ne!(quote, brace);
        assert!(!raw.is_empty());
    }}
}}

pub fn {prefix}_after_test_mod_survives(v{var_suffix}: u32) -> u32 {{
    let mask{var_suffix}: u32 = 0x00FF_00FF;
    (v{var_suffix} ^ mask{var_suffix}).wrapping_mul(0x0101_0101)
}}
"""


def test_rust_lexer_excises_cfg_test_without_desync_on_char_literals_and_raw_strings() -> None:
    src = _sample_gpu_rust("axion")
    lang, tokens = lex_source(src, "crates/axion-gpu/src/queue.rs")
    assert lang == "rust"
    texts = [t.text for t in tokens]
    # Test module body is excised
    assert "test_char_literal_does_not_desync" not in texts
    # Production function AFTER #[cfg(test)] survives intact!
    assert "axion_after_test_mod_survives" in texts


def test_dual_channel_kgrams_survive_reformatting_and_renaming() -> None:
    orig = _sample_gpu_rust("victory", "")
    # Reformat whitespace/newlines + rename crate prefix & local variable names
    renamed = _sample_gpu_rust("myfork", "_renamed").replace("\n        ", " ").replace("    ", " ")
    fp_orig = fingerprint_source(orig, "crates/victory-gpu/src/queue.rs")
    fp_ren = fingerprint_source(renamed, "crates/myfork-gpu/src/queue.rs")

    norm_hits = match_colinear_spans(fp_ren.norm_spans, fp_orig.norm_spans)
    covered = sum(en - st for st, en in norm_hits)
    assert fp_ren.token_count > 50
    assert (covered / fp_ren.token_count) >= 0.70


def test_zero_token_files_get_zero_weight(tmp_path: Path) -> None:
    store = ProvenanceStore(str(tmp_path / "mem.db"), str(tmp_path / "prov.db"))
    try:
        res = ingest_repository_snapshot(
            store,
            repo_id="github.com/alice/comment-only",
            display_repo="alice/comment-only",
            host="github.com",
            url="https://github.com/alice/comment-only",
            branch="main",
            head_sha="a" * 40,
            files={
                "src/only_comments.rs": "// just comments\n/* block comment */\n#[cfg(test)] mod t { fn x() {} }\n",
            },
        )
        assert res.denom_tokens == 0
        rep = compute_provenance_for_repo(store, "github.com/alice/comment-only")
        assert rep.denom_tokens == 0
        assert rep.lineage_state == "unvalidated"
    finally:
        store.close()


def test_all_19_v1_snapshots_guard_synthetic_73afd1de_commit(tmp_path: Path) -> None:
    if not SNAPSHOT_DIR.is_dir():
        pytest.skip("anchor_snapshots directory not present")
    snap_files = sorted(SNAPSHOT_DIR.glob("*.json.gz"))
    assert len(snap_files) >= 19

    store = ProvenanceStore(str(tmp_path / "mem.db"), str(tmp_path / "prov.db"))
    try:
        loaded = []
        for sf in snap_files:
            snap = load_v1_snapshot_file(sf)
            assert snap is not None
            assert snap.commit_sha not in SYNTHETIC_ARCHIVE_COMMITS, f"{sf.name} leaked synthetic commit SHA!"
            ingest_v1_snapshot_into_store(store, snap, observed_at=1767000000)
            loaded.append(snap)

        # Verify NO commit in `commits` has the synthetic archive SHA
        bad_count = store.run_read_provenance(
            lambda p: p.execute(
                "SELECT COUNT(*) FROM commits WHERE commit_sha = ?",
                ("73afd1de054b6b00f0b637fc9bb53c6fb2ebde62",),
            ).fetchone()[0]
        )
        assert bad_count == 0
        assert len({s.commit_sha for s in loaded}) == len(loaded), "Two snapshots collided on commit_sha!"
    finally:
        store.close()


def test_v6_directionality_prevents_stale_fork_and_dormant_upstream_flips() -> None:
    # Overlapping time windows with no Tier 0 / host_fork -> MUST be indeterminate, never flipped!
    res = resolve_direction_v6(
        repo_a="codeberg.org/dev/stale-fork",
        repo_b="github.com/orig/active-upstream",
        head_a="1" * 40,
        head_b="2" * 40,
        upper_bound_a=1767000000,
        lower_bound_a=1766000000,
        upper_bound_b=1767000100,
        lower_bound_b=1766000000,
        containment_a_in_b=1.0,
        containment_b_in_a=0.45,
        base_evidence_class="dag",
    )
    assert res.outcome == "indeterminate_co_origin"
    assert res.scope_annotation == "contained_in"

    # Strict non-overlapping window: A observed BEFORE B was even created -> a_before_b!
    res2 = resolve_direction_v6(
        repo_a="github.com/orig/upstream",
        repo_b="codeberg.org/copier/hard-fork",
        head_a="1" * 40,
        head_b="3" * 40,
        upper_bound_a=1766500000,
        lower_bound_a=1766000000,
        upper_bound_b=1767000000,
        lower_bound_b=1766800000,
        containment_a_in_b=0.9,
        containment_b_in_a=0.9,
        base_evidence_class="kgram_dual",
    )
    assert res2.outcome == "a_before_b"

    # Identical heads -> mirror_co_origin
    res3 = resolve_direction_v6(
        repo_a="github.com/a/mirror1",
        repo_b="codeberg.org/b/mirror2",
        head_a="9" * 40,
        head_b="9" * 40,
    )
    assert res3.outcome == "mirror_co_origin"
    assert res3.evidence_class == "dag"

    # Host-verified fork -> host_fork
    res4 = resolve_direction_v6(
        repo_a="github.com/orig/parent",
        repo_b="github.com/user/fork",
        head_a="1" * 40,
        head_b="2" * 40,
        host_fork_parent_of={"github.com/user/fork": "github.com/orig/parent"},
    )
    assert res4.outcome == "a_before_b"
    assert res4.evidence_class == "host_fork"


def test_end_to_end_attribution_interval_union_sums_to_exact_100(tmp_path: Path) -> None:
    store = ProvenanceStore(str(tmp_path / "mem.db"), str(tmp_path / "prov.db"))
    try:
        upstream_code = _sample_gpu_rust("victory", "")
        donor_code = """
pub struct DonorShaderCache {
    pub bucket_count: u32,
    pub hash_seed: u64,
}
impl DonorShaderCache {
    pub fn donor_lookup_pipeline(&self, key_hi: u64, key_lo: u64) -> Option<u32> {
        let mixed = (key_hi ^ 0x9E37_79B9_7F4A_7C15).wrapping_mul(self.hash_seed | 1);
        let slot = ((mixed ^ key_lo) % (self.bucket_count.max(1) as u64)) as u32;
        if slot == 0xFFFF_FFFF { None } else { Some(slot ^ 0x55AA_55AA) }
    }
}
"""
        novel_code = """
pub struct BrandNewTelemetry {
    pub frame_budget_us: u64,
    pub sample_ring: [u64; 16],
}
impl BrandNewTelemetry {
    pub fn record_percentile(&mut self, idx: usize, elapsed_us: u64) -> u64 {
        let pos = idx & 15;
        self.sample_ring[pos] = elapsed_us.saturating_sub(self.frame_budget_us);
        self.sample_ring[pos].wrapping_add(0x1337_CAFE)
    }
}
"""
        # Upstream observed in Jan 2026
        ingest_repository_snapshot(
            store,
            repo_id="github.com/orig/upstream",
            display_repo="orig/upstream",
            host="github.com",
            url="https://github.com/orig/upstream",
            branch="main",
            head_sha="1" * 40,
            files={"src/queue.rs": upstream_code},
            observed_at=1767200000,
            repo_created_at=1767000000,
        )
        # Separate donor observed in Jan 2026
        ingest_repository_snapshot(
            store,
            repo_id="github.com/other/donor",
            display_repo="other/donor",
            host="github.com",
            url="https://github.com/other/donor",
            branch="main",
            head_sha="2" * 40,
            files={"src/cache.rs": donor_code},
            observed_at=1767200000,
            repo_created_at=1767000000,
        )
        # Child created in Feb 2026, forks upstream (renamed!) + imports donor + writes novel file
        ingest_repository_snapshot(
            store,
            repo_id="github.com/forker/hybrid",
            display_repo="forker/hybrid",
            host="github.com",
            url="https://github.com/forker/hybrid",
            branch="main",
            head_sha="3" * 40,
            files={
                "src/queue.rs": _sample_gpu_rust("myfork", "_v2"),
                "src/cache.rs": donor_code,
                "src/telemetry.rs": novel_code,
            },
            observed_at=1769900000,
            repo_created_at=1769800000,
        )

        _clusters, raw_stop, norm_stop = freeze_phase_a_idf_clusters(store)
        rep = compute_provenance_for_repo(
            store,
            "github.com/forker/hybrid",
            raw_stoplist=raw_stop,
            norm_stoplist=norm_stop,
        )
        assert rep.lineage_state == "attributed"
        assert rep.primary_parent_repo_id == "github.com/orig/upstream"
        assert abs(sum(s["pct"] for s in rep.slices) - 100.0) < 1e-6
        roles = {s["id"]: s["role"] for s in rep.slices}
        assert roles["github.com/orig/upstream"] == "primary"
        assert roles["github.com/other/donor"] == "horizontal"
        assert roles["original"] == "original"
        assert 10.0 < rep.novel_pct < 50.0
    finally:
        store.close()


def test_quarantined_repo_excluded_from_phase_a_idf_and_attribution(tmp_path: Path) -> None:
    store = ProvenanceStore(str(tmp_path / "mem.db"), str(tmp_path / "prov.db"))
    try:
        ingest_repository_snapshot(
            store,
            repo_id="github.com/sybil/quarantined-copy",
            display_repo="sybil/quarantined-copy",
            host="github.com",
            url="https://github.com/sybil/quarantined-copy",
            branch="main",
            head_sha="4" * 40,
            files={"src/queue.rs": _sample_gpu_rust("victory")},
            observed_at=1766000000,
            repo_created_at=1765000000,
            discovered_via="quarantined_mirror",
            quarantined=True,
        )
        clusters, _, _ = freeze_phase_a_idf_clusters(store)
        assert "github.com/sybil/quarantined-copy" not in clusters
    finally:
        store.close()


def test_snapshot_v2_round_trip_and_seed_backfill(tmp_path: Path) -> None:
    # Create a tiny local git repo and round-trip it through Snapshot v2
    clone = tmp_path / "demo_repo"
    clone.mkdir()
    subprocess.check_call(["git", "-C", str(clone), "init", "-q"])
    subprocess.check_call(["git", "-C", str(clone), "config", "user.email", "test@example.com"])
    subprocess.check_call(["git", "-C", str(clone), "config", "user.name", "Test"])
    (clone / "src").mkdir()
    (clone / "src" / "queue.rs").write_text(_sample_gpu_rust("victory"), encoding="utf-8")
    subprocess.check_call(["git", "-C", str(clone), "add", "."])
    subprocess.check_call(["git", "-C", str(clone), "commit", "-q", "-m", "init"])

    snap_dir = tmp_path / "snaps_v2"
    snap_path = build_snapshot_v2_from_clone(
        clone,
        repo_id="github.com/demo/snapv2",
        slug="demo/snapv2",
        host="github.com",
        output_dir=snap_dir,
    )
    assert snap_path.is_file()

    store = ProvenanceStore(str(tmp_path / "mem.db"), str(tmp_path / "prov.db"))
    try:
        occ = ingest_snapshot_v2_file(store, snap_path)
        assert occ >= 1
        # Verify ai_results durability across provenance epochs
        store.save_ai_result(
            kind="novel_features",
            model_id="deepseek/deepseek-v4.1-flash",
            prompt_schema_version="v1",
            parent_content_digest="abc",
            diff_digest="def",
            result={"features": ["Wave32"]},
        )
        loaded_ai = store.load_ai_result(
            kind="novel_features",
            model_id="deepseek/deepseek-v4.1-flash",
            prompt_schema_version="v1",
            parent_content_digest="abc",
            diff_digest="def",
        )
        assert loaded_ai == {"features": ["Wave32"]}
        if SEED_REPORTS_DIR.is_dir():
            imported = store.backfill_from_legacy_ledger(SEED_REPORTS_DIR)
            assert imported >= 9
    finally:
        store.close()


def test_review_regressions_cfg_not_test_escaped_quote_vendor_first_min_obs_and_mirror_slice(tmp_path: Path) -> None:
    # 1. #[cfg(not(test))] production code MUST survive + escaped char literal '\'' must lex cleanly!
    src = """
#[cfg(not(test))]
pub fn production_guarded(ch: char) -> bool {
    let q = '\\'';
    ch == q
}
"""
    _, toks = lex_source(src, "src/lib.rs")
    texts = [t.text for t in toks]
    assert "production_guarded" in texts
    assert "'" not in texts  # no stray single-quote op token

    # 2. Vendor-first blob still gets fingerprinted when another repo puts it in src/;
    #    re-ingest preserves MIN(observed_at); identical-head mirrors get a `co_origin` slice (not 100% Novel);
    #    shared ancestor commits in `repo_commits` cluster forks even with different HEADs!
    store = ProvenanceStore(str(tmp_path / "mem.db"), str(tmp_path / "prov.db"))
    try:
        code = _sample_gpu_rust("victory")
        # Repo A puts `code` under `vendor/x.rs` first
        ingest_repository_snapshot(
            store,
            repo_id="github.com/a/vendor-first",
            display_repo="a/vendor-first",
            host="github.com",
            url="https://github.com/a/vendor-first",
            branch="main",
            head_sha="a" * 40,
            files={"vendor/x.rs": code},
            commits=[CommitNode("0" * 40, ()), CommitNode("a" * 40, ("0" * 40,))],
            observed_at=1000,
        )
        # Re-ingest with a LATER observed_at -> must preserve MIN(1000, 999999) == 1000!
        ingest_repository_snapshot(
            store,
            repo_id="github.com/a/vendor-first",
            display_repo="a/vendor-first",
            host="github.com",
            url="https://github.com/a/vendor-first",
            branch="main",
            head_sha="a" * 40,
            files={"vendor/x.rs": code},
            commits=[CommitNode("0" * 40, ()), CommitNode("a" * 40, ("0" * 40,))],
            observed_at=999999,
        )
        obs = store.run_read_provenance(
            lambda p: p.execute(
                "SELECT observed_at FROM blob_occurrences WHERE repo_id = 'github.com/a/vendor-first'"
            ).fetchone()[0]
        )
        assert obs == 1000

        # Repo B puts the SAME blob under `src/x.rs` and shares ancestor commit `0*40` (different HEAD `b*40`)
        res_b = ingest_repository_snapshot(
            store,
            repo_id="github.com/b/uses-in-src",
            display_repo="b/uses-in-src",
            host="github.com",
            url="https://github.com/b/uses-in-src",
            branch="main",
            head_sha="b" * 40,
            files={"src/x.rs": code},
            commits=[CommitNode("0" * 40, ()), CommitNode("b" * 40, ("0" * 40,))],
            observed_at=2000,
        )
        assert res_b.denom_tokens > 0

        # Phase A MUST cluster Repo A and Repo B together via shared ancestor commit `0*40`!
        clusters, _, _ = freeze_phase_a_idf_clusters(store)
        assert clusters["github.com/a/vendor-first"] == clusters["github.com/b/uses-in-src"]

        # Repo C is an identical-HEAD mirror of Repo B -> must get `mirror_co_origin` + `co_origin` slice (0% Novel!)
        ingest_repository_snapshot(
            store,
            repo_id="codeberg.org/c/mirror-of-b",
            display_repo="c/mirror-of-b",
            host="codeberg.org",
            url="https://codeberg.org/c/mirror-of-b",
            branch="main",
            head_sha="b" * 40,
            files={"src/x.rs": code},
            observed_at=2100,
        )
        rep_c = compute_provenance_for_repo(store, "codeberg.org/c/mirror-of-b")
        assert rep_c.lineage_state == "mirror_co_origin"
        assert rep_c.novel_pct == 0.0
        assert any(s["role"] == "co_origin" for s in rep_c.slices)
        assert abs(sum(s["pct"] for s in rep_c.slices) - 100.0) < 1e-6
    finally:
        store.close()


def test_raw_channel_catches_copied_string_and_u32_tables_despite_norm_collapse(tmp_path: Path) -> None:
    """Regression: copied register/string tables collapse to 1-3 norm hashes; channel 0 (`raw`) must catch them!"""
    store = ProvenanceStore(str(tmp_path / "mem.db"), str(tmp_path / "prov.db"))
    try:
        entries = "\n".join(f'    ("{i:04d}_XamUserThunk_{i}", {1000 + i}),' for i in range(120))
        table_src = f"pub static THUNKS: &[(&str, u32)] = &[\n{entries}\n];\n"
        # Modified copy (1 extra entry so it misses `blob_exact`!)
        modified_src = table_src + '// extra note\npub const EXTRA_TAG: u32 = 0xDEAD_BEEF;\n'

        ingest_repository_snapshot(
            store,
            repo_id="github.com/orig/tables",
            display_repo="orig/tables",
            host="github.com",
            url="https://github.com/orig/tables",
            branch="main",
            head_sha="a" * 40,
            files={"src/thunks.rs": table_src},
            observed_at=1767200000,
            repo_created_at=1767000000,
        )
        ingest_repository_snapshot(
            store,
            repo_id="github.com/fork/tables-mod",
            display_repo="fork/tables-mod",
            host="github.com",
            url="https://github.com/fork/tables-mod",
            branch="main",
            head_sha="b" * 40,
            files={"src/thunks.rs": modified_src},
            observed_at=1769900000,
            repo_created_at=1769800000,
        )
        _clusters, raw_stop, norm_stop = freeze_phase_a_idf_clusters(store)
        rep = compute_provenance_for_repo(
            store,
            "github.com/fork/tables-mod",
            raw_stoplist=raw_stop,
            norm_stoplist=norm_stop,
        )
        assert rep.lineage_state == "attributed"
        assert rep.primary_parent_repo_id == "github.com/orig/tables"
        assert rep.novel_pct < 20.0
    finally:
        store.close()


def test_fp_version_migration_commits_before_wal_checkpoint(tmp_path: Path) -> None:
    """Regression: reopening a DB with stored fp_version < FP_VERSION must commit before wal_checkpoint(TRUNCATE)."""
    mem = str(tmp_path / "mem.db")
    prov = str(tmp_path / "prov.db")
    store = ProvenanceStore(mem, prov)
    with store._write_lock:
        store._prov_conn.execute("INSERT OR REPLACE INTO provenance_meta(key, value) VALUES ('fp_version', '1')")
        store._prov_conn.commit()
    store.close()

    # Reopen should cleanly migrate without `OperationalError: database table is locked`
    store2 = ProvenanceStore(mem, prov)
    try:
        row = store2._prov_conn.execute("SELECT value FROM provenance_meta WHERE key = 'fp_version'").fetchone()
        assert row is not None and int(row[0]) == FP_VERSION
    finally:
        store2.close()


def test_phase_c_materialized_read_model_cutover_in_dashboard(tmp_path: Path) -> None:
    """Phase C: `build_dashboard_payload(..., provenance=store)` overlays materialized provenance & exact 100% composition."""
    from bot.memory import MemoryStore
    from bot.web_dashboard import build_dashboard_payload

    mem_path = str(tmp_path / "mem.db")
    prov_path = str(tmp_path / "prov.db")
    mem = MemoryStore(mem_path)
    store = ProvenanceStore(mem_path, prov_path)
    try:
        mem.record_ledger_validation(
            repo_key="github.com/orig/upstream",
            display_repo="orig/upstream",
            host="github.com",
            url="https://github.com/orig/upstream",
            verdict="PASS",
            fidelity=80,
            dmca_risk=0,
            novel_pct=100.0,
            license_spdx="MIT",
            branch="main",
            head_sha="1" * 40,
        )
        mem.record_ledger_validation(
            repo_key="github.com/forker/child",
            display_repo="forker/child",
            host="github.com",
            url="https://github.com/forker/child",
            verdict="WARN",
            fidelity=75,
            dmca_risk=0,
            novel_pct=99.0,  # deliberately stale legacy value
            license_spdx="MIT",
            branch="main",
            head_sha="2" * 40,
        )
        upstream_code = _sample_gpu_rust("victory", "")
        child_novel = """
pub struct ChildTelemetry { pub ring: [u64; 8] }
impl ChildTelemetry {
    pub fn push_sample(&mut self, i: usize, v: u64) -> u64 {
        self.ring[i & 7] = v.wrapping_add(0xBEEF_1234);
        self.ring[i & 7]
    }
}
"""
        ingest_repository_snapshot(
            store,
            repo_id="github.com/orig/upstream",
            display_repo="orig/upstream",
            host="github.com",
            url="https://github.com/orig/upstream",
            branch="main",
            head_sha="1" * 40,
            files={"src/queue.rs": upstream_code},
            observed_at=1767200000,
            repo_created_at=1767000000,
        )
        ingest_repository_snapshot(
            store,
            repo_id="github.com/forker/child",
            display_repo="forker/child",
            host="github.com",
            url="https://github.com/forker/child",
            branch="main",
            head_sha="2" * 40,
            files={"src/queue.rs": _sample_gpu_rust("myfork", "_v2"), "src/tel.rs": child_novel},
            observed_at=1769900000,
            repo_created_at=1769800000,
        )
        _clusters, raw_s, norm_s = freeze_phase_a_idf_clusters(store)
        ep, loaded_raw, loaded_norm = store.load_frozen_stoplist()
        assert ep
        assert loaded_raw == raw_s and loaded_norm == norm_s

        rep = compute_provenance_for_repo(store, "github.com/forker/child", raw_stoplist=loaded_raw, norm_stoplist=loaded_norm)
        store.save_materialized_build(rep, status="active", verdict="WARN")

        dash = build_dashboard_payload(mem, provenance=store)
        by_key = {e["repo_key"]: e for e in dash["entries"]}
        child = by_key["github.com/forker/child"]
        assert "provenance" in child
        assert child["provenance"]["lineage_state"] == "attributed"
        assert child["provenance"]["primary_parent_repo_id"] == "github.com/orig/upstream"
        assert child["novel_pct"] == round(rep.novel_pct, 1)
        assert child["novel_pct"] < 50.0  # replaced stale 99.0!
        comp = child["lineage"]["composition"]
        assert abs(sum(s["pct"] for s in comp) - 100.0) < 1e-6
        assert all(s.get("v") == 4 for s in comp)
        # Unmaterialized upstream gracefully falls back without crashing
        assert "provenance" not in by_key["github.com/orig/upstream"]
    finally:
        store.close()
        mem.close()


def test_relocated_self_mirror_never_cannibalizes_novel_pct(tmp_path: Path) -> None:
    """Regression (EngineHook): a repo linked via `repo_relocations` must never match 100% against its own mirror."""
    from bot.memory import MemoryStore

    mem_path = str(tmp_path / "mem.db")
    prov_path = str(tmp_path / "prov.db")
    mem = MemoryStore(mem_path)
    store = ProvenanceStore(mem_path, prov_path)
    try:
        code = _sample_gpu_rust("enginehook", "")
        ingest_repository_snapshot(
            store,
            repo_id="codefloe.com/shadowdev002/enginehook",
            display_repo="shadowdev002/EngineHook",
            host="codefloe.com",
            url="https://codefloe.com/shadowdev002/EngineHook",
            branch="main",
            head_sha="a" * 40,
            files={"src/hook.rs": code},
            observed_at=1767200000,
        )
        ingest_repository_snapshot(
            store,
            repo_id="git.gtahub.st/savagecore/enginehook",
            display_repo="savagecore/EngineHook",
            host="git.gtahub.st",
            url="https://git.gtahub.st/savagecore/EngineHook",
            branch="main",
            head_sha="a" * 40,
            files={"src/hook.rs": code},
            observed_at=1767200000,
        )
        with store._write_lock:
            store._mem_conn.execute(
                "INSERT OR REPLACE INTO repo_relocations(from_repo_key, to_repo_key, reason, created_at) VALUES (?, ?, ?, ?)",
                ("codefloe.com/shadowdev002/enginehook", "git.gtahub.st/savagecore/enginehook", "relocated", 1767200000),
            )
            store._mem_conn.commit()
        rep = compute_provenance_for_repo(store, "codefloe.com/shadowdev002/enginehook")
        assert rep.novel_pct == 100.0
        assert all(s["id"] != "git.gtahub.st/savagecore/enginehook" for s in rep.slices)
    finally:
        store.close()
        mem.close()


def test_tier0_backbone_claims_before_sibling_fork_in_co_origin(tmp_path: Path) -> None:
    """Regression (hyperport): Tier 0 backbone roots must claim shared intervals before a sibling fork."""
    mem_path = str(tmp_path / "mem.db")
    prov_path = str(tmp_path / "prov.db")
    store = ProvenanceStore(mem_path, prov_path)
    try:
        base_code = _sample_gpu_rust("vodka_base", "")
        sibling_extra = _sample_gpu_rust("sibling_extra", "extra")
        target_novel = _sample_gpu_rust("hyperport_unique", "novel")

        # Curated Tier 0 backbone node (`github.com/skuza-oss/vodka`) has base_code.
        ingest_repository_snapshot(
            store,
            repo_id="github.com/skuza-oss/vodka",
            display_repo="skuza-oss/vodka",
            host="github.com",
            url="https://github.com/skuza-oss/vodka",
            branch="main",
            head_sha="1" * 40,
            files={"src/core.rs": base_code},
            observed_at=1767200000,
        )
        # Non-backbone sibling fork has base_code + sibling_extra (strictly MORE shared tokens with target!).
        ingest_repository_snapshot(
            store,
            repo_id="github.com/sibling/fork",
            display_repo="sibling/fork",
            host="github.com",
            url="https://github.com/sibling/fork",
            branch="main",
            head_sha="2" * 40,
            files={"src/core.rs": base_code, "src/extra.rs": sibling_extra},
            observed_at=1767200000,
        )
        # Target shares base_code + sibling_extra + its own novel code, with overlapping timestamps.
        ingest_repository_snapshot(
            store,
            repo_id="github.com/mr-zetra/hyperport",
            display_repo="mr-zetra/hyperport",
            host="github.com",
            url="https://github.com/mr-zetra/hyperport",
            branch="main",
            head_sha="3" * 40,
            files={"src/core.rs": base_code, "src/extra.rs": sibling_extra, "src/novel.rs": target_novel},
            observed_at=1767200000,
        )

        rep = compute_provenance_for_repo(store, "github.com/mr-zetra/hyperport")
        by_id = {s["id"]: s for s in rep.slices}
        assert "github.com/skuza-oss/vodka" in by_id, f"Tier 0 backbone missing from slices: {rep.slices}"
        assert "github.com/sibling/fork" in by_id
        assert by_id["github.com/skuza-oss/vodka"]["tokens"] > 0
        # Vodka claims `src/core.rs` first; sibling only gets the remaining non-Vodka delta.
        assert by_id["github.com/skuza-oss/vodka"]["tokens"] > by_id["github.com/sibling/fork"]["tokens"]
        assert abs(sum(s["pct"] for s in rep.slices) - 100.0) < 1e-6
    finally:
        store.close()


def test_dashboard_folds_legacy_dust_slices_and_assigns_distinct_colors(tmp_path: Path) -> None:
    """Regression (hyperport UI): legacy <0.5% slices fold into minor_shared and co_origin slices get distinct colors."""
    from bot.memory import MemoryStore
    from bot.provenance.engine import AttributionReport
    from bot.web_dashboard import build_dashboard_payload

    mem_path = str(tmp_path / "mem.db")
    prov_path = str(tmp_path / "prov.db")
    mem = MemoryStore(mem_path)
    store = ProvenanceStore(mem_path, prov_path)
    try:
        mem.record_ledger_validation(
            repo_key="github.com/mr-zetra/hyperport",
            display_repo="mr-zetra/hyperport",
            host="github.com",
            url="https://github.com/mr-zetra/hyperport",
            verdict="WARN",
            fidelity=75,
            dmca_risk=10,
            novel_pct=4.3,
            license_spdx="MIT",
            branch="main",
            head_sha="a" * 40,
        )
        # Simulate a legacy pre-cc6866c materialized row with multiple co_origin slices + sub-0.5% dust.
        rep = AttributionReport(
            repo_id="github.com/mr-zetra/hyperport",
            commit_sha="a" * 40,
            provenance_epoch="59:4:deadbeef",
            denom_tokens=10000,
            denom_files=10,
            novel_tokens=430,
            novel_pct=4.3,
            lineage_state="indeterminate_co_origin",
            primary_parent_repo_id=None,
            primary_evidence_class=None,
            slices=[
                {"v": 4, "id": "github.com/skuza-oss/vodka", "label": "github.com/skuza-oss/vodka", "role": "co_origin", "evidence_class": "blob_exact", "tokens": 8000, "pct": 80.0},
                {"v": 4, "id": "github.com/dksus17/suspect", "label": "github.com/dksus17/suspect", "role": "co_origin", "evidence_class": "blob_exact", "tokens": 1000, "pct": 10.0},
                {"v": 4, "id": "github.com/l3xphantom/phantom-source", "label": "github.com/l3xphantom/phantom-source", "role": "co_origin", "evidence_class": "blob_exact", "tokens": 500, "pct": 5.0},
                {"v": 4, "id": "github.com/tiny/dust1", "label": "github.com/tiny/dust1", "role": "co_origin", "evidence_class": "blob_exact", "tokens": 30, "pct": 0.3},
                {"v": 4, "id": "github.com/tiny/dust2", "label": "github.com/tiny/dust2", "role": "co_origin", "evidence_class": "blob_exact", "tokens": 20, "pct": 0.2},
                {"v": 4, "id": "github.com/tiny/dust3", "label": "github.com/tiny/dust3", "role": "co_origin", "evidence_class": "blob_exact", "tokens": 20, "pct": 0.2},
                {"v": 4, "id": "original", "label": "Not in Tracked Corpus (Novel)", "role": "original", "evidence_class": None, "tokens": 430, "pct": 4.3},
            ],
        )
        store.save_materialized_build(rep, status="active", verdict="WARN")

        dash = build_dashboard_payload(mem, provenance=store)
        item = next(e for e in dash["entries"] if e["repo_key"] == "github.com/mr-zetra/hyperport")
        comp = item["lineage"]["composition"]
        ids = [s["id"] for s in comp]
        assert "github.com/tiny/dust1" not in ids
        assert "github.com/tiny/dust2" not in ids
        assert "github.com/tiny/dust3" not in ids
        assert "minor_shared" in ids
        minor = next(s for s in comp if s["id"] == "minor_shared")
        assert minor["pct"] == 0.7
        assert minor["color"] == "#64748b"
        # Every slice in the donut has a distinct color!
        colors = [s["color"] for s in comp]
        assert len(colors) == len(set(colors)), f"Duplicate slice colors in donut: {comp}"
    finally:
        store.close()
        mem.close()


def test_tier0_backbone_target_not_cannibalized_by_downstream_co_origin_fork(tmp_path: Path) -> None:
    """Regression (darner/kelvaroq): downstream forks with overlapping timestamps must not steal a Tier 0 backbone's novel code."""
    mem_path = str(tmp_path / "mem.db")
    prov_path = str(tmp_path / "prov.db")
    store = ProvenanceStore(mem_path, prov_path)
    try:
        larp_code = _sample_gpu_rust("larp_base", "")
        darner_own = """
pub struct DarnerGpuScheduler { pub ring_mask: u32, pub slots: [u64; 16] }
impl DarnerGpuScheduler {
    pub fn dispatch_packet(&mut self, slot: usize, fence: u64) -> u64 {
        let idx = slot & (self.ring_mask as usize);
        self.slots[idx] = fence.rotate_left(7) ^ 0xA5A5_5A5A;
        self.slots[idx]
    }
}
"""
        ingest_repository_snapshot(
            store,
            repo_id="github.com/larpcity/larp",
            display_repo="larpcity/larp",
            host="github.com",
            url="https://github.com/larpcity/larp",
            branch="main",
            head_sha="1" * 40,
            files={"src/larp.rs": larp_code},
            observed_at=1767200000,
        )
        ingest_repository_snapshot(
            store,
            repo_id="git.gtahub.st/trustno1/darner",
            display_repo="trustno1/darner",
            host="git.gtahub.st",
            url="https://git.gtahub.st/trustno1/darner",
            branch="main",
            head_sha="2" * 40,
            files={"src/larp.rs": larp_code, "src/darner_sched.rs": darner_own},
            observed_at=1767200000,
        )
        # Downstream fork copies all of Darner with overlapping backfill timestamp.
        ingest_repository_snapshot(
            store,
            repo_id="rad:zAcnoYcDAjaT2pVwiEwrtdHZ2DRk",
            display_repo="victory-bogdy-engine",
            host="radicle",
            url="https://app.radicle.xyz/nodes/oak.radicle.garden/rad:zAcnoYcDAjaT2pVwiEwrtdHZ2DRk",
            branch="main",
            head_sha="3" * 40,
            files={"src/larp.rs": larp_code, "src/darner_sched.rs": darner_own},
            observed_at=1767200000,
        )

        rep = compute_provenance_for_repo(store, "git.gtahub.st/trustno1/darner")
        assert rep.lineage_state == "backbone_self"
        slice_ids = {s["id"] for s in rep.slices}
        assert "github.com/larpcity/larp" in slice_ids
        assert "rad:zAcnoYcDAjaT2pVwiEwrtdHZ2DRk" not in slice_ids
        assert rep.novel_pct > 10.0  # Darner keeps its own `darner_sched.rs` as Original!
    finally:
        store.close()


def test_off_topic_blocklist_and_ecosystem_relevance_gate() -> None:
    """Obviously unrelated projects (Proton, generic web/CLI apps) are rejected while clean-room runtimes pass."""
    from bot.repo_validator import is_ecosystem_relevant_repo, is_off_topic_blocklisted

    assert is_off_topic_blocklisted("https://github.com/GloriousEggroll/proton-ge-custom")
    assert is_off_topic_blocklisted("github.com", "ValveSoftware/Proton")
    assert not is_off_topic_blocklisted("github.com", "AxionRuntime/Axion")

    # Generic unrelated React/Python app -> rejected
    ok, _reason = is_ecosystem_relevant_repo(
        host="github.com",
        repo="someone/weather-dashboard",
        display="someone/weather-dashboard",
        description="A simple React weather forecast dashboard",
        tree_paths=["package.json", "src/App.tsx", "src/WeatherCard.tsx", "README.md"],
        file_contents={"README.md": "# Weather Dashboard\nShows local temperatures using OpenWeatherMap API."},
        overlap_matches=[],
    )
    assert not ok

    # Clean-room Xbox Series / D3D12X / GDK runtime with 0% overlap -> accepted
    ok_rt, _reason_rt = is_ecosystem_relevant_repo(
        host="github.com",
        repo="newdev/clean-era-runtime",
        display="newdev/clean-era-runtime",
        description="Clean-room Xbox Series compatibility layer with D3D12X to Vulkan translation",
        tree_paths=["Cargo.toml", "src/d3d12x/mod.rs", "src/xgameruntime.rs"],
        file_contents={"README.md": "Translates D3D12_X and WinGDK calls to Vulkan on RDNA2."},
        overlap_matches=[],
    )
    assert ok_rt

    # Blocklisted upstream project -> always rejected even if it mentions Vulkan/D3D12
    ok_proton, _reason_p = is_ecosystem_relevant_repo(
        host="github.com",
        repo="GloriousEggroll/proton-ge-custom",
        display="GloriousEggroll/proton-ge-custom",
        description="Compatibility tool for Steam Play based on Wine and DXVK/vkd3d-proton",
        tree_paths=["Makefile", "README.md"],
        file_contents={"README.md": "Custom Proton build with vkd3d-proton and Vulkan."},
        overlap_matches=[],
    )
    assert not ok_proton


def test_negative_witness_proves_library_arrival_on_existing_repo(tmp_path: Path) -> None:
    """Negative-witness proof: older Repo B scanned WITHOUT library L at t=100, then copies L from Repo A at t=200.

    Even though B was created BEFORE A, negative-witness proves A had L before B, so:
    - A's novel_pct stays 100.0% (copier B never subtracts from originator A!)
    - B attributes L to A with evidence_class == 'witness_negative'.
    """
    mem_path = str(tmp_path / "mem.db")
    prov_path = str(tmp_path / "prov.db")
    store = ProvenanceStore(mem_path, prov_path)
    try:
        b_own = _sample_gpu_rust("older_repo_own", "")
        lib_l = """
pub struct BrandNewVkScheduler { pub ring: [u64; 32], pub cursor: usize }
impl BrandNewVkScheduler {
    pub fn enqueue_fence(&mut self, val: u64) -> u64 {
        let slot = self.cursor & 31;
        self.ring[slot] = val.rotate_left(13) ^ 0xCAFE_BABE_1337_0001;
        self.cursor = self.cursor.wrapping_add(1);
        self.ring[slot]
    }
    pub fn drain_until(&mut self, target: u64) -> usize {
        let mut count = 0usize;
        for entry in self.ring.iter_mut() {
            if *entry <= target && *entry != 0 {
                *entry = 0;
                count += 1;
            }
        }
        count
    }
}
"""
        # t=100: Older Repo B (created t=50) is scanned WITHOUT lib_l; newer Repo A (created t=90) ALREADY has lib_l.
        ingest_repository_snapshot(
            store,
            repo_id="github.com/older/copier",
            display_repo="older/copier",
            host="github.com",
            url="https://github.com/older/copier",
            branch="main",
            head_sha="b1" + "0" * 38,
            files={"src/own.rs": b_own},
            observed_at=1767200100,
            repo_created_at=1767200050,
        )
        ingest_repository_snapshot(
            store,
            repo_id="github.com/originator/libauthor",
            display_repo="originator/libauthor",
            host="github.com",
            url="https://github.com/originator/libauthor",
            branch="main",
            head_sha="a1" + "0" * 38,
            files={"src/sched.rs": lib_l},
            observed_at=1767200100,
            repo_created_at=1767200090,
        )
        # t=200: Older Repo B copies lib_l into a new commit!
        ingest_repository_snapshot(
            store,
            repo_id="github.com/older/copier",
            display_repo="older/copier",
            host="github.com",
            url="https://github.com/older/copier",
            branch="main",
            head_sha="b2" + "0" * 38,
            files={"src/own.rs": b_own, "src/sched.rs": lib_l},
            observed_at=1767200200,
            repo_created_at=1767200050,
        )

        # Originator A MUST NOT lose novel_pct to copier B!
        rep_a = compute_provenance_for_repo(store, "github.com/originator/libauthor")
        assert rep_a.novel_pct == 100.0
        assert all(s["id"] != "github.com/older/copier" for s in rep_a.slices)

        # Copier B MUST attribute lib_l to originator A as a directional parent/donor (`primary` or `horizontal`, NOT `indeterminate`)!
        rep_b = compute_provenance_for_repo(store, "github.com/older/copier")
        edge_a = next((e for e in rep_b.edges if e["parent_repo_id"] == "github.com/originator/libauthor"), None)
        assert edge_a is not None
        assert edge_a["role"] in ("primary", "horizontal")
        assert rep_b.novel_pct < 95.0
    finally:
        store.close()


def test_commit_dag_identifies_fork_parent_over_lateral_overlap(tmp_path: Path) -> None:
    """1:1 shared git commit history identifies the true fork parent even with lateral code sharing."""
    from bot.provenance.ingest import CommitNode

    mem_path = str(tmp_path / "mem.db")
    prov_path = str(tmp_path / "prov.db")
    store = ProvenanceStore(mem_path, prov_path)
    try:
        base_code = _sample_gpu_rust("victory_core", "")
        lateral_code = _sample_gpu_rust("lateral_lib", "extra")
        c0 = "0" * 40
        c1 = "1" * 40
        c2 = "2" * 40
        c3 = "3" * 40

        ingest_repository_snapshot(
            store,
            repo_id="github.com/marvisak/victory",
            display_repo="marvisak/victory",
            host="github.com",
            url="https://github.com/marvisak/victory",
            branch="main",
            head_sha=c1,
            files={"src/core.rs": base_code},
            commits=[CommitNode(c0, (), 1000, 1000), CommitNode(c1, (c0,), 2000, 2000)],
            history_complete=True,
            observed_at=1767200100,
        )
        ingest_repository_snapshot(
            store,
            repo_id="github.com/other/lateral",
            display_repo="other/lateral",
            host="github.com",
            url="https://github.com/other/lateral",
            branch="main",
            head_sha=c3,
            files={"src/lat.rs": lateral_code},
            commits=[CommitNode(c3, (), 1500, 1500)],
            history_complete=True,
            observed_at=1767200100,
        )
        ingest_repository_snapshot(
            store,
            repo_id="git.dumawtf.com/axion-dev/boxon",
            display_repo="axion-dev/boxon",
            host="git.dumawtf.com",
            url="https://git.dumawtf.com/axion-dev/boxon",
            branch="main",
            head_sha=c2,
            files={"src/core.rs": base_code, "src/lat.rs": lateral_code},
            commits=[CommitNode(c0, (), 1000, 1000), CommitNode(c1, (c0,), 2000, 2000), CommitNode(c2, (c1,), 3000, 3000)],
            history_complete=True,
            observed_at=1767200100,
        )

        rep = compute_provenance_for_repo(store, "git.dumawtf.com/axion-dev/boxon")
        assert rep.dag_fork_parent_repo_id == "github.com/marvisak/victory"
        assert rep.dag_shared_commits == 2
    finally:
        store.close()


def test_third_party_sdk_paths_excluded_and_pairwise_forensic_files(tmp_path: Path) -> None:
    """Third-party SDK headers/dirs (NIS, FSR, ImGui, stb) are excluded from denom, and pairwise forensic lookup returns exact files."""
    from bot.provenance.constants import is_denom_source_path

    assert not is_denom_source_path("crates/leonida-gpu/src/nis/NIS_Scaler.h")
    assert not is_denom_source_path("src/fsr2/ffx_fsr2.cpp")
    assert not is_denom_source_path("src/imgui/imgui_draw.cpp")
    assert not is_denom_source_path("src/stb_image.h")
    assert is_denom_source_path("crates/boxon-formats/src/xma/tables.rs")

    mem_path = str(tmp_path / "mem.db")
    prov_path = str(tmp_path / "prov.db")
    store = ProvenanceStore(mem_path, prov_path)
    try:
        shared = _sample_gpu_rust("shared_xma", "")
        ingest_repository_snapshot(
            store,
            repo_id="github.com/a/upstream",
            display_repo="a/upstream",
            host="github.com",
            url="https://github.com/a/upstream",
            branch="main",
            head_sha="a" * 40,
            files={"crates/up/src/xma.rs": shared, "src/nis/NIS_Scaler.h": shared},
            observed_at=1767200100,
        )
        ingest_repository_snapshot(
            store,
            repo_id="github.com/b/fork",
            display_repo="b/fork",
            host="github.com",
            url="https://github.com/b/fork",
            branch="main",
            head_sha="b" * 40,
            files={"crates/fork/src/xma.rs": shared, "src/nis/NIS_Scaler.h": shared},
            observed_at=1767200100,
        )
        ev = store.load_pairwise_shared_files("github.com/b/fork", "github.com/a/upstream")
        assert ev["exact_count"] == 1
        assert len(ev["files"]) == 1
        assert ev["files"][0]["target_path"] == "crates/fork/src/xma.rs"
        assert ev["files"][0]["peer_path"] == "crates/up/src/xma.rs"
        assert ev["files"][0]["match_type"] == "blob_exact"
        assert len(ev["files"][0]["blob_sha"]) == 12
    finally:
        store.close()
