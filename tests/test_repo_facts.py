"""Unit tests for persistent per-commit `RepoFacts` and zero-network rule recomputation."""

from __future__ import annotations

import json
from pathlib import Path

from bot import default_settings, repo_facts
from bot.memory import MemoryStore
from bot.repo_validator import (
    Finding,
    PublicRepoValidator,
    ValidationReport,
    _validation_report_from_dict,
    _validation_report_to_dict,
)


class _DummyRepoFiles:
    def __init__(self, texts: dict[str, str]) -> None:
        self._texts = texts

    def text(self, path: str) -> str | None:
        return self._texts.get(path)


def test_save_and_load_facts_roundtrip(tmp_path: Path) -> None:
    facts_dir = tmp_path / "repo_facts"
    src_text = "fn main() {\n    let alpha = 42;\n    let beta = alpha + 1;\n}\n"
    out = repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/demo",
        head_sha="abc123def456",
        tree_paths=["LICENSE", "src/main.rs"],
        source_blobs=[("src/main.rs", "sha_main_1", len(src_text))],
        repo_files=_DummyRepoFiles({"src/main.rs": src_text}),
    )
    assert out is not None and out.is_file()

    loaded = repo_facts.load_facts(facts_dir, "github.com/example/demo", expected_sha="abc123def456")
    assert loaded is not None
    assert loaded.head_sha == "abc123def456"
    assert loaded.tree_paths == ["LICENSE", "src/main.rs"]
    assert loaded.shas == {"sha_main_1"}
    assert sum(loaded.line_counts("src/main.rs").values()) >= 2

    # Stale SHA must be rejected so we never mix old facts with a newer commit.
    assert repo_facts.load_facts(facts_dir, "github.com/example/demo", expected_sha="deadbeef") is None


def test_recompute_tree_rules_license_and_replacements(tmp_path: Path) -> None:
    # 1. Repo with custom LICENSE file and 12 replacement .dxil shaders.
    rep_paths = [f"shader_replacements/s{i}.dxil" for i in range(12)]
    facts = repo_facts.RepoFacts(
        repo_key="github.com/example/custom-lic",
        head_sha="111",
        tree_paths=["LICENSE", "src/lib.rs", *rep_paths],
        source_files={},
    )
    report = ValidationReport(
        repo="example/custom-lic",
        url="https://github.com/example/custom-lic",
        default_branch="main",
        files_scanned=10,
        tree_entries=14,
        license_spdx="NOASSERTION",
        findings=[
            Finding(
                category="license",
                severity="WARN",
                location="LICENSE",
                detail="No standard SPDX license detected on the repository.",
            )
        ],
    )
    assert repo_facts.recompute_tree_rules_from_facts(report, facts) is True
    assert not any(f.category == "license" for f in report.findings)
    rep_findings = [f for f in report.findings if "replacement shader/asset file(s)" in f.detail]
    assert len(rep_findings) == 1
    assert rep_findings[0].points == 15
    assert rep_findings[0].severity == "FAIL"

    # 2. Repo with no SPDX and no root LICENSE emits WARN.
    facts_no_lic = repo_facts.RepoFacts(
        repo_key="github.com/example/no-lic",
        head_sha="222",
        tree_paths=["src/lib.rs"],
        source_files={},
    )
    report_no_lic = ValidationReport(
        repo="example/no-lic",
        url="https://github.com/example/no-lic",
        default_branch="main",
        files_scanned=1,
        tree_entries=1,
        license_spdx="NONE",
        findings=[],
    )
    assert repo_facts.recompute_tree_rules_from_facts(report_no_lic, facts_no_lic) is True
    assert any(f.category == "license" and f.severity == "WARN" for f in report_no_lic.findings)


def test_compute_overlap_from_facts_exact_and_modified(tmp_path: Path) -> None:
    facts_dir = tmp_path / "repo_facts"
    shared_a = "\n".join(f"fn shared_helper_{i}(x: u32) -> u32 {{ x + {i} }}" for i in range(20))
    mod_anchor = "\n".join(f"fn kernel_step_{i}(v: i64) -> i64 {{ v * {i + 1} }}" for i in range(20))
    mod_target = "\n".join(
        [f"fn kernel_step_{i}(v: i64) -> i64 {{ v * {i + 1} }}" for i in range(15)]
        + [f"fn target_only_{i}(v: i64) -> i64 {{ v - {i} }}" for i in range(5)]
    )
    unique_t = "\n".join(f"fn brand_new_code_{i}() -> bool {{ true }}" for i in range(10))

    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/skuza-oss/vodka",
        head_sha="anc1",
        tree_paths=["src/a.rs", "src/b.rs"],
        source_blobs=[("src/a.rs", "sha_same", len(shared_a)), ("src/b.rs", "sha_anc_b", len(mod_anchor))],
        repo_files=_DummyRepoFiles({"src/a.rs": shared_a, "src/b.rs": mod_anchor}),
    )
    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/fork",
        head_sha="tgt1",
        tree_paths=["src/a.rs", "src/b.rs", "src/c.rs"],
        source_blobs=[
            ("src/a.rs", "sha_same", len(shared_a)),
            ("src/b.rs", "sha_tgt_b", len(mod_target)),
            ("src/c.rs", "sha_uniq_c", len(unique_t)),
        ],
        repo_files=_DummyRepoFiles({"src/a.rs": shared_a, "src/b.rs": mod_target, "src/c.rs": unique_t}),
    )

    anc = repo_facts.load_facts(facts_dir, "github.com/skuza-oss/vodka")
    tgt = repo_facts.load_facts(facts_dir, "github.com/example/fork")
    assert anc is not None and tgt is not None

    matches, novel_pct, breakdown = repo_facts.compute_overlap_from_facts(
        tgt,
        [("Vodka", "skuza-oss/vodka", anc)],
        target_slug="example/fork",
    )
    assert len(matches) == 1
    assert matches[0][0] == "Vodka"
    assert matches[0][2] == 2  # both a.rs (exact) and b.rs (modified) matched
    assert matches[0][4] > 50.0
    assert novel_pct is not None and 5.0 < novel_pct < 50.0
    assert breakdown and any(
        b.get("id") in ("vodka", "victory") or "vodka" in str(b).lower() for b in breakdown
    )


def test_recompute_all_from_facts_updates_cache_and_ledger(tmp_path: Path) -> None:
    db_path = str(tmp_path / "memory.db")
    store = MemoryStore(db_path)
    validator = PublicRepoValidator(cache_store=store)
    assert validator._facts_dir == tmp_path / "repo_facts"

    # Persist anchor facts + target facts
    shared = "\n".join(f"pub fn common_rt_line_{i}() -> usize {{ {i} }}" for i in range(25))
    repo_facts.save_facts(
        validator._facts_dir,
        repo_key="github.com/example/custom-anchor",
        head_sha="v1",
        tree_paths=["src/rt.rs"],
        source_blobs=[("src/rt.rs", "sha_rt", len(shared))],
        repo_files=_DummyRepoFiles({"src/rt.rs": shared}),
    )
    repo_facts.save_facts(
        validator._facts_dir,
        repo_key="github.com/example/fork-recomp",
        head_sha="t1",
        tree_paths=["LICENSE", "src/rt.rs"],
        source_blobs=[("src/rt.rs", "sha_rt", len(shared))],
        repo_files=_DummyRepoFiles({"src/rt.rs": shared}),
    )

    # Seed cache + ledger with stale license WARN, stale overlap (empty), and stale setting price
    stale_setting = default_settings.DefaultSetting(
        kind="render_scale",
        name="RENDER_SCALE",
        shown="0.5",
        location="src/cfg.rs:1",
        effect="Renders at 50%",
        why="Hardcoded downscale",
        points=0,  # stale: price() says 0.5 -> 20 pts
        value=0.5,
    )
    report = ValidationReport(
        repo="example/fork-recomp",
        url="https://github.com/example/fork-recomp",
        default_branch="main",
        files_scanned=1,
        tree_entries=2,
        license_spdx="NOASSERTION",
        findings=[
            Finding(
                category="license",
                severity="WARN",
                location="LICENSE",
                detail="No standard SPDX license detected on the repository.",
            )
        ],
        default_settings=[stale_setting],
        overlap_matches=[],
        novel_code_pct=100.0,
    )
    cache_key = '["github.com","example/fork-recomp","main",true,"full",""]'
    payload = json.dumps({"report": _validation_report_to_dict(report), "rules": "old"}, separators=(",", ":"))
    store.put_validation_cache(
        cache_key=cache_key,
        scope_key="scope1",
        host="github.com",
        repo="example/fork-recomp",
        branch="main",
        head_sha="t1",
        payload=payload,
        max_entries=64,
    )
    store.record_ledger_validation(
        repo_key="github.com/example/fork-recomp",
        display_repo="example/fork-recomp",
        host="github.com",
        url="https://github.com/example/fork-recomp",
        verdict="WARN",
        fidelity=100,
        dmca_risk=0,
        novel_pct=100.0,
        license_spdx="NOASSERTION",
        branch="main",
        head_sha="t1",
    )

    updated = validator.recompute_all_from_facts(
        extra_anchors=[("CustomAnchor", "example/custom-anchor")],
    )
    assert updated == 1

    # Verify cache was updated with repriced setting, cleared license WARN, and 0% novelty
    entries = store.iter_validation_cache_entries()
    assert len(entries) == 1
    new_data = json.loads(entries[0][5])
    new_report = _validation_report_from_dict(new_data["report"])
    assert not any(f.category == "license" for f in new_report.findings)
    assert new_report.fidelity_score == 80
    assert new_report.novel_code_pct == 0.0
    assert any(m[0] == "CustomAnchor" for m in new_report.overlap_matches)

    # Verify ledger reflects updated fidelity and novelty
    row = store._conn.execute(
        "SELECT last_verdict, last_fidelity, last_novel_pct FROM repo_ledger WHERE repo_key = ?",
        ("github.com/example/fork-recomp",),
    ).fetchone()
    assert row is not None
    assert row[1] == 80
    assert row[2] == 0.0

    # Second call without force should be an instant 0-update no-op
    assert validator.recompute_all_from_facts(extra_anchors=[("CustomAnchor", "example/custom-anchor")]) == 0

    # Adding a brand-new anchor RepoFacts must invalidate rules_sig (via anchor_sig) and trigger recompute
    extra_shared = "\n".join(f"pub fn common_rt_line_{i}() -> usize {{ {i} }}" for i in range(25))
    repo_facts.save_facts(
        validator._facts_dir,
        repo_key="github.com/example/second-anchor",
        head_sha="v2",
        tree_paths=["src/rt.rs"],
        source_blobs=[("src/rt.rs", "sha_rt", len(extra_shared))],
        repo_files=_DummyRepoFiles({"src/rt.rs": extra_shared}),
    )
    updated2 = validator.recompute_all_from_facts(
        extra_anchors=[("CustomAnchor", "example/custom-anchor"), ("SecondAnchor", "example/second-anchor")],
    )
    assert updated2 == 1
    new_data2 = json.loads(store.iter_validation_cache_entries()[0][5])
    new_report2 = _validation_report_from_dict(new_data2["report"])
    assert any(m[0] == "SecondAnchor" for m in new_report2.overlap_matches)


def test_compute_overlap_excludes_vendored_and_generic_basenames(tmp_path: Path) -> None:
    facts_dir = tmp_path / "repo_facts"
    vendored = "\n".join(f"fn vendor_dep_{i}() -> u32 {{ {i} }}" for i in range(30))
    generic = "\n".join(f"fn main_line_{i}() -> u32 {{ {i} }}" for i in range(30))
    unique_t = "\n".join(f"fn original_impl_{i}() -> u32 {{ {i} }}" for i in range(20))

    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/anc-filter",
        head_sha="a1",
        tree_paths=["third_party/dep.rs", "sub_a/main.rs"],
        source_blobs=[
            ("third_party/dep.rs", "sha_vend", len(vendored)),
            ("sub_a/main.rs", "sha_main_a", len(generic)),
        ],
        repo_files=_DummyRepoFiles({"third_party/dep.rs": vendored, "sub_a/main.rs": generic}),
    )
    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/tgt-filter",
        head_sha="t1",
        tree_paths=["third_party/dep.rs", "sub_b/main.rs", "src/app_core.rs"],
        source_blobs=[
            ("third_party/dep.rs", "sha_vend", len(vendored)),
            ("sub_b/main.rs", "sha_main_b", len(generic)),
            ("src/app_core.rs", "sha_uniq", len(unique_t)),
        ],
        repo_files=_DummyRepoFiles({
            "third_party/dep.rs": vendored,
            "sub_b/main.rs": generic,
            "src/app_core.rs": unique_t,
        }),
    )
    anc = repo_facts.load_facts(facts_dir, "github.com/example/anc-filter")
    tgt = repo_facts.load_facts(facts_dir, "github.com/example/tgt-filter")
    assert anc is not None and tgt is not None

    matches, novel_pct, _breakdown = repo_facts.compute_overlap_from_facts(
        tgt,
        [("AncFilter", "example/anc-filter", anc)],
        target_slug="example/tgt-filter",
    )
    # Vendored exact SHA and moved generic basename (`main.rs`) must NOT produce overlap.
    assert matches == []
    assert novel_pct == 100.0


def test_anchor_snapshot_larp_slug_fallback(tmp_path: Path, monkeypatch) -> None:
    import gzip
    from bot import anchor_snapshot

    if (anchor_snapshot.SNAPSHOT_DIR / "larp-more-better__larp-more-better.json.gz").is_file():
        direct = anchor_snapshot.load("larp-more-better/larp-more-better")
        assert direct is not None
        assert direct.slug.lower() == "larp-more-better/larp-more-better"
    elif (anchor_snapshot.SNAPSHOT_DIR / "larpcity__larp.json.gz").is_file():
        snap = anchor_snapshot.load("larp-more-better/larp-more-better")
        assert snap is not None
        assert snap.slug.lower() == "larpcity/larp"

    # Also verify `_SLUG_FALLBACKS` deterministically when only `larpcity__larp.json.gz` is present.
    with gzip.open(tmp_path / "larpcity__larp.json.gz", "wt", encoding="utf-8") as handle:
        json.dump({"version": 1, "slug": "larpcity/larp", "commit": "c0", "files": {}}, handle)
    monkeypatch.setattr(anchor_snapshot, "SNAPSHOT_DIR", tmp_path)
    fb = anchor_snapshot.load("larp-more-better/larp-more-better")
    assert fb is not None and fb.slug == "larpcity/larp"


def test_save_facts_from_source_matches_save_facts(tmp_path: Path) -> None:
    from bot.git_source import RepoFile

    class _FakeReader:
        def __init__(self, blobs: dict[str, bytes]) -> None:
            self._blobs = blobs

        def read_many(self, files: list[RepoFile]):
            for rf in files:
                yield rf, self._blobs[rf.path]

    src_text = "fn dup_line() { let x = 1; }\nfn dup_line() { let x = 1; }\nfn uniq_line() { let y = 2; }\n"
    src_bytes = src_text.encode("utf-8")
    bin_bytes = b"not text\x00binary payload"
    rf_src = RepoFile("src/main.rs", "sha_src", len(src_bytes))
    rf_bin = RepoFile("src/blob.rs", "sha_bin", len(bin_bytes))

    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    repo_facts.save_facts(
        dir_a,
        repo_key="github.com/example/parity",
        head_sha="h1",
        tree_paths=["src/main.rs", "src/blob.rs"],
        source_blobs=[("src/main.rs", "sha_src", len(src_bytes)), ("src/blob.rs", "sha_bin", len(bin_bytes))],
        repo_files=_DummyRepoFiles({"src/main.rs": src_text}),
    )
    repo_facts.save_facts_from_source(
        dir_b,
        repo_key="github.com/example/parity",
        head_sha="h1",
        tree_paths=["src/main.rs", "src/blob.rs"],
        source_files=[rf_src, rf_bin],
        source_reader=_FakeReader({"src/main.rs": src_bytes, "src/blob.rs": bin_bytes}),
    )
    fa = repo_facts.load_facts(dir_a, "github.com/example/parity", expected_sha="h1")
    fb = repo_facts.load_facts(dir_b, "github.com/example/parity", expected_sha="h1")
    assert fa is not None and fb is not None
    assert fa.shas == fb.shas
    assert fa.line_counts("src/main.rs") == fb.line_counts("src/main.rs")
    assert fa.line_counts("src/blob.rs") == fb.line_counts("src/blob.rs")


def test_rf3_format_and_prune_legacy_facts(tmp_path: Path) -> None:
    facts_dir = tmp_path / "repo_facts"
    src_text = "fn check_rf3() -> u32 {\n    let v = 123;\n    v * 2\n}\n"
    out = repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/rf3-demo",
        head_sha="sha3",
        tree_paths=["src/main.rs", "third_party/vend.rs"],
        source_blobs=[
            ("src/main.rs", "s1", len(src_text)),
            ("third_party/vend.rs", "s2", len(src_text)),
        ],
        repo_files=_DummyRepoFiles({"src/main.rs": src_text, "third_party/vend.rs": src_text}),
    )
    assert out is not None and out.suffix == ".rf3"
    assert (facts_dir / "line_dict.bin").is_file()
    loaded = repo_facts.load_facts(facts_dir, "github.com/example/rf3-demo", expected_sha="sha3")
    assert loaded is not None
    # Non-vendored file is hashed; vendored file keeps SHA entry with empty line blob.
    assert loaded.shas == {"s1", "s2"}
    assert sum(loaded.line_counts("src/main.rs").values()) >= 2
    assert loaded.line_counts("third_party/vend.rs") == {}

    legacy_gz = facts_dir / "old_repo__deadbeef.json.gz"
    legacy_tmp = facts_dir / "partial__cafebabe.tmp"
    legacy_gz.write_bytes(b"legacy-gz-payload")
    legacy_tmp.write_bytes(b"partial-tmp")

    removed = repo_facts.prune_legacy_facts(facts_dir)
    assert removed == 2
    assert not legacy_gz.exists()
    assert not legacy_tmp.exists()
    assert out.is_file()
    assert (facts_dir / "line_dict.bin").is_file()


def test_save_facts_respects_min_free_disk_guard(tmp_path: Path, monkeypatch) -> None:
    from collections import namedtuple

    facts_dir = tmp_path / "repo_facts"
    Usage = namedtuple("Usage", ["total", "used", "free"])
    monkeypatch.setattr(
        repo_facts.shutil,
        "disk_usage",
        lambda _p: Usage(500 * 1024 * 1024, 490 * 1024 * 1024, repo_facts.MIN_FREE_DISK_BYTES - 1),
    )
    out = repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/low-disk",
        head_sha="h1",
        tree_paths=["src/main.rs"],
        source_blobs=[("src/main.rs", "sha1", 32)],
        repo_files=_DummyRepoFiles({"src/main.rs": "fn x() { let y = 123456; }\n"}),
    )
    assert out is None
    assert not facts_dir.exists()


def test_recompute_all_from_facts_async_and_dedup_larp(tmp_path: Path) -> None:
    import asyncio

    db_path = str(tmp_path / "memory.db")
    store = MemoryStore(db_path)
    validator = PublicRepoValidator(cache_store=store)
    assert validator._facts_dir is not None

    shared = "\n".join(f"pub fn async_rt_line_{i}() -> usize {{ {i} }}" for i in range(25))
    repo_facts.save_facts(
        validator._facts_dir,
        repo_key="github.com/larp-more-better/larp-more-better",
        head_sha="l0",
        tree_paths=["src/rt.rs"],
        source_blobs=[("src/rt.rs", "sha_larp", len(shared))],
        repo_files=_DummyRepoFiles({"src/rt.rs": shared}),
    )
    repo_facts.save_facts(
        validator._facts_dir,
        repo_key="github.com/larpcity/larp",
        head_sha="l1",
        tree_paths=["src/rt.rs"],
        source_blobs=[("src/rt.rs", "sha_larp", len(shared))],
        repo_files=_DummyRepoFiles({"src/rt.rs": shared}),
    )
    repo_facts.save_facts(
        validator._facts_dir,
        repo_key="github.com/example/async-fork",
        head_sha="a1",
        tree_paths=["LICENSE", "src/rt.rs"],
        source_blobs=[("src/rt.rs", "sha_larp", len(shared))],
        repo_files=_DummyRepoFiles({"src/rt.rs": shared}),
    )

    report = ValidationReport(
        repo="example/async-fork",
        url="https://github.com/example/async-fork",
        default_branch="main",
        files_scanned=1,
        tree_entries=2,
        license_spdx="NOASSERTION",
        overlap_matches=[],
        novel_code_pct=100.0,
    )
    cache_key = '["github.com","example/async-fork","main",true,"full",""]'
    payload = json.dumps({"report": _validation_report_to_dict(report), "rules": "old"}, separators=(",", ":"))
    store.put_validation_cache(
        cache_key=cache_key,
        scope_key="scope-async",
        host="github.com",
        repo="example/async-fork",
        branch="main",
        head_sha="a1",
        payload=payload,
        max_entries=64,
    )
    store.record_ledger_validation(
        repo_key="github.com/example/async-fork",
        display_repo="example/async-fork",
        host="github.com",
        url="https://github.com/example/async-fork",
        verdict="WARN",
        fidelity=100,
        dmca_risk=0,
        novel_pct=100.0,
        license_spdx="NOASSERTION",
        branch="main",
        head_sha="a1",
    )

    updated = asyncio.run(
        validator.recompute_all_from_facts_async(
            extra_anchors=[("Larp", "larpcity/larp")],
            force=True,
        )
    )
    assert updated == 1

    entries = store.iter_validation_cache_entries()
    new_report = _validation_report_from_dict(json.loads(entries[0][5])["report"])
    larp_matches = [m for m in new_report.overlap_matches if m[0].lower() == "larp"]
    assert len(larp_matches) == 1
    assert new_report.novel_code_pct == 0.0

    row = store._conn.execute(
        "SELECT last_novel_pct FROM repo_ledger WHERE repo_key = ?",
        ("github.com/example/async-fork",),
    ).fetchone()
    assert row is not None and row[0] == 0.0


def test_replacement_shader_dumps_excluded_from_lineage_overlap(tmp_path: Path) -> None:
    from bot.lineage import analyze_repo_lineage

    facts_dir = tmp_path / "repo_facts"
    rs_host = "\n".join(f"pub fn vodka_host_fn_{i}(v: u64) -> u64 {{ v + {i} }}" for i in range(25))
    rs_rt = "\n".join(f"pub fn vodka_rt_fn_{i}(v: u64) -> u64 {{ v * {i + 1} }}" for i in range(25))
    kelv_other = "\n".join(f"pub fn kelvaroq_only_{i}() -> u32 {{ {i} }}" for i in range(30))

    # Huge generated HLSL dump (~3x larger than the Rust files combined).
    big_hlsl_target = "\n".join(f"float4 trace_step_{i}(float4 p) {{ return p + {i}.0; }}" for i in range(200))
    big_hlsl_kelv = "\n".join(
        [f"float4 trace_step_{i}(float4 p) {{ return p + {i}.0; }}" for i in range(192)]
        + [f"float4 kelv_delta_{i}(float4 p) {{ return p - {i}.0; }}" for i in range(8)]
    )
    big_hlsl_vodka_old = "\n".join(
        [f"float4 trace_step_{i}(float4 p) {{ return p + {i}.0; }}" for i in range(100)]
        + [f"float4 old_vodka_delta_{i}(float4 p) {{ return p * {i}.0; }}" for i in range(100)]
    )

    rep_paths = ["shaders/replace/big.compute.hlsl", *[f"shaders/replace/s{i}.compute.hlsl" for i in range(11)]]
    rep_small = "float4 small_rep() { return float4(0, 0, 0, 1); }\n"

    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/skuza-oss/vodka",
        head_sha="v1",
        tree_paths=["crates/larp-gpu/src/host.rs", "crates/larp-gpu/src/rt.rs", "shaders/replace/big.compute.hlsl"],
        source_blobs=[
            ("crates/larp-gpu/src/host.rs", "sha_v_host", len(rs_host)),
            ("crates/larp-gpu/src/rt.rs", "sha_v_rt", len(rs_rt)),
            ("shaders/replace/big.compute.hlsl", "sha_v_hlsl", len(big_hlsl_vodka_old)),
        ],
        repo_files=_DummyRepoFiles({
            "crates/larp-gpu/src/host.rs": rs_host,
            "crates/larp-gpu/src/rt.rs": rs_rt,
            "shaders/replace/big.compute.hlsl": big_hlsl_vodka_old,
        }),
    )
    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/fablinoo/kelvaroq",
        head_sha="k1",
        tree_paths=["engine/crates/kelvaroq-gpu/src/pipeline/other.rs", "engine/shaders/replace/big.compute.hlsl"],
        source_blobs=[
            ("engine/crates/kelvaroq-gpu/src/pipeline/other.rs", "sha_k_other", len(kelv_other)),
            ("engine/shaders/replace/big.compute.hlsl", "sha_k_hlsl", len(big_hlsl_kelv)),
        ],
        repo_files=_DummyRepoFiles({
            "engine/crates/kelvaroq-gpu/src/pipeline/other.rs": kelv_other,
            "engine/shaders/replace/big.compute.hlsl": big_hlsl_kelv,
        }),
    )
    target_blobs = [
        ("crates/merlin-gpu/src/host.rs", "sha_v_host", len(rs_host)),
        ("crates/merlin-gpu/src/rt.rs", "sha_v_rt", len(rs_rt)),
        ("shaders/replace/big.compute.hlsl", "sha_t_hlsl", len(big_hlsl_target)),
        *[(f"shaders/replace/s{i}.compute.hlsl", f"sha_s{i}", len(rep_small)) for i in range(11)],
    ]
    target_texts = {
        "crates/merlin-gpu/src/host.rs": rs_host,
        "crates/merlin-gpu/src/rt.rs": rs_rt,
        "shaders/replace/big.compute.hlsl": big_hlsl_target,
        **{f"shaders/replace/s{i}.compute.hlsl": rep_small for i in range(11)},
    }
    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/merlin-fork",
        head_sha="m1",
        tree_paths=["crates/merlin-gpu/src/host.rs", "crates/merlin-gpu/src/rt.rs", *rep_paths],
        source_blobs=target_blobs,
        repo_files=_DummyRepoFiles(target_texts),
    )

    vodka = repo_facts.load_facts(facts_dir, "github.com/skuza-oss/vodka")
    kelv = repo_facts.load_facts(facts_dir, "github.com/fablinoo/kelvaroq")
    tgt = repo_facts.load_facts(facts_dir, "github.com/example/merlin-fork")
    assert vodka is not None and kelv is not None and tgt is not None

    # 1. Replacement-asset parity rule still detects all 12 `.hlsl` replacement files.
    report = ValidationReport(
        repo="example/merlin-fork",
        url="https://github.com/example/merlin-fork",
        default_branch="main",
        files_scanned=14,
        tree_entries=14,
        license_spdx="MIT",
        findings=[],
    )
    assert repo_facts.recompute_tree_rules_from_facts(report, tgt) is True
    rep_findings = [f for f in report.findings if "replacement shader/asset file(s)" in f.detail]
    assert len(rep_findings) == 1
    assert ".hlsl" in rep_findings[0].detail
    assert "Ships 12 replacement shader/asset file(s)" in rep_findings[0].detail
    assert rep_findings[0].severity == "FAIL"
    assert rep_findings[0].points == 15

    # 2. Overlap ignores `shaders/replace/*.hlsl`, placing target under Vodka rather than Kelvaroq.
    matches, novel_pct, breakdown = repo_facts.compute_overlap_from_facts(
        tgt,
        [("Vodka", "skuza-oss/vodka", vodka), ("kelvaroq", "fablinoo/kelvaroq", kelv)],
        target_slug="example/merlin-fork",
    )
    assert [m[0] for m in matches] == ["Vodka"]
    assert novel_pct == 0.0
    lin = analyze_repo_lineage({
        "repo_key": "github.com/example/merlin-fork",
        "display_repo": "example/merlin-fork",
        "novel_pct": novel_pct,
        "overlap_matches": [
            {"anchor": m[0], "repo": m[1], "shared_files": m[2], "total_files": m[3], "shared_pct": m[4]}
            for m in matches
        ],
        "family_breakdown": breakdown,
    })
    assert lin["parent_node"] == "vodka"
    assert [n["label"] for n in lin["path"]] == ["VIctory", "Larp", "Vodka"]


def test_all_shader_files_excluded_from_novel_code_even_outside_replace_dirs(tmp_path: Path) -> None:
    """Generated/dumped shaders in arbitrary dirs (e.g. `shaders/native/`, `shaders/native-replace/`)
    must never inflate novel-code % or dilute engine lineage, and `shaders/native-replace/` must
    still trigger the replacement-shader parity rule.
    """
    from bot.repo_validator import _is_overlap_excluded_path, scan_replacement_assets

    facts_dir = tmp_path / "repo_facts"
    rs_host = "\n".join(f"pub fn vodka_host_fn_{i}(v: u64) -> u64 {{ v + {i} }}" for i in range(25))
    big_hlsl = "\n".join(f"float4 dumped_op_{i}(float4 p) {{ return p + {i}.0; }}" for i in range(200))
    big_glsl = "\n".join(f"vec4 glsl_op_{i}(vec4 p) {{ return p * {i}.0; }}" for i in range(100))
    big_wgsl = "\n".join(f"fn wgsl_op_{i}(p: vec4<f32>) -> vec4<f32> {{ return p; }}" for i in range(100))

    assert _is_overlap_excluded_path("shaders/native/9a33a94e28209a2f.compute.hlsl")
    assert _is_overlap_excluded_path("shaders/native-replace/1250dc0656b3c091.compute.hlsl")
    assert _is_overlap_excluded_path("render/pass.wgsl")
    assert _is_overlap_excluded_path("gpu/blit.glsl")
    assert not _is_overlap_excluded_path("crates/larp-gpu/src/host.rs")

    rep = scan_replacement_assets([
        "shaders/native-replace/1250dc0656b3c091.compute.hlsl",
        "shaders/native/9a33a94e28209a2f.compute.hlsl",
        "crates/larp-gpu/src/host.rs",
    ])
    assert rep == [("shaders/native-replace/1250dc0656b3c091.compute.hlsl", ".hlsl")]

    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/skuza-oss/vodka",
        head_sha="v1",
        tree_paths=["crates/larp-gpu/src/host.rs"],
        source_blobs=[("crates/larp-gpu/src/host.rs", "sha_v_host", len(rs_host))],
        repo_files=_DummyRepoFiles({"crates/larp-gpu/src/host.rs": rs_host}),
    )
    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/shader-heavy-fork",
        head_sha="t1",
        tree_paths=[
            "crates/larp-gpu/src/host.rs",
            "shaders/native/9a33a94e28209a2f.compute.hlsl",
            "shaders/native-replace/1250dc0656b3c091.compute.hlsl",
            "gpu/blit.glsl",
            "render/pass.wgsl",
        ],
        source_blobs=[
            ("crates/larp-gpu/src/host.rs", "sha_v_host", len(rs_host)),
            ("shaders/native/9a33a94e28209a2f.compute.hlsl", "sha_h1", len(big_hlsl)),
            ("shaders/native-replace/1250dc0656b3c091.compute.hlsl", "sha_h2", len(big_hlsl)),
            ("gpu/blit.glsl", "sha_g1", len(big_glsl)),
            ("render/pass.wgsl", "sha_w1", len(big_wgsl)),
        ],
        repo_files=_DummyRepoFiles({
            "crates/larp-gpu/src/host.rs": rs_host,
            "shaders/native/9a33a94e28209a2f.compute.hlsl": big_hlsl,
            "shaders/native-replace/1250dc0656b3c091.compute.hlsl": big_hlsl,
            "gpu/blit.glsl": big_glsl,
            "render/pass.wgsl": big_wgsl,
        }),
    )
    vodka = repo_facts.load_facts(facts_dir, "github.com/skuza-oss/vodka")
    tgt = repo_facts.load_facts(facts_dir, "github.com/example/shader-heavy-fork")
    assert vodka is not None and tgt is not None

    matches, novel_pct, _breakdown = repo_facts.compute_overlap_from_facts(
        tgt,
        [("Vodka", "skuza-oss/vodka", vodka)],
        target_slug="example/shader-heavy-fork",
    )
    assert [m[0] for m in matches] == ["Vodka"]
    assert matches[0][4] == 100.0
    assert novel_pct == 0.0


def test_loc_weighting_sha_dedupe_tail_paths_and_corpus_splits(tmp_path: Path) -> None:
    """Verify all four diffing accuracy upgrades end-to-end:
    1. Meaningful-LOC weighting ignores giant comment banners that used to skew byte weights.
    2. Intra-repo exact-SHA deduplication prevents duplicated files/crates from double-counting.
    3. Unique `src/<subdir>/mod.rs` tail-path matching pairs moved generic basenames across renamed crates.
    4. Anchor-wide distinctive-line corpus matching catches split & completely renamed modules
       without false-flagging genuinely original files.
    """
    facts_dir = tmp_path / "repo_facts"

    # Build a >=10-file anchor corpus so `distinctive_lines()` activates (min_files=10).
    anc_blobs: list[tuple[str, str, int]] = []
    anc_texts: dict[str, str] = {}
    for idx in range(9):
        p = f"crates/larp-core/src/mod_{idx}.rs"
        txt = "\n".join(f"pub fn anc_core_{idx}_step_{k}(x: u64) -> u64 {{ x ^ {idx * 100 + k} }}" for k in range(12))
        anc_blobs.append((p, f"sha_anc_core_{idx}", len(txt)))
        anc_texts[p] = txt

    # File A: `crates/larp-gpu/src/render/mod.rs` (generic `mod.rs`, moved to `-pc` crate in target)
    render_mod_anc = "\n".join(f"pub fn render_pass_dispatch_{k}(cmd: usize) -> usize {{ cmd + {k} }}" for k in range(20))
    anc_blobs.append(("crates/larp-gpu/src/render/mod.rs", "sha_anc_rmod", len(render_mod_anc)))
    anc_texts["crates/larp-gpu/src/render/mod.rs"] = render_mod_anc

    # File B: `crates/larp-hle/src/input_big.rs` (40 LOC, split & renamed into 2 completely new paths in target)
    split_src = [f"pub fn raw_hid_translate_axis_{k}(v: i32) -> i32 {{ (v * 3) - {k} }}" for k in range(40)]
    split_anc_txt = "\n".join(split_src)
    anc_blobs.append(("crates/larp-hle/src/input_big.rs", "sha_anc_split", len(split_anc_txt)))
    anc_texts["crates/larp-hle/src/input_big.rs"] = split_anc_txt

    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/skuza-oss/vodka",
        head_sha="v_acc",
        tree_paths=list(anc_texts),
        source_blobs=anc_blobs,
        repo_files=_DummyRepoFiles(anc_texts),
    )

    # Target repo:
    # - 20 LOC moved `crates/larp-gpu/src/render/mod.rs` -> `native/crates/tequila-pc/src/render/mod.rs` (modified 3/20 lines -> 85% shared = 17 LOC)
    render_mod_tgt = "\n".join(
        [f"pub fn render_pass_dispatch_{k}(cmd: usize) -> usize {{ cmd + {k} }}" for k in range(17)]
        + [f"pub fn custom_pc_hook_{k}() -> bool {{ true }}" for k in range(3)]
    )
    # - 20 LOC + 20 LOC split & completely renamed from `input_big.rs` (100% shared via corpus = 40 LOC)
    part_one = "\n".join(split_src[:20])
    part_two = "\n".join(split_src[20:])
    # - 20 LOC genuinely original file padded with 60 KiB of `//` comments, AND duplicated twice with the same SHA!
    huge_comment_banner = "\n".join(f"// {'=' * 72} doc line {i}" for i in range(800))
    orig_logic = "\n".join(f"pub fn brand_new_tequila_view_{k}(w: f32) -> f32 {{ w * 0.5 + {k}.0 }}" for k in range(20))
    padded_orig = f"{huge_comment_banner}\n{orig_logic}\n"

    tgt_texts = {
        "native/crates/tequila-pc/src/render/mod.rs": render_mod_tgt,
        "native/crates/tequila-pc/src/engine/split_a.rs": part_one,
        "native/crates/tequila-input/src/mnk.rs": part_two,
        "native/crates/tequila-pc/src/render/views.rs": padded_orig,
        "crates/dup-copy/src/views_copy.rs": padded_orig,  # duplicate SHA must be collapsed!
    }
    tgt_blobs = [
        ("native/crates/tequila-pc/src/render/mod.rs", "sha_tgt_rmod", len(render_mod_tgt)),
        ("native/crates/tequila-pc/src/engine/split_a.rs", "sha_tgt_p1", len(part_one)),
        ("native/crates/tequila-input/src/mnk.rs", "sha_tgt_p2", len(part_two)),
        ("native/crates/tequila-pc/src/render/views.rs", "sha_dup_orig", len(padded_orig)),
        ("crates/dup-copy/src/views_copy.rs", "sha_dup_orig", len(padded_orig)),
    ]
    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/tequila-like",
        head_sha="t_acc",
        tree_paths=list(tgt_texts),
        source_blobs=tgt_blobs,
        repo_files=_DummyRepoFiles(tgt_texts),
    )

    vodka = repo_facts.load_facts(facts_dir, "github.com/skuza-oss/vodka")
    tgt = repo_facts.load_facts(facts_dir, "github.com/example/tequila-like")
    assert vodka is not None and tgt is not None

    matches, novel_pct, _breakdown = repo_facts.compute_overlap_from_facts(
        tgt,
        [("Vodka", "skuza-oss/vodka", vodka)],
        target_slug="example/tequila-like",
    )
    # Deduplicated total files = 4 (20 + 20 + 20 + 20 = 80 meaningful LOC).
    # Shared LOC = 17 (tail-matched render/mod.rs) + 20 (split_a.rs) + 20 (mnk.rs) = 57 / 80 = 71.25% shared -> 28.75% novel!
    # (Under old byte-weighted, path-only rules, the 2x 60 KiB comment-padded files + renamed splits would have scored ~99% novel!)
    assert len(matches) == 1
    label, _slug, shared_files, total_files, shared_pct = matches[0]
    assert label == "Vodka"
    assert total_files == 4
    assert shared_files == 3
    assert abs(shared_pct - 71.25) < 0.5
    assert novel_pct is not None and abs(novel_pct - 28.75) < 0.5


def test_runnable_code_only_strips_tests_comments_locales_and_rescues_containment(tmp_path: Path) -> None:
    """Ensure ONLY runnable production code counts toward unique-code %:
    - `README.md`, multiline `/* ... */` block comments, `tests/`, `*_tests.rs`, `*.test.ts`,
      `locales/*.ts`, and inline `#[cfg(test)] mod tests { ... }` blocks are completely excluded.
    - `tequila_` / `hustler_` fork prefixes normalize to `<pkg>_`.
    - Upstream-containment rescue (`>= 20` shared lines covering `>= 35%` of upstream file) credits
      inherited base files even when a fork appends many new production lines around them.
    - Custom-host snapshot slugs (`https://git.gtahub.st/skodar/CoinTosser`) and lineage nodes resolve.
    """
    from bot import anchor_snapshot, lineage
    from bot.repo_validator import _is_overlap_excluded_path, clean_line_counts

    assert anchor_snapshot._file_for("https://git.gtahub.st/skodar/CoinTosser").name == "skodar__cointosser.json.gz"
    assert lineage.anchor_to_node("Darner", "https://git.gtahub.st/TrustNo1/Darner") == "darner"
    assert lineage.anchor_to_node("Hustler (CoinTosser)", "skodar/CoinTosser") == "cointosser"
    assert lineage.anchor_to_node("LarpSandwich Native", "LarpSandwich/LarpSandwich_Native") == "larpsandwich"

    for non_rt in (
        "tests/integration.rs",
        "crates/foo/src/buffers_tests.rs",
        "launcher/src/ui.test.ts",
        "launcher/src/locales/zh-CN.ts",
        "native/crates/foo/src/tests.rs",
    ):
        assert _is_overlap_excluded_path(non_rt), non_rt

    sample_rs = """
    /*
       Multi-line prose block comment WITHOUT leading asterisks on interior lines
       that must never be counted as runnable source code!
    */
    pub fn tequila_upload_ring(slot: usize) -> usize { slot + 1 }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn massive_test_suite_should_not_count() {
            let x = tequila_upload_ring(41);
            assert_eq!(x, 42);
        }
    }

    pub fn hustler_commit_batch(n: u32) -> u32 { n * 2 }
    """
    cleaned = clean_line_counts(sample_rs)
    assert sum(cleaned.values()) == 2
    assert all("massive_test_suite" not in line and "Multi-line prose" not in line for line in cleaned)
    assert any("<pkg>_upload_ring" in line for line in cleaned)
    assert any("<pkg>_commit_batch" in line for line in cleaned)

    # Verify containment rescue + inline test stripping in `compute_overlap_from_facts`:
    facts_dir = tmp_path / "repo_facts"
    anc_base = "\n".join(f"pub fn darner_buf_slot_{i}(v: u64) -> u64 {{ v + {i} }}" for i in range(40))
    repo_facts.save_facts(
        facts_dir,
        repo_key="git.gtahub.st/trustno1/darner",
        head_sha="d1",
        tree_paths=["native/crates/darner-pc/src/render/buffers.rs"],
        source_blobs=[("native/crates/darner-pc/src/render/buffers.rs", "sha_d_buf", len(anc_base))],
        repo_files=_DummyRepoFiles({"native/crates/darner-pc/src/render/buffers.rs": anc_base}),
    )

    # Target keeps 20/40 lines of Darner's `buffers.rs` (50% of upstream >= 35% containment!),
    # adds 180 genuinely new prod lines (so target ratio is 20/200 = 10% < 20% tail floor),
    # AND appends 500 lines of `#[cfg(test)] mod tests` + `locales/fr.ts` + `README.md`!
    tgt_prod = "\n".join(
        [f"pub fn tequila_buf_slot_{i}(v: u64) -> u64 {{ v + {i} }}" for i in range(20)]
        + [f"pub fn brand_new_staging_logic_{i}(x: usize) -> usize {{ x ^ {i} }}" for i in range(180)]
    )
    tgt_inline_tests = (
        "\n#[cfg(test)]\nmod tests {\n"
        + "\n".join(f"    fn unit_test_case_{i}() {{ assert_eq!({i}, {i}); }}" for i in range(500))
        + "\n}\n"
    )
    tgt_full_rs = tgt_prod + tgt_inline_tests
    locale_ts = "\n".join(f"export const STR_{i} = 'French translation string {i}';" for i in range(300))

    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/example/fork-with-tests",
        head_sha="f1",
        tree_paths=[
            "README.md",
            "native/crates/tequila-pc/src/render/buffers.rs",
            "launcher/src/locales/fr.ts",
            "native/crates/tequila-pc/src/render/buffers_tests.rs",
        ],
        source_blobs=[
            ("native/crates/tequila-pc/src/render/buffers.rs", "sha_t_buf", len(tgt_full_rs)),
            ("launcher/src/locales/fr.ts", "sha_fr", len(locale_ts)),
            ("native/crates/tequila-pc/src/render/buffers_tests.rs", "sha_btest", len(tgt_inline_tests)),
        ],
        repo_files=_DummyRepoFiles({
            "native/crates/tequila-pc/src/render/buffers.rs": tgt_full_rs,
            "launcher/src/locales/fr.ts": locale_ts,
            "native/crates/tequila-pc/src/render/buffers_tests.rs": tgt_inline_tests,
        }),
    )

    darner = repo_facts.load_facts(facts_dir, "git.gtahub.st/trustno1/darner")
    tgt = repo_facts.load_facts(facts_dir, "github.com/example/fork-with-tests")
    assert darner is not None and tgt is not None and tgt.version == 4

    matches, novel_pct, _breakdown = repo_facts.compute_overlap_from_facts(
        tgt,
        [("Darner", "TrustNo1/Darner", darner)],
        target_slug="example/fork-with-tests",
    )
    # Only the 200 runnable prod lines count (500 inline test lines, 300 locale lines, separate test file all stripped),
    # and containment rescue credits the 20 inherited Darner lines -> 20/200 = 10.0% shared, 90.0% novel!
    assert len(matches) == 1
    assert matches[0][0] == "Darner"
    assert abs(matches[0][4] - 10.0) < 0.2
    assert novel_pct is not None and abs(novel_pct - 90.0) < 0.2


def test_larp_vs_lmb_vs_cross_host_continuation_and_strict_dag_ancestors(tmp_path: Path) -> None:
    """Ensure `larpcity/larp`, `larp-more-better`, and `git.larpcity.xyz/larpcity/larp` cannot all
    report >90% novel code, and sibling backbone branches never contaminate each other.
    """
    from bot import lineage

    facts_dir = tmp_path / "repo_facts"
    victory_code = "\n".join(f"pub fn vic_root_{i}(a: u32) -> u32 {{ a + {i} }}" for i in range(10))
    larp_layer = "\n".join(f"pub fn larp_engine_{i}(b: u64) -> u64 {{ b * {i + 1} }}" for i in range(90))
    lmb_delta = "\n".join(f"pub fn lmb_guard_{i}(c: usize) -> usize {{ c ^ {i} }}" for i in range(30))
    xyz_delta = "\n".join(f"pub fn xyz_cont_{i}(d: usize) -> usize {{ d + {i * 3} }}" for i in range(20))

    # 1. VIctory (root: 10 LOC in `src/vic.rs`)
    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/marvisak/victory",
        head_sha="v0",
        tree_paths=["src/vic.rs"],
        source_blobs=[("src/vic.rs", "sha_vic", len(victory_code))],
        repo_files=_DummyRepoFiles({"src/vic.rs": victory_code}),
    )
    # 2. LarpCity (depth 1 on github.com: 10 VIctory + 90 Larp = 100 LOC -> 90% novel)
    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/larpcity/larp",
        head_sha="lc1",
        tree_paths=["src/vic.rs", "src/larp_engine.rs"],
        source_blobs=[
            ("src/vic.rs", "sha_vic", len(victory_code)),
            ("src/larp_engine.rs", "sha_lc", len(larp_layer)),
        ],
        repo_files=_DummyRepoFiles({"src/vic.rs": victory_code, "src/larp_engine.rs": larp_layer}),
    )
    # 3. Larp-More-Better (depth 2 under Larp: 100 Larp + 30 LMB = 130 LOC -> 30/130 = 23.1% novel!)
    repo_facts.save_facts(
        facts_dir,
        repo_key="github.com/larp-more-better/larp-more-better",
        head_sha="lmb1",
        tree_paths=["src/vic.rs", "src/larp_engine.rs", "src/lmb_guard.rs"],
        source_blobs=[
            ("src/vic.rs", "sha_vic", len(victory_code)),
            ("src/larp_engine.rs", "sha_lc", len(larp_layer)),
            ("src/lmb_guard.rs", "sha_lmb", len(lmb_delta)),
        ],
        repo_files=_DummyRepoFiles({
            "src/vic.rs": victory_code,
            "src/larp_engine.rs": larp_layer,
            "src/lmb_guard.rs": lmb_delta,
        }),
    )
    # 4. Cross-host continuation `git.larpcity.xyz/larpcity/larp` (100 Larp + 20 delta = 120 LOC -> 16.7% novel!)
    repo_facts.save_facts(
        facts_dir,
        repo_key="git.larpcity.xyz/larpcity/larp",
        head_sha="xyz1",
        tree_paths=["src/vic.rs", "src/larp_engine.rs", "src/xyz_cont.rs"],
        source_blobs=[
            ("src/vic.rs", "sha_vic", len(victory_code)),
            ("src/larp_engine.rs", "sha_lc", len(larp_layer)),
            ("src/xyz_cont.rs", "sha_xyz", len(xyz_delta)),
        ],
        repo_files=_DummyRepoFiles({
            "src/vic.rs": victory_code,
            "src/larp_engine.rs": larp_layer,
            "src/xyz_cont.rs": xyz_delta,
        }),
    )

    f_vic = repo_facts.load_facts(facts_dir, "github.com/marvisak/victory")
    f_larp = repo_facts.load_facts(facts_dir, "github.com/larpcity/larp")
    f_lmb = repo_facts.load_facts(facts_dir, "github.com/larp-more-better/larp-more-better")
    f_xyz = repo_facts.load_facts(facts_dir, "git.larpcity.xyz/larpcity/larp")
    assert f_vic and f_larp and f_lmb and f_xyz

    anchors = [
        ("VIctory", "Marvisak/VIctory", f_vic),
        ("Larp", "larpcity/larp", f_larp),
        ("Larp-More-Better", "larp-more-better/larp-more-better", f_lmb),
    ]

    # Canonical LarpCity compares ONLY against its strict ancestor VIctory (never downstream LMB) -> 90.0% novel.
    m_larp, nov_larp, _ = repo_facts.compute_overlap_from_facts(f_larp, anchors, target_slug="larpcity/larp")
    assert nov_larp is not None and abs(nov_larp - 90.0) < 0.2
    assert all(m[0] != "Larp-More-Better" for m in m_larp)

    # Larp-More-Better compares against LarpCity -> ~23.1% novel (NOT >90%!).
    m_lmb, nov_lmb, _ = repo_facts.compute_overlap_from_facts(
        f_lmb, anchors, target_slug="larp-more-better/larp-more-better"
    )
    assert nov_lmb is not None and nov_lmb < 25.0
    assert any(m[0] == "Larp" and m[4] > 75.0 for m in m_lmb)

    # Cross-host `git.larpcity.xyz/larpcity/larp` is NOT canonical github.com/larpcity/larp -> ~16.7% novel!
    assert lineage.own_backbone_node("larpcity/larp", host="git.larpcity.xyz") is None
    assert lineage.own_backbone_node("larpcity/larp", host="github.com") == "larp"
    m_xyz, nov_xyz, _ = repo_facts.compute_overlap_from_facts(f_xyz, anchors, target_slug="larpcity/larp")
    assert nov_xyz is not None and nov_xyz < 20.0
    assert any(m[0] == "Larp" and m[4] > 80.0 for m in m_xyz)
