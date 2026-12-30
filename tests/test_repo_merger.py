"""Unit tests for nonexistent-repo rejection, DMCA-only acceptance, and AI-approved repo merging."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from bot import repo_facts, repo_merger, repo_validator
from bot.main import AxionBot
from bot.memory import MemoryStore
from bot.repo_ledger import is_dmca_takedown_error
from bot.web_dashboard import SubmissionManager, build_dashboard_payload


class _FakeDeepSeek:
    def __init__(self, responses: dict[str, dict]) -> None:
        self.enabled = True
        self._responses = responses
        self.calls: list[str] = []

    async def _chat(self, system_prompt: str, user_content: str, **_kwargs) -> str:
        self.calls.append(user_content)
        for needle, payload in self._responses.items():
            if needle in user_content:
                return json.dumps(payload)
        return json.dumps({
            "decision": "keep_separate",
            "canonical_repo_key": "",
            "merge_kind": "distinct",
            "confidence": "high",
            "reason": "Default keep separate.",
        })


class _DummyRepoFiles:
    def __init__(self, texts: dict[str, str]) -> None:
        self._texts = texts

    def text(self, path: str) -> str | None:
        return self._texts.get(path)


def test_nonexistent_repo_rejected_and_dmca_accepted_in_upstream_and_web_submit(tmp_path: Path) -> None:
    mem = MemoryStore(str(tmp_path / "mem.db"))
    try:
        assert is_dmca_takedown_error("Repository unavailable due to a DMCA / legal takedown (HTTP 451).")
        assert not is_dmca_takedown_error("Repository not found or is private (only public repositories can be validated).")

        # 1. Queued upstream returning 404/not found must be REJECTED (never inserted into repo_ledger).
        bot = object.__new__(AxionBot)
        bot.memory = mem
        bot.deepseek = None
        bot._upstream_queue = asyncio.Queue()
        bot._upstream_queued_keys = set()
        bot._upstream_worker_task = None

        class _FakeValidator:
            _facts_dir = None

            async def validate(self, spec: str, **_kw):
                if "dmca-hit" in spec:
                    return repo_validator.ValidationReport(
                        repo="owner/dmca-hit",
                        default_branch="",
                        license_spdx="",
                        files_scanned=0,
                        tree_entries=0,
                        host="github.com",
                        error="Repository unavailable due to a DMCA / legal takedown (HTTP 451).",
                    )
                return repo_validator.ValidationReport(
                    repo="owner/does-not-exist",
                    default_branch="",
                    license_spdx="",
                    files_scanned=0,
                    tree_entries=0,
                    host="github.com",
                    error="Repository not found or is private (only public repositories can be validated).",
                )

        bot.validator = _FakeValidator()
        asyncio.run(bot._process_queued_upstream("owner/does-not-exist"))
        assert mem.get_ledger_entry("github.com/owner/does-not-exist") is None

        # 2. Web SubmissionManager rejects 404 (error job, no ledger entry) and accepts HTTP 451 DMCA.
        sub = SubmissionManager(mem, _FakeValidator(), deepseek=None)
        status, _reason, job_404, _hdr = sub.submit("owner/does-not-exist", "1.2.3.4", now=1000.0)
        assert status == 202
        asyncio.run(sub._run_job(job_404["id"], "owner/does-not-exist", "github.com/owner/does-not-exist", "1.2.3.4"))
        st_404 = sub.get_status(job_404["id"], now=1001.0)
        assert st_404 is not None and st_404["status"] == "error"
        assert "DMCA-removed" in st_404["error"]
        assert mem.get_ledger_entry("github.com/owner/does-not-exist") is None

        status2, _reason2, job_451, _hdr2 = sub.submit("owner/dmca-hit", "5.6.7.8", now=1000.0)
        assert status2 == 202
        asyncio.run(sub._run_job(job_451["id"], "owner/dmca-hit", "github.com/owner/dmca-hit", "5.6.7.8"))
        st_451 = sub.get_status(job_451["id"], now=1001.0)
        assert st_451 is not None and st_451["status"] == "done"
        assert st_451["verdict"] == "FAIL"
        dmca_entry = mem.get_ledger_entry("github.com/owner/dmca-hit")
        assert dmca_entry is not None and dmca_entry.status == "dmca_removed"
    finally:
        mem.close()


def test_purge_nonexistent_ledger_entries_and_non_github_upstream_resolution(tmp_path: Path) -> None:
    mem = MemoryStore(str(tmp_path / "mem.db"))
    try:
        # Seed phantom unreachable 0-run stub (never existed), dmca_removed stub, and validated repo.
        mem.set_ledger_status(
            repo_key="github.com/trustno1/darner",
            display_repo="TrustNo1/Darner",
            host="github.com",
            url="https://github.com/TrustNo1/Darner",
            status="unreachable",
            notes="not found",
        )
        mem.set_ledger_status(
            repo_key="github.com/marvisak/victory",
            display_repo="Marvisak/VIctory",
            host="github.com",
            url="https://github.com/Marvisak/VIctory",
            status="dmca_removed",
            notes="HTTP 451",
        )
        mem.record_ledger_validation(
            repo_key="git.gtahub.st/trustno1/darner",
            display_repo="TrustNo1/Darner",
            host="git.gtahub.st",
            url="https://git.gtahub.st/TrustNo1/Darner",
            verdict="WARN",
            fidelity=90,
            dmca_risk=10,
            novel_pct=56.7,
            license_spdx="MIT",
            branch="main",
            head_sha="a" * 40,
            validated_at=1766600000,
        )

        purged = mem.purge_nonexistent_ledger_entries()
        assert purged == ["github.com/trustno1/darner"]
        assert mem.get_ledger_entry("github.com/trustno1/darner") is None
        assert mem.get_ledger_entry("github.com/marvisak/victory") is not None
        assert mem.get_ledger_entry("git.gtahub.st/trustno1/darner") is not None

        # Cached report referencing bare `"TrustNo1/Darner"` in overlap_matches must resolve to
        # `https://git.gtahub.st/TrustNo1/Darner` (already validated!) and never queue `github.com/trustno1/darner`.
        mem.put_validation_cache(
            cache_key="github.com/example/fork@main:" + "b" * 40,
            scope_key="github.com/example/fork@main",
            host="github.com",
            repo="example/fork",
            branch="main",
            head_sha="b" * 40,
            payload=json.dumps({
                "report": {
                    "repo": "example/fork",
                    "host": "github.com",
                    "overlap_matches": [["Darner", "TrustNo1/Darner", 50, 100, 50.0]],
                }
            }),
            max_entries=16,
        )
        bot = object.__new__(AxionBot)
        bot.memory = mem
        bot.deepseek = None
        bot._upstream_queue = asyncio.Queue()
        bot._upstream_queued_keys = set()
        bot._upstream_worker_task = None
        queued = bot.queue_all_known_upstreams()
        assert "TrustNo1/Darner" not in queued
        assert "https://git.gtahub.st/TrustNo1/Darner" not in queued
    finally:
        mem.close()


def test_ai_merge_approves_mirrors_and_dmca_relocations_and_keeps_distinct_projects_separate(tmp_path: Path) -> None:
    mem = MemoryStore(str(tmp_path / "mem.db"))
    facts_dir = tmp_path / "repo_facts"
    try:
        shared_code = "\n".join(f"pub fn absidian_gpu_pass_{i}(x: u32) -> u32 {{ x + {i} }}" for i in range(40))
        axion_cpu = "\n".join(f"pub fn axion_hle_syscall_{i}(x: u64) -> u64 {{ x ^ {i} }}" for i in range(40))
        axion_gpu = "\n".join(f"pub fn axion_vk_dispatch_{i}(x: u32) -> u32 {{ x * {i + 1} }}" for i in range(40))

        # Pair 1: exact same repo name `absidian` across two hosts & usernames -> AI approves MERGE.
        mem.record_ledger_validation(
            repo_key="38.180.3.241/tienne001/absidian",
            display_repo="tienne001/Absidian",
            host="38.180.3.241",
            url="https://38.180.3.241/tienne001/Absidian",
            verdict="FAIL",
            fidelity=80,
            dmca_risk=100,
            novel_pct=9.9,
            license_spdx="NONE",
            branch="main",
            head_sha="1" * 40,
            validated_at=1766600200,
        )
        mem.record_ledger_validation(
            repo_key="gitlab.com/kalabuxov.a1/absidian",
            display_repo="kalabuxov.a1/absidian",
            host="gitlab.com",
            url="https://gitlab.com/kalabuxov.a1/absidian",
            verdict="FAIL",
            fidelity=80,
            dmca_risk=100,
            novel_pct=10.5,
            license_spdx="NONE",
            branch="main",
            head_sha="2" * 40,
            validated_at=1766600100,
        )
        repo_facts.save_facts(
            facts_dir,
            repo_key="38.180.3.241/tienne001/absidian",
            head_sha="1" * 40,
            tree_paths=["src/gpu.rs"],
            source_blobs=[("src/gpu.rs", "sha_abs", len(shared_code))],
            repo_files=_DummyRepoFiles({"src/gpu.rs": shared_code}),
        )
        repo_facts.save_facts(
            facts_dir,
            repo_key="gitlab.com/kalabuxov.a1/absidian",
            head_sha="2" * 40,
            tree_paths=["src/gpu.rs"],
            source_blobs=[("src/gpu.rs", "sha_abs", len(shared_code))],
            repo_files=_DummyRepoFiles({"src/gpu.rs": shared_code}),
        )

        # Pair 2: exact same owner + name `larpcity/larp` (dmca_removed -> active self-hosted) -> AI approves MERGE,
        # and even if AI mistakenly names the dmca_removed key as canonical, invariant forces active as canonical!
        mem.set_ledger_status(
            repo_key="github.com/larpcity/larp",
            display_repo="larpcity/larp",
            host="github.com",
            url="https://github.com/larpcity/larp",
            status="dmca_removed",
            notes="HTTP 451",
        )
        mem.record_ledger_validation(
            repo_key="git.larpcity.xyz/larpcity/larp",
            display_repo="larpcity/larp",
            host="git.larpcity.xyz",
            url="https://git.larpcity.xyz/larpcity/larp",
            verdict="WARN",
            fidelity=90,
            dmca_risk=15,
            novel_pct=55.6,
            license_spdx="MIT",
            branch="main",
            head_sha="3" * 40,
            validated_at=1766600300,
        )

        # Pair 3: exact same developer `axionruntime` (Axion vs axion-gpu) -> AI chooses KEEP_SEPARATE.
        mem.record_ledger_validation(
            repo_key="github.com/axionruntime/axion",
            display_repo="AxionRuntime/Axion",
            host="github.com",
            url="https://github.com/AxionRuntime/Axion",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=100.0,
            license_spdx="Apache-2.0",
            branch="main",
            head_sha="4" * 40,
            validated_at=1766600400,
        )
        mem.record_ledger_validation(
            repo_key="github.com/axionruntime/axion-gpu",
            display_repo="AxionRuntime/axion-gpu",
            host="github.com",
            url="https://github.com/AxionRuntime/axion-gpu",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=100.0,
            license_spdx="Apache-2.0",
            branch="main",
            head_sha="5" * 40,
            validated_at=1766600400,
        )
        repo_facts.save_facts(
            facts_dir,
            repo_key="github.com/axionruntime/axion",
            head_sha="4" * 40,
            tree_paths=["src/hle.rs"],
            source_blobs=[("src/hle.rs", "sha_cpu", len(axion_cpu))],
            repo_files=_DummyRepoFiles({"src/hle.rs": axion_cpu}),
        )
        repo_facts.save_facts(
            facts_dir,
            repo_key="github.com/axionruntime/axion-gpu",
            head_sha="5" * 40,
            tree_paths=["src/vk.rs"],
            source_blobs=[("src/vk.rs", "sha_gpu", len(axion_gpu))],
            repo_files=_DummyRepoFiles({"src/vk.rs": axion_gpu}),
        )

        # Pair 4: low-confidence merge response -> fail closed to keep_separate.
        mem.record_ledger_validation(
            repo_key="github.com/devx/alpha",
            display_repo="devx/alpha",
            host="github.com",
            url="https://github.com/devx/alpha",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=100.0,
            license_spdx="MIT",
            branch="main",
            head_sha="6" * 40,
            validated_at=1766600500,
        )
        mem.record_ledger_validation(
            repo_key="github.com/devx/beta",
            display_repo="devx/beta",
            host="github.com",
            url="https://github.com/devx/beta",
            verdict="PASS",
            fidelity=100,
            dmca_risk=0,
            novel_pct=100.0,
            license_spdx="MIT",
            branch="main",
            head_sha="7" * 40,
            validated_at=1766600500,
        )

        fake_ai = _FakeDeepSeek({
            "kalabuxov.a1/absidian": {
                "decision": "merge",
                "canonical_repo_key": "38.180.3.241/tienne001/absidian",
                "merge_kind": "mirror",
                "confidence": "high",
                "reason": "100% direct code overlap across both Absidian mirrors.",
            },
            "git.larpcity.xyz/larpcity/larp": {
                "decision": "merge",
                # Deliberately suggest the dmca_removed repo to prove active-supersedes-inactive invariant!
                "canonical_repo_key": "github.com/larpcity/larp",
                "merge_kind": "dmca_relocation",
                "confidence": "high",
                "reason": "Self-hosted continuation after GitHub DMCA takedown.",
            },
            "axion-gpu": {
                "decision": "keep_separate",
                "canonical_repo_key": "",
                "merge_kind": "distinct",
                "confidence": "high",
                "reason": "Distinct runtime and GPU backend repositories (0% overlap).",
            },
            "devx/beta": {
                "decision": "merge",
                "canonical_repo_key": "github.com/devx/alpha",
                "merge_kind": "relocation",
                "confidence": "low",
                "reason": "Uncertain.",
            },
        })

        decisions = asyncio.run(repo_merger.review_merge_candidates(mem, fake_ai, facts_dir=facts_dir))
        assert len(decisions) == 4
        assert len(fake_ai.calls) == 4
        # Direct pairwise overlap was included in the AI evidence for Absidian (100.0%) and Axion (0.0%).
        abs_prompt = next(c for c in fake_ai.calls if "kalabuxov.a1/absidian" in c)
        assert '"a_lines_in_b_pct": 100.0' in abs_prompt

        # Second pass must make ZERO LLM calls (all 4 pairs either linked or cached in repo_merge_decisions).
        decisions_2 = asyncio.run(repo_merger.review_merge_candidates(mem, fake_ai, facts_dir=facts_dir))
        assert decisions_2 == []
        assert len(fake_ai.calls) == 4

        # Verify `github.com/larpcity/larp` preserved `dmca_removed` status while collapsing into active `git.larpcity.xyz`.
        old_larp = mem.get_ledger_entry("github.com/larpcity/larp")
        assert old_larp is not None and old_larp.status == "dmca_removed"

        # Verify dashboard collapses both AI-merged pairs and keeps Axion + devx separate.
        dash = build_dashboard_payload(mem, collapse_mirrors=True)
        visible_keys = {e["repo_key"] for e in dash["entries"]}
        assert "38.180.3.241/tienne001/absidian" in visible_keys
        assert "gitlab.com/kalabuxov.a1/absidian" not in visible_keys
        assert "git.larpcity.xyz/larpcity/larp" in visible_keys
        assert "github.com/larpcity/larp" not in visible_keys
        assert "github.com/axionruntime/axion" in visible_keys
        assert "github.com/axionruntime/axion-gpu" in visible_keys
        assert "github.com/devx/alpha" in visible_keys
        assert "github.com/devx/beta" in visible_keys

        larp_row = next(e for e in dash["entries"] if e["repo_key"] == "git.larpcity.xyz/larpcity/larp")
        assert [m["repo_key"] for m in larp_row["mirrors"]] == ["github.com/larpcity/larp"]
        assert larp_row["mirrors"][0]["status"] == "dmca_removed"
    finally:
        mem.close()
