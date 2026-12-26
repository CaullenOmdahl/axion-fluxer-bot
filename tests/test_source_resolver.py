"""Unit tests for automatic mirror & release source-archive fallback resolution."""

from __future__ import annotations

import asyncio
import hashlib
import io
import tarfile
import zipfile
from unittest.mock import AsyncMock, patch

import pytest

from bot import name_scan, repo_validator, source_resolver
from bot.git_source import RepoFile


def _make_zip(files: dict[str, bytes], *, symlink_path: str = "") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, data in files.items():
            zf.writestr(path, data)
        if symlink_path:
            zi = zipfile.ZipInfo(symlink_path)
            zi.external_attr = (0o120777 << 16)
            zf.writestr(zi, b"/etc/passwd")
    return buf.getvalue()


def _make_tgz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path, data in files.items():
            ti = tarfile.TarInfo(name=path)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def test_source_archive_name_filtering() -> None:
    assert source_resolver.is_source_archive_name("Absidian-0.3.6-source-c7376ac.zip")
    assert source_resolver.is_source_archive_name("project-src-v1.2.tar.gz")
    assert source_resolver.is_source_archive_name("runner_sources.tgz")
    assert not source_resolver.is_source_archive_name("Absidian-0.3.6-win64.zip")
    assert not source_resolver.is_source_archive_name("Absidian-0.3.6-audit.zip")
    assert not source_resolver.is_source_archive_name("Absidian-source-debug-pdb.zip")
    assert not source_resolver.is_source_archive_name("source-notes.txt")


def test_ssrf_guard_blocks_private_and_allows_public_ip() -> None:
    for bad in ("127.0.0.1", "localhost", "10.0.0.5", "192.168.1.10", "169.254.169.254", "[::1]", "db.internal", "host.local"):
        assert not source_resolver.is_safe_public_host(bad), f"expected {bad} to be blocked"
    assert source_resolver.is_safe_public_host("38.180.3.241")
    assert source_resolver.is_safe_public_url("http://38.180.3.241/tienne001/Absidian")
    assert not source_resolver.is_safe_public_url("http://169.254.169.254/latest/meta-data/")
    assert not source_resolver.is_safe_public_url("file:///etc/passwd")


def test_archive_source_zip_strips_root_rejects_traversal_and_matches_git_sha() -> None:
    cpp_bytes = b"int main() { return 0; }\n"
    raw = _make_zip(
        {
            "Absidian-0.3.6/src/main.cpp": cpp_bytes,
            "Absidian-0.3.6/README.md": b"# Absidian\n",
            "Absidian-0.3.6/../../etc/passwd": b"root:x:0:0",
            "/abs/path.cpp": b"bad",
        },
        symlink_path="Absidian-0.3.6/src/link.cpp",
    )
    arch = source_resolver.ArchiveSource.from_bytes("https://example.com/a.zip", "Absidian-0.3.6-source.zip", raw)
    try:
        files = asyncio.run(arch.files())
        paths = [f.path for f in files]
        assert paths == ["src/main.cpp", "README.md"]
        expected_sha = hashlib.sha1(f"blob {len(cpp_bytes)}\0".encode() + cpp_bytes).hexdigest()
        assert files[0].sha == expected_sha
        assert asyncio.run(arch.text(expected_sha, 1024)) == "int main() { return 0; }\n"
        assert asyncio.run(arch.text("HEAD:src/main.cpp", 1024)) == "int main() { return 0; }\n"
        # End-to-end compatibility with name_scan.scan_repository
        scan = asyncio.run(name_scan.scan_repository(arch, files))
        assert scan.complete is True
        assert scan.locations == []
    finally:
        arch.close()


def test_archive_source_tgz_works() -> None:
    raw = _make_tgz({"pkg-1.0/src/lib.rs": b"pub fn ok() {}\n"})
    arch = source_resolver.ArchiveSource.from_bytes("https://example.com/pkg-src.tar.gz", "pkg-src.tar.gz", raw)
    try:
        files = asyncio.run(arch.files())
        assert [f.path for f in files] == ["src/lib.rs"]
    finally:
        arch.close()


def test_extract_mirror_candidates_absidian_style_readme() -> None:
    readme = """
    # Absidian Aurora
    Прослойка между API Xbox и Windows x64.
    ![badge](https://img.shields.io/badge/v-0.3.6-blue)
    Зеркало исходников на GitHub: https://github.com/Stervakim/Absidian-Aurora/releases/tag/v0.3.6
    Основной сервер Gitea: http://38.180.3.241/tienne001/Absidian
    Original mirror: https://gitlab.com/kalabuxov.a1/absidian
    Unrelated link: https://github.com/khronosgroup/vulkan-headers
    DMCA repo: https://github.com/ItsNotRexed/Leonida
    """
    cands = source_resolver.extract_mirror_candidates("gitlab.com", "kalabuxov.a1/absidian", [readme])
    slugs = [(c.host, c.slug) for c in cands]
    assert slugs[0] == ("github.com", "Stervakim/Absidian-Aurora")
    assert ("38.180.3.241", "tienne001/Absidian") in slugs
    assert all(s != "kalabuxov.a1/absidian" for _, s in slugs)
    assert all(s.lower() != "itsnotrexed/leonida" for _, s in slugs)
    assert all(s.lower() != "khronosgroup/vulkan-headers" for _, s in slugs)


def test_validator_resolves_docs_only_gitlab_mirror_via_github_release_zip() -> None:
    """Full pipeline test: docs-only GitLab repo -> README GitHub mirror -> named source release zip."""
    readme_text = (
        "# Absidian Aurora\n"
        "Mirror / source releases: https://github.com/Stervakim/Absidian-Aurora/releases\n"
    ).encode()
    source_zip = _make_zip({
        "Absidian-0.3.6/src/dx12_layer.cpp": b"// clean layer\nint init_dx12() { return 1; }\n",
        "Absidian-0.3.6/LICENSE": b"MIT License\nPermission is hereby granted, free of charge.\n",
    })
    archive_source = source_resolver.ArchiveSource.from_bytes(
        "https://github.com/Stervakim/Absidian-Aurora/releases/download/v0.3.6/Absidian-0.3.6-source-c7376ac.zip",
        "Absidian-0.3.6-source-c7376ac.zip",
        source_zip,
    )
    release_asset = source_resolver.ReleaseAsset(
        host="github.com",
        repo="Stervakim/Absidian-Aurora",
        tag="v0.3.6",
        name="Absidian-0.3.6-source-c7376ac.zip",
        download_url=archive_source.url,
        size=len(source_zip),
    )

    class _EmptyMirrorGitRepo:
        def __init__(self, url: str) -> None:
            self.url = url
            self._readme_sha = hashlib.sha1(f"blob {len(readme_text)}\0".encode() + readme_text).hexdigest()

        def close(self) -> None:
            pass

        async def fetch(self, ref: str, *, depth: int = 1) -> str:
            del ref, depth
            return "a" * 40

        async def files(self, commit: str) -> list[RepoFile]:
            del commit
            return [
                RepoFile("README.md", self._readme_sha, len(readme_text)),
                RepoFile("logo.svg", "b" * 40, 120),
            ]

        async def text(self, name: str, limit: int) -> str:
            del name
            return readme_text[:limit].decode()

        def read_many(self, files):
            for f in files:
                if f.path == "README.md":
                    yield f, readme_text

    async def _fake_find_release(host: str, slug: str, *, scheme: str = "https", **_kw):
        if host == "github.com" and slug == "Stervakim/Absidian-Aurora":
            return release_asset
        return None

    validator = repo_validator.PublicRepoValidator()
    with (
        patch.object(repo_validator, "remote_default_branch", AsyncMock(return_value="main")),
        patch.object(repo_validator, "find_commit", AsyncMock(return_value="a" * 40)),
        patch.object(repo_validator, "remote_refs", AsyncMock(return_value={"refs/heads/main": "a" * 40})),
        patch.object(repo_validator, "GitRepo", _EmptyMirrorGitRepo),
        patch.object(validator, "_anchor_heads", AsyncMock(return_value={})),
        patch.object(validator, "_load_anchors", AsyncMock(return_value={})),
        patch.object(source_resolver, "find_release_source_asset", side_effect=_fake_find_release),
        patch.object(source_resolver, "download_release_archive", AsyncMock(return_value=archive_source)),
        patch.object(source_resolver, "is_safe_public_host", return_value=True),
    ):
        report = asyncio.run(
            validator._check_repository(
                host="gitlab.com",
                repo="kalabuxov.a1/absidian",
                git_url="https://gitlab.com/kalabuxov.a1/absidian.git",
                branch="main",
                branch_requested=False,
                license_spdx="NONE",
                description="Absidian Aurora",
                parent_spec="",
                deep=False,
                deepseek=None,
                extra_anchors=None,
                mode="runner",
                allow_mod_scans=True,
                dev_mode=False,
                url="https://gitlab.com/kalabuxov.a1/absidian",
            )
        )

    assert not report.error
    assert report.source_files == 1
    assert "Stervakim/Absidian-Aurora@v0.3.6" in report.resolved_source
    assert "Absidian-0.3.6-source-c7376ac.zip" in report.resolved_source
    assert report.resolved_target_spec == "https://github.com/Stervakim/Absidian-Aurora"
    assert "https://github.com/Stervakim/Absidian-Aurora" in repo_validator.upstream_specs_from_report(report)
    # Release-archive transparency WARN should not artificially inflate DMCA risk.
    assert report.dmca_risk_score == 0
    assert any(f.location == "release-archive" and f.severity == "WARN" for f in report.findings)
    # Round-trip cache serialization preserves resolved_source and resolved_target_spec.
    restored = repo_validator._validation_report_from_dict(repo_validator._validation_report_to_dict(report))
    assert restored.resolved_source == report.resolved_source
    assert restored.resolved_target_spec == report.resolved_target_spec


def test_dashboard_collapses_linked_mirror_into_canonical_row(tmp_path) -> None:
    from bot.memory import MemoryStore
    from bot.web_dashboard import build_dashboard_payload, build_detail_payload

    mem = MemoryStore(str(tmp_path / "dash.db"))
    try:
        mem.record_ledger_validation(
            repo_key="gitlab.com/kalabuxov.a1/absidian",
            display_repo="kalabuxov.a1/absidian",
            host="gitlab.com",
            url="https://gitlab.com/kalabuxov.a1/absidian",
            verdict="WARN",
            fidelity=100,
            dmca_risk=10,
            novel_pct=None,
            license_spdx="NONE",
            branch="main",
            head_sha="f474c62b23",
        )
        mem.record_ledger_validation(
            repo_key="38.180.3.241/tienne001/absidian",
            display_repo="tienne001/Absidian",
            host="38.180.3.241",
            url="http://38.180.3.241/tienne001/Absidian",
            verdict="FAIL",
            fidelity=100,
            dmca_risk=100,
            novel_pct=82.8,
            license_spdx="GPL-3.0-or-later",
            branch="main",
            head_sha="74c5ecef7a",
        )
        mem.link_repo_relocation(
            from_key="gitlab.com/kalabuxov.a1/absidian",
            from_display="kalabuxov.a1/absidian",
            from_host="gitlab.com",
            from_url="https://gitlab.com/kalabuxov.a1/absidian",
            to_key="38.180.3.241/tienne001/absidian",
            to_display="tienne001/Absidian",
            to_host="38.180.3.241",
            to_url="http://38.180.3.241/tienne001/Absidian",
            reason="mirror",
            added_by="validator",
        )

        dash = build_dashboard_payload(mem)
        assert dash["stats"]["total"] == 1
        assert dash["stats"]["fail"] == 1
        assert dash["stats"]["warn"] == 0
        assert len(dash["entries"]) == 1
        canonical = dash["entries"][0]
        assert canonical["repo_key"] == "38.180.3.241/tienne001/absidian"
        assert [m["repo_key"] for m in canonical["mirrors"]] == ["gitlab.com/kalabuxov.a1/absidian"]

        # Direct detail route for the collapsed mirror still resolves.
        mirror_detail = build_detail_payload(mem, "gitlab.com/kalabuxov.a1/absidian")
        assert mirror_detail is not None
        assert mirror_detail["collapsed_into"] == "38.180.3.241/tienne001/absidian"
    finally:
        mem.close()


def test_upstream_specs_from_report_collects_parent_and_overlaps_without_self() -> None:
    report = repo_validator.ValidationReport(
        repo="someone/my-fork",
        default_branch="main",
        license_spdx="MIT",
        files_scanned=10,
        tree_entries=10,
        parent_spec="fxceless/victory-fork",
        overlap_matches=[
            ("hyphenn", "fxceless/victory-fork", 20, 40, 50.0),
            ("TuxBox", "brcly/TuxBox", 5, 40, 12.5),
            ("self", "someone/my-fork", 40, 40, 100.0),
        ],
    )
    assert repo_validator.upstream_specs_from_report(report) == [
        "fxceless/victory-fork",
        "brcly/TuxBox",
    ]
    # parent_spec survives cache JSON round-trip.
    restored = repo_validator._validation_report_from_dict(repo_validator._validation_report_to_dict(report))
    assert restored.parent_spec == "fxceless/victory-fork"


def test_upstream_queue_enqueues_unrun_upstreams_and_marks_451_dmca(tmp_path) -> None:
    from bot.main import AxionBot
    from bot.memory import MemoryStore

    mem = MemoryStore(str(tmp_path / "mem.db"))
    try:
        # Pretend Marvisak/VIctory is already in the ledger; fxceless/victory-fork is NOT yet run.
        mem.record_ledger_validation(
            repo_key="github.com/marvisak/victory",
            display_repo="Marvisak/VIctory",
            host="github.com",
            url="https://github.com/Marvisak/VIctory",
            verdict="FAIL",
            fidelity=None,
            dmca_risk=100,
            novel_pct=62.9,
            license_spdx="GPL-3.0",
            branch="main",
            head_sha="a" * 40,
        )
        bot = object.__new__(AxionBot)
        bot.memory = mem
        bot.deepseek = None
        bot._upstream_queue = asyncio.Queue()
        bot._upstream_queued_keys = set()
        bot._upstream_worker_task = None

        queued = bot.queue_all_known_upstreams()
        # Marvisak/VIctory is already in the ledger so it must NOT be queued;
        # fxceless/victory-fork (hyphenn) has not been run so it MUST be queued.
        assert "Marvisak/VIctory" not in queued
        assert "fxceless/victory-fork" in queued
        # Calling again must not double-queue anything.
        assert bot.enqueue_missing_upstreams(["fxceless/victory-fork", "FXCELESS/victory-fork"]) == []

        # Simulate processing fxceless/victory-fork when GitHub returns HTTP 451 (DMCA).
        class _FakeValidator:
            async def validate(self, spec: str, **_kw):
                return repo_validator.ValidationReport(
                    repo=spec,
                    default_branch="",
                    license_spdx="",
                    files_scanned=0,
                    tree_entries=0,
                    host="github.com",
                    error="Repository unavailable due to a DMCA / legal takedown (HTTP 451).",
                )

        bot.validator = _FakeValidator()
        asyncio.run(bot._process_queued_upstream("fxceless/victory-fork"))
        entry = mem.get_ledger_entry("github.com/fxceless/victory-fork")
        assert entry is not None
        assert entry.status == "dmca_removed"
        assert "451" in entry.notes
        assert "anchor snapshot archived" in entry.notes
    finally:
        mem.close()

