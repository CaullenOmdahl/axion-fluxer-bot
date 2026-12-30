"""Regression tests for Phase 1 security & correctness hotfixes."""

from __future__ import annotations

import asyncio
import ipaddress
import os

import pytest

from bot import agent_tools, lineage, name_scan, net_guard, repo_validator, source_resolver
from bot.config import Config
from bot.git_source import RepoFile


def test_net_guard_blocks_cgnat_nat64_6to4_and_private_ips() -> None:
    blocked = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",          # RFC 6598 CGNAT (Railway/cloud internal mesh)
        "198.18.0.1",          # Benchmarking
        "::1",
        "::127.0.0.1",         # IPv4-compatible IPv6 (::/96)
        "::100.64.0.1",        # IPv4-compatible CGNAT
        "::ffff:127.0.0.1",    # IPv4-mapped loopback
        "::ffff:100.64.0.1",   # IPv4-mapped CGNAT
        "64:ff9b::10.0.0.1",   # NAT64 private
        "64:ff9b::100.64.0.1", # NAT64 CGNAT
        "2002:7f00:0001::1",   # 6to4 loopback
    ]
    for addr_s in blocked:
        addr = ipaddress.ip_address(addr_s)
        assert not net_guard.is_public_ip(addr), f"Expected {addr_s} to be blocked"
        assert not source_resolver._ip_is_public(addr), f"source_resolver failed to block {addr_s}"

    for pub_s in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"):
        assert net_guard.is_public_ip(ipaddress.ip_address(pub_s))


def test_agent_tools_ssrf_guard_blocks_cgnat_and_odd_ports() -> None:
    assert not agent_tools._is_safe_public_url("https://100.64.0.1/secret")
    assert not agent_tools._is_safe_public_url("https://169.254.169.254/latest/meta-data/")
    assert not agent_tools._is_safe_public_url("https://1.1.1.1:8443/custom-port")
    assert agent_tools._is_safe_public_url("https://1.1.1.1/docs")


def test_extract_client_ip_stops_xff_spoofing(monkeypatch: pytest.MonkeyPatch) -> None:
    # Untrusted public peer cannot spoof X-Forwarded-For.
    assert net_guard.extract_client_ip("203.0.113.9", x_forwarded_for="1.2.3.4") == "203.0.113.9"
    # Trusted proxy peer picks rightmost non-proxy IP (ignores client-prepended 1.2.3.4).
    assert net_guard.extract_client_ip("100.64.0.5", x_forwarded_for="1.2.3.4, 198.51.100.22") == "198.51.100.22"
    # CF-Connecting-IP is IGNORED by default (prevents Railway direct-traffic spoofing).
    monkeypatch.delenv("TRUST_CF_CONNECTING_IP", raising=False)
    assert net_guard.extract_client_ip("100.64.0.5", cf_connecting_ip="6.6.6.6", x_forwarded_for="198.51.100.22") == "198.51.100.22"
    # CF-Connecting-IP honored ONLY when TRUST_CF_CONNECTING_IP=1.
    monkeypatch.setenv("TRUST_CF_CONNECTING_IP", "1")
    assert net_guard.extract_client_ip("127.0.0.1", cf_connecting_ip="198.51.100.77") == "198.51.100.77"


def test_bounded_rate_limiter_evicts_lru_and_expires() -> None:
    rl = net_guard.BoundedRateLimiter(window_secs=60.0, max_entries=64)
    for i in range(100):
        rl.record(f"198.51.100.{i}", now=1000.0 + i * 0.1)
    assert len(rl) <= 64
    assert rl.retry_after("198.51.100.99", now=1020.0) is not None
    assert rl.retry_after("198.51.100.99", now=1080.0) is None


def test_name_scan_priority_reads_runtime_source_before_00_data() -> None:
    files = [
        RepoFile("00_data/huge_dump.txt", "a" * 40, 10_000),
        RepoFile("docs/notes.md", "b" * 40, 5_000),
        RepoFile("src/main.rs", "c" * 40, 1_000),
        RepoFile("Cargo.toml", "d" * 40, 200),
    ]
    ordered = [f.path for f in sorted(files, key=name_scan._priority_key)]
    assert ordered.index("Cargo.toml") < ordered.index("00_data/huge_dump.txt")
    assert ordered.index("src/main.rs") < ordered.index("00_data/huge_dump.txt")


def test_lineage_merged_ancestors_and_slug_before_label() -> None:
    assert lineage.is_descendant_of("darner", "cointosser") is True
    assert lineage._lca("darner", "cointosser") == "cointosser"
    assert lineage.is_descendant_of("vodka_continued", "cointosser") is True
    # Custom anchor labeled "Larp" with an unrelated slug must NOT hijack canonical `larp`.
    assert lineage.anchor_to_node("Larp", "attacker/unrelated") is None
    assert lineage.anchor_to_node("Larp", "") == "larp"
    assert lineage.anchor_to_node("Anything", "larpcity/larp") == "larp"


def test_config_fails_closed_on_tmp_when_persistent_data_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLUXER_BOT_TOKEN", "test-token")
    monkeypatch.setenv("REQUIRE_PERSISTENT_DATA", "1")
    monkeypatch.setenv("MEMORY_DB_PATH", "/tmp/bad-memory.db")
    with pytest.raises(RuntimeError, match="ephemeral /tmp"):
        Config.from_env()


def test_wave64_only_compat_summary_respects_guest_vs_host_gate() -> None:
    rep = repo_validator.ValidationReport(
        repo="owner/demo",
        default_branch="main",
        license_spdx="MIT",
        files_scanned=10,
        tree_entries=10,
        compatibility={
            "os": {"windows": "native"},
            "apis": ["Vulkan"],
            "shader_pipeline": {"wave32": False, "wave64": True, "wave64_only": False},
            "gpus": {"amd": "targeted", "nvidia": "unverified", "intel": "unverified"},
        },
    )
    txt = repo_validator._compat_summary_text(rep)
    assert "Wave64-only" not in txt
    assert "`Wave64`" in txt


def test_primary_validate_blocks_cgnat_and_loopback_hosts() -> None:
    val = repo_validator.PublicRepoValidator()
    rep = asyncio.run(val.validate("https://100.64.0.1/owner/repo"))
    assert rep.error and "Refused non-public" in rep.error
    rad_rep = asyncio.run(val._validate_radicle(seed_host="127.0.0.1", rid="rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b"))
    assert rad_rep.error and "Refused non-public" in rad_rep.error
