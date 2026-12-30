"""Unified network egress, SSRF, IP-pinning, proxy-IP, and rate-limit guard.

Consolidates all untrusted host/URL validation for:
- `bot/source_resolver.py` (release APIs, archive downloads, mirror links)
- `bot/git_source.py` (git transport flags, capability probes, redirect blocking)
- `bot/repo_validator.py` (primary GitHub/GitLab/Forgejo/Radicle probes & custom anchors)
- `bot/agent_tools.py` (LLM `fetch_webpage` tool)
- `bot/web_dashboard.py` (trusted-proxy `X-Forwarded-For` parsing & bounded IP rate limits)

// INVARIANT (unified-ssrf-guard): every untrusted outbound HTTP or Git request must pass
// `is_safe_public_url` / `async_resolve_public_ips` before connecting, unwrap IPv4-mapped /
// NAT64 / 6to4 IPv6 addresses before checking `addr.is_global and not addr.is_multicast`
// (blocking RFC 6598 CGNAT `100.64.0.0/10` and `198.18.0.0/15`), disable automatic redirects,
// and validate every redirect hop explicitly.
"""

from __future__ import annotations

import asyncio
import functools
import ipaddress
import logging
import os
import re
import socket
import subprocess
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

logger = logging.getLogger("axion.net_guard")

_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")
_GIT_VERSION_RE = re.compile(r"git version (\d+)\.(\d+)(?:\.(\d+))?")

# Default trusted reverse-proxy CIDRs (loopback + Railway/cloud internal proxy meshes).
# Override via `TRUSTED_PROXY_CIDRS` comma-separated env var.
_DEFAULT_TRUSTED_PROXY_CIDRS = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
)


def _unwrap_embedded_ipv4(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped (`::ffff:`), IPv4-compatible (`::/96`), 6to4 (`2002::/16`), and NAT64 (`64:ff9b::/96`) IPv6 forms."""
    if not isinstance(addr, ipaddress.IPv6Address):
        return addr
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr in _IPV4_COMPAT_NET and int(addr) > 1:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def is_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True strictly for globally routable, non-multicast, non-reserved public IPs.

    // INVARIANT (cgnat-ssrf-block): uses `is_global and not is_multicast and not is_reserved`
    // after unwrapping embedded IPv4 forms so RFC 6598 CGNAT (`100.64.0.0/10`), `198.18.0.0/15`,
    // `::127.0.0.1` (`::/96`), loopback, RFC1918, link-local, and NAT64-wrapped internal IPs are blocked.
    """
    unwrapped = _unwrap_embedded_ipv4(addr)
    return bool(unwrapped.is_global and not unwrapped.is_multicast and not unwrapped.is_reserved)


def _split_host_port(raw_netloc: str, *, default_port: int = 443) -> tuple[str, int] | None:
    """Parse `host`, `host:port`, `[::1]`, or `[::1]:port` into `(hostname_lower, port)`."""
    raw = (raw_netloc or "").strip().lower()
    if not raw or "@" in raw:
        return None
    if raw.startswith("["):
        if "]" not in raw:
            return None
        host_part, rest = raw.split("]", 1)
        hostname = host_part.lstrip("[")
        if not rest:
            port = default_port
        elif rest.startswith(":"):
            try:
                port = int(rest[1:])
            except ValueError:
                return None
        else:
            return None
    elif ":" in raw:
        # Distinguish bare IPv6 literal (multiple colons) from `host:port`.
        if raw.count(":") > 1:
            hostname = raw
            port = default_port
        else:
            hostname, port_s = raw.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                return None
    else:
        hostname = raw
        port = default_port
    if not hostname or port <= 0 or port > 65535:
        return None
    return hostname, port


def resolve_public_ips(
    host: str,
    *,
    allowed_ports: tuple[int, ...] | None = None,
    default_port: int = 443,
) -> list[str]:
    """Resolve `host` and return validated public IP strings, or `[]` if blocked/unresolvable."""
    parsed = _split_host_port(host, default_port=default_port)
    if parsed is None:
        return []
    hostname, port = parsed
    if allowed_ports is not None and port not in allowed_ports:
        return []
    if (
        hostname in ("localhost", "localhost.localdomain")
        or hostname.endswith((".local", ".internal", ".localhost"))
    ):
        return []

    # Direct IP literal check (no DNS needed).
    try:
        ip = ipaddress.ip_address(hostname)
        return [str(ip)] if is_public_ip(ip) else []
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    if not infos:
        return []

    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            return []
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            return []
        if not is_public_ip(ip):
            return []
        ip_str = str(ip)
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


async def async_resolve_public_ips(
    host: str,
    *,
    allowed_ports: tuple[int, ...] | None = None,
    default_port: int = 443,
) -> list[str]:
    """Off-loop DNS resolution + public-IP validation (never blocks asyncio event loop)."""
    return await asyncio.to_thread(
        resolve_public_ips,
        host,
        allowed_ports=allowed_ports,
        default_port=default_port,
    )


def is_safe_public_host(
    host: str,
    *,
    allowed_ports: tuple[int, ...] | None = None,
    default_port: int = 443,
) -> bool:
    """True iff `host` is a valid public host (and port if `allowed_ports` is set) resolving only to public IPs."""
    return bool(resolve_public_ips(host, allowed_ports=allowed_ports, default_port=default_port))


async def async_is_safe_public_host(
    host: str,
    *,
    allowed_ports: tuple[int, ...] | None = None,
    default_port: int = 443,
) -> bool:
    """Async off-loop wrapper around `is_safe_public_host`."""
    return bool(await async_resolve_public_ips(host, allowed_ports=allowed_ports, default_port=default_port))


def is_safe_public_url(
    url: str,
    *,
    allowed_schemes: tuple[str, ...] = ("http", "https"),
    allowed_ports: tuple[int, ...] | None = (80, 443),
) -> bool:
    """Verify `url` uses an allowed scheme/port and resolves exclusively to public IPs."""
    try:
        parsed = urlparse((url or "").strip())
    except ValueError:
        return False
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        return False
    if parsed.username or parsed.password:
        return False
    default_port = 443 if parsed.scheme == "https" else 80
    return is_safe_public_host(parsed.netloc, allowed_ports=allowed_ports, default_port=default_port)


async def async_is_safe_public_url(
    url: str,
    *,
    allowed_schemes: tuple[str, ...] = ("http", "https"),
    allowed_ports: tuple[int, ...] | None = (80, 443),
) -> bool:
    """Async off-loop wrapper around `is_safe_public_url`."""
    return await asyncio.to_thread(
        is_safe_public_url,
        url,
        allowed_schemes=allowed_schemes,
        allowed_ports=allowed_ports,
    )


async def safe_http_get(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_redirects: int = 2,
    allowed_schemes: tuple[str, ...] = ("https",),
    allowed_ports: tuple[int, ...] | None = (443,),
    **kwargs: Any,
) -> httpx.Response:
    """Perform an HTTP GET with manual per-hop SSRF validation (never auto-follows redirects)."""
    current_url = url
    kwargs.pop("follow_redirects", None)
    for _hop in range(max_redirects + 1):
        if not await async_is_safe_public_url(
            current_url,
            allowed_schemes=allowed_schemes,
            allowed_ports=allowed_ports,
        ):
            raise ValueError(f"Refused non-public URL: {current_url}")
        resp = await client.get(current_url, follow_redirects=False, **kwargs)
        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("location", "").strip()
            if not location:
                return resp
            next_url = urljoin(current_url, location)
            # INVARIANT (no-cross-host-cred-leak): strip sensitive headers on cross-host redirects.
            if urlparse(next_url).netloc.lower() != urlparse(current_url).netloc.lower():
                hdrs = kwargs.get("headers")
                if isinstance(hdrs, dict):
                    kwargs["headers"] = {
                        k: v for k, v in hdrs.items() if k.lower() not in ("authorization", "cookie")
                    }
            current_url = next_url
            kwargs.pop("params", None)
            continue
        return resp
    raise ValueError(f"Too many redirects fetching {url}")


@functools.lru_cache(maxsize=1)
def git_capabilities() -> dict[str, Any]:
    """Probe local `git --version` once to check support for `http.curloptResolve` (>=2.37) and `GIT_NO_LAZY_FETCH` (>=2.44)."""
    try:
        out = subprocess.check_output(["git", "--version"], text=True, timeout=5.0).strip()
        m = _GIT_VERSION_RE.search(out)
        if m:
            major, minor = int(m.group(1)), int(m.group(2))
            return {
                "version": (major, minor),
                "raw": out,
                "supports_curlopt_resolve": (major, minor) >= (2, 37),
                "supports_no_lazy_fetch": (major, minor) >= (2, 44),
            }
    except Exception as exc:
        logger.warning("Failed to probe git version: %r", exc)
    return {
        "version": (0, 0),
        "raw": "",
        "supports_curlopt_resolve": False,
        "supports_no_lazy_fetch": False,
    }


def _parse_proxy_networks(cidrs: tuple[str, ...] | None = None) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    raw_items: list[str]
    if cidrs is not None:
        raw_items = list(cidrs)
    else:
        env_raw = os.environ.get("TRUSTED_PROXY_CIDRS", "").strip()
        raw_items = [x.strip() for x in env_raw.split(",") if x.strip()] if env_raw else list(_DEFAULT_TRUSTED_PROXY_CIDRS)
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw_items:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def _ip_in_networks(
    ip_str: str,
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    try:
        addr = _unwrap_embedded_ipv4(ipaddress.ip_address(ip_str.strip()))
    except ValueError:
        return False
    return any(addr in net for net in networks if addr.version == net.version)


def extract_client_ip(
    peer_ip: str,
    *,
    x_forwarded_for: str = "",
    cf_connecting_ip: str = "",
    trusted_proxies: tuple[str, ...] | None = None,
) -> str:
    """Extract the real client IP safely without trusting spoofed leftmost `X-Forwarded-For` headers.

    // INVARIANT (trusted-proxy-xff): forwarded headers are consulted ONLY when `peer_ip` matches
    // an explicit trusted-proxy CIDR. When parsing `X-Forwarded-For`, walk right-to-left and pick
    // the rightmost IP not belonging to a trusted proxy so client-prepended headers cannot bypass
    // per-IP rate limits or dispute deduplication.
    """
    clean_peer = (peer_ip or "127.0.0.1").strip() or "127.0.0.1"
    nets = _parse_proxy_networks(trusted_proxies)
    if not _ip_in_networks(clean_peer, nets):
        return clean_peer

    # INVARIANT (cf-header-opt-in): only trust CF-Connecting-IP when explicitly behind Cloudflare
    # (`TRUST_CF_CONNECTING_IP=1`); on direct-to-Railway traffic, clients can spoof CF-Connecting-IP.
    trust_cf = os.environ.get("TRUST_CF_CONNECTING_IP", "").strip() in ("1", "true", "TRUE", "yes")
    if trust_cf and cf_connecting_ip:
        cand = cf_connecting_ip.strip()
        try:
            ipaddress.ip_address(cand)
            return cand
        except ValueError:
            pass

    if x_forwarded_for:
        hops = [h.strip() for h in x_forwarded_for.split(",") if h.strip()]
        for hop in reversed(hops):
            try:
                ipaddress.ip_address(hop)
            except ValueError:
                continue
            if not _ip_in_networks(hop, nets):
                return hop
        # If every hop is a proxy/internal address, fall back to the rightmost valid IP.
        for hop in reversed(hops):
            try:
                ipaddress.ip_address(hop)
                return hop
            except ValueError:
                continue
    return clean_peer


class BoundedRateLimiter:
    """TTL + LRU bounded per-key timestamp store preventing unbounded memory growth from rotating IPs."""

    def __init__(self, window_secs: float, *, max_entries: int = 10_000) -> None:
        self.window_secs = max(0.0, float(window_secs))
        self.max_entries = max(64, int(max_entries))
        self._entries: OrderedDict[str, float] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        cutoff = now - self.window_secs
        while self._entries:
            oldest_key, oldest_ts = next(iter(self._entries.items()))
            if oldest_ts <= cutoff:
                self._entries.pop(oldest_key, None)
            else:
                break

    def retry_after(self, key: str, now: float | None = None) -> int | None:
        """Return retry-after seconds if `key` is rate-limited, else None."""
        ts = time.time() if now is None else now
        self._evict_expired(ts)
        prev = self._entries.get(key)
        if prev is None:
            return None
        elapsed = ts - prev
        if elapsed < self.window_secs:
            return max(1, int(self.window_secs - elapsed) + 1)
        self._entries.pop(key, None)
        return None

    def record(self, key: str, now: float | None = None) -> None:
        """Record an event for `key`, evicting expired and LRU entries to enforce `max_entries`."""
        ts = time.time() if now is None else now
        self._evict_expired(ts)
        self._entries[key] = ts
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    def __len__(self) -> int:
        return len(self._entries)

    def __getitem__(self, key: str) -> float:
        return self._entries[key]

    def __contains__(self, key: object) -> bool:
        return key in self._entries

    def get(self, key: str, default: float | None = None) -> float | None:
        return self._entries.get(key, default)
