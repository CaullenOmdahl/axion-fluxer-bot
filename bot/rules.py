"""
Layer 1 deterministic rule filter for Axion's Fluxer community.

Runs synchronously in <1ms with zero AI cost before any LLM call:
- Instant hard-block of magnet links, torrent files, warez/file-locker domains,
  URL shorteners, and executable/archive/dump attachments from non-contributors.
- Strict link allowlist for non-contributor members in public channels.
- Keyword trigger that decides when to invoke Layer 2 (DeepSeek) for nuanced
  "thin line" legal / clean-room classification.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

# Action codes returned by Layer 1 evaluation
ACTION_ALLOW = "ALLOW"
ACTION_CHECK_AI = "CHECK_AI"
ACTION_DELETE_STRIKE = "DELETE_STRIKE"
ACTION_DELETE_SEVERE = "DELETE_SEVERE"

# File extensions blocked for non-contributors (binaries, dumps, archives, shaders)
BLOCKED_EXTENSIONS: frozenset[str] = frozenset({
    ".exe", ".dll", ".so", ".dylib", ".msi", ".bat", ".cmd", ".ps1", ".sh",
    ".iso", ".xvd", ".xex", ".bin", ".rom", ".nsp", ".xci", ".pkg", ".cia",
    ".torrent", ".zip", ".7z", ".rar", ".tar", ".gz", ".xz", ".cab",
    ".spv", ".dxil", ".dxbc", ".cso", ".dmp", ".pdb",
})

# Domains always blocked for everyone (warez, file-lockers, piracy hubs, shorteners)
HARD_BLOCKED_DOMAINS: frozenset[str] = frozenset({
    # File lockers frequently abused for warez/dumps
    "mega.nz", "mega.co.nz", "mediafire.com", "1fichier.com", "rapidgator.net",
    "uploaded.net", "nitroflare.com", "turbobit.net", "gofile.io", "pixeldrain.com",
    "anonfiles.com", "bayfiles.com", "zippyshare.com", "sendspace.com", "qiwi.gg",
    "buzzheavier.com", "vikingfile.com", "bunkr.sk", "krakenfiles.com",
    # Known warez / ROM / torrent aggregators
    "thepiratebay.org", "1337x.to", "nyaa.si", "rutracker.org", "rarbg.to",
    "fitgirl-repacks.site", "dodi-repacks.site", "cs.rin.ru", "vimm.net",
    "myrient.erista.me", "romsfun.com", "romspure.cc", "nsw2u.com", "ziperto.com",
    # URL shorteners (used to disguise warez/phishing links)
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "v.gd", "rebrand.ly",
    "rb.gy", "cutt.ly", "ow.ly", "shorturl.at", "tiny.cc", "goo.gl",
})

# Domains permitted for non-contributors in public channels
PUBLIC_ALLOWED_DOMAINS: frozenset[str] = frozenset({
    "github.com", "gist.github.com", "raw.githubusercontent.com",
    "codefloe.com", "codeberg.org", "gitlab.com",
    # Radicle explorers & public seed domains + public Axion Validator dashboard
    "radicle.network", "radicle.xyz", "radicle.garden", "builds.dumawtf.com",
    "docs.fluxer.app", "docs.fluxer.com", "fluxer.app", "fluxer.com",
    "doc.rust-lang.org", "crates.io", "docs.rs", "rust-lang.org",
    "registry.khronos.org", "vulkan.org", "khronos.org",
    "learn.microsoft.com", "gpuopen.com", "developer.amd.com",
    "mesa3d.org", "docs.mesa3d.org", "kernel.org", "wikipedia.org",
})

# Instant severe-piracy patterns (magnet URIs, torrent downloads, explicit warez requests)
MAGNET_RE = re.compile(r"\bmagnet:\?xt=urn:[a-z0-9:]+", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s<>()\"']+", re.IGNORECASE)

# Explicit piracy / key / leaked-SDK solicitation patterns -> immediate severe violation
EXPLICIT_WAREZ_RE = re.compile(
    r"\b("
    r"where\s+(can|do)\s+i\s+(download|get|find)\s+(the\s+)?(rom|iso|game|firmware|keys|sdk|xvd|xex|dump)s?"
    r"|anyone\s+(have|got|share)\s+(a\s+)?(link|download|mega|torrent|magnet|rom|iso|keys|sdk|dump)"
    r"|dm\s+me\s+(for\s+)?(the\s+)?(rom|iso|game|keys|sdk|files|link|dump)"
    r"|prod\.keys|title\.keys|leaked\s+sdk|cracked\s+build|warez\s+link"
    r")\b",
    re.IGNORECASE,
)

# Gray-area / "thin line" trigger keywords that warrant Layer 2 DeepSeek classification
THIN_LINE_TRIGGER_RE = re.compile(
    r"\b("
    r"pirat\w*|warez|torrent\w*|magnet|repack\w*|crack(?:ed|ing)?|keygen"
    r"|dump(?:ed|ing|s)?|decrypt\w*|decryption|bypass\w*|drm|anti-?tamper"
    r"|decompil\w*|disassembl\w*|ghidra|ida\s*pro|hex-?rays|reverse\s+engineer\w*"
    r"|proprietary|leaked?|nda|sdk|firmware|bios|rom|roms|iso|isos|xvd|xex"
    r"|extract(?:ed|ing)?\s+(?:assets?|shaders?|textures?|binaries|files)"
    r"|shader\s+dump|capture\s+frame|renderdoc\s+capture"
    r"|gpl|lgpl|agpl|copyleft|clean-?room"
    r"|dm\s+me|send\s+me\s+the\s+files|upload\s+the"
    r")\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FilterResult:
    """Outcome of Layer 1 deterministic evaluation."""

    action: str
    rule: str = ""
    reason: str = ""
    public_notice: str = ""


def _domain_matches(host: str, domain_set: frozenset[str]) -> bool:
    host = host.lower().strip(".")
    if host in domain_set:
        return True
    return any(host.endswith("." + d) for d in domain_set)


def evaluate_message(
    content: str,
    attachment_names: list[str],
    *,
    is_staff: bool,
    is_contributor: bool,
) -> FilterResult:
    """
    Evaluate a Fluxer message deterministically.

    INVARIANT: Staff (Maintainer / Moderator) are never auto-deleted by Layer 1
    so maintainers can link diagnostics or quote policy examples in #mod-log.
    """
    if is_staff:
        return FilterResult(action=ACTION_ALLOW)

    text = content or ""

    # 1. Magnet links -> immediate severe warez violation
    if MAGNET_RE.search(text):
        return FilterResult(
            action=ACTION_DELETE_SEVERE,
            rule="Rule 1 — Anti-Warez",
            reason="Magnet link detected",
            public_notice=(
                "Your message was removed under **Rule 1 (Zero Piracy / Anti-Warez)**: "
                "magnet and torrent links are strictly prohibited here."
            ),
        )

    # 2. Explicit warez/ROM/key/leaked-SDK solicitation -> immediate severe violation
    if EXPLICIT_WAREZ_RE.search(text):
        return FilterResult(
            action=ACTION_DELETE_SEVERE,
            rule="Rule 1 — Anti-Warez",
            reason="Explicit request or offer for copyrighted files, keys, or leaked SDKs",
            public_notice=(
                "Your message was removed under **Rule 1 (Zero Piracy / Anti-Warez)**: "
                "requesting, offering, or hinting at copyrighted games, dumps, keys, or leaked SDKs is prohibited."
            ),
        )

    # 3. Attachment extension checks
    for fname in attachment_names:
        lower = fname.lower().strip()
        if lower.endswith(".torrent"):
            return FilterResult(
                action=ACTION_DELETE_SEVERE,
                rule="Rule 1 — Anti-Warez",
                reason=f"Torrent attachment blocked: {fname}",
                public_notice=(
                    "Your message was removed under **Rule 1 (Zero Piracy / Anti-Warez)**: "
                    "`.torrent` files are strictly prohibited."
                ),
            )
        if not is_contributor and any(lower.endswith(ext) for ext in BLOCKED_EXTENSIONS):
            return FilterResult(
                action=ACTION_DELETE_STRIKE,
                rule="Rule 4 — File Sharing Restrictions",
                reason=f"Blocked attachment type from non-contributor: {fname}",
                public_notice=(
                    "Your message was removed under **Rule 4 (Link & File Sharing Restrictions)**: "
                    "executables, archives, binaries, and dumps cannot be uploaded in public channels. "
                    "Please share plain-text logs or link to a GitHub issue instead."
                ),
            )

    # 4. URL checks (hard-blocked domains for everyone; strict allowlist for non-contributors)
    urls = URL_RE.findall(text)
    for raw_url in urls:
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        if _domain_matches(host, HARD_BLOCKED_DOMAINS):
            return FilterResult(
                action=ACTION_DELETE_SEVERE,
                rule="Rule 1 & 4 — Blocked Domain / Anti-Warez",
                reason=f"Blocked domain posted: {host}",
                public_notice=(
                    f"Your message was removed under **Rules 1 & 4**: links to `{host}` "
                    "(file lockers, URL shorteners, and warez sites) are not allowed here."
                ),
            )
        if not is_contributor and not _domain_matches(host, PUBLIC_ALLOWED_DOMAINS):
            return FilterResult(
                action=ACTION_DELETE_STRIKE,
                rule="Rule 4 — Link Sharing Restrictions",
                reason=f"Untrusted external link from non-contributor: {host}",
                public_notice=(
                    f"Your message was removed under **Rule 4 (Link Sharing Restrictions)**: "
                    f"`{host}` is not on the public allowlist. In public channels, please stick to "
                    "GitHub, official documentation, or plain-text snippets."
                ),
            )

    # 5. Gray-area / "thin line" trigger -> hand off to Layer 2 DeepSeek classifier
    if THIN_LINE_TRIGGER_RE.search(text):
        return FilterResult(
            action=ACTION_CHECK_AI,
            rule="Layer 2 AI Review",
            reason="Message contains legal/clean-room/asset-policy keywords",
        )

    return FilterResult(action=ACTION_ALLOW)
