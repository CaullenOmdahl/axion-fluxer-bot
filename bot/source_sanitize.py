"""Chat-output source stripping so Fluxer messages never direct users to git hosts.

INVARIANT (no-source-exposure-in-chat): Chat output identifies builds strictly by
`Developer/Name` (or friendly build name for Radicle repos) and never emits direct
URLs or hosting domain prefixes (`github.com`, `gitlab.com`, `codeberg.org`,
`codefloe.com`, `git.gtahub.st`, `git.larpcity.xyz`, `git.dumawtf.com`,
`app.radicle.xyz`, `radicle.network`, `*.radicle.garden`, bare `rad:` RIDs).
Allowed public links: `https://builds.dumawtf.com/...`, `https://portwatch-vi.xyz/...`,
and public DMCA legal notices on `https://github.com/github/dmca/...`.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

_RADICLE_FRIENDLY_NAMES: dict[str, str] = {
    "rad:z2k8fticzsezb5pf9ydfk2ghy3v3b": "PengVIn",
    "rad:z3lpr11ddta6xyyrpfbaxgt4dgcho": "WingVIn",
    "rad:zacnoycdajat2pvwiwrtdhz2drk": "VIctory-Bogdy",
    "rad:zacnoycdajat2pvwiewrtdhz2drk": "VIctory-Bogdy",
    "rad:z3uldktgdageqznxja1e6gfonzfzt": "TrustNo1/Darner",
    "rad:z3jnqhpdrqgfy1wtbnjpwv5q1kvct": "ClemEsBot1/vodka-continued",
}

# Known source-hosting domains (plus generic `git.<domain>.<tld>` and `*.radicle.*`).
_SOURCE_HOST_RX = re.compile(
    r"^(?:www\.)?(?:"
    r"github\.com|gitlab\.com|codeberg\.org|codefloe\.com|"
    r"git\.gtahub\.st|gtahub\.st|git\.larpcity\.xyz|git\.dumawtf\.com|"
    r"app\.radicle\.xyz|radicle\.network|seed\.radicle\.xyz|"
    r"[a-z0-9-]+\.radicle\.(?:garden|network|xyz)|"
    r"git\.[a-z0-9-]+\.[a-z]{2,12}|"
    r"gitlab\.[a-z0-9-]+\.[a-z]{2,12}"
    r")$",
    re.I,
)

# Inline host/owner/repo pattern in text (negative lookbehind avoids breaking `/report/<host>/...` URLs).
_BARE_HOST_SLUG_RX = re.compile(
    r"(?<![A-Za-z0-9_./:-])"
    r"(?:www\.)?(?:"
    r"github\.com|gitlab\.com|codeberg\.org|codefloe\.com|"
    r"git\.gtahub\.st|gtahub\.st|git\.larpcity\.xyz|git\.dumawtf\.com|"
    r"git\.[a-z0-9-]+\.[a-z]{2,12}|gitlab\.[a-z0-9-]+\.[a-z]{2,12}"
    r")/"
    r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)",
    re.I,
)

_MARKDOWN_LINK_RX = re.compile(r"\[([^\]]+)\]\(<?(https?://[^)>\s]+)>?\)")
_RAW_URL_RX = re.compile(r"<?(https?://[^\s>)\]]+)>?")
_PAREN_RAD_RX = re.compile(r"\s*\(\s*rad:[A-Za-z0-9]{10,64}(?:@[A-Za-z0-9.-]+)?\s*\)", re.I)
_BARE_RAD_RX = re.compile(r"\brad:[A-Za-z0-9]{10,64}(?:@[A-Za-z0-9.-]+)?\b", re.I)
# Hard block on plain-text mentions of GTA Hub / gtahub in any chat output.
_GTAHUB_MENTION_RX = re.compile(r"\b(?:git\.)?gta[\s_-]*hub(?:\.st)?\b", re.I)


def _friendly_radicle(rid: str) -> str:
    clean = (rid or "").split("@", 1)[0].strip()
    return _RADICLE_FRIENDLY_NAMES.get(clean.lower(), "Radicle build")


def is_allowed_public_url(url: str) -> bool:
    """True for URLs that are safe to keep clickable in chat (Axion Validator, PortWatch, github/dmca)."""
    raw = (url or "").strip()
    if not raw.startswith(("http://", "https://")):
        return False
    p = urlparse(raw)
    host = (p.hostname or "").lower()
    path = (p.path or "").lower()
    if host in ("builds.dumawtf.com", "portwatch-vi.xyz", "www.portwatch-vi.xyz"):
        return True
    if host in ("github.com", "www.github.com") and (
        path.startswith("/github/dmca/") or path.startswith("/caullenomdahl/axion-fluxer-bot")
    ):
        return True
    return False


def is_source_repo_url(url: str) -> bool:
    """True when `url` points directly to a git/source hosting provider rather than an allowed public site."""
    raw = (url or "").strip()
    if not raw.startswith(("http://", "https://")):
        return False
    if is_allowed_public_url(raw):
        return False
    p = urlparse(raw)
    host = (p.hostname or "").lower()
    return bool(_SOURCE_HOST_RX.match(host))


def strip_repo_source_label(raw: str) -> str:
    """Convert any repo URL, host-prefixed ledger key, or Radicle ID into a clean `Developer/Name` label."""
    text = (raw or "").strip().strip("<>`\"'")
    if not text:
        return ""

    # Clean `WingVIn (rad:z3Lp...)` -> `WingVIn`
    if _PAREN_RAD_RX.search(text):
        cleaned = _PAREN_RAD_RX.sub("", text).strip()
        if cleaned:
            return cleaned

    low = text.lower()
    if low == "direct/cnf":
        return "CNF"
    if low.startswith("direct/"):
        return text.split("/", 1)[1]

    # Bare Radicle RID (`rad:z...[@seed]`)
    if low.startswith("rad:"):
        return _friendly_radicle(text)

    # Full HTTP(S) / radicle:// URL
    if low.startswith(("http://", "https://", "radicle://")):
        m_rad = re.search(r"(rad:[A-Za-z0-9]{10,64})", text, re.I)
        if m_rad:
            return _friendly_radicle(m_rad.group(1))
        if low.startswith("radicle://"):
            m_rid = re.search(r"/(z[A-Za-z0-9]{10,64})", text, re.I)
            if m_rid:
                return _friendly_radicle(f"rad:{m_rid.group(1)}")
        p = urlparse(text)
        parts = [seg for seg in (p.path or "").strip("/").split("/") if seg]
        if len(parts) >= 2:
            owner = parts[0]
            repo = re.sub(r"\.git$", "", parts[1], flags=re.I)
            return f"{owner}/{repo}"
        return parts[0] if parts else text

    # Bare `<host>/<owner>/<repo>` key
    if "/" in text:
        first, rest = text.split("/", 1)
        if _SOURCE_HOST_RX.match(first.strip()):
            rest_clean = rest.strip("/")
            m_rad = re.search(r"(rad:[A-Za-z0-9]{10,64})", rest_clean, re.I)
            if m_rad:
                return _friendly_radicle(m_rad.group(1))
            parts = [seg for seg in rest_clean.split("/") if seg]
            if len(parts) >= 2:
                return f"{parts[0]}/{re.sub(r'\.git$', '', parts[1], flags=re.I)}"
            return rest_clean or text

    return text


def scrub_gtahub_mentions(text: str) -> str:
    """Scrub any plain-text mention of GTA Hub / gtahub (preserving masked `builds.dumawtf.com/report/` URLs)."""
    out = text or ""
    if not out:
        return ""

    def _repl_gtahub(m: re.Match[str]) -> str:
        start = m.start()
        prefix = out[max(0, start - 50) : start].lower()
        if "builds.dumawtf.com/report/" in prefix:
            return m.group(0)
        return "an external third-party host"

    return _GTAHUB_MENTION_RX.sub(_repl_gtahub, out)


def sanitize_chat_sources(text: str) -> str:
    """Strip all source-host URLs, bare host prefixes, and raw Radicle IDs from chat text.

    Preserves `builds.dumawtf.com`, `portwatch-vi.xyz`, and `github/dmca` legal precedent links.
    Also masks bare `builds.dumawtf.com/report/<host>/...` URLs when they expose a host slug in plain text.
    """
    out = text or ""
    if not out:
        return ""

    # 1. Markdown links `[label](url)`: drop hyperlink if target is a source repo host
    def _repl_md_link(m: re.Match[str]) -> str:
        lbl = m.group(1)
        url = m.group(2)
        if is_source_repo_url(url):
            clean_lbl = strip_repo_source_label(lbl)
            return clean_lbl or strip_repo_source_label(url)
        # Keep allowed public links (builds.dumawtf.com, portwatch-vi.xyz, github/dmca),
        # but strip any host prefix that appeared inside the visible label itself.
        clean_lbl = _BARE_HOST_SLUG_RX.sub(r"\1", lbl)
        clean_lbl = _PAREN_RAD_RX.sub("", clean_lbl)
        clean_lbl = _BARE_RAD_RX.sub(lambda rm: _friendly_radicle(rm.group(0)), clean_lbl)
        return f"[{clean_lbl}]({url})"

    out = _MARKDOWN_LINK_RX.sub(_repl_md_link, out)

    # 2. Bare / angle-bracketed URLs to source hosts -> `Developer/Name`
    def _repl_raw_url(m: re.Match[str]) -> str:
        full = m.group(0)
        url = m.group(1)
        trimmed = url.rstrip(".,;!?*'\"")
        tail = url[len(trimmed):]
        if is_source_repo_url(trimmed):
            return strip_repo_source_label(trimmed) + tail
        # For bare `builds.dumawtf.com/report/<host>/<owner>/<repo>`, mask as `[Axion report](<url>)`
        # so the raw host string (`github.com` / `git.gtahub.st` / `codefloe.com`) isn't shown in text.
        if "builds.dumawtf.com/report/" in trimmed.lower():
            # Leave alone if already inside a markdown link `](url)`
            start = m.start()
            if start >= 2 and out[start - 2 : start] == "](":
                return full
            if start >= 3 and out[start - 3 : start] == "](<":
                return full
            return f"[Axion report](<{trimmed}>){tail}"
        return full

    out = _RAW_URL_RX.sub(_repl_raw_url, out)

    # 3. Bare host-prefixed slugs (`git.gtahub.st/skodar/cointosser` -> `skodar/cointosser`)
    #    Skip anything inside `builds.dumawtf.com/report/...` URLs.
    def _repl_bare_slug(m: re.Match[str]) -> str:
        start = m.start()
        prefix = out[max(0, start - 40) : start].lower()
        if "builds.dumawtf.com/report/" in prefix or "https://" in prefix[-12:] or "http://" in prefix[-12:]:
            return m.group(0)
        if m.group(1).lower().startswith("github/dmca"):
            return m.group(0)
        return m.group(1)

    out = _BARE_HOST_SLUG_RX.sub(_repl_bare_slug, out)

    # 4. Strip parenthesized Radicle RIDs and replace bare `rad:z...` (outside `builds.dumawtf.com/report/`)
    out = _PAREN_RAD_RX.sub("", out)

    def _repl_bare_rad(m: re.Match[str]) -> str:
        start = m.start()
        prefix = out[max(0, start - 40) : start].lower()
        if "builds.dumawtf.com/report/" in prefix:
            return m.group(0)
        return _friendly_radicle(m.group(0))

    out = _BARE_RAD_RX.sub(_repl_bare_rad, out)

    # 5. Never mention GTA Hub / gtahub in plain chat text (preserve report URL paths if masked).
    def _repl_gtahub(m: re.Match[str]) -> str:
        start = m.start()
        prefix = out[max(0, start - 50) : start].lower()
        if "builds.dumawtf.com/report/" in prefix:
            return m.group(0)
        return "an external third-party host"

    out = _GTAHUB_MENTION_RX.sub(_repl_gtahub, out)
    return out


def sanitize_embed_sources(embed: dict, *, report_url: str = "") -> dict:
    """Return a copy of a Fluxer embed dict with all build-source URLs and host prefixes stripped."""
    out = dict(embed)
    cur_url = str(out.get("url") or "").strip()
    if cur_url and is_source_repo_url(cur_url):
        if report_url:
            out["url"] = report_url
        else:
            out.pop("url", None)
    elif not cur_url and report_url:
        out["url"] = report_url

    if isinstance(out.get("title"), str):
        t = out["title"]
        t = _PAREN_RAD_RX.sub("", t)
        t = re.sub(r"\s*\((?:github\.com|gitlab\.com|codeberg\.org|codefloe\.com|git\.gtahub\.st|gtahub\.st|git\.larpcity\.xyz|git\.dumawtf\.com|radicle)\)\s*$", "", t, flags=re.I)
        out["title"] = sanitize_chat_sources(t).strip()

    if isinstance(out.get("description"), str):
        out["description"] = sanitize_chat_sources(out["description"])

    if isinstance(out.get("footer"), dict) and isinstance(out["footer"].get("text"), str):
        out["footer"] = {
            **out["footer"],
            "text": sanitize_chat_sources(out["footer"]["text"]),
        }

    if isinstance(out.get("fields"), list):
        new_fields = []
        for f in out["fields"]:
            if not isinstance(f, dict):
                new_fields.append(f)
                continue
            nf = dict(f)
            if isinstance(nf.get("value"), str):
                nf["value"] = sanitize_chat_sources(nf["value"])
            new_fields.append(nf)
        out["fields"] = new_fields

    return out
