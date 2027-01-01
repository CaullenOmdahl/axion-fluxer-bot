"""
Public GitHub repository validator (`@bot !validate owner/repo`) for Axion's Fluxer bot.

Audits any *public* GitHub repository against Axion's own engineering & legal standards:
1. DMCA / Asset-Policy & Provenance Risk (proprietary dumps/binaries/captures, leaked SDK markers)
2. License / Copyleft Hygiene (GPL / LGPL / AGPL contamination)
3. Engineering Parity & No-FPS-Cheats (hardcoded downscaling, mip/LOD drops, budget clamps, skipped draws)
4. Frame-Gen & Upscaling Defaults (frame generation or aggressive upscaling enabled by default)

// INVARIANT (public-only-validation): all fetches are unauthenticated and any repo where `private`
// is true is refused, so nobody can probe private repositories. The one exception is the project's own
// repositories (`VALIDATE_OWN_REPOS`): anyone who may use `!validate` can check them while they are
// private, because that is how people can vet code they cannot read. The token can read more than those,
// so it is never used for another repository, whoever asks.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import json
import logging
import re
import time
from collections import Counter
import contextvars
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, unquote, urlsplit

import httpx

from . import anchor_snapshot, default_settings, name_scan, net_guard, platform_compat, repo_facts, source_resolver
from .source_sanitize import sanitize_chat_sources, strip_repo_source_label
from .deepseek import DeepSeekClient
from .fluxer_client import split_message
from .git_source import GitError, GitRepo, RepoFile, default_branch as remote_default_branch, find_commit, private_access, remote_refs

logger = logging.getLogger("axion.repo_validator")

# Matches `owner/repo[@branch]` or `https://github.com/owner/repo[/tree/branch]`
_GH_SLUG_RE = re.compile(
    r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100})(?:\.git)?(?:(?:/tree/|@)([A-Za-z0-9_./-]+))?/?$"
)
_CUSTOM_HOST_RE = re.compile(
    r"^https?://([A-Za-z0-9.-]+)/([A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100})(?:\.git)?(?:(?:/(?:src/(?:branch|tag|commit)|tree)/|@)([A-Za-z0-9_./-]+))?/?$"
)
# GitLab URLs (supports nested subgroups `group/sub/repo`, `/-/tree/<branch>`, and `@<branch>`):
# e.g. `https://gitlab.com/group/sub/repo/-/tree/main` or `https://gitlab.freedesktop.org/mesa/mesa`
_GITLAB_URL_RE = re.compile(
    r"^https?://([A-Za-z0-9.-]+)/((?:(?!-/)[A-Za-z0-9_.-]+/){1,5}(?!-(?:/|$))[A-Za-z0-9_.-]+?)(?:\.git)?(?:(?:/-/tree/|@)([A-Za-z0-9_./-]+))?/?$"
)
_GITLAB_HOSTS: frozenset[str] = frozenset({
    "gitlab.com",
    "salsa.debian.org",
    "framagit.org",
})


def _is_gitlab_host(host: str) -> bool:
    """True for gitlab.com, `gitlab.*` subdomains, and known public GitLab instances."""
    h = host.lower().split(":", 1)[0]
    return h in _GITLAB_HOSTS or h.startswith("gitlab.")


_GITLAB_LICENSE_MAP: dict[str, str] = {
    "mit": "MIT",
    "apache-2.0": "Apache-2.0",
    "gpl-2.0": "GPL-2.0",
    "gpl-3.0": "GPL-3.0",
    "lgpl-2.1": "LGPL-2.1",
    "lgpl-3.0": "LGPL-3.0",
    "agpl-3.0": "AGPL-3.0",
    "mpl-2.0": "MPL-2.0",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "isc": "ISC",
    "unlicense": "Unlicense",
    "zlib": "Zlib",
    "cc0-1.0": "CC0-1.0",
}


def _normalize_gitlab_license(lic: Any) -> str:
    """Normalize GitLab's lowercase project license key to canonical SPDX (or `NONE`)."""
    if isinstance(lic, dict):
        key = str(lic.get("key") or "").strip().lower()
        if not key or key in ("other", "none", "unknown"):
            return "NONE"
        return _GITLAB_LICENSE_MAP.get(key, key.upper())
    return "NONE"
# Radicle URLs:
# - Web explorer: `https://app.radicle.xyz/nodes/<seed>/rad:<rid>[/tree/<ref>]`
# - Direct seed:  `https://<seed>/[api/v1/repos/]rad:<rid>[@<ref>]`
# - Bare RID:     `rad:<rid>[@<ref>]` (defaults to `seed.radicle.xyz`)
_RADICLE_APP_RE = re.compile(
    r"^https?://[A-Za-z0-9.-]+/nodes/([A-Za-z0-9.-]+(?::\d+)?)/(rad:[A-Za-z0-9]{10,64})(?:/tree/([A-Za-z0-9_./-]+))?/?$"
)
_RADICLE_SEED_RE = re.compile(
    r"^https?://([A-Za-z0-9.-]+(?::\d+)?)/(?:api/v1/repos/)?(rad:[A-Za-z0-9]{10,64})(?:(?:/tree/|@)([A-Za-z0-9_./-]+))?/?$"
)
_RADICLE_URI_RE = re.compile(
    r"^(rad:[A-Za-z0-9]{10,64})(?:@([A-Za-z0-9_./-]+))?$"
)
_RADICLE_SPEC_RE = re.compile(
    r"^radicle://([A-Za-z0-9.-]+(?::\d+)?)/(rad:[A-Za-z0-9]{10,64})(?:@([A-Za-z0-9_./-]+))?$"
)
_DEFAULT_RADICLE_SEED = "seed.radicle.xyz"
# Public community Radicle seed nodes probed automatically when a bare `rad:<rid>` is not on `seed.radicle.xyz`.
_FALLBACK_RADICLE_SEEDS: tuple[str, ...] = (
    "oak.radicle.garden",
    "iris.radicle.xyz",
    "ash.radicle.garden",
    "maple.radicle.garden",
    "seed.radicle.garden",
)
_VALIDATE_CMD_RE = re.compile(
    r"(?:^|\s)!(?:validate|v)(?:\s+(.*))?$",
    re.IGNORECASE,
)
_ANCHOR_CMD_RE = re.compile(
    r"(?:^|\s)!anchor(?:\s+(.*))?$",
    re.IGNORECASE,
)
_HELP_CMD_RE = re.compile(
    r"^(?:!help|help)$",
    re.IGNORECASE,
)
MAX_CUSTOM_ANCHORS = 10

# --- Rule 1: DMCA / Asset-Policy / Provenance Risk ---
# Grounded in the 28 public Nov-Dec 2026 Take-Two DMCA notices in `github/dmca`:
#   - FAIL: leaked game/console dump/key files, commercial title names, or crediting/linking
#     previously DMCA-removed repos (`VIctory`, `victory-fork`, `Leonida`, `larpcity/larp`, `vodka`).
#   - WARN: non-cited items (prebuilt host binaries/archives, compiled shader blobs, SDK/codename
#     headers, BCPack tables, committed screenshots, single-build `1.0.2.1`/BYOF wording, fork risk).
_DMCA_FAIL_ASSET_EXTS: frozenset[str] = frozenset({
    # Console images, ROMs, dumps & proprietary game asset/audio/video containers
    ".xvd", ".xex", ".iso", ".rom", ".nsp", ".xci", ".cia", ".pkg",
    ".bik", ".bk2", ".rpf", ".dds", ".bnk", ".wem", ".xma", ".fsb", ".usm",
    ".prx", ".sprx", ".self", ".nro", ".nso",
})
_DMCA_WARN_ASSET_EXTS: frozenset[str] = frozenset({
    # Host binaries, archives, compiled shaders & debug dumps (not cited in Nov-Dec 2026 DMCAs -> WARN)
    ".dll", ".exe", ".so", ".dylib", ".lib", ".pdb", ".msi", ".cab",
    ".zip", ".7z", ".rar", ".dmp", ".rdc", ".dxbc", ".dxil", ".cso", ".spv", ".fxc",
    ".fw", ".elf", ".pak", ".vpk", ".wad",
})
_SUSPICIOUS_ASSET_EXTS: frozenset[str] = _DMCA_FAIL_ASSET_EXTS | _DMCA_WARN_ASSET_EXTS
# Clearly benign UI/HUD binary assets (e.g. bitmap font atlases) that are not DMCA/game dumps
_BENIGN_BIN_RE = re.compile(
    r"(?:^|/)(?:font|glyph|atlas|icon|cursor|palette|lut|ui_?font)[^/]*\.bin$",
    re.IGNORECASE,
)
# Hard FAIL path fingerprints: actual keys, bootrom, or game dumps.
_DMCA_FAIL_PATH_RE = re.compile(
    r"(?:^|/)(?:prod\.keys|title\.keys|keyset|bootrom|game_dumps?)",
    re.IGNORECASE,
)
# WARN-only path fingerprints: SDK/codename/header/table names not cited as standalone DMCA grounds.
_DMCA_WARN_PATH_RE = re.compile(
    r"(?:^|/)(?:bios|firmware|bcpack_?tables?|decode_?tables?|"
    r"d3d12_xs\.h|xg_xs\.h|dstorage_xs\.h|acphal|bink2|"
    r"gdkx|scarlett|durango|anaconda|lockhart)",
    re.IGNORECASE,
)
_SUSPICIOUS_PATH_RE = re.compile(
    r"(?:^|/)(?:prod\.keys|title\.keys|keyset|bootrom|bios|firmware|"
    r"bcpack_?tables?|decode_?tables?|d3d12_xs\.h|xg_xs\.h|dstorage_xs\.h|acphal|bink2|"
    r"gdkx|scarlett|durango|anaconda|lockhart|game_dumps?|captures?/[^/]+\.(?:png|jpg|rdc|bin))",
    re.IGNORECASE,
)
# Committed screenshot / capture media files (Take-Two cited in-game screenshots in 3 Dec 2026 DMCAs -> WARN).
_SCREENSHOT_MEDIA_RE = re.compile(
    r"(?:^|/)(?:captures?|screenshots?|media|images|docs)/[^/]+\.(?:png|jpe?g|webp|gif|mp4|webm)$"
    r"|(?:^|/)(?:screenshot|ingame|in[-_]?game|gameplay|preview|demo)[^/]*\.(?:png|jpe?g|webp|gif|mp4|webm)$",
    re.IGNORECASE,
)
# Crediting or linking previously DMCA-removed repos in README / CREDITS / THIRD-PARTY / NOTICE
# (directly cited as the takedown trigger in xcl, kelvaroq, larpcity, flamingo, Copperframe DMCAs -> FAIL 100).
_DMCA_CREDITED_REPO_RE = re.compile(
    r"(?:github\.com/(?:ItsNotRexed/Leonida|Marvisak/VIctory|fxceless/victory-fork|larpcity/larp|skuza-oss/vodka)\b"
    r"|\b(?:modified\s+version\s+of|based\s+on|fork(?:ed)?\s+from|continuation\s+of|built\s+on|derived\s+from|credits?[^.\n]{0,40})\s+"
    r"(?:VIctory|victory-fork|ItsNotRexed/Leonida|Leonida|larpcity/larp|skuza-oss/vodka)\b"
    r"|\b(?:Marvisak/VIctory|ItsNotRexed/Leonida|fxceless/victory-fork|larpcity/larp|skuza-oss/vodka)\b)",
    re.IGNORECASE,
)
_DOC_CREDIT_FILE_RE = re.compile(
    r"(?:^|/)(?:readme|credits?|third[-_]?party|notice|about|acknowledg)[^/]*\.(?:md|txt|rst)$"
    r"|(?:^|/)(?:credits?|third[-_]?party|notice)$",
    re.IGNORECASE,
)
# Exact leaked build version explicitly cited in Take-Two DMCA `2026-12-01-take-two-3.md` -> FAIL (100).
_DMCA_LEAKED_VERSION_RE = re.compile(r"\b1\.0\.2\.1\b")
# Generic 'bring your own files' / single-build wording (corroborating evidence -> WARN).
_SINGLE_BUILD_DMCA_RE = re.compile(
    r"\b(?:bring\s+your\s+own\s+(?:game\s+)?files|from\s+(?:your\s+own\s+copy|files\s+the\s+user\s+supplies)|speciali[sz]ed\s+on\s+one\s+build)\b",
    re.IGNORECASE,
)

# --- Rule 2: Copyleft License Hygiene ---
_COPYLEFT_SPDX_RE = re.compile(r"\b(?:A?L?GPL(?:-[0-9.]+)?)\b", re.IGNORECASE)

# --- Rule 3: Downscaling / Fidelity & FPS Cheats ---
_DOWNSCALE_CHEAT_RE = re.compile(
    r"\b(?:render_scale|resolution_scale|downscale_factor|mip_bias|lod_bias|"
    r"streaming_budget_mb|force_low_res|skip_draw|skip_pass|fake_fps|fps_multiplier)",
    re.IGNORECASE,
)
# Hardcoded negative deviations below console-native Series S/X (0.67 = FSR Quality 1440p->4K, 1.0 = native).
# Flags scales < 0.66 (e.g. 0.50, 0.5, 0.33), force_low_res = true, skip_draw = true, fps_multiplier >= 2.
_HARD_CHEAT_RE = re.compile(
    r"(?:(?:render_scale|resolution_scale|downscale_factor)(?:\s*:\s*[A-Za-z0-9_<>]+)?\s*[:=]\s*0\.(?:[0-5][0-9]*|6[0-5][0-9]*)\b)"
    r"|(?:(?:force_low_res|skip_draw|skip_pass|fake_fps)(?:\s*:\s*[A-Za-z0-9_<>]+)?\s*[:=]\s*true\b)"
    r"|(?:fps_multiplier(?:\s*:\s*[A-Za-z0-9_<>]+)?\s*[:=]\s*[2-9])",
    re.IGNORECASE,
)
# Safe native / console-default / disabled values that must NEVER be penalized as false positives
_SAFE_DEFAULT_RE = re.compile(
    r"[:=]\s*(?:false|none|null|0\.0+f?|0\.66[67]f?|0\.67f?|1\.0+f?|100(?:\.0+)?f?|"
    r"(?:[A-Za-z0-9_:]+::)?(?:Off|Disabled|Native|None))\b",
    re.IGNORECASE,
)

# --- Rule 4: Frame-Gen & Upscaling Defaults ---
_FRAMEGEN_DEFAULT_RE = re.compile(
    r"\b(?:frame_?gen(?:eration)?|fsr3|dlss_?fg|optical_flow|interp_frames|"
    r"upscale_mode|default_upscale)",
    re.IGNORECASE,
)
_FRAMEGEN_ENABLED_RE = re.compile(
    r"(?:default.*true|true.*default|[:=]\s*(?:true|(?:[A-Za-z0-9_:]+::)?(?:Enabled|On|UltraPerformance|Performance))\b)",
    re.IGNORECASE,
)

# --- Rule 5: Mod / Plugin Security & Auto-Detection ---
# Core runner/engine crate suffixes that distinguish a full D3D12/GPU runner from a mod/plugin.
_RUNNER_CRATE_RE = re.compile(
    r"(?:^|/)crates/[a-z0-9_-]+-(?:gpu|hle|shader|vk|d3d12|recomp|runtime|formats|loader|amdgpu|dxil|spirv)\b",
    re.IGNORECASE,
)
_MOD_PATH_RE = re.compile(
    r"(?:^|/)(?:mod\.json|plugin\.json|distribution/|mods/|plugins?/|poc/|install\.(?:py|sh|ps1|bat)$)",
    re.IGNORECASE,
)
_MOD_README_RE = re.compile(
    r"\b(?:mod|mods|mod\s*menu|modmenu|plugin|addon|add-on|bridge|companion|overlay|injector|hook|installer|launcher|utility|wrapper|patcher|script\s*hook|multiplayer|trainer|reshade)\b",
    re.IGNORECASE,
)
_MOD_SLUG_RE = re.compile(
    r"(?:modmenu|mod[-_]?menu|[-_]mod$|^mod[-_]|launcher|trainer|overlay|subtitles|bridge|radio|console|keeper|hook|plugin|addon|multiplayer|duomp)",
    re.IGNORECASE,
)
_RUNNER_README_RE = re.compile(
    r"\b(?:compatibility\s+layer|d3d12(?:\.x)?\s+(?:to|->|→)\s+vulkan|xbox\s+series\s+(?:x|s)\s+(?:emulator|runner|runtime)|recompiler)\b",
    re.IGNORECASE,
)
# Prebuilt executable/library/archive extensions flagged as Security WARN in mod repos (not hard DMCA FAIL).
# Plain-text scripts (`.ps1`, `.sh`, `.bat`, `.py`) are NOT prebuilt binaries — they are sampled & content-scanned.
_MOD_PREBUILT_BINARY_EXTS: frozenset[str] = frozenset({
    ".dll", ".exe", ".so", ".dylib", ".msi", ".cab", ".zip", ".7z", ".rar", ".vbs", ".scr", ".asi",
})
_MOD_DMCA_ASSET_EXTS: frozenset[str] = _SUSPICIOUS_ASSET_EXTS - _MOD_PREBUILT_BINARY_EXTS
# High-risk obfuscated execution / shellcode patterns (Security FAIL, +45).
_MALWARE_OBFUSCATION_RE = re.compile(
    r"(?:eval|exec)\s*\(\s*(?:base64|bytes\.fromhex|codecs\.decode|zlib\.decompress)"
    r"|powershell(?:\.exe)?[^\n]*-(?:enc|encodedcommand)\b"
    r"|Invoke-Expression\b|\bIEX\s*\("
    r"|(?:curl|wget)\s+[^|\n]*\|\s*(?:ba)?sh\b"
    r"|(?:\\x[0-9a-fA-F]{2}){12,}",
    re.IGNORECASE,
)
# Credential / browser / Discord token stealer & keylogger indicators (Security FAIL, +45).
_CREDENTIAL_STEALER_RE = re.compile(
    r"discord\.com/api/webhooks"
    r"|Local\s+Storage[/\\]leveldb"
    r"|Login\s+Data|browser_cookie3|CryptUnprotectData"
    r"|SetWindowsHookEx[^\n]*WH_KEYBOARD"
    r"|\b(?:token_?grabber|steal_?token|keylogger)\b",
    re.IGNORECASE,
)
# Suspicious remote binary fetch or cross-process injection patterns (Security WARN, +20).
# Note: in-process `VirtualAlloc` (normal inline-hook trampoline allocation) is intentionally NOT
# matched here; only cross-process `VirtualAllocEx` / `WriteProcessMemory` / `CreateRemoteThread`.
_REMOTE_EXEC_RE = re.compile(
    r"urllib\.request\.urlretrieve\s*\("
    r"|requests\.get\([^\n]*(?:\.exe|\.dll|\.so|\.sh|\.ps1)"
    r"|subprocess\.(?:Popen|run|call)\([^\n]*(?:curl|wget|powershell)"
    r"|\bVirtualAllocEx\b|\bWriteProcessMemory\b|\bCreateRemoteThread\b|\bLD_PRELOAD\b",
    re.IGNORECASE,
)

# --- Capability / Trust Surface Detection (ELI5 Security) ---
_CAP_NATIVE_CODE_RE = re.compile(
    r'crate-type\s*=\s*\[[^\]]*"(?:cdylib|dylib)"|\bDllMain\b|#\[no_mangle\]|\bextern\s+"(?:system|C)"',
    re.IGNORECASE,
)
_CAP_HOOK_MEM_RE = re.compile(
    r"\b(?:MinHook|detour|retour|VirtualProtect|WriteProcessMemory|ReadProcessMemory|"
    r"SetWindowsHookEx|GetAsyncKeyState|CreateRemoteThread|OpenProcess)\b|ptr::write",
    re.IGNORECASE,
)
_CAP_NETWORK_RE = re.compile(
    r"(?:WinHttp|WinInet)|"
    r"\b(?:reqwest|ureq|httpx|urllib|TcpStream|HttpClient)\b|"
    r"requests\.(?:get|post|put)\s*\(|fetch\s*\(|api\.github\.com/repos/",
    re.IGNORECASE,
)
_CAP_SHELL_RE = re.compile(
    r"\b(?:ShellExecute[AW]?|CreateProcess[AW]?)\b|Command::new\s*\(|"
    r"subprocess\.(?:Popen|run|call|check_output)|os\.system\s*\(",
    re.IGNORECASE,
)
_CAP_HOOK_PATH_RE = re.compile(r"(?:^|/)[^/]*(?:hooks?|inject(?:or)?)\.(?:rs|c|cc|cpp|h|hpp)$", re.IGNORECASE)


def detect_security_capabilities(
    tree_paths: list[str],
    file_contents: dict[str, str],
) -> list[tuple[str, str]]:
    """Detect high-privilege OS/network/memory capabilities so users get an honest ELI5 trust summary."""
    has_native = False
    has_hooks = False
    has_network = False
    has_shell = False
    has_prebuilt = False

    for path in tree_paths:
        low = path.lower()
        if any(low.endswith(ext) for ext in (".asi", ".dll", ".exe", ".so", ".dylib")):
            has_native = True
            has_prebuilt = True
        elif any(low.endswith(ext) for ext in (".msi", ".cab", ".zip", ".7z", ".rar")):
            has_prebuilt = True
        if _CAP_HOOK_PATH_RE.search(path):
            has_hooks = True

    for path, text in file_contents.items():
        low = path.lower()
        if low.endswith((".md", ".txt")):
            continue
        if not has_native and _CAP_NATIVE_CODE_RE.search(text):
            has_native = True
        if not has_hooks and _CAP_HOOK_MEM_RE.search(text):
            has_hooks = True
        if not has_network and _CAP_NETWORK_RE.search(text):
            has_network = True
        if not has_shell and _CAP_SHELL_RE.search(text):
            has_shell = True

    caps: list[tuple[str, str]] = []
    if has_native:
        caps.append(("Native DLL/ASI", "runs unsandboxed inside the process with full OS user privileges"))
    if has_hooks:
        caps.append(("Memory / Hooks", "reads/patches game memory or hooks OS/input APIs"))
    if has_network:
        caps.append(("Outbound Network", "makes outbound HTTP/network calls (e.g. update checks or APIs)"))
    if has_shell:
        caps.append(("Shell / Subprocess", "launches external programs, browser URLs, or shell commands"))
    if has_prebuilt:
        caps.append(("Prebuilt Binaries", "ships compiled binaries in Git that cannot be verified against source"))
    return caps


_CODE_EXTS: frozenset[str] = frozenset({
    ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".lua", ".toml", ".json", ".yaml", ".yml",
    ".py", ".ts", ".js", ".hlsl", ".glsl", ".wgsl", ".slint", ".md", ".sh", ".ps1", ".bat",
})
# Strict source-code extensions for byte-weighted (~LOC) overlap & source-presence checks
_SOURCE_ONLY_EXTS: frozenset[str] = frozenset({
    ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".py", ".ts", ".js",
    ".hlsl", ".glsl", ".wgsl", ".slint", ".go", ".zig", ".cs", ".swift", ".mm", ".m",
})

# Per-channel cooldown (seconds) to protect unauthenticated GitHub API quota (60 req/hr)
CHANNEL_COOLDOWN_SECONDS = 30.0
_MAX_FILES_TO_FETCH = 8
_MAX_FILE_BYTES = 16_384

# Known reference repositories for exact Git blob-SHA codebase overlap / lineage comparison.
# Also dynamically compares against any advertised fork parent (`meta["parent"]["full_name"]`).
# Their file lists are kept in memory until the repository gets a new commit.
REFERENCE_REPOS: tuple[tuple[str, str], ...] = (
    ("VIctory", "Marvisak/VIctory"),
    ("hyphenn", "fxceless/victory-fork"),
    ("Larp", "larpcity/larp"),
    ("Larp-More-Better", "larp-more-better/larp-more-better"),
    ("Vodka", "skuza-oss/vodka"),
    ("Hustler (CoinTosser)", "https://git.gtahub.st/skodar/CoinTosser"),
    ("Vodka Continued", "https://git.gtahub.st/clemesbot1/vodka-continued"),
    ("Darner", "https://git.gtahub.st/TrustNo1/Darner"),
    ("LarpSandwich Native", "https://git.gtahub.st/LarpSandwich/LarpSandwich_Native"),
    ("Leonida", "ItsNotRexed/Leonida"),
    ("xcl", "ivall/xcl"),
    ("Xbox2Windows", "R0Y00/Xbox2Windows"),
    ("TuxBox", "brcly/TuxBox"),
    ("PengVIn", "https://oak.radicle.garden/rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b"),
)

# Finished results are kept in the volume-backed SQLite store. A commit never changes, so nothing
# expires with time: a result is replaced only when one of its inputs changes (see `_SavedRun`).
_RESULT_CACHE_MAX_ENTRIES = 1024


def _digest(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


# Taken from the code itself, so changing a rule or prompt cannot leave old results in use.
# Split into three hashes:
# - `_RULES`: deterministic scanner/DMCA/lineage/compat rules.
# - `_SETTINGS_RULES`: LLM fact-extraction prompt/kinds/tools ONLY (changing `price()` weights
#   never invalidates cached LLM extractions!).
# - `_PRICE_RULES`: pure-Python `default_settings.price` weights; changes trigger instant
#   zero-LLM offline re-pricing (`reprice_cached_fidelity`) across all cached builds.
_RULES = _digest(*(Path(__file__).with_name(n).read_text("utf-8") for n in ("repo_validator.py", "name_scan.py", "anchor_snapshot.py", "git_source.py", "lineage.py", "platform_compat.py")))
_SETTINGS_RULES = _digest(
    json.dumps(default_settings.KINDS, sort_keys=True),
    default_settings._SYSTEM,
    json.dumps(default_settings.TOOLS, sort_keys=True),
    inspect.getsource(default_settings._recheck_prompt),
    inspect.getsource(DeepSeekClient.investigate),
)
_PRICE_RULES = _digest(inspect.getsource(default_settings.price))

# Standard vendored third-party directories excluded from overlap/novelty denominators so
# vendoring large headers/libraries (e.g. Vulkan-Headers, ImGui) cannot dilute a fork into
# appearing overwhelmingly "novel".
_VENDORED_DIR_RE = re.compile(
    r"(?:^|/)(?:third[-_]?party|3rd[-_]?party|vendor|vendored|external|extern|deps|submodules|node_modules)/",
    re.IGNORECASE,
)

# Shader source extensions excluded by default from engine code-lineage & unique-code %
# denominators so decompiled/generated shader dumps (e.g. `shaders/native/*.hlsl`,
# `shaders/native-replace/*.hlsl`) never inflate novel-code % or incentivize shipping dumps.
_SHADER_SOURCE_EXTS: tuple[str, ...] = (
    ".hlsl", ".glsl", ".wgsl", ".metal", ".comp", ".vert", ".frag", ".slang",
)

# Canonical replacement-shader/asset directory patterns and extensions (shared by live audits
# and offline `RepoFacts` recomputation).
_REPLACEMENT_ASSET_DIR_RE = re.compile(
    r"(?:^|/)(?:shader[-_]?replace(?:ments?)?|shaders/(?:native[-_])?replace(?:ments?)?|"
    r"asset[-_]?replace(?:ments?)?|texture[-_]?replace(?:ments?)?|"
    r"replacement[-_]?assets?|replacements|override[-_]?assets?|custom[-_]?shaders?)/",
    re.IGNORECASE,
)
_REPLACEMENT_OVERLAP_DIR_RE = re.compile(
    r"(?:^|/)(?:shader[-_]?replace(?:ments?)?|shaders/(?:(?:native[-_])?replace(?:ments?)?|disabled)|"
    r"asset[-_]?replace(?:ments?)?|texture[-_]?replace(?:ments?)?|"
    r"replacement[-_]?assets?|replacements|override[-_]?assets?|custom[-_]?shaders?)/",
    re.IGNORECASE,
)
_REPLACEMENT_ASSET_EXTS: tuple[str, ...] = (
    ".dxil", ".spv", ".cso", ".dxbc", ".hlsl", ".glsl", ".wgsl", ".metal",
    ".dds", ".ktx", ".ktx2", ".png", ".tga", ".bmp", ".bin",
    ".glb", ".gltf", ".fbx", ".obj", ".mesh",
    ".wem", ".bnk", ".xnb", ".rpf",
)
_REPLACEMENT_IGNORE_PARTS: tuple[str, ...] = (
    "/tests/", "/test/", "/fixtures/", "/testdata/", "/docs/",
)


# Non-runtime source trees (unit/integration tests, benchmarks, examples, fixtures, and UI locale
# translation tables) excluded from unique-code % so only runnable production engine code counts.
_NON_RUNTIME_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|benches|benchmarks?|examples?|fixtures?|testdata|mocks?|"
    r"locales?|i18n|l10n|translations?)/"
    r"|(?:_tests?|\.tests?|\.specs?)\.(?:rs|ts|tsx|js|jsx|mjs|cjs|py|cc|cpp|c|h|hpp|go|zig|cs|swift|mm|m)$"
    r"|(?:^|/)(?:tests?\.rs|test_[^/]+\.py|[^/]+_test\.go)$"
    r"|(?:^|/)(?:i18n|l10n|translations?|locales?)\.(?:rs|ts|js|py)$",
    re.IGNORECASE,
)


def _is_vendored_path(path: str) -> bool:
    return bool(_VENDORED_DIR_RE.search(path))


def _is_overlap_excluded_path(path: str) -> bool:
    # INVARIANT (runnable-engine-only-lineage): exclude vendored third-party libraries, shader
    # dumps, replacement-asset trees, unit/integration test suites, benchmarks/examples, and UI
    # translation dictionaries so unique-code % measures strictly runnable production code.
    lower = path.lower()
    return bool(
        _VENDORED_DIR_RE.search(path)
        or _REPLACEMENT_OVERLAP_DIR_RE.search(path)
        or _NON_RUNTIME_PATH_RE.search(path)
        or lower.endswith(_SHADER_SOURCE_EXTS)
    )


def scan_replacement_assets(tree_paths: Iterable[str]) -> list[tuple[str, str]]:
    """Return `(path, ext)` pairs for tracked prebuilt replacement shader/asset files."""
    replacement_assets: list[tuple[str, str]] = []
    for path in tree_paths:
        lower = path.lower()
        if any(part in f"/{lower}" for part in _REPLACEMENT_IGNORE_PARTS):
            continue
        if not _REPLACEMENT_ASSET_DIR_RE.search(lower):
            continue
        matched_rep_ext = next((ext for ext in _REPLACEMENT_ASSET_EXTS if lower.endswith(ext)), None)
        if matched_rep_ext:
            replacement_assets.append((path, matched_rep_ext))
    return replacement_assets


def build_replacement_asset_finding(replacement_assets: list[tuple[str, str]]) -> Finding | None:
    """Build the canonical parity Finding for tracked replacement shader/asset files."""
    if not replacement_assets:
        return None
    n_rep = len(replacement_assets)
    rep_pts = 25 if n_rep > 150 else (20 if n_rep > 50 else (15 if n_rep > 10 else 5))
    rep_exts = sorted({ext for _, ext in replacement_assets})
    rep_sample = ", ".join(p for p, _ in replacement_assets[:2])
    rep_more = f" (+{n_rep - 2} more)" if n_rep > 2 else ""
    return Finding(
        category="parity",
        severity="FAIL" if rep_pts >= 15 else "WARN",
        location=replacement_assets[0][0],
        detail=(
            f"Ships {n_rep} replacement shader/asset file(s) "
            f"({', '.join(rep_exts)}: {rep_sample}{rep_more}); "
            "substituting prebuilt replacement assets diverges from hardware-accurate translation."
        ),
        points=rep_pts,
    )


def _facts_recompute_digest() -> str:
    """Digest of all offline-recomputable rules (weights, tree rules, lineage, anchor snapshots)."""
    parts = [
        _RULES,
        _PRICE_RULES,
        Path(__file__).with_name("repo_facts.py").read_text("utf-8"),
        Path(__file__).with_name("lineage.py").read_text("utf-8"),
        Path(__file__).with_name("anchor_snapshot.py").read_text("utf-8"),
        inspect.getsource(_is_overlap_excluded_path),
        inspect.getsource(scan_replacement_assets),
        ",".join(_SHADER_SOURCE_EXTS),
        _REPLACEMENT_OVERLAP_DIR_RE.pattern,
        _REPLACEMENT_ASSET_DIR_RE.pattern,
        _NON_RUNTIME_PATH_RE.pattern,
        ",".join(f"{l}:{s}" for l, s in REFERENCE_REPOS),
    ]
    snap_dir = Path(__file__).with_name("anchor_snapshots")
    if snap_dir.is_dir():
        for snap in sorted(snap_dir.glob("*.json.gz")):
            try:
                st = snap.stat()
                parts.append(f"{snap.name}:{st.st_size}:{int(st.st_mtime)}")
            except OSError:
                continue
    return _digest(*parts)


_FACTS_RECOMPUTE_RULES = _facts_recompute_digest()

# Role names (case-insensitive) authorized to invoke `!validate` in any guild.
ALLOWED_VALIDATOR_ROLE_NAMES: frozenset[str] = frozenset({
    "helper",
    "moderator",
    "admin",
    "lead dev",
    "veteran tester",
})
# Roles authorized to add/remove persistent anchor repos (`!anchor add/remove`).
ALLOWED_ANCHOR_ADMIN_ROLE_NAMES: frozenset[str] = frozenset({
    "moderator",
    "admin",
    "lead dev",
})


def has_validator_role(member_role_ids: set[str], guild_role_map: dict[str, str]) -> bool:
    """Return True when any of `member_role_ids` matches an allowed validator role name."""
    for rid in member_role_ids:
        name = (guild_role_map.get(str(rid)) or "").strip().lower()
        if name in ALLOWED_VALIDATOR_ROLE_NAMES:
            return True
    return False


def has_anchor_admin_role(member_role_ids: set[str], guild_role_map: dict[str, str]) -> bool:
    """Return True when any of `member_role_ids` matches a role allowed to manage anchor repos."""
    for rid in member_role_ids:
        name = (guild_role_map.get(str(rid)) or "").strip().lower()
        if name in ALLOWED_ANCHOR_ADMIN_ROLE_NAMES:
            return True
    return False


@dataclass
class Finding:
    """Single rule finding with optional file:line reference."""

    category: str  # dmca | license | parity | framegen
    severity: str  # FAIL | WARN
    location: str
    detail: str
    # True for a finding that sets the DMCA risk to 100 by itself (the game is named).
    max_risk: bool = False
    # Fidelity points this finding costs; None uses the fixed price of its category.
    points: int | None = None
    # DMCA / legal risk points this finding adds (0..95); None uses category/severity default.
    risk_points: int | None = None


@dataclass
class ValidationReport:
    """Structured result of validating a public Git repository."""

    repo: str
    default_branch: str
    license_spdx: str
    files_scanned: int
    tree_entries: int
    findings: list[Finding] = field(default_factory=list)
    error: str = ""
    deep: bool = False
    deep_summary: str = ""
    host: str = "github.com"
    url: str = ""
    source_files: int = 0
    overlap_matches: list[tuple[str, str, int, int, float]] = field(default_factory=list)
    family_breakdown: list[dict[str, Any]] = field(default_factory=list)
    novel_code_pct: float | None = None
    is_mod: bool = False
    security_capabilities: list[tuple[str, str]] = field(default_factory=list)
    dev_mode: bool = False
    remediation: str = ""
    # False when some files could not be read for the game-name check.
    name_scan_complete: bool = True
    # Launch defaults read by the AI: None when they were not or could not be read.
    default_settings: list[default_settings.DefaultSetting] | None = None
    # True once reading them was attempted, so a report can say that it failed.
    settings_attempted: bool = False
    # Non-empty when source code was resolved automatically from a linked mirror or release archive.
    resolved_source: str = ""
    # Fork parent / upstream repository spec reported by the host API (e.g. `owner/repo` or URL).
    parent_spec: str = ""
    # Canonical URL of the mirror target when source was resolved from a different repository.
    resolved_target_spec: str = ""
    # Release binary build provenance (`ci_release`, `manual_releases`, or `source_only`).
    release_provenance: dict[str, Any] = field(default_factory=dict)
    # Whole-repo host OS, GPU vendor, graphics API, upscaler, and VRAM compatibility matrix.
    compatibility: dict[str, Any] = field(default_factory=dict)

    @property
    def overall_status(self) -> str:
        if self.error:
            return "ERROR"
        if any(f.severity == "FAIL" for f in self.findings):
            return "FAIL"
        if any(f.severity == "WARN" for f in self.findings):
            return "WARN"
        return "PASS"

    def category_status(self, category: str) -> str:
        cat_findings = [f for f in self.findings if f.category == category]
        if any(f.severity == "FAIL" for f in cat_findings):
            return "FAIL"
        if cat_findings:
            return "WARN"
        return "PASS"

    @property
    def fidelity_score(self) -> int:
        """Hardware fidelity score starting at 100, deducting for negative deviations from HW defaults.

        Deductions (clamped to [0, 100]):
        - Frame-gen / upscaling enabled by default (`framegen` FAIL): -25 each (cap -50)
        - Frame-gen / upscaling knob (`framegen` WARN): -5 each (cap -15)
        - Hardcoded downscale / FPS cheat (`parity` FAIL): -20 each (cap -60)
        - Potential downscale / budget / LOD clamp (`parity` WARN): -10 each (cap -40)
        - Launch defaults read by the AI: the price in `default_settings.price`, no cap
        """
        priced = sum(f.points for f in self.findings if f.points is not None)
        fg_fail = min(50, 25 * sum(1 for f in self.findings if f.points is None and f.category == "framegen" and f.severity == "FAIL"))
        fg_warn = min(15, 5 * sum(1 for f in self.findings if f.points is None and f.category == "framegen" and f.severity == "WARN"))
        par_fail = min(60, 20 * sum(1 for f in self.findings if f.points is None and f.category == "parity" and f.severity == "FAIL"))
        par_warn = min(40, 10 * sum(1 for f in self.findings if f.points is None and f.category == "parity" and f.severity == "WARN"))
        return max(0, 100 - (fg_fail + fg_warn + par_fail + par_warn + priced))

    @property
    def fidelity_unverified(self) -> str:
        """Why a clean fidelity score would prove nothing, or an empty string."""
        if not self.settings_attempted or self.fidelity_score < 100:
            return ""
        if any(s.unsettled for s in self.default_settings or []):
            return "A possible reduction could not be confirmed"
        if self.default_settings:
            return ""
        return "Launch settings could not be read" if self.default_settings is None else "No launch quality settings found"

    @property
    def dmca_risk_score(self) -> int:
        """DMCA / legal risk score from 0 (clean-room zero risk) to 100 (proven DMCA takedown trigger).

        INVARIANT:
        - `100` (`max_risk=True`, `FAIL`) is reserved for items proven to trigger real DMCA
          takedowns in `github/dmca`: naming the commercial game, citing the leaked build version
          (`1.0.2.1`), or crediting/linking previously DMCA-removed upstream repos.
        - Everything else uses tiered `risk_points` weights capped at `95`:
          * Critical leaked game/console asset or keys (`FAIL`): +60
          * High corroborating committed screenshots (`WARN`): +35
          * Elevated BYOF / single-build setup wording (`WARN`): +25
          * Moderate license/copyleft conflict (`license FAIL`): +25
          * Low-moderate BCPack decode table (`WARN`): +20
          * Low SDK/codename header path (`WARN`): +15
          * Minimal grouped prebuilt binaries/shaders or opaque `.bin` (`WARN`): +10
        """
        if any(f.max_risk for f in self.findings):
            return 100
        total = 0
        for f in self.findings:
            if f.category == "dmca":
                if f.risk_points is not None:
                    total += f.risk_points
                else:
                    total += 35 if f.severity == "FAIL" else 15
            elif f.category == "license" and f.severity == "FAIL":
                total += f.risk_points if f.risk_points is not None else 25
        return min(95, total)

    @property
    def security_risk_score(self) -> int:
        """Security / malware risk score for mods/plugins (0 = clean, 100 = high risk).

        Additions (clamped to [0, 100]):
        - High-risk malware/obfuscation/credential-stealer pattern (`security` FAIL): +45 each
        - Capability/trust/prebuilt-binary/hook warning (`security` WARN): +20 each (capped at 40
          so legitimate native hook mods stay in yellow WARN rather than red 100/100 malware)
        """
        sec_fail = 45 * sum(1 for f in self.findings if f.category == "security" and f.severity == "FAIL")
        sec_warn = min(40, 20 * sum(1 for f in self.findings if f.category == "security" and f.severity == "WARN"))
        return min(100, sec_fail + sec_warn)


def _validation_report_to_dict(report: ValidationReport) -> dict[str, Any]:
    """Serialize a validation report for the persistent SQLite cache."""
    return {
        "repo": report.repo,
        "default_branch": report.default_branch,
        "license_spdx": report.license_spdx,
        "files_scanned": report.files_scanned,
        "tree_entries": report.tree_entries,
        "findings": [
            {
                "category": f.category,
                "severity": f.severity,
                "location": f.location,
                "detail": f.detail,
                "max_risk": f.max_risk,
                "points": f.points,
                "risk_points": f.risk_points,
            }
            for f in report.findings
        ],
        "error": report.error,
        "deep": report.deep,
        "deep_summary": report.deep_summary,
        "host": report.host,
        "url": report.url,
        "source_files": report.source_files,
        "overlap_matches": [list(m) for m in report.overlap_matches],
        "family_breakdown": [dict(s) for s in report.family_breakdown],
        "novel_code_pct": report.novel_code_pct,
        "is_mod": report.is_mod,
        "security_capabilities": [list(c) for c in report.security_capabilities],
        "dev_mode": report.dev_mode,
        "remediation": report.remediation,
        "name_scan_complete": report.name_scan_complete,
        "default_settings": (
            [
                {
                    "kind": s.kind,
                    "name": s.name,
                    "shown": s.shown,
                    "effect": s.effect,
                    "points": s.points,
                    "location": s.location,
                    "why": s.why,
                    "unsettled": s.unsettled,
                    "judged": s.judged,
                    "quotes": list(s.quotes),
                    "value": s.value,
                }
                for s in report.default_settings
            ]
            if report.default_settings is not None
            else None
        ),
        "settings_attempted": report.settings_attempted,
        "resolved_source": report.resolved_source,
        "parent_spec": report.parent_spec,
        "resolved_target_spec": report.resolved_target_spec,
        "release_provenance": dict(report.release_provenance or {}),
        "compatibility": dict(report.compatibility or {}),
    }


def _validation_report_from_dict(data: dict[str, Any]) -> ValidationReport:
    """Rebuild a ValidationReport from cached JSON, keeping typed nested values."""
    findings = [
        Finding(
            category=str(item.get("category") or ""),
            severity=str(item.get("severity") or ""),
            location=str(item.get("location") or ""),
            detail=str(item.get("detail") or ""),
            max_risk=bool(item.get("max_risk")),
            points=int(item["points"]) if item.get("points") is not None else None,
            risk_points=int(item["risk_points"]) if item.get("risk_points") is not None else None,
        )
        for item in (data.get("findings") or [])
        if isinstance(item, dict)
    ]
    raw_settings = data.get("default_settings")
    settings_list: list[default_settings.DefaultSetting] | None = None
    if isinstance(raw_settings, list):
        settings_list = [
            default_settings.DefaultSetting(
                kind=str(item.get("kind") or ""),
                name=str(item.get("name") or ""),
                shown=str(item.get("shown") or ""),
                effect=str(item.get("effect") or ""),
                points=int(item.get("points") or 0),
                location=str(item.get("location") or ""),
                why=str(item.get("why") or ""),
                unsettled=bool(item.get("unsettled")),
                judged=bool(item.get("judged", True)),
                quotes=[str(q) for q in (item.get("quotes") or [])],
                value=float(item["value"]) if item.get("value") is not None else None,
            )
            for item in raw_settings
            if isinstance(item, dict)
        ]
    overlap = [
        (str(m[0]), str(m[1]), int(m[2]), int(m[3]), float(m[4]))
        for m in (data.get("overlap_matches") or [])
        if isinstance(m, list) and len(m) == 5
    ]
    capabilities = [
        (str(c[0]), str(c[1]))
        for c in (data.get("security_capabilities") or [])
        if isinstance(c, list) and len(c) == 2
    ]
    family_breakdown = [
        dict(s)
        for s in (data.get("family_breakdown") or [])
        if isinstance(s, dict) and s.get("id")
    ]
    return ValidationReport(
        repo=str(data.get("repo") or ""),
        default_branch=str(data.get("default_branch") or ""),
        license_spdx=str(data.get("license_spdx") or ""),
        files_scanned=int(data.get("files_scanned") or 0),
        tree_entries=int(data.get("tree_entries") or 0),
        findings=findings,
        error=str(data.get("error") or ""),
        deep=bool(data.get("deep")),
        deep_summary=str(data.get("deep_summary") or ""),
        host=str(data.get("host") or "github.com"),
        url=str(data.get("url") or ""),
        source_files=int(data.get("source_files") or 0),
        overlap_matches=overlap,
        family_breakdown=family_breakdown,
        novel_code_pct=float(data["novel_code_pct"]) if data.get("novel_code_pct") is not None else None,
        is_mod=bool(data.get("is_mod")),
        security_capabilities=capabilities,
        dev_mode=bool(data.get("dev_mode")),
        remediation=str(data.get("remediation") or ""),
        name_scan_complete=bool(data.get("name_scan_complete", True)),
        default_settings=settings_list,
        settings_attempted=bool(data.get("settings_attempted")),
        resolved_source=str(data.get("resolved_source") or ""),
        parent_spec=str(data.get("parent_spec") or ""),
        resolved_target_spec=str(data.get("resolved_target_spec") or ""),
        release_provenance=dict(data["release_provenance"]) if isinstance(data.get("release_provenance"), dict) else {},
        compatibility=dict(data["compatibility"]) if isinstance(data.get("compatibility"), dict) else {},
    )


def upstream_specs_from_report(report: ValidationReport) -> list[str]:
    """Return deduplicated upstream repository specs identified during validation.

    Includes the host-advertised fork parent (`parent_spec`) and every anchor/upstream slug
    recorded in `overlap_matches` (e.g. `fxceless/victory-fork`, `brcly/TuxBox`), excluding
    the validated repository itself.
    """
    seen: set[str] = set()
    self_slug = (report.repo or "").strip().lower().rstrip("/")
    out: list[str] = []

    def _add(raw: str) -> None:
        spec = (raw or "").strip().rstrip("/")
        if not spec:
            return
        norm = spec.lower()
        if norm == self_slug or norm in seen:
            return
        seen.add(norm)
        out.append(spec)

    _add(report.parent_spec)
    _add(report.resolved_target_spec)
    for match in report.overlap_matches or ():
        if len(match) >= 2:
            _add(str(match[1]))
    return out


def _git_source(spec: str) -> tuple[str, str]:
    """(git address, short name) of a comparison repository given in any accepted form."""
    rad = _RADICLE_SPEC_RE.match(spec) or _RADICLE_APP_RE.match(spec) or _RADICLE_SEED_RE.match(spec)
    if rad:
        return f"https://{rad.group(1).lower()}/{rad.group(2).removeprefix('rad:')}.git", rad.group(2)
    custom = _GITLAB_URL_RE.match(spec) or _CUSTOM_HOST_RE.match(spec)
    host, slug = (custom.group(1).lower(), custom.group(2)) if custom else ("github.com", spec)
    slug = slug.rstrip("/").removesuffix(".git")
    return f"https://{host}/{slug}.git", slug


@dataclass
class _Anchor:
    """One version of a repository that others are compared with."""

    source: GitRepo | anchor_snapshot.AnchorSnapshot
    slug: str
    commit: str
    shas: set[str]
    paths: dict[str, str]  # normalized path -> path


@dataclass
class _SavedRun:
    """A stored result and everything it was made from.

    INVARIANT: it is shown again only when every input is unchanged and nothing was left unfinished.
    Otherwise the check runs again and takes over the AI parts that are still valid.
    """

    report: ValidationReport
    source_shas: dict[str, str]  # source path -> Git blob SHA
    unfinished: list[str]  # parts that failed or could not be settled
    rules: str
    settings_rules: str
    settings_files: str  # digest of the paths the settings reader could see
    anchors: dict[str, str]  # comparison repository -> commit it was compared at, "" when it was not
    meta: str  # repository details that can change without a commit; "" when they were not available


@dataclass
class _Run:
    """One validation in progress."""

    cache_key: str = ""
    scope_key: str = ""
    head_sha: str = ""
    meta: str = ""
    saved: _SavedRun | None = None
    anchors: dict[str, str] = field(default_factory=dict)
    problems: set[str] = field(default_factory=set)


def _settings_done(report: ValidationReport) -> bool:
    """False when reading the launch settings failed or left a possible reduction open."""
    return not report.settings_attempted or (
        report.default_settings is not None and not any(s.unsettled for s in report.default_settings)
    )


def _audit_inputs(report: ValidationReport) -> tuple[Any, ...]:
    """What the written AI summary is based on; the same input needs no new summary."""
    return (
        report.findings, report.overlap_matches, report.novel_code_pct, report.security_capabilities,
        report.license_spdx, report.files_scanned, report.default_settings,
    )


# Start of the text shown when the AI summary failed; such a summary is never reused.
_AUDIT_FAILED_PREFIX = "Deep AI audit"


@dataclass(frozen=True)
class ValidateOptions:
    """Parsed `!validate` command flags and normalized repository spec."""

    repo: str
    deep: bool = False
    mode: str = "auto"  # "auto" | "mod" | "runner"
    dev: bool = False


def parse_validate_options(
    content: str,
    bot_user_id: str = "",
    *,
    require_mention: bool = False,
) -> ValidateOptions | None:
    """Extract `ValidateOptions(repo, deep, mode, dev)` from `@bot !validate [--dev] [--mod|--runner] <repo>`."""
    text = (content or "").strip()
    if not text:
        return None

    mentioned = bool(
        (bot_user_id and (f"<@{bot_user_id}>" in text or f"<@!{bot_user_id}>" in text))
        or re.match(r"^@axion\b", text, re.IGNORECASE)
    )
    if require_mention and not mentioned:
        return None

    cleaned = re.sub(r"<@!?\d+>", "", text)
    cleaned = re.sub(r"^@axion\b[:,]?\s*", "", cleaned.strip(), flags=re.IGNORECASE).strip()
    m = _VALIDATE_CMD_RE.search(cleaned)
    if not m:
        return None

    tokens = [tok.strip().strip("<>`\"'") for tok in (m.group(1) or "").split() if tok.strip()]
    is_deep = False
    mode = "auto"
    is_dev = False
    repo_token = ""
    for tok in tokens:
        low = tok.lower()
        if low in ("--deep", "-d", "deep"):
            is_deep = True
        elif low in ("--mod", "-m", "mod"):
            mode = "mod"
        elif low in ("--runner", "-r", "runner"):
            mode = "runner"
        elif low in ("--dev", "dev"):
            is_dev = True
        elif not repo_token:
            repo_token = tok

    if not repo_token:
        return ValidateOptions(repo="", deep=is_deep, mode=mode, dev=is_dev)

    # Forgiving URL normalization:
    # - Strip query strings (`?tab=...`), fragments (`#readme`), and trailing punctuation.
    # - Decode percent-encoded path tokens (`rad%3Az3Lp...` copied from `radicle.network` address bars).
    # - Prepend `https://` for schemeless host URLs (`github.com/a/b`, `codeberg.org/a/b`,
    #   `www.github.com/a/b`, `codefloe.com/a/b`, `radicle.network/nodes/...`, etc.).
    # - Normalize `www.github.com` / `www.gitlab.com` and strip common browser subpages
    #   (`/releases/...`, `/issues`, `/pulls`, `/commits/...`, `/blob/...`, `/actions`, `/wiki`).
    repo_token = unquote(repo_token.split("#", 1)[0].split("?", 1)[0]).rstrip("/.,;)")
    if not re.match(r"^(?:https?://|radicle://|rad:)", repo_token, re.IGNORECASE):
        first_seg = repo_token.split("/", 1)[0]
        if "/" in repo_token and "." in first_seg and not first_seg.startswith("."):
            repo_token = f"https://{repo_token}"
    repo_token = re.sub(r"^https?://www\.(github\.com|gitlab\.com)/", r"https://\1/", repo_token, flags=re.IGNORECASE)
    if re.match(r"^https?://", repo_token, re.IGNORECASE):
        if "/nodes/" in repo_token:
            # Strip Radicle web-explorer subpages (`/patches`, `/issues`, `/commits`, `/activity`, `/remotes`)
            # so pasting any tab from `radicle.network/nodes/<seed>/rad:...` resolves cleanly.
            repo_token = re.sub(
                r"(/nodes/[^/]+/rad:[A-Za-z0-9]{10,64})/(?:patches|issues|commits|commit|activity|remotes|history|blobs)(?:/.*)?$",
                r"\1",
                repo_token,
                flags=re.IGNORECASE,
            )
        else:
            repo_token = re.sub(
                r"/(?:-/)?(?:releases|issues|pulls|pull|merge_requests|actions|commits|commit|wiki|tags|branches|packages|blob|raw)(?:/.*)?$",
                "",
                repo_token,
                flags=re.IGNORECASE,
            )

    # Accept Radicle explorer/seed/RID links, GitHub `owner/repo[@branch]`,
    # or `https://<forgejo-or-gitea-host>/owner/repo[/src/branch/<branch>]`.
    rad_app = _RADICLE_APP_RE.match(repo_token)
    if rad_app:
        seed, rid, ref = rad_app.group(1).lower(), rad_app.group(2), (rad_app.group(3) or "").strip("/")
        base = f"radicle://{seed}/{rid}"
        return ValidateOptions(repo=f"{base}@{ref}" if ref else base, deep=is_deep, mode=mode, dev=is_dev)
    rad_seed = _RADICLE_SEED_RE.match(repo_token)
    if rad_seed:
        seed, rid, ref = rad_seed.group(1).lower(), rad_seed.group(2), (rad_seed.group(3) or "").strip("/")
        base = f"radicle://{seed}/{rid}"
        return ValidateOptions(repo=f"{base}@{ref}" if ref else base, deep=is_deep, mode=mode, dev=is_dev)
    rad_uri = _RADICLE_URI_RE.match(repo_token)
    if rad_uri:
        rid, ref = rad_uri.group(1), (rad_uri.group(2) or "").strip("/")
        base = f"radicle://{_DEFAULT_RADICLE_SEED}/{rid}"
        return ValidateOptions(repo=f"{base}@{ref}" if ref else base, deep=is_deep, mode=mode, dev=is_dev)
    rad_spec = _RADICLE_SPEC_RE.match(repo_token)
    if rad_spec:
        return ValidateOptions(repo=repo_token, deep=is_deep, mode=mode, dev=is_dev)
    gh_match = _GH_SLUG_RE.match(repo_token)
    if gh_match:
        slug = gh_match.group(1).rstrip("/")
        branch = (gh_match.group(2) or "").strip("/")
        if slug.endswith(".git"):
            slug = slug[:-4]
        return ValidateOptions(repo=f"{slug}@{branch}" if branch else slug, deep=is_deep, mode=mode, dev=is_dev)
    # GitLab URLs (known GitLab hosts or explicit `/-/tree/` branch syntax; supports subgroups).
    gl_match = _GITLAB_URL_RE.match(repo_token)
    if gl_match and (_is_gitlab_host(gl_match.group(1)) or "/-/tree/" in repo_token):
        host = gl_match.group(1).lower()
        slug = gl_match.group(2).rstrip("/")
        branch = (gl_match.group(3) or "").strip("/")
        if slug.endswith(".git"):
            slug = slug[:-4]
        base = f"https://{host}/{slug}"
        return ValidateOptions(repo=f"{base}@{branch}" if branch else base, deep=is_deep, mode=mode, dev=is_dev)
    custom_match = _CUSTOM_HOST_RE.match(repo_token)
    if custom_match:
        host = custom_match.group(1).lower()
        slug = custom_match.group(2).rstrip("/")
        branch = (custom_match.group(3) or "").strip("/")
        if slug.endswith(".git"):
            slug = slug[:-4]
        base = f"https://{host}/{slug}"
        return ValidateOptions(repo=f"{base}@{branch}" if branch else base, deep=is_deep, mode=mode, dev=is_dev)
    return ValidateOptions(repo="", deep=is_deep, mode=mode, dev=is_dev)


def parse_validate_request(
    content: str,
    bot_user_id: str = "",
    *,
    require_mention: bool = False,
) -> tuple[str, bool, str] | None:
    """Backward-compatible wrapper returning `(repo_spec, is_deep, mode)` (or `None`)."""
    opts = parse_validate_options(content, bot_user_id, require_mention=require_mention)
    return None if opts is None else (opts.repo, opts.deep, opts.mode)


def parse_validate_args(
    content: str,
    bot_user_id: str = "",
    *,
    require_mention: bool = False,
) -> tuple[str, bool] | None:
    """Backward-compatible wrapper returning `(repo_spec, is_deep)` (or `None`)."""
    parsed = parse_validate_request(content, bot_user_id, require_mention=require_mention)
    return None if parsed is None else (parsed[0], parsed[1])


def parse_validate_command(
    content: str,
    bot_user_id: str = "",
    *,
    require_mention: bool = False,
) -> str | None:
    """Backward-compatible wrapper returning only `owner/repo` (or `""` / `None`)."""
    parsed = parse_validate_args(content, bot_user_id, require_mention=require_mention)
    return None if parsed is None else parsed[0]


def parse_anchor_args(
    content: str,
    bot_user_id: str = "",
    *,
    require_mention: bool = False,
) -> tuple[str, str, str] | None:
    """Parse `@bot !anchor <add|remove|list> [label] [owner/repo]`.

    Returns `(action, label, repo_slug)` where `action` is `"list"`, `"add"`, `"remove"`, or `"help"`.
    For `add`, accepts either `!anchor add <label> <owner/repo>` or `!anchor add <owner/repo>`
    (which auto-derives `label` from the repo name).
    """
    text = (content or "").strip()
    if not text:
        return None
    mentioned = bool(
        (bot_user_id and (f"<@{bot_user_id}>" in text or f"<@!{bot_user_id}>" in text))
        or re.match(r"^@axion\b", text, re.IGNORECASE)
    )
    if require_mention and not mentioned:
        return None
    cleaned = re.sub(r"<@!?\d+>", "", text)
    cleaned = re.sub(r"^@axion\b[:,]?\s*", "", cleaned.strip(), flags=re.IGNORECASE).strip()
    m = _ANCHOR_CMD_RE.search(cleaned)
    if not m:
        return None

    tokens = [tok.strip().strip("<>`\"'") for tok in (m.group(1) or "").split() if tok.strip()]
    if not tokens:
        return ("help", "", "")
    sub = tokens[0].lower()
    if sub in ("list", "ls"):
        return ("list", "", "")
    if sub in ("remove", "rm", "del", "delete"):
        return ("remove", tokens[1] if len(tokens) >= 2 else "", "")
    if sub == "add":
        # Reuse `parse_validate_args` so anchors accept GitHub, GitLab, Forgejo/Gitea, and Radicle URLs.
        def _normalize_anchor(raw_tok: str) -> str:
            parsed = parse_validate_args(f"!validate {raw_tok}")
            if not parsed or not parsed[0]:
                return ""
            return parsed[0].split("@", 1)[0]

        if len(tokens) == 2:
            spec = _normalize_anchor(tokens[1])
            if not spec:
                return ("add", "", "")
            label = spec.rstrip("/").rsplit("/", 1)[-1][:32]
            return ("add", label, spec)
        if len(tokens) >= 3:
            label = re.sub(r"[^A-Za-z0-9_.-]", "", tokens[1])[:32]
            spec = _normalize_anchor(tokens[2])
            if not label or not spec:
                return ("add", "", "")
            return ("add", label, spec)
        return ("add", "", "")
    return ("help", "", "")


def is_help_command(
    content: str,
    bot_user_id: str = "",
    *,
    require_mention: bool = False,
) -> bool:
    """True when `content` invokes `@Axion !help` (or bare `!help` in home guild/DMs)."""
    text = (content or "").strip()
    if not text:
        return False
    mentioned = bool(
        (bot_user_id and (f"<@{bot_user_id}>" in text or f"<@!{bot_user_id}>" in text))
        or re.match(r"^@axion\b", text, re.IGNORECASE)
    )
    if require_mention and not mentioned:
        return False
    cleaned = re.sub(r"<@!?\d+>", "", text)
    cleaned = re.sub(r"^@axion\b[:,]?\s*", "", cleaned.strip(), flags=re.IGNORECASE).strip()
    if require_mention:
        return bool(_HELP_CMD_RE.match(cleaned))
    return cleaned.lower() == "!help"


def parse_lineage_command(
    content: str,
    bot_user_id: str = "",
    *,
    require_mention: bool = False,
) -> str | None:
    """Parse `!lineage [repo_or_url]` (with `@Axion` mention when required).

    Returns:
        - `None` if `content` is not a `!lineage` command (or lacks mention when required).
        - `""` if `!lineage` was called with no argument (show usage).
        - The cleaned `<repo_or_url>` token otherwise.
    """
    text = (content or "").strip()
    if not text:
        return None
    mentioned = bool(
        (bot_user_id and (f"<@{bot_user_id}>" in text or f"<@!{bot_user_id}>" in text))
        or re.match(r"^@axion\b", text, re.IGNORECASE)
    )
    if require_mention and not mentioned:
        return None
    cleaned = re.sub(r"<@!?\d+>", "", text)
    cleaned = re.sub(r"^@axion\b[:,]?\s*", "", cleaned.strip(), flags=re.IGNORECASE).strip()
    m = re.match(r"^!lineage(?:\s+(.*))?$", cleaned, re.IGNORECASE)
    if not m:
        return None
    arg = (m.group(1) or "").strip()
    if arg:
        # Strip Discord/Fluxer angle-bracket auto-link wrappers (`<https://...>`)
        if arg.startswith("<") and arg.endswith(">"):
            arg = arg[1:-1].strip()
        arg = arg.split()[0]
    return arg


LINEAGE_PICKER_EMOJIS: tuple[str, ...] = (
    "\U0001f1e6",  # 🇦
    "\U0001f1e7",  # 🇧
    "\U0001f1e8",  # 🇨
    "\U0001f1e9",  # 🇩
    "\U0001f1ea",  # 🇪
    "\U0001f1eb",  # 🇫
    "\U0001f1ec",  # 🇬
    "\U0001f1ed",  # 🇭
)


def match_lineage_candidates(
    query: str,
    all_mat: dict[str, dict[str, Any]],
    *,
    canonical_hint: str = "",
    limit: int = len(LINEAGE_PICKER_EMOJIS),
) -> tuple[list[str], bool]:
    """Rank materialized `repo_id` candidates matching `query` (exact, partial, or fuzzy).

    Returns `(repo_ids, is_exact)` where `is_exact` is True when a single unambiguous exact match
    was found (full canonical ID, unique `owner/repo` suffix, or unique repo short-name).
    """
    from difflib import SequenceMatcher

    q_raw = (query or "").strip().strip("/")
    q_low = q_raw.lower()
    if not q_low or not all_mat:
        return [], False

    # 1. Direct canonical exact match
    hint_low = (canonical_hint or "").strip().lower()
    if hint_low and hint_low in all_mat:
        return [hint_low], True
    if q_low in all_mat:
        return [q_low], True

    # Normalize each candidate into (repo_id, owner_repo, short_name)
    entries: list[tuple[str, str, str]] = []
    for rid in all_mat:
        rid_l = rid.lower().strip("/")
        parts = rid_l.split("/")
        short = parts[-1] if parts else rid_l
        owner_repo = "/".join(parts[-2:]) if len(parts) >= 2 else rid_l
        entries.append((rid, owner_repo, short))

    # 2. Exact `owner/repo` suffix match (unambiguous if 1)
    if "/" in q_low:
        exact_or = [rid for rid, owner_repo, _ in entries if owner_repo == q_low or rid.lower().endswith("/" + q_low)]
        if len(exact_or) == 1:
            return exact_or, True
        if len(exact_or) > 1:
            return sorted(exact_or)[:limit], False

    # 3. Ranked partial + fuzzy match (exact short-name ranks first, while still surfacing family forks/variants)
    # Lower tier tuple sorts first: (tier, -ratio, len(short), rid)
    scored: dict[str, tuple[int, float, int, str]] = {}
    for rid, owner_repo, short in entries:
        rid_l = rid.lower()
        if short == q_low:
            scored[rid] = (0, -1.0, len(short), rid)
        elif short.startswith(q_low):
            scored[rid] = (1, -len(q_low) / max(len(short), 1), len(short), rid)
        elif q_low in short:
            scored[rid] = (2, -len(q_low) / max(len(short), 1), len(short), rid)
        elif q_low in owner_repo or q_low in rid_l:
            scored[rid] = (3, -len(q_low) / max(len(owner_repo), 1), len(owner_repo), rid)
        else:
            ratio_short = SequenceMatcher(None, q_low, short).ratio()
            ratio_or = SequenceMatcher(None, q_low, owner_repo).ratio()
            best_r = max(ratio_short, ratio_or)
            if best_r >= 0.58:
                scored[rid] = (4, -best_r, len(short), rid)

    ranked = [rid for rid, _ in sorted(scored.items(), key=lambda kv: kv[1])[:limit]]
    return ranked, False


def format_lineage_picker_message(
    query: str,
    author_id: str,
    candidates: list[tuple[str, str, str, dict[str, Any]]],
) -> str:
    """Format the reaction-selection prompt for ambiguous `!lineage` queries.

    Each tuple in `candidates` is `(emoji, repo_id, display_repo, mat_summary)`.
    """
    lines = [
        f"<@{author_id}> Multiple repositories match **`{query}`** — click a reaction below to view its lineage:"
    ]
    for emoji, rid, display_repo, mat in candidates:
        label = strip_repo_source_label(display_repo or rid) or rid
        novel_pct = mat.get("novel_pct")
        novel_bit = f" — `{float(novel_pct):.1f}%` novel" if novel_pct is not None else ""
        lines.append(f"{emoji} **{label}**{novel_bit}")
    return "\n".join(lines)


def format_lineage_embed(
    mat: dict[str, Any],
    *,
    display_repo: str = "",
    repo_url: str = "",
    report_url: str = "",
    preds: list[Any] | None = None,
    succs: list[Any] | None = None,
) -> dict[str, Any]:
    """Build a focused Fluxer rich embed for `!lineage` from a `materialized_builds` row."""
    from .provenance.constants import MINOR_SLICE_FOLD_PCT

    repo_id = str(mat.get("repo_id") or "")
    title = strip_repo_source_label(display_repo or repo_id) or "Repository Lineage"
    denom_tok = int(mat.get("denom_tokens") or 0)
    novel_tok = int(mat.get("novel_tokens") or 0)
    novel_pct = round(float(mat.get("novel_pct") or 0.0), 1)
    lineage_state = str(mat.get("lineage_state") or "independent")
    primary_parent = strip_repo_source_label(str(mat.get("primary_parent_repo_id") or ""))
    commit_sha = str(mat.get("commit_sha") or "")
    fp_ver = mat.get("fp_version") or ""

    # Fold `< 0.5%` co-origin/horizontal dust slices into `Minor shared` for parity with builds.dumawtf.com.
    # INVARIANT (original-slice-id): `axion-provenance.db` emits the novel slice as `id="original", role="original"`.
    # INVARIANT (no-source-exposure-in-chat): strip all git host prefixes (`github.com/`, `git.gtahub.st/`,
    # `git.larpcity.xyz/`, `codefloe.com/`, `rad:...`) and merge duplicate `Developer/Name` slices.
    _NOVEL_KEYS = frozenset({"novel", "original"})
    raw_slices = [s for s in (mat.get("slices") or []) if isinstance(s, dict)]
    merged_by_key: dict[str, dict[str, Any]] = {}
    minor_pct = 0.0
    minor_tok = 0
    for sl in raw_slices:
        sid = str(sl.get("id") or "")
        role = str(sl.get("role") or "horizontal")
        is_novel_slice = (sid in _NOVEL_KEYS) or (role in _NOVEL_KEYS)
        tok = int(sl.get("tokens") or 0)
        pct = (100.0 * tok / denom_tok) if (tok > 0 and denom_tok > 0) else float(sl.get("pct") or 0.0)
        if sid == "minor_shared" or role in ("minor", "horizontal_minor"):
            minor_pct += pct
            minor_tok += tok
        elif (not is_novel_slice) and role != "primary" and pct < MINOR_SLICE_FOLD_PCT:
            minor_pct += pct
            minor_tok += tok
        else:
            raw_lbl = str(sl.get("label") or sid)
            clean_lbl = "Novel (Not in Tracked Corpus)" if is_novel_slice else (strip_repo_source_label(raw_lbl) or raw_lbl)
            mkey = "novel" if is_novel_slice else clean_lbl.lower()
            if mkey in merged_by_key:
                merged_by_key[mkey]["tokens"] += tok
                merged_by_key[mkey]["pct"] += pct
                if role == "primary":
                    merged_by_key[mkey]["role"] = "primary"
            else:
                merged_by_key[mkey] = {
                    "id": "novel" if is_novel_slice else sid,
                    "label": clean_lbl,
                    "role": "novel" if is_novel_slice else role,
                    "tokens": tok,
                    "pct": pct,
                }
    display_slices: list[dict[str, Any]] = list(merged_by_key.values())
    if minor_pct >= 0.05:
        display_slices.append(
            {
                "id": "minor_shared",
                "label": "Minor shared",
                "role": "minor",
                "tokens": minor_tok,
                "pct": minor_pct,
            }
        )
    # Sort: novel first, then primary, then descending pct.
    display_slices.sort(
        key=lambda s: (
            0 if s["id"] == "novel" else (1 if s["role"] == "primary" else 2),
            -float(s["pct"]),
        )
    )

    def _bar(pct_val: float, width: int = 12) -> str:
        filled = max(0, min(width, int(round(pct_val / 100.0 * width))))
        return "█" * filled + "░" * (width - filled)

    comp_lines: list[str] = []
    for sl in display_slices[:10]:
        pct_v = float(sl["pct"])
        if pct_v < 0.05 and sl["id"] != "novel":
            continue
        role_tag = f" *({sl['role'].replace('_', ' ')})*" if sl["role"] not in ("novel", "minor") else ""
        comp_lines.append(f"`{_bar(pct_v)}` **{pct_v:5.1f}%** — **{sl['label']}**{role_tag}")
    if not comp_lines:
        comp_lines.append(
            "No indexed source tokens yet (archived/DMCA or metadata-only entry)."
            if denom_tok == 0
            else "No token attribution slices recorded."
        )

    state_label = lineage_state.replace("_", " ")
    if denom_tok > 0:
        summary_parts = [
            f"**Novel Code:** `{novel_pct:.1f}%`",
            f"(`{novel_tok:,}` / `{denom_tok:,}` tokens)",
            f"· **State:** `{state_label}`",
        ]
    else:
        summary_parts = [f"**Novel Code:** `unindexed` (`0` tokens)", f"· **State:** `{state_label}`"]
    if primary_parent:
        summary_parts.append(f"\n**Primary Parent:** `{primary_parent}`")

    fields: list[dict[str, Any]] = [
        {
            "name": "Code Composition (Deterministic Provenance)",
            "value": "\n".join(comp_lines),
            "inline": False,
        }
    ]

    rel_lines: list[str] = []
    for item in (preds or [])[:4]:
        edge = item[0] if isinstance(item, tuple) and item else item
        from_k = strip_repo_source_label(getattr(edge, "from_repo_key", "") or "")
        reason = getattr(edge, "reason", "relocated") or "relocated"
        if from_k:
            rel_lines.append(f"• Prior: `{from_k}` (*{reason}*)")
    for item in (succs or [])[:4]:
        edge = item[0] if isinstance(item, tuple) and item else item
        to_k = strip_repo_source_label(getattr(edge, "to_repo_key", "") or "")
        reason = getattr(edge, "reason", "relocated") or "relocated"
        if to_k:
            rel_lines.append(f"• Moved to `{to_k}` (*{reason}*)")
    if rel_lines:
        fields.append(
            {
                "name": "Relocation / DMCA Chain",
                "value": "\n".join(rel_lines),
                "inline": False,
            }
        )

    footer_bits: list[str] = []
    if commit_sha:
        footer_bits.append(f"HEAD {commit_sha[:12]}")
    if fp_ver:
        footer_bits.append(f"fp_v{fp_ver}")
    footer_bits.append("axion-provenance.db • builds.dumawtf.com")

    color = 0x2ECC71 if novel_pct >= 70.0 else (0xF39C12 if novel_pct >= 30.0 else 0xE74C3C)
    embed: dict[str, Any] = {
        "author": {"name": "Axion Provenance • Lineage"},
        "title": title,
        "description": " ".join(summary_parts),
        "color": color,
        "fields": fields,
        "footer": {"text": " · ".join(footer_bits)},
    }
    if report_url:
        embed["url"] = report_url
    return embed


def format_help_embed(
    *,
    is_external_guild: bool = False,
    is_dm: bool = False,
    is_owner: bool = False,
    is_staff: bool = False,
    can_manage_anchors: bool = False,
) -> dict[str, Any]:
    """Build a Fluxer rich embed listing commands scoped to the requester and channel context.

    // INVARIANT (scoped-help): never leak staff/owner moderation commands or cross-server
    // Portwatch triage flags in external guilds or to non-staff/non-owner users.
    """
    prefix = "@Axion " if is_external_guild else ""
    can_write_meta = is_owner or is_staff or can_manage_anchors

    anchor_lines = [f"• `{prefix}!anchor list` — show built-in and custom anchor repos."]
    if can_write_meta:
        anchor_lines.append(f"• `{prefix}!anchor add [label] <repo_or_url>` — add a GitHub, GitLab, Forgejo, or Radicle anchor.")
        anchor_lines.append(f"• `{prefix}!anchor remove <label>` — remove a custom anchor.")

    ledger_lines = [
        f"• `{prefix}!ledger [list [status]]` — list tracked repos, lifecycle states, and last validation scores.",
        f"• `{prefix}!ledger show <repo_or_url>` — inspect one repo's ledger state and relocation lineage.",
    ]
    if can_write_meta:
        ledger_lines.append(f"• `{prefix}!ledger status <repo> <active|dmca|relocated|archived|private|unreachable> [notes]` — update repo state.")
        ledger_lines.append(f"• `{prefix}!ledger link <old_repo> <new_repo> [reason]` — cross-link a repo after relocation / DMCA move.")

    fields: list[dict[str, Any]] = [
        {
            "name": "Repository Validator & Lineage",
            "value": (
                f"• `{prefix}!validate [--dev] <repo>` (or `{prefix}!v`) — audit Hardware Fidelity, DMCA Risk, Provenance Overlap, and AI Deep Audit (pass `--dev` for concrete remediation advice).\n"
                f"• `{prefix}!lineage <repo_or_url>` — instant deterministic lineage & code-origin breakdown from `axion-provenance.db` (no rescan).\n"
                "• **Supported hosts:** GitHub (`owner/repo`, `owner/repo@branch`), GitLab (`https://gitlab.com/...`), "
                "Forgejo/Gitea (`https://codeberg.org/owner/repo`), and Radicle (`https://radicle.network/nodes/<seed>/rad:<rid>` or `rad:<rid>`)."
            ),
            "inline": False,
        },
        {
            "name": "Anchor Repos",
            "value": "\n".join(anchor_lines),
            "inline": False,
        },
        {
            "name": "Repository Ledger & Relocations",
            "value": "\n".join(ledger_lines),
            "inline": False,
        },
    ]

    # Personal Owner DM scope: full cross-server read-only triage (Portwatch + Axion) + Axion staff commands.
    if is_dm and is_owner:
        fields.append(
            {
                "name": "Personal Moderation & Triage (Owner DM)",
                "value": (
                    "• `!modbrief [hours] [portwatch|axion]` — N-hour incident briefing (busiest channels, active timeouts, new accounts `<7d`, flagged mod/dispute mentions).\n"
                    "• `!moddossier <user> [hours] [portwatch|axion]` — user metadata, snowflake age, join date, active timeout, cross-channel history, ledger matches & alt signals.\n"
                    "• `!modtimeline <user_or_query> [hours] [portwatch|axion]` — chronological cross-channel message search.\n"
                    "• `!modaudit [hours] [action] [axion]` — guild audit log, bans, and active timeouts *(Portwatch is strictly read-only)*.\n"
                    "• `!strikes <user>` — check 30-day strike count | `!modstatus` — bot runtime status.\n"
                    "• Plain DM message — natural-language owner/admin assistant."
                ),
                "inline": False,
            }
        )
    # Axion home guild staff scope (never leaked in external guilds or to non-staff).
    elif (not is_external_guild) and (not is_dm) and (is_staff or is_owner):
        fields.append(
            {
                "name": "Axion Staff Moderation",
                "value": (
                    "• `!modbrief [hours]` — N-hour Axion incident briefing.\n"
                    "• `!moddossier <user> [hours]` — user metadata, history, ledger matches & alt signals.\n"
                    "• `!modtimeline <user_or_query> [hours]` — chronological cross-channel search.\n"
                    "• `!modaudit [hours] [action]` — Axion audit log, bans, and active timeouts.\n"
                    "• `!strikes <user>` — check 30-day strike count | `!modstatus` — bot runtime status."
                ),
                "inline": False,
            }
        )

    if not is_external_guild:
        fields.append(
            {
                "name": "Axion Community",
                "value": (
                    "• `!link <github_username>` — link Fluxer ↔ GitHub and mint a Contributor Kit code (best in DM).\n"
                    "• `!whoami` — show your linked GitHub account.\n"
                    "• `!mystrikes` — check your moderation strike count.\n"
                    + ("" if is_dm else "• Mention `@Axion` with a question to ask the Axion help-desk assistant.")
                ).rstrip(),
                "inline": False,
            }
        )

    scope_label = (
        "Owner DM" if (is_dm and is_owner)
        else "Direct Message" if is_dm
        else "External Server" if is_external_guild
        else "Axion Staff" if (is_staff or is_owner)
        else "Axion Server"
    )
    return {
        "author": {"name": f"Axion Bot • {scope_label}"},
        "title": "Command Reference",
        "url": "https://github.com/CaullenOmdahl/axion-fluxer-bot",
        "color": 0x3498DB,
        "fields": fields,
        "footer": {
            "text": "Scoped to your role & channel • github.com/CaullenOmdahl/axion-fluxer-bot"
        },
    }


def scan_tree_and_files(
    repo: str,
    default_branch: str,
    license_spdx: str,
    tree_paths: list[str],
    file_contents: dict[str, str],
) -> ValidationReport:
    """Run deterministic Axion rule checks over a repo's file tree and sampled file contents."""
    report = ValidationReport(
        repo=repo,
        default_branch=default_branch,
        license_spdx=license_spdx or "UNKNOWN",
        files_scanned=len(file_contents),
        tree_entries=len(tree_paths),
        source_files=sum(1 for p in tree_paths if _is_source_file(p)),
    )

    # 1. License adherence check: respect the repo's own declared license.
    # - Missing license (no SPDX and no root LICENSE/COPYING file) -> WARN.
    # - Custom/source-available LICENSE file (`NOASSERTION` or root `LICENSE`/`COPYING`) -> no WARN.
    # - Non-copyleft repo referencing GPL/LGPL/AGPL in manifests -> FAIL (contamination).
    # - Copyleft-licensed repo -> allowed to declare/use its own copyleft license.
    repo_is_copyleft = bool(license_spdx and _COPYLEFT_SPDX_RE.search(license_spdx))
    spdx_upper = (license_spdx or "").strip().upper()
    has_root_license = any(
        "/" not in p and p.lower().split(".", 1)[0] in ("license", "licence", "copying")
        for p in tree_paths
    )
    if (not spdx_upper or spdx_upper in ("NONE", "UNKNOWN")) and not has_root_license:
        report.findings.append(
            Finding(
                category="license",
                severity="WARN",
                location="LICENSE",
                detail="No LICENSE file detected on the repository.",
            )
        )

    # 2. Tree-level DMCA / asset-policy & provenance check (calibrated to Nov-Dec 2026 github/dmca notices)
    # - Leaked game/console dump/key extensions & key/dump paths -> FAIL (+35).
    # - Non-cited binary/shader/archive extensions & SDK/codename/BCPack paths -> WARN (+15).
    # - Committed screenshot/capture media -> single grouped WARN (+15; cited in 3 Dec 2026 DMCAs).
    opaque_bins: list[str] = []
    warn_binaries: list[tuple[str, str]] = []
    screenshot_media: list[str] = []
    tree_lower_set = {p.lower() for p in tree_paths}
    _SYNTHETIC_SHADER_EXTS = (".dxil", ".spv", ".cso", ".dxbc")
    _SHADER_SRC_EXTS = (".hlsl", ".glsl", ".wgsl", ".metal", ".slang")
    _SYNTHETIC_SHADER_DIR_PARTS = ("/tests/", "/test/", "/fixtures/", "/testdata/", "/benches/", "/benchmarks/")
    for path in tree_paths:
        lower = path.lower()
        matched_fail_ext = next((ext for ext in _DMCA_FAIL_ASSET_EXTS if lower.endswith(ext)), None)
        if matched_fail_ext:
            report.findings.append(
                Finding(
                    category="dmca",
                    severity="FAIL",
                    location=path,
                    detail=f"Tracked proprietary game/console asset (`{matched_fail_ext}`). Precedent: [github/dmca 2026-11-24-take-two.md](https://github.com/github/dmca/blob/master/2026/11/2026-11-24-take-two.md).",
                    risk_points=60,
                )
            )
            continue
        matched_warn_ext = next((ext for ext in _DMCA_WARN_ASSET_EXTS if lower.endswith(ext)), None)
        if matched_warn_ext:
            # Exempt project-authored synthetic test/benchmark compiled shaders (e.g.
            # `tests/fixtures/*.dxil`, `*_bench.dxil`, or binaries paired with matching
            # shader source in the same tree) so clean repos don't get false-positive WARNs.
            if matched_warn_ext in _SYNTHETIC_SHADER_EXTS:
                stem = lower[: -len(matched_warn_ext)]
                fname = lower.rsplit("/", 1)[-1]
                fstem = fname[: -len(matched_warn_ext)]
                has_src = any(f"{stem}{src_ext}" in tree_lower_set for src_ext in _SHADER_SRC_EXTS)
                in_test_or_bench_dir = any(part in f"/{lower}" for part in _SYNTHETIC_SHADER_DIR_PARTS)
                is_bench_or_test_name = (
                    fstem.endswith(("_bench", "-bench", "_test", "-test"))
                    or fstem.startswith(("bench_", "test_"))
                )
                if has_src or in_test_or_bench_dir or is_bench_or_test_name:
                    continue
            warn_binaries.append((path, matched_warn_ext))
            continue

        if _SCREENSHOT_MEDIA_RE.search(path):
            screenshot_media.append(path)
            continue

        if lower.endswith(".bin"):
            if _BENIGN_BIN_RE.search(path):
                continue
            if "bcpack" in lower:
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="WARN",
                        location=path,
                        detail="Tracked BCPack decode table (Microsoft; WARN-only).",
                        risk_points=20,
                    )
                )
            elif _DMCA_FAIL_PATH_RE.search(path):
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="FAIL",
                        location=path,
                        detail="Path matches restricted key/bootrom/game-dump binary.",
                        risk_points=60,
                    )
                )
            elif _DMCA_WARN_PATH_RE.search(path):
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="WARN",
                        location=path,
                        detail="Path matches SDK/firmware/table binary (WARN-only).",
                        risk_points=15,
                    )
                )
            else:
                opaque_bins.append(path)
            continue

        # Skip clean-room HLE/loader source files (e.g. `acphal.rs`, `bcpack_tables.rs`)
        # when matching path-keyword fingerprints; only flag non-source assets/headers/keys/dumps.
        is_clean_source = lower.endswith((".rs", ".py", ".ts", ".js", ".go", ".zig", ".md"))
        if not is_clean_source:
            if _DMCA_FAIL_PATH_RE.search(path):
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="FAIL",
                        location=path,
                        detail="Path matches restricted key/bootrom/game-dump fingerprint.",
                        risk_points=60,
                    )
                )
            elif _DMCA_WARN_PATH_RE.search(path):
                is_bcpack_path = "bcpack" in lower
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="WARN",
                        location=path,
                        detail=(
                            "Tracked BCPack decode table (Microsoft; WARN-only)."
                            if is_bcpack_path
                            else "Path matches SDK/codename/header fingerprint (not cited in 2026 DMCA notices; WARN-only)."
                        ),
                        risk_points=20 if is_bcpack_path else 15,
                    )
                )

    if warn_binaries:
        exts = sorted({ext for _, ext in warn_binaries})
        sample = ", ".join(p for p, _ in warn_binaries[:2])
        more = f" (+{len(warn_binaries) - 2} more)" if len(warn_binaries) > 2 else ""
        report.findings.append(
            Finding(
                category="dmca",
                severity="WARN",
                location=warn_binaries[0][0],
                detail=f"Tracked {len(warn_binaries)} prebuilt binary/shader/archive file(s) ({', '.join(exts)}: {sample}{more}; not cited in Nov-Dec 2026 DMCA notices, WARN-only).",
                risk_points=10,
            )
        )

    # Deterministic fidelity deduction for repositories that ship prebuilt replacement
    # shaders or game assets (e.g. `shader-replace/*.dxil`, `asset-replace/*`, `texture-replace/*`).
    # Scaled by count so a handful of workarounds (-5) is distinguished from shipping hundreds
    # of replacement shaders/assets (-25), without double-counting LLM `shader_replacements`.
    if not report.is_mod:
        rep_finding = build_replacement_asset_finding(scan_replacement_assets(tree_paths))
        if rep_finding is not None:
            report.findings.append(rep_finding)

    if screenshot_media:
        sample = ", ".join(screenshot_media[:2])
        more = f" (+{len(screenshot_media) - 2} more)" if len(screenshot_media) > 2 else ""
        report.findings.append(
            Finding(
                category="dmca",
                severity="WARN",
                location=screenshot_media[0],
                detail=f"Committed screenshot/media asset(s) ({sample}{more}) — verify zero in-game captures. Precedent: [ScarlettPort 2026-12-01-take-two-9.md](https://github.com/github/dmca/blob/master/2026/12/2026-12-01-take-two-9.md), [flamingo 2026-12-03-take-two-10.md](https://github.com/github/dmca/blob/master/2026/12/2026-12-03-take-two-10.md).",
                risk_points=35,
            )
        )

    if opaque_bins:
        sample = ", ".join(opaque_bins[:2])
        more = f" (+{len(opaque_bins) - 2} more)" if len(opaque_bins) > 2 else ""
        report.findings.append(
            Finding(
                category="dmca",
                severity="WARN",
                location=opaque_bins[0],
                detail=f"Tracked opaque `.bin` data table(s) ({sample}{more}; provenance unverified, WARN-only).",
                risk_points=10,
            )
        )

    # 3. Content-level checks (DMCA credits/BYOF wording, copyleft deps, downscaling/FPS cheats, framegen defaults)
    credited_dmca_flagged = False
    leaked_ver_flagged = False
    single_build_flagged = False
    for path, text in file_contents.items():
        lower = path.lower()
        is_manifest = lower.endswith(("cargo.toml", "package.json", "pyproject.toml"))
        is_doc_credit = bool(_DOC_CREDIT_FILE_RE.search(path))
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue

            if is_doc_credit and (not credited_dmca_flagged) and _DMCA_CREDITED_REPO_RE.search(stripped):
                credited_dmca_flagged = True
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="FAIL",
                        location=f"{path}:{lineno}",
                        detail=f"Credits or links a previously DMCA-removed repository: `{stripped[:90]}`. Precedent: [xcl 2026-12-03-take-two-3.md](https://github.com/github/dmca/blob/master/2026/12/2026-12-03-take-two-3.md), [kelvaroq 2026-12-03-take-two.md](https://github.com/github/dmca/blob/master/2026/12/2026-12-03-take-two.md), [larpcity 2026-12-15-take-two.md](https://github.com/github/dmca/blob/master/2026/12/2026-12-15-take-two.md).",
                        max_risk=True,
                    )
                )
            elif is_doc_credit and (not leaked_ver_flagged) and _DMCA_LEAKED_VERSION_RE.search(stripped):
                leaked_ver_flagged = True
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="FAIL",
                        location=f"{path}:{lineno}",
                        detail=f"Cites the leaked commercial build version (`1.0.2.1`): `{stripped[:90]}`. Precedent: [2026-12-01-take-two-3.md](https://github.com/github/dmca/blob/master/2026/12/2026-12-01-take-two-3.md).",
                        max_risk=True,
                    )
                )
            elif is_doc_credit and (not single_build_flagged) and _SINGLE_BUILD_DMCA_RE.search(stripped):
                single_build_flagged = True
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="WARN",
                        location=f"{path}:{lineno}",
                        detail=f"'Bring your own files' / single-build wording: `{stripped[:90]}`. Precedent: [TuxBox 2026-12-03-take-two-7.md](https://github.com/github/dmca/blob/master/2026/12/2026-12-03-take-two-7.md).",
                        risk_points=25,
                    )
                )

            if is_manifest and (not repo_is_copyleft) and _COPYLEFT_SPDX_RE.search(stripped):
                report.findings.append(
                    Finding(
                        category="license",
                        severity="FAIL",
                        location=f"{path}:{lineno}",
                        detail=f"Copyleft reference conflicts with repo license `{report.license_spdx}`: `{stripped[:90]}`",
                    )
                )

            if _DOWNSCALE_CHEAT_RE.search(stripped):
                # Only flag actual negative defaults/assignments (e.g. render_scale = 0.5, force_low_res = true),
                # never bare struct field declarations like `pub render_scale: f32,` or native defaults (`= 1.0`).
                if (
                    not stripped.startswith(("//", "#", "*", "///", "//!"))
                    and not _SAFE_DEFAULT_RE.search(stripped)
                    and _HARD_CHEAT_RE.search(stripped)
                ):
                    report.findings.append(
                        Finding(
                            category="parity",
                            severity="FAIL",
                            location=f"{path}:{lineno}",
                            detail=f"Hardcoded downscale/FPS-cheat default: `{stripped[:90]}`",
                        )
                    )

            if _FRAMEGEN_DEFAULT_RE.search(stripped):
                # Only flag when frame-gen/upscaling is actually enabled by default (not opt-in toggles/struct fields).
                if (
                    not stripped.startswith(("//", "#", "*", "///", "//!"))
                    and not _SAFE_DEFAULT_RE.search(stripped)
                    and _FRAMEGEN_ENABLED_RE.search(stripped)
                ):
                    report.findings.append(
                        Finding(
                            category="framegen",
                            severity="FAIL",
                            location=f"{path}:{lineno}",
                            detail=f"Frame-gen/upscaling enabled by default: `{stripped[:90]}`",
                        )
                    )

    caps, prov, _extra = platform_compat.detect_whole_repo_trust(tree_paths, file_contents)
    report.security_capabilities = caps or detect_security_capabilities(tree_paths, file_contents)
    report.release_provenance = prov
    report.compatibility = platform_compat.detect_platform_compatibility(tree_paths, file_contents, is_mod=False)
    return report


_REQUIRE_ECOSYSTEM_RELEVANCE: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "_REQUIRE_ECOSYSTEM_RELEVANCE", default=False
)

# Per-task progress sink used by SubmissionManager and `/api/queue` to display live scan stages.
# INVARIANT (progress-cb-isolation): stored in a ContextVar so concurrent scans never overwrite
# each other's stage state, and `_emit_progress` swallows callback errors so telemetry can never
# abort a validation run.
_PROGRESS_CALLBACK: contextvars.ContextVar[Callable[[str, int], None] | None] = contextvars.ContextVar(
    "_PROGRESS_CALLBACK", default=None
)


def _emit_progress(stage: str, pct: int) -> None:
    """Publish a live scan stage + completion percentage (0..100) to the active task callback."""
    cb = _PROGRESS_CALLBACK.get()
    if cb is None:
        return
    try:
        cb(str(stage), max(0, min(100, int(pct))))
    except Exception:
        pass

# Well-known general-purpose upstream projects that are NOT Xbox/console compatibility
# runners/mods and frequently appear in READMEs as dependencies or comparisons.
# Never accept these via public submission or auto-adopt them as README mirror relocations.
OFF_TOPIC_REPO_BLOCKLIST: frozenset[str] = frozenset({
    "gloriouseggroll/proton-ge-custom",
    "progsunc/experimentalcheck",
    "valvesoftware/proton",
    "hanskristian-work/vkd3d-proton",
    "doitsujin/dxvk",
    "wine-mirror/wine",
    "mesa3d/mesa",
    "microsoft/directx-headers",
    "microsoft/directxshadercompiler",
    "khronosgroup/vulkan-headers",
    "khronosgroup/spirv-tools",
    "rust-lang/rust",
    "llvm/llvm-project",
    "torvalds/linux",
    "libsdl-org/sdl",
    "glfw/glfw",
    "ocornut/imgui",
    "ffmpeg/ffmpeg",
    "python/cpython",
    "nodejs/node",
})

# Concrete technical markers indicating a repository belongs to the Xbox / console
# compatibility runtime, emulator, launcher, or mod ecosystem (never matches generic web/CLI apps).
_ECOSYSTEM_DOMAIN_MARKER_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("d3d12x", re.compile(r"\bd3d12_?x(?:s)?\b|\bxgtexture|\bxgcompute|\bxgmemory|\bd3d12x_", re.IGNORECASE)),
    ("xbox_hw", re.compile(r"\bxbox\s*(?:series|one|360|gdk|xdk|live)\b|\b(?:scarlett|durango|anaconda|lockhart|eraos)\b", re.IGNORECASE)),
    ("gdk_xdk", re.compile(r"\b(?:wingdk|xgdk|xgameruntime|xstorage|xuser|xaudio2|xma2|gameinput|msixvc|microsoftgame\.config)\b", re.IGNORECASE)),
    ("xvd_pkg", re.compile(r"\b(?:xvdfs|xvd|xvc|appxmanifest|titleid|scid)\b", re.IGNORECASE)),
    ("gpu_lowlevel", re.compile(r"\b(?:rdna2|pm4|dxil|spir-?v|vkd3d|d3d12|direct3d\s*12|vulkan)\b", re.IGNORECASE)),
    ("console_emu", re.compile(r"\b(?:compatibility\s+layer|static\s+recompil|hle\b|syscall|virtual\s+memory|shader\s+translat|game\s+launcher|mod\s+loader|asi\s+loader|hook\s+engine)\b", re.IGNORECASE)),
    ("ecosystem_family", re.compile(r"\b(?:axion|boxon|revictory|marvisak|larpcity|larpsandwich|cointosser|xbox2windows|tuxbox|pengvin|kelvaroq|leonida|virage|enginehook)\b", re.IGNORECASE)),
)


def is_off_topic_blocklisted(host_or_key: str, slug: str = "") -> bool:
    """Return True when a repo key or `(host, slug)` matches a known general-purpose off-topic project."""
    raw = f"{slug}" if slug else (host_or_key or "")
    s = raw.strip().lower().strip("/")
    for prefix in ("https://", "http://"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    if s.endswith(".git"):
        s = s[:-4]
    parts = [p for p in s.split("/") if p]
    if len(parts) >= 3 and ("." in parts[0] or ":" in parts[0]):
        owner_repo = f"{parts[1]}/{parts[2]}"
    elif len(parts) >= 2:
        owner_repo = f"{parts[0]}/{parts[1]}"
    else:
        return False
    return owner_repo in OFF_TOPIC_REPO_BLOCKLIST


def is_ecosystem_relevant_repo(
    *,
    host: str,
    repo: str,
    display: str,
    description: str,
    tree_paths: list[str],
    file_contents: dict[str, str],
    overlap_matches: list[Any],
    is_mod: bool = False,
) -> tuple[bool, str]:
    """Deterministic domain-relevance gate rejecting obviously unrelated repositories.

    Returns `(True, reason)` for legitimate Xbox/console runtimes, mods, launchers, or
    anything sharing >=3% code with tracked ecosystem anchors; returns `(False, reason)`
    for off-topic projects so they are never added to `repo_ledger` or `axion-provenance.db`.
    """
    if is_off_topic_blocklisted(host, repo) or is_off_topic_blocklisted(display):
        return False, "general-purpose upstream project"
    from .provenance.constants import TIER0_BY_REPO_ID, canonical_repo_id
    rid = canonical_repo_id(host, repo)
    if rid in TIER0_BY_REPO_ID:
        return True, "tier0"
    for m in overlap_matches or ():
        pct = float(m[4]) if isinstance(m, (tuple, list)) and len(m) >= 5 else float(getattr(m, "shared_pct", 0.0) or 0.0)
        if pct >= 3.0:
            return True, f"overlap:{pct:.1f}%"

    haystack_parts: list[str] = [display or "", repo or "", description or ""]
    haystack_parts.extend(tree_paths[:500])
    # Scan READMEs + manifests + up to 40 sampled source files (capped to keep CPU <5ms).
    for path, text in list(file_contents.items())[:60]:
        if text:
            haystack_parts.append(text[:12000])
    haystack = "\n".join(haystack_parts)

    matched_cats: set[str] = set()
    for cat, pat in _ECOSYSTEM_DOMAIN_MARKER_RES:
        if pat.search(haystack):
            matched_cats.add(cat)
            if len(matched_cats) >= 2:
                return True, ",".join(sorted(matched_cats))
    if is_mod and len(matched_cats) >= 1:
        return True, f"mod:{next(iter(matched_cats))}"
    return False, f"insufficient_markers({','.join(sorted(matched_cats)) or 'none'})"


def _is_mod_repo(tree_paths: list[str], file_contents: dict[str, str], repo: str = "") -> bool:
    """Heuristically detect whether a repo is a mod/plugin/companion tool rather than a full runner."""
    source_count = sum(1 for p in tree_paths if _is_source_file(p))
    if source_count > 500:
        return False
    if any(_RUNNER_CRATE_RE.search(p) for p in tree_paths):
        return False

    readme_text = ""
    for path, text in file_contents.items():
        if path.lower() in ("readme.md", "readme.txt"):
            readme_text = text[:4000]
            break

    has_runner_readme = bool(readme_text and _RUNNER_README_RE.search(readme_text))
    if has_runner_readme:
        return False

    repo_name = repo.rstrip("/").rsplit("/", 1)[-1] if repo else ""
    if repo_name and _MOD_SLUG_RE.search(repo_name):
        return True
    if any(_MOD_PATH_RE.search(p) for p in tree_paths):
        return True
    if readme_text and _MOD_README_RE.search(readme_text):
        return True
    return False


def scan_mod_tree_and_files(
    repo: str,
    default_branch: str,
    license_spdx: str,
    tree_paths: list[str],
    file_contents: dict[str, str],
) -> ValidationReport:
    """Run mod/plugin-focused security, malware, license, and DMCA checks (no runner fidelity penalties)."""
    report = ValidationReport(
        repo=repo,
        default_branch=default_branch,
        license_spdx=license_spdx or "UNKNOWN",
        files_scanned=len(file_contents),
        tree_entries=len(tree_paths),
        source_files=sum(1 for p in tree_paths if _is_source_file(p)),
        is_mod=True,
    )

    # 1. License hygiene (custom LICENSE/COPYING files and GitHub NOASSERTION do not WARN)
    repo_is_copyleft = bool(license_spdx and _COPYLEFT_SPDX_RE.search(license_spdx))
    spdx_upper = (license_spdx or "").strip().upper()
    has_root_license = any(
        "/" not in p and p.lower().split(".", 1)[0] in ("license", "licence", "copying")
        for p in tree_paths
    )
    if (not spdx_upper or spdx_upper in ("NONE", "UNKNOWN")) and not has_root_license:
        report.findings.append(
            Finding(
                category="license",
                severity="WARN",
                location="LICENSE",
                detail="No LICENSE file detected on the repository.",
            )
        )

    # 2. Tree-level DMCA asset check + prebuilt binary security check
    opaque_bins: list[str] = []
    prebuilt_bins: list[str] = []
    for path in tree_paths:
        lower = path.lower()
        if any(lower.endswith(ext) for ext in _MOD_DMCA_ASSET_EXTS):
            ext = "." + lower.rsplit(".", 1)[-1]
            report.findings.append(
                Finding(
                    category="dmca",
                    severity="FAIL",
                    location=path,
                    detail=f"Tracked proprietary/game/capture asset (`{ext}`).",
                )
            )
            continue
        if any(lower.endswith(ext) for ext in _MOD_PREBUILT_BINARY_EXTS):
            if _SUSPICIOUS_PATH_RE.search(path):
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="FAIL",
                        location=path,
                        detail="Path matches restricted SDK/key/capture binary.",
                    )
                )
            else:
                prebuilt_bins.append(path)
            continue
        if lower.endswith(".bin"):
            if _BENIGN_BIN_RE.search(path):
                continue
            if "bcpack" in lower:
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="WARN",
                        location=path,
                        detail="Tracked BCPack decode table (Microsoft; WARN-only).",
                    )
                )
            elif _SUSPICIOUS_PATH_RE.search(path):
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="FAIL",
                        location=path,
                        detail="Path matches restricted SDK/key/capture/firmware binary.",
                    )
                )
            else:
                opaque_bins.append(path)
            continue

        is_clean_source = lower.endswith((".rs", ".py", ".ts", ".js", ".go", ".zig", ".md", ".sh"))
        if (not is_clean_source) and _SUSPICIOUS_PATH_RE.search(path):
            report.findings.append(
                Finding(
                    category="dmca",
                    severity="FAIL",
                    location=path,
                    detail="Path matches restricted SDK/key/capture/codename fingerprint.",
                )
            )

    if prebuilt_bins:
        sample = ", ".join(prebuilt_bins[:2])
        more = f" (+{len(prebuilt_bins) - 2} more)" if len(prebuilt_bins) > 2 else ""
        report.findings.append(
            Finding(
                category="security",
                severity="WARN",
                location=prebuilt_bins[0],
                detail=f"Ships prebuilt binary/archive ({sample}{more}); verify or build from source.",
            )
        )

    if opaque_bins:
        sample = ", ".join(opaque_bins[:2])
        more = f" (+{len(opaque_bins) - 2} more)" if len(opaque_bins) > 2 else ""
        report.findings.append(
            Finding(
                category="dmca",
                severity="WARN",
                location=opaque_bins[0],
                detail=f"Tracked opaque `.bin` data table(s) ({sample}{more}; provenance unverified, WARN-only).",
            )
        )

    # 3. Content-level security / malware / license checks (skip runner fidelity/framegen rules)
    for path, text in file_contents.items():
        lower = path.lower()
        is_manifest = lower.endswith(("cargo.toml", "package.json", "pyproject.toml"))
        is_docs = lower.endswith((".md", ".txt"))
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue

            if is_manifest and (not repo_is_copyleft) and _COPYLEFT_SPDX_RE.search(stripped):
                report.findings.append(
                    Finding(
                        category="license",
                        severity="FAIL",
                        location=f"{path}:{lineno}",
                        detail=f"Copyleft reference conflicts with repo license `{report.license_spdx}`: `{stripped[:90]}`",
                    )
                )

            if is_docs or stripped.startswith(("//", "#", "*", "///", "//!")):
                continue

            if _MALWARE_OBFUSCATION_RE.search(stripped):
                report.findings.append(
                    Finding(
                        category="security",
                        severity="FAIL",
                        location=f"{path}:{lineno}",
                        detail=f"Obfuscated or piped remote execution pattern: `{stripped[:90]}`",
                    )
                )
            elif _CREDENTIAL_STEALER_RE.search(stripped):
                report.findings.append(
                    Finding(
                        category="security",
                        severity="FAIL",
                        location=f"{path}:{lineno}",
                        detail=f"Credential/token/keylogger indicator: `{stripped[:90]}`",
                    )
                )
            elif _REMOTE_EXEC_RE.search(stripped):
                report.findings.append(
                    Finding(
                        category="security",
                        severity="WARN",
                        location=f"{path}:{lineno}",
                        detail=f"Remote fetch or process-injection call (review before running): `{stripped[:90]}`",
                    )
                )

    caps, prov, _extra = platform_compat.detect_whole_repo_trust(tree_paths, file_contents)
    report.security_capabilities = caps or detect_security_capabilities(tree_paths, file_contents)
    report.release_provenance = prov
    report.compatibility = platform_compat.detect_platform_compatibility(tree_paths, file_contents, is_mod=True)
    cap_names = {name for name, _ in report.security_capabilities}
    # Surface unsandboxed native/hooked mods honestly:
    # - Offline, source-only native/hook mod -> 1 WARN (20/100) for unsandboxed user-level execution.
    # - Native/hook mod ALSO using outbound network or shell APIs -> 2 WARNs (40/100).
    has_native_or_hooks = "Native DLL/ASI" in cap_names or "Memory / Hooks" in cap_names
    has_net_or_shell = "Outbound Network" in cap_names or "Shell / Subprocess" in cap_names
    if has_native_or_hooks and not any(f.category == "security" for f in report.findings):
        report.findings.append(
            Finding(
                category="security",
                severity="WARN",
                location="native-mod",
                detail="Runs unsandboxed as native/hooked code with full OS user privileges — build from source to verify.",
            )
        )
        if has_net_or_shell:
            report.findings.append(
                Finding(
                    category="security",
                    severity="WARN",
                    location="network/shell",
                    detail="Combines native/hooked code with outbound network or shell APIs — review update/exec paths.",
                )
            )

    return report


def _select_files_to_fetch(tree_paths: list[str], *, deep: bool = False) -> list[str]:
    """Pick highest-signal files (8 in fast mode, 20 in `--deep` mode)."""
    max_files = 20 if deep else _MAX_FILES_TO_FETCH
    keywords = ("config", "settings", "options", "defaults", "present", "upscale", "framegen", "render", "swapchain")
    deep_keywords = ("shader", "ray", "shadow", "lod", "lighting", "post", "tonemap", "pipeline", "dlss", "fsr")
    security_keywords = (
        "telemetry", "analytics", "crash", "report", "update", "updater", "download",
        "install", "network", "http", "webhook", "discord", "auth", "token", "login", "mod_browser",
        "hook", "inject", "shell", "exec",
    )
    mod_keywords = ("bridge", "supervisor", "plugin", "live", "main", "lib")
    scored: list[tuple[int, str]] = []
    for path in tree_paths:
        lower = path.lower()
        base = lower.rsplit("/", 1)[-1]
        if base in ("license", "license.txt", "license.md", "license-mit", "license-apache", "copying"):
            scored.append((95, path))
            continue
        if lower in ("readme.md", "readme.txt"):
            scored.append((98, path))
            continue
        if not any(lower.endswith(ext) for ext in _CODE_EXTS):
            continue
        score = 0
        if lower in ("cargo.toml", "package.json", "pyproject.toml"):
            score += 100
        elif lower.endswith("/cargo.toml"):
            score += 40
        if any(k in lower for k in keywords):
            score += 60
        if any(k in lower for k in security_keywords):
            score += 65
        if deep and any(k in lower for k in deep_keywords):
            score += 45
        if any(k in lower for k in mod_keywords):
            score += 30
        if lower.endswith((".ps1", ".sh", ".bat", ".py", ".rs", ".cpp", ".c", ".cs", ".lua", ".ts", ".js")):
            score += 10
        if "test" in lower or "bench" in lower:
            score -= 25
        if score > 0:
            scored.append((score, path))
    scored.sort(key=lambda item: (-item[0], len(item[1]), item[1]))
    return [path for _, path in scored[:max_files]]


_CARGO_LICENSE_RE = re.compile(r'^\s*license\s*=\s*"([^"]+)"', re.MULTILINE)


def _infer_license_from_files(file_contents: dict[str, str]) -> str:
    """Infer an SPDX license string from `Cargo.toml` or `LICENSE*` files when API metadata omits it."""
    for path, text in file_contents.items():
        if path.lower() in ("cargo.toml", "pyproject.toml"):
            m = _CARGO_LICENSE_RE.search(text)
            if m:
                return m.group(1).strip()
    for path, text in file_contents.items():
        base = path.lower().rsplit("/", 1)[-1]
        if base in ("license", "license.txt", "license.md", "license-mit", "license-apache", "copying"):
            head = text[:2000]
            if "GNU GENERAL PUBLIC LICENSE" in head.upper():
                if "VERSION 3" in head.upper():
                    return "GPL-3.0"
                if "VERSION 2" in head.upper():
                    return "GPL-2.0"
                return "GPL"
            if "GNU AFFERO GENERAL PUBLIC LICENSE" in head.upper():
                return "AGPL-3.0"
            if "GNU LESSER GENERAL PUBLIC LICENSE" in head.upper():
                return "LGPL-3.0"
            if "APACHE LICENSE" in head.upper() and "2.0" in head:
                return "Apache-2.0"
            if "MIT LICENSE" in head.upper() or "PERMISSION IS HEREBY GRANTED, FREE OF CHARGE" in head.upper():
                return "MIT"
            if "MOZILLA PUBLIC LICENSE" in head.upper():
                return "MPL-2.0"
    return "NONE"


def _score_bar(score: int, *, invert: bool = False) -> str:
    """Render a deterministic 5-block color-coded progress bar (fits 1 line in Fluxer inline fields).

    When `invert=False` (Hardware Fidelity): high = green, mid = yellow, low = red.
    When `invert=True` (DMCA Risk): low = green, mid = yellow, high = red.
    """
    filled = max(0, min(5, round(score / 20)))
    good_score = (100 - score) if invert else score
    if good_score >= 85:
        block = "🟩"
    elif good_score >= 50:
        block = "🟨"
    else:
        block = "🟥"
    return (block * filled) + ("⬛" * (5 - filled))


_MICROSOFT_DMCA_RE = re.compile(
    r"(?:bcpack|d3d12_xs|xg_xs|dstorage_xs|dstorage\.dll|acphal|gdkx|"
    r"scarlett|durango|anaconda|lockhart|\.xvd$|\.xex$|xmem|xdk|xbox)",
    re.IGNORECASE,
)


def _dmca_owner(path: str) -> str:
    """Classify a DMCA-flagged path as Microsoft (platform/SDK/tables) or Publisher (game assets)."""
    if _MICROSOFT_DMCA_RE.search(path):
        return "Microsoft"
    return "Publisher"


_CRATE_PREFIX_RE = re.compile(r"(?:^|.+?/)?(crates/|apps/)([a-z0-9]+)-", re.IGNORECASE)
_IDENT_PREFIX_RE = re.compile(
    r"\b(?:larp|vodka|boxon|darner|yotikz|clancy|vcrr|bogdy|vx|omega|"
    r"tequila|hustler|coroq|merlin|kelvaroq|mandy|foxhound|revictory|virage|"
    r"polka|leila|shotglass|vilocity|absidian|moonshine|shadder|visix|revive|"
    r"anachronic|cointosser|larpsandwich|prosecco|whiskey|fidelity)_",
    re.IGNORECASE,
)
_RUST_INLINE_TEST_MOD_RE = re.compile(
    r"(?m)^[ \t]*#\[cfg\(test\)\](?:\s*(?:#\[[^\]]*\]|//[^\n]*))*\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z0-9_]+\s*\{"
)


def strip_inline_rust_test_mods(text: str) -> str:
    """Excise brace-balanced `#[cfg(test)] mod <name> { ... }` blocks so inline unit-test suites
    neither inflate novel LOC nor dilute file-wide upstream match ratios on production modules.
    """
    if "#[cfg(test)]" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while True:
        m = _RUST_INLINE_TEST_MOD_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        out.append(text[pos : m.start()])
        i = m.end()
        depth = 1
        while i < n and depth > 0:
            ch = text[i]
            if ch == "/" and i + 1 < n and text[i + 1] == "/":
                nl = text.find("\n", i + 2)
                i = n if nl < 0 else nl + 1
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "*":
                ec = text.find("*/", i + 2)
                i = n if ec < 0 else ec + 2
                continue
            if ch == '"':
                i += 1
                while i < n:
                    if text[i] == "\\":
                        i += 2
                        continue
                    if text[i] == '"':
                        i += 1
                        break
                    i += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        pos = i
    return "".join(out)


def _normalize_path(path: str) -> str:
    """Normalize nested prefixes & crate/app renames (e.g. `third_party/runner/crates/darner-hle/...`
    -> `crates/<pkg>-hle/...`) so vendored or renamed forks still match structural file layout."""
    return _CRATE_PREFIX_RE.sub(r"\1<pkg>-", path.lower())


def clean_line_counts(text: str) -> Counter[str]:
    """Count meaningful runnable source lines (stripping inline `#[cfg(test)]` modules, multiline
    `/* ... */` block comments, line comments, and structural punctuation), normalizing fork prefixes.
    """
    cleaned = strip_inline_rust_test_mods(text)
    counts: Counter[str] = Counter()
    in_block_comment = False
    for raw in cleaned.splitlines():
        s = raw.strip()
        if in_block_comment:
            if "*/" in s:
                in_block_comment = False
                s = s.split("*/", 1)[1].strip()
            else:
                continue
        if s.startswith("/*"):
            if "*/" in s[2:]:
                s = s[2:].split("*/", 1)[1].strip()
            else:
                in_block_comment = True
                continue
        if not s or len(s) < 6 or s.startswith(("//", "#", "*", "*/")):
            continue
        counts[_IDENT_PREFIX_RE.sub("<pkg>_", s)] += 1
    return counts


def _shared_line_ratio(target: Counter[str], ref: Counter[str]) -> float:
    total = sum(target.values())
    return sum((target & ref).values()) / total if total else 0.0


def line_overlap_ratio(target_text: str, ref_text: str) -> float:
    """Return the fraction [0.0, 1.0] of meaningful target source lines shared with `ref_text`.

    Ignores blank lines, pure comment lines, and single-brace/punctuation lines so structural
    syntax (`}`, `{`, `);`) never inflates shared LOC; normalizes known fork crate prefixes.
    """
    return _shared_line_ratio(clean_line_counts(target_text), clean_line_counts(ref_text))


def _is_source_file(path: str) -> bool:
    """True when `path` is an actual source code file (excludes LICENSE, README, PNGs, etc.)."""
    lower = path.lower()
    return any(lower.endswith(ext) for ext in _SOURCE_ONLY_EXTS)


def compute_blob_overlap(
    target_slug: str,
    target_shas: set[str],
    ref_trees: dict[str, tuple[str, set[str], set[str]]],
    *,
    target_paths: set[str] | None = None,
    target_source_blobs: list[tuple[str, str, int]] | None = None,
    min_pct: float = 5.0,
) -> list[tuple[str, str, int, int, float]]:
    """Compute source-code overlap weighted by file bytes (~LOC) when `target_source_blobs`
    (`(path, sha, size_bytes)`) is provided, falling back to file count otherwise.

    Only actual source-code files are counted (never `LICENSE`, `README.md`, images, or `.txt`),
    and matches either exact Git blob SHA or normalized relative path (catching renamed forks).
    Returns sorted `(label, slug, shared_files, total_source_files, weighted_pct)` tuples.
    """
    target_lower = target_slug.lower()
    matches: list[tuple[str, str, int, int, float]] = []

    if target_source_blobs is not None:
        all_src = [(p, s, max(1, sz)) for p, s, sz in target_source_blobs if _is_source_file(p)]
        if not all_src:
            return []
        non_excluded = [row for row in all_src if not _is_overlap_excluded_path(row[0])]
        src_blobs = repo_facts.dedupe_source_blobs(non_excluded or all_src)
        total_files = len(src_blobs)
        total_bytes = sum(sz for _, _, sz in src_blobs)
        for label, (ref_slug, ref_shas, ref_norm_paths) in ref_trees.items():
            if ref_slug.lower() == target_lower:
                continue
            shared_files = 0
            shared_bytes = 0
            for path, sha, sz in src_blobs:
                if (sha and sha in ref_shas) or (_normalize_path(path) in ref_norm_paths):
                    shared_files += 1
                    shared_bytes += sz
            pct = (100.0 * shared_bytes) / total_bytes if total_bytes else 0.0
            if pct >= min_pct:
                matches.append((label, ref_slug, shared_files, total_files, pct))
        matches.sort(key=lambda item: (-item[4], item[0]))
        return matches

    if not target_shas and not target_paths:
        return []
    norm_target = {_normalize_path(p) for p in (target_paths or set()) if _is_source_file(p)}
    for label, (ref_slug, ref_shas, ref_norm_paths) in ref_trees.items():
        if ref_slug.lower() == target_lower:
            continue
        sha_total = len(target_shas)
        sha_shared = len(target_shas & ref_shas) if (target_shas and ref_shas) else 0
        sha_pct = (100.0 * sha_shared) / sha_total if sha_total else 0.0

        path_total = len(norm_target)
        path_shared = len(norm_target & ref_norm_paths) if (norm_target and ref_norm_paths) else 0
        path_pct = (100.0 * path_shared) / path_total if path_total else 0.0

        if path_pct > sha_pct:
            shared, total, pct = path_shared, path_total, path_pct
        else:
            shared, total, pct = sha_shared, sha_total, sha_pct

        if pct >= min_pct:
            matches.append((label, ref_slug, shared, total, pct))
    matches.sort(key=lambda item: (-item[4], item[0]))
    return matches


_SAMPLED_SCALE_RE = re.compile(r"render_scale|resolution_scale|downscale_factor", re.IGNORECASE)


async def apply_default_settings(
    report: ValidationReport,
    scan: name_scan.NameScan,
    deepseek: Any,
    *,
    previous_report: ValidationReport | None = None,
    previous_head: str = "",
    changed_paths: list[str] | None = None,
    reuse: list[default_settings.DefaultSetting] | None = None,
) -> None:
    """Score the picture quality a fresh launch starts with. Mods have no fidelity score.

    `reuse` is a finished reading of this same commit, which makes a new one unnecessary.
    """
    if report.is_mod or report.source_files == 0:
        return
    report.settings_attempted = True
    previous_settings = None
    if previous_report is not None and previous_report.default_settings is not None:
        previous_settings = previous_report.default_settings
    report.default_settings = reuse if reuse is not None else await default_settings.read_defaults(
        report.repo,
        scan.files,
        deepseek,
        previous=previous_settings,
        previous_head=previous_head,
        changed_paths=changed_paths,
    )
    kinds = {s.kind for s in report.default_settings or [] if s.judged}
    # The sampled line rules cannot tell a default from an optional preset, so the reading replaces
    # them for the same setting. INVARIANT: without a reading their findings stay.
    report.findings = [
        f for f in report.findings
        if not (f.category == "parity" and "render_scale" in kinds and _SAMPLED_SCALE_RE.search(f.detail))
        and not (f.category == "framegen" and "frame_generation" in kinds)
    ]
    has_det_replacement_assets = any(
        f.category == "parity" and "replacement shader/asset file(s)" in f.detail
        for f in report.findings
    )
    for setting in report.default_settings or []:
        if setting.points:
            # INVARIANT: when deterministic tree scan already priced tracked replacement
            # shaders/assets by count, do not double-charge the LLM `shader_replacements` flag.
            if setting.kind == "shader_replacements" and has_det_replacement_assets:
                continue
            report.findings.append(Finding(
                category="framegen" if setting.kind == "frame_generation" else "parity",
                severity="FAIL" if setting.points >= 15 else "WARN",
                location=setting.location,
                detail=(
                    f"{default_settings.LABELS[setting.kind]} (`{setting.name}` = `{setting.shown}`): {setting.effect}"
                    + (f". {setting.why.rstrip('.')}." if setting.why else ".")
                ),
                points=setting.points,
            ))


def _settings_lines(report: ValidationReport, limit: int = 12) -> str:
    """The launch defaults behind the fidelity score, dearest first."""
    rows = [
        f"• {default_settings.LABELS[s.kind]}: `{s.shown}` — {s.effect}" + (f" **(-{s.points})**" if s.points else "")
        for s in report.default_settings or []
    ]
    more = f"\n*…and {len(rows) - limit} more.*" if len(rows) > limit else ""
    return "\n".join(rows[:limit]) + more


def apply_whole_repo_audit(
    report: ValidationReport,
    scan: name_scan.NameScan,
    file_contents: dict[str, str],
    tree_paths: list[str],
) -> None:
    """Upgrade security capabilities, release provenance, malware checks, and platform compatibility
    from the 8–20 file sample to the full unpacked `NameScan.files` snapshot."""
    scanned_total = len(scan.files.files)
    if scanned_total > report.files_scanned:
        report.files_scanned = scanned_total

    caps, prov, extra_sec = platform_compat.detect_whole_repo_trust(
        tree_paths, scan.files, fallback=file_contents,
    )
    if caps:
        report.security_capabilities = caps
    report.release_provenance = prov
    report.compatibility = platform_compat.detect_platform_compatibility(
        tree_paths, scan.files, fallback=file_contents, is_mod=report.is_mod,
    )

    existing_locs = {f.location for f in report.findings if f.category == "security"}
    for severity, location, detail in extra_sec:
        if location not in existing_locs:
            existing_locs.add(location)
            report.findings.append(
                Finding(category="security", severity=severity, location=location, detail=detail)
            )


def _compat_summary_text(report: ValidationReport) -> str:
    """Format a concise Markdown summary of code-evidenced OS, backend, shader-pipeline, and provenance data."""
    comp = report.compatibility or {}
    os_map = comp.get("os") if isinstance(comp.get("os"), dict) else {}
    gpu_map = comp.get("gpus") if isinstance(comp.get("gpus"), dict) else {}
    sp = comp.get("shader_pipeline") if isinstance(comp.get("shader_pipeline"), dict) else {}
    apis = comp.get("apis") or []
    upscalers = comp.get("upscalers") or []
    notes = comp.get("notes") or []

    os_parts: list[str] = []
    if os_map.get("windows") == "native":
        os_parts.append("Windows (Native)")
    if os_map.get("linux") == "native":
        os_parts.append("Linux (Native)")
    elif os_map.get("linux") == "wrapper":
        os_parts.append("Linux (Proton launcher)")
    if os_map.get("macos") == "native":
        os_parts.append("macOS (Native Metal)")
    elif os_map.get("macos") == "wrapper":
        os_parts.append("macOS (Wrapper)")

    targeted_gpus = [
        lbl for key, lbl in (("nvidia", "NVIDIA"), ("amd", "AMD"), ("intel", "Intel"), ("apple", "Apple Silicon"))
        if gpu_map.get(key) in ("targeted", "supported")
    ]
    partial_gpus = [
        lbl for key, lbl in (("nvidia", "NVIDIA"), ("amd", "AMD"), ("intel", "Intel"), ("apple", "Apple Silicon"))
        if gpu_map.get(key) == "partial"
    ]
    unverified_gpus = [
        lbl for key, lbl in (("nvidia", "NVIDIA"), ("amd", "AMD"), ("intel", "Intel"))
        if gpu_map.get(key) == "unverified"
    ]
    pipe_tags: list[str] = []
    if sp.get("wave32"):
        pipe_tags.append("Wave32")
    if sp.get("wave64_only"):
        pipe_tags.append("Wave64-only (no Wave32)")
    elif sp.get("wave64"):
        pipe_tags.append("Wave64")
    if sp.get("intel_explicit"):
        pipe_tags.append("Intel Arc")
    if sp.get("nvidia_lock"):
        pipe_tags.append("NVIDIA-locked")
    if sp.get("amd_spv_ext_only"):
        pipe_tags.append("AMD-only SPIR-V")

    if not os_parts and not targeted_gpus and not partial_gpus and not apis:
        return ""

    lines: list[str] = []
    if os_parts:
        lines.append("• **Platforms:** " + ", ".join(os_parts))
    if apis or pipe_tags:
        parts = [*(f"`{a}`" for a in apis), *(f"`{t}`" for t in pipe_tags)]
        lines.append("• **Backends & Shader Pipeline:** " + ", ".join(parts))
    if targeted_gpus or partial_gpus or unverified_gpus:
        gpu_bits: list[str] = []
        if targeted_gpus:
            gpu_bits.append("Targeted: " + ", ".join(targeted_gpus))
        if partial_gpus:
            gpu_bits.append("Partial: " + ", ".join(partial_gpus))
        if unverified_gpus:
            gpu_bits.append("Unverified: " + ", ".join(unverified_gpus))
        lines.append("• **GPU Evidence (Code-Only):** " + " · ".join(gpu_bits))
    if upscalers:
        vram_note = f" · `{comp.get('min_vram_gb')} GB+` VRAM floor" if comp.get("min_vram_gb") else ""
        lines.append("• **Upscalers / Tier:** " + ", ".join(f"`{u}`" for u in upscalers) + vram_note)
    elif comp.get("min_vram_gb"):
        s_note = " (`series-s` 8 GB profile supported)" if comp.get("series_s_mode") else ""
        lines.append(f"• **VRAM Floor:** `{comp['min_vram_gb']} GB+`{s_note}")
    prov = report.release_provenance or {}
    if prov.get("label"):
        lines.append(f"• **Release Provenance:** {prov['label']}")
    for note in notes[:2]:
        lines.append(f"• **Note:** {note}")
    return "\n".join(lines)


def apply_name_scan(report: ValidationReport, scan: name_scan.NameScan) -> None:
    """Add the game-name result to a report: one finding however many mentions there are."""
    report.name_scan_complete = scan.complete
    if not scan.locations:
        return
    sample = ", ".join(scan.locations[:3])
    more = f" (+{len(scan.locations) - 3} more)" if len(scan.locations) > 3 else ""
    report.findings.insert(
        0,
        Finding(
            category="dmca",
            severity="FAIL",
            location=scan.locations[0],
            detail=(
                f"Names the commercial game: {sample}{more}. "
                "Precedent: [vodka 2026-12-22-take-two.md](https://github.com/github/dmca/blob/master/2026/12/2026-12-22-take-two.md), "
                "[Leonida 2026-11-24-take-two.md](https://github.com/github/dmca/blob/master/2026/11/2026-11-24-take-two.md)."
            ),
            max_risk=True,
        ),
    )


def _eli5_summary(report: ValidationReport) -> str:
    """Build a short, plain-English ELI5 summary of the validation results (security-first)."""
    bullets: list[str] = []
    sec = [f for f in report.findings if f.category == "security"]
    named = [f for f in report.findings if f.max_risk]
    # Name mentions get their own line: they are not restricted files.
    dmca = [f for f in report.findings if f.category == "dmca" and not f.max_risk]
    lic = [f for f in report.findings if f.category == "license"]
    parity = [f for f in report.findings if f.category == "parity"]
    fg = [f for f in report.findings if f.category == "framegen"]

    cap_names = [name for name, _ in report.security_capabilities]
    if sec and any(f.severity == "FAIL" for f in sec):
        sample = ", ".join(f"`{f.location}`" for f in sec[:2])
        extra = f" (+{len(sec) - 2} more)" if len(sec) > 2 else ""
        bullets.append(
            f"• **Security threat:** flagged {len(sec)} high-risk pattern(s) ({sample}{extra}) — **do not run** without auditing."
        )
    elif cap_names and (
        report.is_mod
        or "Prebuilt Binaries" in cap_names
        or "Detached Background Worker" in cap_names
        or "Admin / Driver Mutation" in cap_names
        or "Owner-Built Releases" in cap_names
    ):
        cap_list = ", ".join(f"**{n}**" for n in cap_names)
        trust_note = (
            "Runs unsandboxed with your full OS user permissions; prebuilt releases built outside CI cannot be verified against source — build from source or only run if you trust the maintainer."
            if ("Native DLL/ASI" in cap_names or "Memory / Hooks" in cap_names or "Prebuilt Binaries" in cap_names or "Owner-Built Releases" in cap_names)
            else "Runs unsandboxed under your user account — review scripts/network calls before running."
        )
        bullets.append(f"• **Security & Trust:** {cap_list}. No active malware found in repository source. {trust_note}")
    elif sec:
        sample = ", ".join(f"`{f.location}`" for f in sec[:2])
        extra = f" (+{len(sec) - 2} more)" if len(sec) > 2 else ""
        bullets.append(f"• **Security note:** {len(sec)} item(s) to review ({sample}{extra}).")

    if named:
        bullets.append(f"• **DMCA risk (automatic 100):** {named[0].detail}")
    if not report.name_scan_complete:
        bullets.append("• **Name check incomplete:** some files could not be read, so mentions of the game may be missing.")
    if dmca:
        owners = sorted({_dmca_owner(f.location) for f in dmca})
        owner_label = " & ".join(owners)
        sample = ", ".join(f"`{f.location}`" for f in dmca[:2])
        extra = f" (+{len(dmca) - 2} more)" if len(dmca) > 2 else ""
        bullets.append(f"• **DMCA risk ({owner_label}):** found {len(dmca)} restricted/proprietary file(s) ({sample}{extra}).")
    if lic:
        if any(f.severity == "FAIL" for f in lic):
            bullets.append(f"• **License:** manifest references GPL/copyleft code that conflicts with its `{report.license_spdx}` license.")
        else:
            bullets.append("• **License:** no standard SPDX license file detected.")
    if parity:
        sample = f"`{parity[0].location}`"
        worst = max(parity, key=lambda f: f.points or 0)
        bullets.append(
            f"• **Fidelity:** {worst.detail}" if worst.points
            else f"• **Fidelity:** lowers resolution, LOD, or draw fidelity from hardware defaults ({sample})."
        )
    if fg:
        sample = f"`{fg[0].location}`"
        read = [f for f in fg if f.points]
        if read:
            bullets.append(f"• **Frame-Gen:** {read[0].detail}")
        elif any(f.severity == "FAIL" for f in fg):
            bullets.append(f"• **Frame-Gen:** frame generation or aggressive upscaling is turned on by default ({sample}).")
        else:
            bullets.append(f"• **Frame-Gen:** custom upscaling/frame-gen setting detected ({sample}).")

    if report.resolved_source:
        bullets.append(f"• **Resolved source:** audited via `{report.resolved_source}` (submitted repo had no source tree).")
    if report.fidelity_unverified:
        bullets.append(f"• **Fidelity not scored:** {report.fidelity_unverified[0].lower()}{report.fidelity_unverified[1:]}.")

    if not bullets:
        if report.is_mod:
            return "Clean — no security threats, high-privilege hooks, or DMCA red flags detected in sampled files."
        return "Looks clean — no copyrighted assets, license conflicts, downscaling tricks, or frame-gen defaults found."

    return "\n".join(bullets)


# What the fidelity score covers, shown beside it so 100 is not read as "identical to the console on
# every card". INVARIANT: matches the card size the AI is told to assume in `default_settings.py`.
_FIDELITY_SCOPE = "*Default settings on a 16 GB card*"


# Fluxer allows 1024 characters in one section of a card and 4096 in a card's own text.
_SECTION_CHARS = 1000
_CARD_TEXT_CHARS = 4000
# Fluxer refuses a message whose cards hold more than 6000 characters together (seen live, 2026-12-23;
# not in its documentation). The margin covers characters it may count differently, such as emoji.
_CARD_TOTAL_CHARS = 5500
_MAX_SECTIONS = 25
_MAX_LISTED_FINDINGS = 150


def _sections(name: str, text: str) -> list[dict[str, Any]]:
    """`text` as one card section, or as several when it is too long for one. Nothing is cut off."""
    return [
        {"name": name if i == 0 else f"{name} (continued)", "value": part, "inline": False}
        for i, part in enumerate(split_message(text, _SECTION_CHARS))
    ]


def _overlap_text(report: ValidationReport) -> str:
    """The shared-code comparison, or "" when nothing was compared."""
    if report.tree_entries > 0 and report.source_files == 0:
        return "Unverifiable (`0` source code files — binary-only / docs repo)."
    # Deterministic provenance read-model (`axion-provenance.db`) when overlaid on the report.
    det_slices = [s for s in (report.family_breakdown or ()) if s.get("source") == "provenance_db"]
    if det_slices:
        _novel_keys = frozenset({"novel", "original"})
        novel_s = next(
            (s for s in det_slices if str(s.get("id") or "") in _novel_keys or str(s.get("role") or "") in _novel_keys),
            None,
        )
        novel_pct = (
            float(novel_s["pct"])
            if novel_s is not None and novel_s.get("pct") is not None
            else report.novel_code_pct
        )
        shared_slices = [
            s for s in det_slices
            if str(s.get("id") or "") not in _novel_keys
            and str(s.get("role") or "") not in _novel_keys
            and float(s.get("pct") or 0.0) >= 0.5
        ]
        shared_slices.sort(key=lambda s: float(s.get("pct") or 0.0), reverse=True)
        novel_str = f"Est. Novel Code: **`{novel_pct:.1f}%`** *(deterministic provenance)*" if novel_pct is not None else ""
        if shared_slices:
            def _clean_lbl(s: dict[str, Any]) -> str:
                lbl = str(s.get("label") or s.get("id") or "")
                return strip_repo_source_label(lbl) or lbl

            shared_text = " · ".join(
                f"**{_clean_lbl(s)}** `{float(s.get('pct') or 0.0):.1f}%`"
                for s in shared_slices[:4]
            )
            return f"{shared_text}\n{novel_str}".strip()
        if novel_str:
            return f"Original / `<0.5%` shared code vs tracked corpus · {novel_str}"
    note = "\n*Note: compares vs HEAD + last 3 releases; older forks may share more code.*"
    novel = f"Est. Novel Code: **`~{report.novel_code_pct:.0f}%`**" if report.novel_code_pct is not None else ""
    if report.overlap_matches:
        shared_text = " · ".join(
            f"**{label}** `{pct:.0f}%` shared LOC ({shared}/{total} src files)"
            for label, _slug, shared, total, pct in report.overlap_matches[:3]
        )
        return shared_text + (f"\n{novel} *(deduplicated vs anchors)*" if novel else "") + note
    if report.tree_entries > 0:
        return (
            "Original / `<5%` shared source LOC vs configured anchors or advertised upstream"
            f"{f' · {novel}' if novel else ''}.{note}"
        )
    return ""


def fits_one_card(card: dict[str, Any]) -> bool:
    """Whether Fluxer accepts `card`. A refused card is not shown at all, so check before sending."""
    fields = card.get("fields") or []
    texts = [card.get("title"), card.get("description"), (card.get("author") or {}).get("name"), (card.get("footer") or {}).get("text")]
    total = sum(len(t or "") for t in texts) + sum(len(f["name"]) + len(f["value"]) for f in fields)
    return total <= _CARD_TOTAL_CHARS and len(fields) <= _MAX_SECTIONS


def format_validation_short(
    report: ValidationReport,
    *,
    threaded: bool = True,
    report_url: str = "",
) -> dict[str, Any]:
    """The card for a channel: scores, verdict and the main points. The rest goes elsewhere.

    When `report_url` is set, links directly to that build's full audit report page instead of
    pointing to a thread or follow-up messages.
    """
    card = format_validation_embed(report)
    if report.error:
        return card
    points = _eli5_summary(report).split("\n")
    more = len(points) - 2
    # Most serious first (see `_eli5_summary`), so the two shown are the ones that matter most.
    summary = "\n".join(points[:2]) + (f"\n*+{more} more in the full report*" if more > 0 else "")
    fields = [f for f in card["fields"] if f["inline"]] + _sections("Summary", summary)
    if report.default_settings:
        fields += _sections("Main Launch Settings", _settings_lines(report, 3))
    if report_url:
        full_val = f"[View full audit report]({report_url})"
    else:
        full_val = "In the thread on this message." if threaded else "In the messages below."
    fields.append({"name": "Full Report", "value": full_val, "inline": False})
    out_card = {**card, "fields": fields}
    if report_url:
        out_card["url"] = report_url
    else:
        out_card.pop("url", None)
    return out_card


def format_validation_details(report: ValidationReport) -> list[dict[str, Any]]:
    """Everything known about a result, as cards for the thread: one per topic, more when it is long.

    INVARIANT: cards, not plain text, because names in a checked repository must not be able to
    notify people, and mentions inside a card do not.
    """
    ordered = sorted(report.findings, key=lambda f: (0 if f.severity == "FAIL" else 1, f.category, f.location))
    findings = [f"- `[{f.severity}]` `{f.location}` — {f.detail}" for f in ordered[:_MAX_LISTED_FINDINGS]]
    if len(ordered) > _MAX_LISTED_FINDINGS:
        findings.append(f"- *…and {len(ordered) - _MAX_LISTED_FINDINGS} more finding(s).*")
    topics = [
        ("Summary", _eli5_summary(report)),
        ("Platform & Compatibility", _compat_summary_text(report)),
        ("All Findings", "\n".join(findings)),
        ("Launch Quality Settings", _settings_lines(report, 100) if report.default_settings and not report.is_mod else ""),
        ("Codebase Overlap", "" if report.is_mod else _overlap_text(report)),
        ("Deep Audit (AI)", report.deep_summary if report.deep else ""),
        ("Remediation Advice (--dev)", report.remediation if report.dev_mode else ""),
    ]
    color = format_validation_embed(report)["color"]
    return [
        {"title": name if i == 0 else f"{name} (continued)", "description": part, "color": color}
        for name, text in topics if text
        for i, part in enumerate(split_message(text, _CARD_TEXT_CHARS))
    ]


def format_validation_embed(report: ValidationReport) -> dict[str, Any]:
    """The whole result in one card, for places without threads such as direct messages."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).isoformat()
    clean_title_repo = strip_repo_source_label(report.repo) or report.repo
    if report.error:
        clean_err = sanitize_chat_sources(report.error)
        if report.is_mod:
            return {
                "author": {"name": "Axion Validator"},
                "title": f"🚫 Mod Scan Disabled — {clean_title_repo}",
                "description": clean_err,
                "color": 0xE67E22,
                "timestamp": now_iso,
                "footer": {"text": "Runner Audits Only"},
            }
        return {
            "author": {"name": "Axion Validator"},
            "title": f"🔴 Validation Error — {clean_title_repo}",
            "description": clean_err,
            "color": 0xE74C3C,
            "timestamp": now_iso,
            "footer": {"text": "Deterministic Rubric v1"},
        }

    status = report.overall_status
    no_source = report.tree_entries > 0 and report.source_files == 0
    if no_source and status == "PASS":
        status = "WARN"
    color = {"PASS": 0x2ECC71, "WARN": 0xF1C40F, "FAIL": 0xE74C3C}.get(status, 0x95A5A6)
    badge = {"PASS": "🟢 PASS", "WARN": "🟡 WARN", "FAIL": "🔴 FAIL"}.get(status, status)

    if report.is_mod:
        fields: list[dict[str, Any]] = [
            {
                "name": "Security Risk",
                "value": f"**`{report.security_risk_score}/100`**\n{_score_bar(report.security_risk_score, invert=True)}",
                "inline": True,
            },
            {
                "name": "DMCA Risk",
                "value": f"**`{report.dmca_risk_score}/100`**\n{_score_bar(report.dmca_risk_score, invert=True)}",
                "inline": True,
            },
            {
                "name": "Verdict",
                "value": f"**{badge}**\nLicense: `{report.license_spdx}`",
                "inline": True,
            },
            *_sections("ELI5 Summary", _eli5_summary(report)),
        ]
        if report.deep and report.deep_summary:
            fields += _sections("Deep Audit (AI)", report.deep_summary)
        if report.dev_mode and report.remediation:
            fields += _sections("Remediation Advice (--dev)", report.remediation)
        dev_tag = " · --dev" if report.dev_mode else ""
        mode_label = (
            f"Mod Audit (DeepSeek V4.1{dev_tag}) · {report.tree_entries} files · {report.files_scanned} sampled"
            if report.deep
            else f"Mod Audit (Deterministic v1{dev_tag}) · {report.tree_entries} files scanned"
        )
        return {
            "author": {"name": "Axion Validator · Mod Audit"},
            "title": f"{clean_title_repo} ({report.default_branch})",
            "color": color,
            "fields": fields,
            "timestamp": now_iso,
            "footer": {"text": mode_label},
        }

    fidelity_val = (
        "**`N/A`**\nNo source code"
        if no_source
        else f"**`N/A`**\n{report.fidelity_unverified}"
        if report.fidelity_unverified
        else f"**`{report.fidelity_score}/100`**\n{_score_bar(report.fidelity_score, invert=False)}\n{_FIDELITY_SCOPE}"
    )
    fields = [
        {
            "name": "Hardware Fidelity",
            "value": fidelity_val,
            "inline": True,
        },
        {
            "name": "DMCA Risk",
            "value": f"**`{report.dmca_risk_score}/100`**\n{_score_bar(report.dmca_risk_score, invert=True)}",
            "inline": True,
        },
        {
            "name": "Verdict",
            "value": f"**{badge}**\nLicense: `{report.license_spdx}`",
            "inline": True,
        },
        *_sections("ELI5 Summary", _eli5_summary(report)),
    ]

    if report.default_settings:
        fields += _sections("Launch Quality Settings", _settings_lines(report))

    compat_txt = _compat_summary_text(report)
    if compat_txt:
        fields += _sections("Platform & Compatibility", compat_txt)

    overlap = _overlap_text(report)
    if overlap:
        fields += _sections("Codebase Overlap", overlap)

    if report.deep and report.deep_summary:
        fields += _sections("Deep Audit (AI)", report.deep_summary)
    if report.dev_mode and report.remediation:
        fields += _sections("Remediation Advice (--dev)", report.remediation)

    dev_tag = " · --dev" if report.dev_mode else ""
    mode_label = (
        f"Deep Audit (DeepSeek V4.1{dev_tag}) · {report.tree_entries} files · {report.files_scanned} sampled"
        if report.deep
        else f"Deterministic Rubric v1{dev_tag} · {report.tree_entries} files scanned"
    )
    return {
        "author": {"name": "Axion Validator"},
        "title": f"{clean_title_repo} ({report.default_branch})",
        "color": color,
        "fields": fields,
        "timestamp": now_iso,
        "footer": {
            "text": mode_label
        },
    }


def format_validation_report(report: ValidationReport) -> str:
    """Format a compact, Fluxer-friendly Markdown scorecard."""
    if report.error:
        return f"**Validation Error (`{report.repo}`):** {report.error}"

    badge = {"PASS": "PASS", "WARN": "WARN", "FAIL": "FAIL"}.get(report.overall_status, report.overall_status)
    lines = [
        f"**Repo Validation — `{report.repo}` (`{report.default_branch}`) — `{badge}`**",
        f"Hardware Fidelity: **`{'N/A' if report.fidelity_unverified else str(report.fidelity_score) + '/100'}`**{'' if report.fidelity_unverified else ' (default settings on a 16 GB card)'} · DMCA Risk: **`{report.dmca_risk_score}/100`** · License: `{report.license_spdx}` · Tree: `{report.tree_entries}` files · Sampled: `{report.files_scanned}` files",
        "",
        f"- **DMCA / Asset Policy:** `{report.category_status('dmca')}`",
        f"- **License Adherence (`{report.license_spdx}`):** `{report.category_status('license')}`",
        f"- **Engineering Parity (No Downscale/FPS Cheats):** `{report.category_status('parity')}`",
        f"- **Frame-Gen / Upscale Defaults:** `{report.category_status('framegen')}`",
    ]

    if report.findings:
        lines.append("")
        lines.append("**Top Findings:**")
        # Show FAILs first, then WARNs, capped at 8 lines to stay concise in chat
        ordered = sorted(report.findings, key=lambda f: (0 if f.severity == "FAIL" else 1, f.category, f.location))
        for f in ordered[:8]:
            lines.append(f"- `[{f.severity}]` `{f.location}` — {f.detail}")
        if len(ordered) > 8:
            lines.append(f"- *…and {len(ordered) - 8} more finding(s).*")
    else:
        lines.append("")
        lines.append("No DMCA, copyleft, downscaling, or frame-gen-default issues detected in the sampled tree.")

    return "\n".join(lines)[:1900]


class PublicRepoValidator:
    """Async public-only GitHub repository validator with per-channel cooldown."""

    def __init__(
        self,
        cache_store: Any = None,
        *,
        provenance_store: Any = None,
        own_repos: Iterable[str] = (),
        own_token: str = "",
    ) -> None:
        # The project's own repositories, readable with `own_token` while they are private.
        self._own_repos = frozenset(name.lower() for name in own_repos)
        self._own_token = own_token
        self._last_run: dict[str, float] = {}
        # Comparison repositories by lower-case spec. `_anchor_versions` keeps the current version under
        # "" and older ones under their tag or commit; all go when the repository gets a new commit.
        self._anchor_versions: dict[str, dict[str, _Anchor]] = {}
        self._anchor_older: dict[str, list[str]] = {}
        # Saved fingerprints of anchors that are no longer online, by lower-case slug.
        self._snapshots: dict[str, anchor_snapshot.AnchorSnapshot | None] = {}
        # Volume-backed SQLite cache for full reports and prior-HEAD source blob maps.
        self._cache_store = cache_store
        # v6 content-addressed provenance store (optional; populated off the event loop in `_finish_run`).
        self._provenance_store = provenance_store
        # Volume-backed directory for immutable per-commit raw repo facts (`<db_dir>/repo_facts/`).
        self._facts_dir = repo_facts.facts_dir_for_db(getattr(cache_store, "db_path", None))
        # Reclaim legacy v1/v2 `*.json.gz` files before any SQLite startup writes run.
        repo_facts.prune_legacy_facts(self._facts_dir)

    def _overlay_materialized_provenance(
        self,
        report: ValidationReport,
        *,
        host: str,
        repo: str,
    ) -> ValidationReport:
        """Overlay materialized deterministic provenance from `axion-provenance.db` onto `report`.

        // INVARIANT (provenance-parity): `!validate` cards (both cache hits and fresh runs)
        // must display the same deterministic novel % and slice breakdown as `builds.dumawtf.com`.
        """
        if self._provenance_store is None or report.error or report.is_mod:
            return report
        try:
            from .provenance.constants import canonical_repo_id

            prov_rid = canonical_repo_id(host or report.host, report.repo or repo, url=report.url)
            mat = self._provenance_store.load_materialized_build(prov_rid)
            if not mat:
                from .repo_ledger import canonical_key_from_parts

                rk, _, _, _ = canonical_key_from_parts(host or report.host, report.repo or repo, report.url)
                if rk and rk != prov_rid:
                    mat = self._provenance_store.load_materialized_build(rk)
            if not mat or int(mat.get("denom_tokens") or 0) <= 0 or not isinstance(mat.get("slices"), list):
                return report
            novel_pct = round(float(mat.get("novel_pct") or 0.0), 1)
            slices_out: list[dict[str, Any]] = []
            for sl in mat["slices"]:
                if not isinstance(sl, dict):
                    continue
                row = dict(sl)
                row["source"] = "provenance_db"
                slices_out.append(row)
            return replace(
                report,
                novel_code_pct=novel_pct,
                family_breakdown=slices_out,
            )
        except Exception as exc:
            logger.debug("Provenance overlay skipped for %s: %r", report.repo or repo, exc)
            return report

    async def _open_run(
        self,
        *,
        host: str,
        repo: str,
        branch: str,
        head_sha: str,
        meta: str,
        deep: bool,
        deepseek: Any,
        extra_anchors: list[tuple[str, str]] | None,
        mode: str,
        allow_mod_scans: bool,
        dev_mode: bool,
        parent: str = "",
        force_refresh: bool = False,
    ) -> tuple[_Run, ValidationReport | None]:
        """Start a run, with the stored report when it is still right in every respect."""
        run = _Run(head_sha=head_sha, meta=meta)
        model = str(getattr(deepseek, "_model", "") or "") if getattr(deepseek, "enabled", False) else ""
        # Where it was asked and `--dev` are not part of the key, so every channel shares one reading.
        scope = [host.lower(), repo.lower(), branch, bool(deep), mode, model]
        run.scope_key = json.dumps(scope, separators=(",", ":"), ensure_ascii=False)
        run.cache_key = json.dumps([*scope, run.head_sha], separators=(",", ":"), ensure_ascii=False)
        run.saved = None if force_refresh else self._load_saved(run.cache_key)
        saved = run.saved
        # INVARIANT (same-head-cache): when `axion-provenance.db` is active, overlap & lineage are
        # owned by `materialized_builds` — never fetch live anchor HEADs or invalidate a same-HEAD
        # cache hit just because an unrelated anchor repo pushed a new commit.
        use_legacy_anchor_invalidation = self._provenance_store is None
        if use_legacy_anchor_invalidation:
            run.anchors = await self._anchor_heads(extra_anchors, parent)
        if saved is None:
            if not use_legacy_anchor_invalidation:
                run.anchors = await self._anchor_heads(extra_anchors, parent)
            return run, None
        stale = list(saved.unfinished)
        if saved.rules != _RULES or saved.settings_rules != _SETTINGS_RULES:
            stale.append("scoring rules changed")
        if meta and saved.meta != meta:
            stale.append("repository details changed")
        if dev_mode and not saved.report.dev_mode:
            stale.append("developer advice wanted")
        if saved.report.is_mod and not allow_mod_scans:
            stale.append("mod scans are off here")  # the check itself then refuses
        # An anchor that cannot be reached right now ("") is no reason to drop a good comparison.
        if use_legacy_anchor_invalidation and not saved.report.is_mod and (
            (meta and set(run.anchors) != set(saved.anchors))
            or any(head and head != saved.anchors.get(spec) for spec, head in run.anchors.items())
        ):
            stale.append("comparison repositories changed")
        if stale:
            logger.info("Stored result for %s@%s needs work: %s", repo, run.head_sha[:12], ", ".join(stale))
            if not use_legacy_anchor_invalidation:
                run.anchors = await self._anchor_heads(extra_anchors, parent)
            return run, None
        logger.info("Validation cache hit for %s@%s (%s)", repo, branch, run.head_sha[:12])
        hit = saved.report if dev_mode else replace(saved.report, dev_mode=False, remediation="")
        return run, self._overlay_materialized_provenance(hit, host=host, repo=repo)

    async def _finish_run(
        self,
        run: _Run,
        report: ValidationReport,
        scan: name_scan.NameScan,
        file_contents: dict[str, str],
        deepseek: Any,
        *,
        host: str,
        repo: str,
        tree_paths: list[str],
        source_blobs: list[tuple[str, str, int]],
        dag_commits: list[tuple[str, tuple[str, ...], int, int]] | None = None,
        dag_history_complete: bool = False,
    ) -> ValidationReport:
        """Add the name scan, whole-repo trust/compatibility audit, and AI parts, then store the result."""
        _emit_progress("Auditing compatibility & trust", 62)
        apply_name_scan(report, scan)
        # Offload whole-repo regex/compat audit off the asyncio event loop (matches backfill path).
        await asyncio.to_thread(apply_whole_repo_audit, report, scan, file_contents, tree_paths)
        saved = run.saved
        settings_files = _digest(*sorted(scan.files.files))
        reuse = None
        previous: tuple[str, ValidationReport, dict[str, str]] | None = None
        if saved is not None and saved.report.default_settings is not None:
            if (
                _settings_done(saved.report)
                and saved.settings_rules == _SETTINGS_RULES
                and saved.settings_files == settings_files
            ):
                reuse = saved.report.default_settings
            previous = (run.head_sha, saved.report, saved.source_shas)
        else:
            previous = self._latest_validation_baseline(run.scope_key, run.head_sha)
        context: dict[str, Any] = {"previous_report": None, "previous_head": "", "changed_paths": None}
        if previous is not None:
            context = {
                "previous_report": previous[1],
                "previous_head": previous[0],
                "changed_paths": self._changed_source_paths(source_blobs, previous[2]),
            }
        _emit_progress("Extracting launch settings", 74)
        await apply_default_settings(report, scan, deepseek, reuse=reuse, **context)

        same_input = saved is not None and saved.rules == _RULES and _audit_inputs(saved.report) == _audit_inputs(report)
        _emit_progress("Running deep AI audit", 84)
        await _populate_ai_sections(
            report, file_contents, deepseek, tree_paths=tree_paths, deep=report.deep, dev_mode=report.dev_mode,
            reuse=saved.report if saved is not None and same_input else None, **context,
        )

        unfinished = set(run.problems)
        if not scan.complete:
            unfinished.add("name scan")
        if not _settings_done(report):
            unfinished.add("launch settings")
        if getattr(deepseek, "enabled", False):
            if report.deep and report.deep_summary.startswith(_AUDIT_FAILED_PREFIX):
                unfinished.add("AI summary")
            # The AI advice falls back to the fixed advice when it fails.
            if report.dev_mode and _needs_ai_remediation(report) and report.remediation == _deterministic_remediation(report):
                unfinished.add("advice")
        _emit_progress("Indexing provenance & lineage", 93)
        self._store_run(run, report, source_blobs, settings_files, sorted(unfinished), host=host, repo=repo)
        if self._facts_dir is not None and not report.error and run.head_sha and tree_paths:
            from .repo_ledger import canonical_key_from_parts

            rk_facts, _, _, _ = canonical_key_from_parts(host or report.host, report.repo or repo, report.url)
            await asyncio.to_thread(
                repo_facts.save_facts,
                self._facts_dir,
                repo_key=rk_facts,
                head_sha=run.head_sha,
                tree_paths=tree_paths,
                source_blobs=source_blobs,
                repo_files=scan.files,
                fallback_texts=file_contents,
            )
        if self._provenance_store is not None and not report.error and run.head_sha and source_blobs:
            try:
                from .provenance.constants import canonical_repo_id
                from .provenance.ingest import ingest_repository_snapshot

                prov_rid = canonical_repo_id(host or report.host, report.repo or repo, url=report.url)
                prov_files: dict[str, str] = {}
                prov_shas: dict[str, str] = {}
                for fpath, bsha, _sz in source_blobs:
                    txt = scan.files.text(fpath) if hasattr(scan.files, "text") else None
                    if not isinstance(txt, str):
                        txt = file_contents.get(fpath, "")
                    if txt:
                        prov_files[fpath] = txt
                        if bsha:
                            prov_shas[fpath] = bsha
                if prov_files:
                    def _ingest_and_materialize() -> None:
                        from .provenance.ingest import CommitNode

                        commit_nodes = [
                            CommitNode(commit_sha=c[0], parents=c[1], author_ts=c[2], commit_ts=c[3])
                            for c in (dag_commits or ())
                        ]
                        ingest_repository_snapshot(
                            self._provenance_store,
                            repo_id=prov_rid,
                            display_repo=report.repo or repo,
                            host=(host or report.host or "github.com").lower(),
                            url=report.url or f"https://{host or 'github.com'}/{report.repo or repo}",
                            branch=report.default_branch or "main",
                            head_sha=run.head_sha,
                            files=prov_files,
                            blob_shas=prov_shas,
                            commits=commit_nodes,
                            history_complete=bool(dag_history_complete),
                            ancestor_closure_complete=bool(dag_history_complete),
                        )
                        from .provenance.engine import compute_provenance_for_repo

                        _ep, raw_stop, norm_stop = self._provenance_store.load_frozen_stoplist()
                        att = compute_provenance_for_repo(
                            self._provenance_store,
                            prov_rid,
                            raw_stoplist=raw_stop,
                            norm_stoplist=norm_stop,
                        )
                        self._provenance_store.save_materialized_build(
                            att,
                            status="active",
                            verdict=report.overall_status or "UNVALIDATED",
                        )

                    await asyncio.to_thread(_ingest_and_materialize)
                    report = self._overlay_materialized_provenance(report, host=host, repo=repo)
            except Exception as exc:
                logger.warning("Provenance ingestion failed for %s: %r", report.repo or repo, exc)
        if not report.error and host.lower() == "github.com":
            await self._detect_github_relocations(host=host, repo=report.repo or repo, url=report.url)
        return report

    async def _detect_github_relocations(self, *, host: str, repo: str, url: str) -> None:
        """Detect GitHub repo renames / org transfers against existing ledger entries.

        When `github.com/<new_owner>/<name>` finishes validating cleanly, check for any
        other non-`relocated` ledger entry matching `github.com/<old_owner>/<same_name>`
        (case-insensitive `<name>`, different `<old_owner>`). Querying GitHub's REST API
        for the old slug transparently follows 301 redirects; if `full_name` resolves to
        `<new_owner>/<name>`, mark the old entry `relocated` and link `old_key -> new_key`
        so the dashboard collapses the stale duplicate automatically.
        """
        if self._cache_store is None or host.lower() != "github.com":
            return
        if not (
            hasattr(self._cache_store, "list_ledger_entries")
            and hasattr(self._cache_store, "link_repo_relocation")
        ):
            return
        clean_slug = (repo or "").strip().strip("/")
        if "/" not in clean_slug:
            return
        new_owner, new_name = clean_slug.split("/", 1)
        if not new_owner or not new_name or "/" in new_name:
            return

        from .repo_ledger import canonical_key_from_parts

        new_key, new_display, new_host, new_url = canonical_key_from_parts(host, clean_slug, url)
        try:
            entries = self._cache_store.list_ledger_entries(limit=500)
        except Exception as exc:
            logger.debug("Relocation check could not list ledger entries: %s", exc)
            return

        candidates: list[tuple[Any, str]] = []
        for entry in entries:
            if getattr(entry, "status", "") == "relocated":
                continue
            entry_key = str(getattr(entry, "repo_key", "") or "").lower()
            entry_host = str(getattr(entry, "host", "") or "").lower()
            if entry_host != "github.com" or not entry_key.startswith("github.com/") or entry_key == new_key:
                continue
            old_slug = entry_key[len("github.com/"):]
            if "/" not in old_slug:
                continue
            old_owner, old_name = old_slug.split("/", 1)
            if not old_owner or not old_name or "/" in old_name:
                continue
            same_name_diff_owner = old_name.lower() == new_name.lower() and old_owner.lower() != new_owner.lower()
            same_owner_diff_name = old_owner.lower() == new_owner.lower() and old_name.lower() != new_name.lower()
            if same_name_diff_owner or same_owner_diff_name:
                candidates.append((entry, old_slug))

        if not candidates:
            return

        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "axion-fluxer-bot-validator/1.0",
        }
        expected_full_name = f"{new_owner}/{new_name}".lower()
        try:
            # INVARIANT (github-redirect-follow): httpx defaults follow_redirects=False;
            # enable it explicitly so GitHub's 301 for renamed/transferred repos resolves to 200.
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=True, headers=headers) as client:
                for entry, old_slug in candidates:
                    api_url = f"https://api.github.com/repos/{old_slug}"
                    # Use own_token ONLY if the old slug is in `own_repos`.
                    token = self._own_token if old_slug.lower() in self._own_repos else ""
                    try:
                        resp = await client.get(api_url)
                        if token and resp.status_code in (403, 404, 429):
                            resp = await client.get(api_url, headers={"Authorization": f"Bearer {token}"})
                        if resp.status_code != 200:
                            continue
                        data = resp.json()
                        resolved_name = str(data.get("full_name") or "").strip().lower()
                        if resolved_name != expected_full_name:
                            continue
                        self._cache_store.link_repo_relocation(
                            from_key=entry.repo_key,
                            from_display=entry.display_repo,
                            from_host=entry.host,
                            from_url=entry.url,
                            to_key=new_key,
                            to_display=new_display,
                            to_host=new_host,
                            to_url=new_url,
                            reason="GitHub org transfer / rename",
                            added_by="validator",
                        )
                        logger.info("Detected GitHub org transfer / rename: %s -> %s", entry.repo_key, new_key)
                    except Exception as exc:
                        logger.debug("GitHub relocation probe failed for %s: %s", old_slug, exc)
        except Exception as exc:
            logger.debug("GitHub relocation detection failed for %s: %s", new_key, exc)

    def backfill_offline_cache_metadata(self) -> int:
        """Pass 1 (instant, zero-network, zero-LLM): enrich older cached reports in place.

        Scans `validation_cache` rows lacking `compatibility.v == COMPAT_SCHEMA_VERSION` and
        reconstructs baseline `compatibility`, `release_provenance`, and `security_capabilities`
        from cached `source_blobs`, archived `anchor_snapshots` trees (for `dmca_removed` repos),
        and `default_settings` code quotes without modifying `stored_at`, verdicts, or scores.
        """
        if self._cache_store is None or not (
            hasattr(self._cache_store, "iter_validation_cache_entries")
            and hasattr(self._cache_store, "update_validation_cache_payload")
        ):
            return 0

        updated = 0
        for cache_key, _host, repo, _branch, _head_sha, payload, _stored_at in self._cache_store.iter_validation_cache_entries():
            try:
                data = json.loads(payload)
                if not isinstance(data, dict):
                    continue
                rep_dict = data.get("report")
                if not isinstance(rep_dict, dict) or rep_dict.get("error"):
                    continue
                existing_compat = rep_dict.get("compatibility")
                if isinstance(existing_compat, dict) and existing_compat.get("v") == platform_compat.COMPAT_SCHEMA_VERSION:
                    continue

                report = _validation_report_from_dict(rep_dict)
                slug = (report.repo or repo or "").strip()
                snap = self._snapshot(slug) if slug and "/" in slug else None
                blob_paths = [
                    str(row[0])
                    for row in (data.get("source_blobs") or [])
                    if isinstance(row, list) and row and row[0]
                ]
                finding_paths: list[str] = []
                for f in report.findings:
                    loc_path = (f.location or "").split(":", 1)[0].strip()
                    if loc_path and " " not in loc_path and ("/" in loc_path or "." in loc_path):
                        finding_paths.append(loc_path)

                tree_paths = list(dict.fromkeys([
                    *(snap.paths if snap is not None else []),
                    *blob_paths,
                    *finding_paths,
                ]))
                quote_lines: dict[str, list[str]] = {}
                for setting in report.default_settings or ():
                    for q in setting.quotes or ():
                        parts = str(q).split(":", 2)
                        if len(parts) == 3 and "/" in parts[0] and " " not in parts[0].strip():
                            q_path = parts[0].strip()
                            quote_lines.setdefault(q_path, []).append(parts[2].strip())
                            if q_path not in tree_paths:
                                tree_paths.append(q_path)
                quote_map = {p: "\n".join(lines) for p, lines in quote_lines.items()}
                if not tree_paths and not quote_map:
                    continue

                caps, prov, _extra_sec = platform_compat.detect_whole_repo_trust(tree_paths, quote_map)
                compat = platform_compat.detect_platform_compatibility(
                    tree_paths, quote_map, is_mod=report.is_mod, offline_inferred=True,
                )
                # Merge newly detected capabilities without dropping ones captured during original validation.
                existing_cap_names = {name for name, _ in report.security_capabilities}
                merged_caps = list(report.security_capabilities)
                for c_name, c_detail in caps:
                    if c_name not in existing_cap_names:
                        existing_cap_names.add(c_name)
                        merged_caps.append((c_name, c_detail))
                report.security_capabilities = merged_caps
                if not report.release_provenance:
                    report.release_provenance = prov
                report.compatibility = compat

                data["report"] = _validation_report_to_dict(report)
                new_payload = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
                if self._cache_store.update_validation_cache_payload(cache_key, new_payload):
                    updated += 1
            except Exception as exc:
                logger.warning("Offline cache backfill skipped row %s: %s", repo, exc)

        if updated:
            logger.info("Offline metadata backfill enriched %d cached validation row(s)", updated)
        return updated

    def reprice_cached_fidelity(self) -> int:
        """Zero-LLM, <100ms offline re-pricing pass across all cached builds.

        Whenever weights in `default_settings.price()` change (`_PRICE_RULES`), recomputes
        every stored `DefaultSetting` (that has a raw numeric `value`) and updates both
        `validation_cache` and `repo_ledger.fidelity` without making a single LLM or network call.
        """
        if self._cache_store is None or not (
            hasattr(self._cache_store, "iter_validation_cache_entries")
            and hasattr(self._cache_store, "update_validation_cache_payload")
        ):
            return 0

        updated = 0
        for cache_key, host, repo, _branch, _head_sha, payload, _stored_at in self._cache_store.iter_validation_cache_entries():
            try:
                data = json.loads(payload)
                if not isinstance(data, dict) or data.get("price_rules") == _PRICE_RULES:
                    continue
                rep_dict = data.get("report")
                if not isinstance(rep_dict, dict) or rep_dict.get("error"):
                    continue
                report = _validation_report_from_dict(rep_dict)
                if not report.default_settings:
                    continue
                repriced, changed = default_settings.reprice_settings(report.default_settings)
                if changed:
                    report.default_settings = repriced
                    # Rebuild only the priced findings emitted from `default_settings`, preserving
                    # DMCA, license, and deterministic replacement-asset findings untouched.
                    det_rep_present = any(
                        f.category == "parity" and "replacement shader/asset file(s)" in f.detail
                        for f in report.findings
                    )
                    report.findings = [
                        f for f in report.findings
                        if not (
                            f.points is not None
                            and f.category in ("parity", "framegen")
                            and "replacement shader/asset file(s)" not in f.detail
                        )
                    ]
                    for setting in repriced:
                        if setting.points:
                            if setting.kind == "shader_replacements" and det_rep_present:
                                continue
                            report.findings.append(
                                Finding(
                                    category="framegen" if setting.kind == "frame_generation" else "parity",
                                    severity="FAIL" if setting.points >= 15 else "WARN",
                                    location=setting.location,
                                    detail=(
                                        f"{default_settings.LABELS[setting.kind]} (`{setting.name}` = `{setting.shown}`): {setting.effect}"
                                        + (f". {setting.why.rstrip('.')}." if setting.why else ".")
                                    ),
                                    points=setting.points,
                                )
                            )
                    data["report"] = _validation_report_to_dict(report)
                data["price_rules"] = _PRICE_RULES
                self._cache_store.update_validation_cache_payload(
                    cache_key, json.dumps(data, ensure_ascii=False, separators=(",", ":")),
                )
                if changed and hasattr(self._cache_store, "_conn"):
                    from .repo_ledger import canonical_key_from_parts

                    rk, _, _, _ = canonical_key_from_parts(host or report.host, report.repo or repo, report.url)
                    fid = None if (report.is_mod or report.fidelity_unverified) else report.fidelity_score
                    self._cache_store._conn.execute(
                        "UPDATE repo_ledger SET last_fidelity = ? WHERE repo_key = ?",
                        (fid, rk),
                    )
                    self._cache_store._conn.commit()
                    updated += 1
            except Exception as exc:
                logger.warning("Offline fidelity reprice skipped row %s: %s", repo, exc)
        if updated:
            logger.info("Offline fidelity reprice updated %d cached build(s) (0 LLM calls)", updated)
        return updated

    def repair_custom_license_warnings(self) -> int:
        """Zero-network cleanup: strip stale WARN findings on repos with a custom LICENSE (`NOASSERTION`)."""
        if self._cache_store is None or not (
            hasattr(self._cache_store, "iter_validation_cache_entries")
            and hasattr(self._cache_store, "update_validation_cache_payload")
        ):
            return 0

        from .repo_ledger import canonical_key_from_parts

        repaired = 0
        for cache_key, host, repo, _branch, _head_sha, payload, _stored_at in self._cache_store.iter_validation_cache_entries():
            try:
                data = json.loads(payload)
                if not isinstance(data, dict):
                    continue
                rep_dict = data.get("report")
                if not isinstance(rep_dict, dict) or rep_dict.get("error"):
                    continue
                lic = str(rep_dict.get("license_spdx") or "").strip().upper()
                if lic != "NOASSERTION":
                    continue
                report = _validation_report_from_dict(rep_dict)
                before = len(report.findings)
                report.findings = [
                    f for f in report.findings
                    if not (
                        f.category == "license"
                        and f.severity == "WARN"
                        and "No standard SPDX license detected" in f.detail
                    )
                ]
                payload_changed = len(report.findings) != before
                if payload_changed:
                    data["report"] = _validation_report_to_dict(report)
                    self._cache_store.update_validation_cache_payload(
                        cache_key, json.dumps(data, ensure_ascii=False, separators=(",", ":")),
                    )
                ledger_changed = False
                if hasattr(self._cache_store, "_conn"):
                    rk, _, _, _ = canonical_key_from_parts(host or report.host, report.repo or repo, report.url)
                    cur = self._cache_store._conn.execute(
                        "UPDATE repo_ledger SET last_verdict = ? WHERE repo_key = ? AND last_verdict != ?",
                        (report.overall_status, rk, report.overall_status),
                    )
                    if cur.rowcount:
                        self._cache_store._conn.commit()
                        ledger_changed = True
                if payload_changed or ledger_changed:
                    repaired += 1
            except Exception as exc:
                logger.warning("Custom license warning repair skipped %s: %s", repo, exc)
        if repaired:
            logger.info("Cleared custom-LICENSE WARN on %d cached build(s)", repaired)
        return repaired

    def _prepare_offline_recompute(
        self,
        custom_anchors: list[tuple[str, str]],
        extra_anchors: list[tuple[str, str]] | None,
    ) -> tuple[bytes, list[tuple[str, str, Any]], set[str], str]:
        """Load shared RF03 dictionary and offline anchor sources (pure file I/O, no SQLite)."""
        from .repo_ledger import canonical_key_from_parts

        shared_dict_bytes = repo_facts.read_dict_bytes(self._facts_dir)

        def _parse_anchor_spec(spec: str) -> tuple[str, str]:
            norm_slug = spec.strip().rstrip("/")
            if norm_slug.lower().startswith(("http://", "https://")):
                parsed = urlsplit(norm_slug)
                anc_host = (parsed.hostname or "github.com").lower()
                anc_slug = parsed.path.strip("/")
                if anc_slug.lower().endswith(".git"):
                    anc_slug = anc_slug[:-4]
                return anc_host, anc_slug
            return "github.com", norm_slug

        def _resolve_anchor_src(anc_host: str, anc_slug: str) -> Any:
            src: Any = None
            if self._facts_dir is not None:
                anc_rk, _, _, _ = canonical_key_from_parts(anc_host, anc_slug, "")
                src = repo_facts.load_facts(self._facts_dir, anc_rk, dict_bytes=shared_dict_bytes)
            if src is None:
                src = self._snapshot(anc_slug)
            return src

        # Assemble offline anchor sources once (persisted RepoFacts first, then AnchorSnapshots).
        # `REFERENCE_REPOS` already includes `("Larp", "larp-more-better/larp-more-better")`,
        # which falls back to `larpcity__larp.json.gz` via `_SLUG_FALLBACKS`.
        anchor_specs: list[tuple[str, str]] = list(REFERENCE_REPOS)
        anchor_specs.extend(custom_anchors)
        if extra_anchors:
            anchor_specs.extend(extra_anchors)
        anchor_specs.extend([
            ("ReVIctory", "ReTerryDavis/ReVIctory"),
            ("Kelvaroq (Archive Rust)", "stellarr-studio/kelvaroq"),
        ])

        seen_anchor_slugs: set[str] = set()
        seen_anchor_labels: set[str] = set()
        offline_anchors: list[tuple[str, str, Any]] = []
        for label, spec in anchor_specs:
            anc_host, anc_slug = _parse_anchor_spec(spec)
            slug_low = anc_slug.lower()
            label_low = label.strip().lower()
            if not slug_low or slug_low in seen_anchor_slugs or (label_low and label_low in seen_anchor_labels):
                continue
            seen_anchor_slugs.add(slug_low)
            src = _resolve_anchor_src(anc_host, anc_slug)
            if src is not None:
                if label_low:
                    seen_anchor_labels.add(label_low)
                resolved_slug = str(getattr(src, "slug", "") or "").lower()
                if resolved_slug:
                    seen_anchor_slugs.add(resolved_slug)
                offline_anchors.append((label, anc_slug, src))

        anchor_sig = _digest(
            *(
                f"{lbl}:{sl}:{getattr(s, 'head_sha', '') or getattr(s, 'commit', '')}"
                for lbl, sl, s in offline_anchors
            )
        )
        rules_sig = _digest(_facts_recompute_digest(), anchor_sig)
        return shared_dict_bytes, offline_anchors, seen_anchor_slugs, rules_sig

    def _recompute_row_from_facts(
        self,
        host: str,
        repo: str,
        head_sha: str,
        payload: str,
        *,
        shared_dict_bytes: bytes,
        offline_anchors: list[tuple[str, str, Any]],
        seen_anchor_slugs: set[str],
        rules_sig: str,
        force: bool,
    ) -> tuple[bool, str, ValidationReport, str] | None:
        """Pure CPU/file-I/O recomputation for one cache row (safe inside `asyncio.to_thread`)."""
        from .repo_ledger import canonical_key_from_parts

        def _parse_anchor_spec(spec: str) -> tuple[str, str]:
            norm_slug = spec.strip().rstrip("/")
            if norm_slug.lower().startswith(("http://", "https://")):
                parsed = urlsplit(norm_slug)
                anc_host = (parsed.hostname or "github.com").lower()
                anc_slug = parsed.path.strip("/")
                if anc_slug.lower().endswith(".git"):
                    anc_slug = anc_slug[:-4]
                return anc_host, anc_slug
            return "github.com", norm_slug

        def _resolve_anchor_src(anc_host: str, anc_slug: str) -> Any:
            src: Any = None
            if self._facts_dir is not None:
                anc_rk, _, _, _ = canonical_key_from_parts(anc_host, anc_slug, "")
                src = repo_facts.load_facts(self._facts_dir, anc_rk, dict_bytes=shared_dict_bytes)
            if src is None:
                src = self._snapshot(anc_slug)
            return src

        data = json.loads(payload)
        if not isinstance(data, dict):
            return None
        if not force and data.get("facts_recompute_rules") == rules_sig:
            return None
        rep_dict = data.get("report")
        if not isinstance(rep_dict, dict) or rep_dict.get("error"):
            return None
        report = _validation_report_from_dict(rep_dict)
        rk, _, _, _ = canonical_key_from_parts(host or report.host, report.repo or repo, report.url)
        facts = repo_facts.load_facts(
            self._facts_dir,
            rk,
            expected_sha=head_sha or "",
            dict_bytes=shared_dict_bytes,
        )
        overlap_facts = facts
        if overlap_facts is None:
            from . import lineage as _lineage

            snap = self._snapshot(report.repo or repo)
            if snap is not None and _lineage.own_backbone_node(
                report.repo or repo, host=host or report.host, repo_key=rk
            ) is not None:
                sf = {p: [s, max(1, len(j) * 3), j] for p, (s, j) in snap._files.items()}
                overlap_facts = repo_facts.RepoFacts(
                    repo_key=rk,
                    head_sha=snap.commit,
                    tree_paths=list(sf),
                    source_files=sf,
                )

        changed = False
        # 1. Tree-level deterministic rules (LICENSE + replacement assets)
        if facts is not None:
            if repo_facts.recompute_tree_rules_from_facts(report, facts):
                changed = True

        # 2. Fidelity pricing from raw DefaultSetting values
        if report.default_settings:
            repriced, price_changed = default_settings.reprice_settings(report.default_settings)
            if price_changed:
                report.default_settings = repriced
                det_rep_present = any(
                    f.category == "parity" and "replacement shader/asset file(s)" in f.detail
                    for f in report.findings
                )
                report.findings = [
                    f for f in report.findings
                    if not (
                        f.points is not None
                        and f.category in ("parity", "framegen")
                        and "replacement shader/asset file(s)" not in f.detail
                    )
                ]
                for setting in repriced:
                    if setting.points:
                        if setting.kind == "shader_replacements" and det_rep_present:
                            continue
                        report.findings.append(
                            Finding(
                                category="framegen" if setting.kind == "frame_generation" else "parity",
                                severity="FAIL" if setting.points >= 15 else "WARN",
                                location=setting.location,
                                detail=(
                                    f"{default_settings.LABELS[setting.kind]} (`{setting.name}` = `{setting.shown}`): {setting.effect}"
                                    + (f". {setting.why.rstrip('.')}." if setting.why else ".")
                                ),
                                points=setting.points,
                            )
                        )
                changed = True

        # 3. Exact line-verified overlap, novelty, and family breakdown (non-mod repos with facts or snapshot)
        if overlap_facts is not None and not report.is_mod and offline_anchors:
            row_anchors = offline_anchors
            if report.parent_spec:
                p_host, p_slug = _parse_anchor_spec(report.parent_spec)
                if p_slug and p_slug.lower() not in seen_anchor_slugs:
                    p_src = _resolve_anchor_src(p_host, p_slug)
                    if p_src is not None:
                        row_anchors = [*offline_anchors, (f"Upstream ({p_slug})", p_slug, p_src)]
            new_matches, new_novel, new_breakdown = repo_facts.compute_overlap_from_facts(
                overlap_facts,
                row_anchors,
                target_slug=report.repo or repo,
            )
            if (
                new_matches != report.overlap_matches
                or new_novel != report.novel_code_pct
                or new_breakdown != report.family_breakdown
            ):
                report.overlap_matches = new_matches
                report.novel_code_pct = new_novel
                report.family_breakdown = new_breakdown
                changed = True

        if changed:
            data["report"] = _validation_report_to_dict(report)
        data["price_rules"] = _PRICE_RULES
        if overlap_facts is not None:
            data["facts_recompute_rules"] = rules_sig
        return changed, json.dumps(data, ensure_ascii=False, separators=(",", ":")), report, rk

    def _list_custom_anchors(self) -> list[tuple[str, str]]:
        if hasattr(self._cache_store, "list_anchors"):
            try:
                return list(self._cache_store.list_anchors())
            except Exception as exc:
                logger.debug("recompute_all_from_facts could not list custom anchors: %s", exc)
        return []

    def _persist_recomputed_row(self, cache_key: str, new_payload: str, changed: bool, report: ValidationReport, rk: str) -> int:
        self._cache_store.update_validation_cache_payload(cache_key, new_payload)
        if changed and hasattr(self._cache_store, "_conn"):
            fid = None if (report.is_mod or report.fidelity_unverified) else report.fidelity_score
            self._cache_store._conn.execute(
                "UPDATE repo_ledger SET last_verdict = ?, last_fidelity = ?, last_dmca_risk = ?, last_novel_pct = ? WHERE repo_key = ?",
                (report.overall_status, fid, report.dmca_risk_score, report.novel_code_pct, rk),
            )
            self._cache_store._conn.commit()
            return 1
        return 0

    def recompute_all_from_facts(
        self,
        *,
        extra_anchors: list[tuple[str, str]] | None = None,
        force: bool = False,
    ) -> int:
        """Zero-network, zero-LLM offline recomputation of all cached builds from persisted `RepoFacts`.

        Re-evaluates:
        1. Fidelity pricing (`default_settings.reprice_settings`) and priced parity/framegen findings.
        2. Deterministic tree rules (`recompute_tree_rules_from_facts`: LICENSE + replacement assets).
        3. Exact line-verified overlap, `novel_pct`, and `family_breakdown` against offline
           `AnchorSnapshot`s and persisted anchor `RepoFacts` (`compute_overlap_from_facts`).

        Updates both `validation_cache` and `repo_ledger` (`last_verdict`, `last_fidelity`,
        `last_dmca_risk`, `last_novel_pct`) in seconds with zero Git clones, API calls, or LLM calls.
        """
        if self._cache_store is None or not (
            hasattr(self._cache_store, "iter_validation_cache_entries")
            and hasattr(self._cache_store, "update_validation_cache_payload")
        ):
            return 0

        custom_anchors = self._list_custom_anchors()
        shared_dict_bytes, offline_anchors, seen_anchor_slugs, rules_sig = self._prepare_offline_recompute(
            custom_anchors, extra_anchors
        )
        updated = 0
        for cache_key, host, repo, _branch, head_sha, payload, _stored_at in self._cache_store.iter_validation_cache_entries():
            try:
                res = self._recompute_row_from_facts(
                    host,
                    repo,
                    head_sha,
                    payload,
                    shared_dict_bytes=shared_dict_bytes,
                    offline_anchors=offline_anchors,
                    seen_anchor_slugs=seen_anchor_slugs,
                    rules_sig=rules_sig,
                    force=force,
                )
                if res is not None:
                    changed, new_payload, report, rk = res
                    updated += self._persist_recomputed_row(cache_key, new_payload, changed, report, rk)
            except Exception as exc:
                logger.warning("Offline facts recompute skipped row %s: %s", repo, exc)

        if updated:
            logger.info(
                "Offline facts recompute updated %d cached build(s) (0 clones, 0 API calls, 0 LLM calls)",
                updated,
            )
        return updated

    async def recompute_all_from_facts_async(
        self,
        *,
        extra_anchors: list[tuple[str, str]] | None = None,
        force: bool = False,
    ) -> int:
        """Event-loop-safe offline recomputation: keeps SQLite on the loop thread, CPU in `to_thread`."""
        if self._cache_store is None or not (
            hasattr(self._cache_store, "iter_validation_cache_entries")
            and hasattr(self._cache_store, "update_validation_cache_payload")
        ):
            return 0

        custom_anchors = self._list_custom_anchors()
        entries = list(self._cache_store.iter_validation_cache_entries())
        shared_dict_bytes, offline_anchors, seen_anchor_slugs, rules_sig = await asyncio.to_thread(
            self._prepare_offline_recompute, custom_anchors, extra_anchors
        )
        updated = 0
        for cache_key, host, repo, _branch, head_sha, payload, _stored_at in entries:
            try:
                res = await asyncio.to_thread(
                    self._recompute_row_from_facts,
                    host,
                    repo,
                    head_sha,
                    payload,
                    shared_dict_bytes=shared_dict_bytes,
                    offline_anchors=offline_anchors,
                    seen_anchor_slugs=seen_anchor_slugs,
                    rules_sig=rules_sig,
                    force=force,
                )
                if res is not None:
                    changed, new_payload, report, rk = res
                    updated += self._persist_recomputed_row(cache_key, new_payload, changed, report, rk)
            except Exception as exc:
                logger.warning("Offline facts recompute skipped row %s: %s", repo, exc)

        if updated:
            logger.info(
                "Offline facts recompute updated %d cached build(s) (0 clones, 0 API calls, 0 LLM calls)",
                updated,
            )
        return updated

    async def repair_failed_deep_summaries(self, deepseek: Any, *, concurrency: int = 3) -> int:
        """Fast zero-clone startup repair for cached reports whose Deep AI Summary failed.

        Regenerates ONLY `deep_summary` for cached reports whose stored summary is empty or starts
        with `_AUDIT_FAILED_PREFIX`, without re-cloning repos or re-running `default_settings`.
        """
        if (
            deepseek is None
            or not getattr(deepseek, "enabled", False)
            or self._cache_store is None
            or not hasattr(self._cache_store, "iter_validation_cache_entries")
            or not hasattr(self._cache_store, "update_validation_cache_payload")
        ):
            return 0

        targets: list[tuple[str, dict[str, Any], ValidationReport]] = []
        for cache_key, _host, _repo, _branch, _head_sha, payload, _stored_at in self._cache_store.iter_validation_cache_entries():
            try:
                data = json.loads(payload)
                rep_dict = data.get("report") if isinstance(data, dict) else None
                if not isinstance(rep_dict, dict) or rep_dict.get("error"):
                    continue
                ds = str(rep_dict.get("deep_summary") or "").strip()
                if ds and not ds.startswith(_AUDIT_FAILED_PREFIX):
                    continue
                report = _validation_report_from_dict(rep_dict)
                if not report.deep:
                    continue
                targets.append((cache_key, data, report))
            except Exception:
                continue

        if not targets:
            return 0

        logger.info("Repairing %d cached Deep AI summary/summaries (zero-clone pass)", len(targets))
        sem = asyncio.Semaphore(max(1, concurrency))
        repaired = 0

        async def _fix_one(cache_key: str, data: dict[str, Any], report: ValidationReport) -> bool:
            async with sem:
                blob_paths = [
                    str(row[0])
                    for row in (data.get("source_blobs") or [])
                    if isinstance(row, list) and row and row[0]
                ]
                summary = await _run_deep_audit(report, {}, deepseek, tree_paths=blob_paths or None)
                if not summary or summary.startswith(_AUDIT_FAILED_PREFIX):
                    return False
                report.deep_summary = summary
                data["report"] = _validation_report_to_dict(report)
                return bool(
                    self._cache_store.update_validation_cache_payload(
                        cache_key, json.dumps(data, ensure_ascii=False, separators=(",", ":")),
                    )
                )

        results = await asyncio.gather(*(_fix_one(ck, d, r) for ck, d, r in targets), return_exceptions=True)
        for res in results:
            if res is True:
                repaired += 1
        if repaired:
            logger.info("Repaired %d/%d cached Deep AI summary/summaries", repaired, len(targets))
        return repaired

    def _resolve_backfill_git_candidates(
        self,
        entry: Any,
        report: ValidationReport,
    ) -> list[tuple[str, str, str, str, bool, bool]]:
        """Build ordered `(git_url, scheme, host, slug, is_radicle, target_is_mirror)` candidates.

        // INVARIANT (case-sensitive-radicle-rids): Radicle Base58 RIDs are case-sensitive while
        // `entry.repo_key` is normalized lowercase, so RID extraction always inspects `report.url`,
        // `entry.url`, `report.repo`, and `entry.display_repo` before `entry.repo_key`.
        """
        url_sources = [
            str(report.url or "").strip(),
            str(getattr(entry, "url", "") or "").strip(),
            str(report.repo or "").strip(),
            str(getattr(entry, "display_repo", "") or "").strip(),
            str(getattr(entry, "repo_key", "") or "").strip(),
        ]
        for raw in url_sources:
            if not raw:
                continue
            rad_m = _RADICLE_APP_RE.match(raw) or _RADICLE_SEED_RE.match(raw) or _RADICLE_SPEC_RE.match(raw)
            if rad_m:
                primary_seed = rad_m.group(1).lower()
                rid_clean = rad_m.group(2).removeprefix("rad:")
                seeds = list(dict.fromkeys([primary_seed, *_FALLBACK_RADICLE_SEEDS]))
                return [
                    (f"https://{seed}/{rid_clean}.git", "https", seed, f"rad:{rid_clean}", True, False)
                    for seed in seeds if seed
                ]
            inline_rad = re.search(r"\brad:(z[A-Za-z0-9]{10,64})\b", raw)
            if inline_rad:
                rid_clean = inline_rad.group(1)
                entry_host = str(getattr(entry, "host", "") or report.host or "").strip().lower()
                primary_seed = entry_host if entry_host and entry_host != "radicle" else _DEFAULT_RADICLE_SEED
                seeds = list(dict.fromkeys([primary_seed, *_FALLBACK_RADICLE_SEEDS]))
                return [
                    (f"https://{seed}/{rid_clean}.git", "https", seed, f"rad:{rid_clean}", True, False)
                    for seed in seeds if seed
                ]

        out: list[tuple[str, str, str, str, bool, bool]] = []
        seen_urls: set[str] = set()

        def _add_http_candidate(raw_spec: str, *, is_mirror: bool) -> None:
            spec = (raw_spec or "").strip()
            if not spec:
                return
            if spec.startswith(("http://", "https://")):
                sp = urlsplit(spec)
                scheme = sp.scheme.lower() or "https"
                host = (sp.netloc or "").strip().lower()
                slug = (sp.path or "").strip("/").removesuffix(".git")
            elif "/" in spec and "." in spec.split("/", 1)[0]:
                host, slug = spec.split("/", 1)
                scheme, host, slug = "https", host.lower(), slug.strip("/").removesuffix(".git")
            else:
                scheme, host, slug = "https", "github.com", spec.strip("/").removesuffix(".git")
            if not host or "/" not in slug:
                return
            git_url = f"{scheme}://{host}/{slug}.git"
            if git_url not in seen_urls:
                seen_urls.add(git_url)
                out.append((git_url, scheme, host, slug, False, is_mirror))

        if report.resolved_target_spec:
            _add_http_candidate(report.resolved_target_spec, is_mirror=True)
        for u in (str(getattr(entry, "url", "") or ""), str(report.url or "")):
            if u.startswith(("http://", "https://")):
                _add_http_candidate(u, is_mirror=False)
        fallback_host = str(getattr(entry, "host", "") or report.host or "github.com").strip().lower()
        fallback_slug = str(getattr(entry, "display_repo", "") or report.repo or "").strip().strip("/")
        if fallback_host and "/" in fallback_slug:
            _add_http_candidate(f"https://{fallback_host}/{fallback_slug}", is_mirror=False)
        return out

    async def _reconcile_unavailable_github_entry(self, entry: Any) -> None:
        """Reconcile a GitHub ledger entry whose git remote failed via one unauthenticated API probe."""
        if self._cache_store is None:
            return
        if str(getattr(entry, "host", "") or "").lower() != "github.com":
            return
        slug = str(getattr(entry, "display_repo", "") or "").strip().strip("/")
        if "/" not in slug or slug.lower() in self._own_repos:
            return
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "axion-fluxer-bot-validator/1.0",
        }
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=True, headers=headers) as client:
                resp = await client.get(f"https://api.github.com/repos/{slug}")
            if resp.status_code == 200:
                resolved = str((resp.json() or {}).get("full_name") or "").strip().strip("/")
                if "/" in resolved and resolved.lower() != slug.lower() and hasattr(self._cache_store, "link_repo_relocation"):
                    from .repo_ledger import canonical_key_from_parts
                    old_k, old_d, old_h, old_u = canonical_key_from_parts("github.com", slug, f"https://github.com/{slug}")
                    new_k, new_d, new_h, new_u = canonical_key_from_parts("github.com", resolved, f"https://github.com/{resolved}")
                    if old_k != new_k:
                        self._cache_store.link_repo_relocation(
                            from_key=old_k, from_display=old_d, from_host=old_h, from_url=old_u,
                            to_key=new_k, to_display=new_d, to_host=new_h, to_url=new_u,
                            reason="GitHub org transfer / rename", added_by="validator",
                        )
                        logger.info("Reconciled GitHub rename/transfer: %s -> %s", old_k, new_k)
            elif resp.status_code == 451 and hasattr(self._cache_store, "set_ledger_status"):
                self._cache_store.set_ledger_status(
                    repo_key=entry.repo_key,
                    display_repo=entry.display_repo,
                    host=entry.host,
                    url=entry.url,
                    status="dmca_removed",
                    notes="Repository unavailable due to a DMCA / legal takedown (HTTP 451).",
                )
                logger.info("Reconciled GitHub HTTP 451 as dmca_removed: %s", entry.repo_key)
            elif resp.status_code == 404 and hasattr(self._cache_store, "set_ledger_status"):
                self._cache_store.set_ledger_status(
                    repo_key=entry.repo_key,
                    display_repo=entry.display_repo,
                    host=entry.host,
                    url=entry.url,
                    status="unreachable",
                    notes="Repository removed or made private on GitHub (HTTP 404).",
                )
                logger.info("Reconciled GitHub HTTP 404 as unreachable: %s", entry.repo_key)
        except Exception as exc:
            logger.debug("Unavailable GitHub reconciliation failed for %s: %s", slug, exc)

    async def _backfill_one_active_repo(
        self,
        entry: Any,
        rows: list[tuple[str, dict[str, Any], ValidationReport]],
        *,
        per_repo_timeout: float = 180.0,
        needs_compat: bool = True,
        cpu_lock: asyncio.Lock | None = None,
    ) -> bool:
        """Shallow-fetch one active repository, save `RepoFacts`, and run whole-repo trust/compatibility with 0 LLM calls.

        // INVARIANT (zero-llm-frozen-verdict-backfill): updates only `files_scanned`,
        // `security_capabilities`, `release_provenance`, `compatibility` (`offline_inferred=False`),
        // and persisted `RepoFacts`; never calls DeepSeek and never mutates `findings`, scores, or timestamps.
        """
        if not rows or self._cache_store is None:
            return False
        primary_report = rows[0][2]
        candidates = self._resolve_backfill_git_candidates(entry, primary_report)
        if not candidates:
            return False

        target_sha = str(getattr(entry, "last_head_sha", "") or "").strip()

        async def _fetch_and_scan() -> tuple[bool, int, list[tuple[str, str]], dict[str, Any], dict[str, Any]] | None:
            for git_url, scheme, host, slug, is_radicle, is_mirror in candidates:
                if not await asyncio.to_thread(source_resolver.is_safe_public_host, host):
                    continue
                use_own_token = (
                    not is_radicle
                    and host == "github.com"
                    and slug.lower() in self._own_repos
                    and bool(self._own_token)
                )
                refs_to_try = (
                    ["HEAD"]
                    if is_mirror
                    else [
                        r for r in dict.fromkeys([
                            target_sha,
                            str(getattr(entry, "last_branch", "") or "").strip(),
                            str(primary_report.default_branch or "").strip(),
                            "HEAD",
                        ])
                        if r
                    ]
                )
                copy = GitRepo(git_url)
                active_source: Any = copy
                archive_source: Any = None
                try:
                    access_ctx = (
                        private_access(git_url, self._own_token)
                        if use_own_token
                        else contextlib.nullcontext()
                    )
                    commit = ""
                    with access_ctx:
                        ordered_refs = list(refs_to_try)
                        if target_sha and not is_mirror:
                            branch_names = [
                                b for b in dict.fromkeys([
                                    str(getattr(entry, "last_branch", "") or "").strip(),
                                    str(primary_report.default_branch or "").strip(),
                                ])
                                if b
                            ]
                            try:
                                adv = await remote_refs(git_url, "HEAD", *(f"refs/heads/{b}" for b in branch_names))
                            except GitError:
                                adv = {}
                            fast_tips: list[str] = []
                            for b in branch_names:
                                if adv.get(f"refs/heads/{b}") == target_sha:
                                    fast_tips.append(b)
                            if adv.get("HEAD") == target_sha:
                                fast_tips.append("HEAD")
                            if fast_tips:
                                ordered_refs = list(dict.fromkeys([*fast_tips, *ordered_refs]))
                        for ref in ordered_refs:
                            try:
                                commit = await copy.fetch(ref, depth=1)
                                if commit:
                                    break
                            except GitError:
                                continue
                        if not commit:
                            continue
                        files = await copy.files(commit)

                    # Docs/releases-only repository fallback (e.g. source `.zip`/`.tar.gz` attached to release).
                    if not is_radicle and sum(1 for f in files if _is_source_file(f.path)) == 0:
                        asset = await source_resolver.find_release_source_asset(host, slug, scheme=scheme)
                        if asset is not None:
                            try:
                                archive_source = await source_resolver.download_release_archive(asset)
                                active_source = archive_source
                                files = await archive_source.files()
                            except GitError:
                                pass

                    tree_paths = [f.path for f in files]
                    if not needs_compat:
                        if self._facts_dir is not None and commit and tree_paths:
                            src_repo_files = [f for f in files if _is_source_file(f.path)]
                            norm_rk = self._cache_store._norm_repo_key(entry.repo_key)
                            async with (cpu_lock if cpu_lock is not None else contextlib.nullcontext()):
                                def _stream_facts() -> Path | None:
                                    with (
                                        private_access(git_url, self._own_token)
                                        if (use_own_token and active_source is copy)
                                        else contextlib.nullcontext()
                                    ):
                                        return repo_facts.save_facts_from_source(
                                            self._facts_dir,
                                            repo_key=norm_rk,
                                            head_sha=commit,
                                            tree_paths=tree_paths,
                                            source_files=src_repo_files,
                                            source_reader=active_source,
                                        )
                                saved = await asyncio.to_thread(_stream_facts)
                            if saved is not None:
                                return True, len(files), [], {}, {}
                        return None

                    async with (cpu_lock if cpu_lock is not None else contextlib.nullcontext()):
                        with (
                            private_access(git_url, self._own_token)
                            if (use_own_token and active_source is copy)
                            else contextlib.nullcontext()
                        ):
                            scan = await name_scan.scan_repository(active_source, files)

                        def _analyze_repo_metadata() -> tuple[list[tuple[str, str]], dict[str, Any], dict[str, Any]]:
                            # Offload CPU-bound regex scans off the asyncio event loop so dashboard HTTP
                            # responses and Railway healthchecks stay responsive while large repos backfill.
                            caps_out, prov_out, _extra_sec = platform_compat.detect_whole_repo_trust(
                                tree_paths, scan.files,
                            )
                            compat_out = platform_compat.detect_platform_compatibility(
                                tree_paths, scan.files, is_mod=primary_report.is_mod, offline_inferred=False,
                            )
                            return caps_out, prov_out, compat_out

                        caps, prov, compat = await asyncio.to_thread(_analyze_repo_metadata)
                        if self._facts_dir is not None and commit and tree_paths:
                            source_blobs = [(f.path, f.sha, f.size) for f in files if _is_source_file(f.path)]
                            norm_rk = self._cache_store._norm_repo_key(entry.repo_key)
                            await asyncio.to_thread(
                                repo_facts.save_facts,
                                self._facts_dir,
                                repo_key=norm_rk,
                                head_sha=commit,
                                tree_paths=tree_paths,
                                source_blobs=source_blobs,
                                repo_files=scan.files,
                            )
                    return False, len(scan.files.files), caps, prov, compat
                except Exception as exc:
                    logger.debug("Lightweight backfill candidate %s failed: %s", git_url, exc)
                    continue
                finally:
                    if archive_source is not None:
                        archive_source.close()
                    copy.close()
            return None

        try:
            result = await asyncio.wait_for(_fetch_and_scan(), timeout=per_repo_timeout)
        except asyncio.TimeoutError:
            logger.warning("Lightweight metadata backfill timed out after %.0fs for %s", per_repo_timeout, entry.repo_key)
            return False
        if result is None:
            await self._reconcile_unavailable_github_entry(entry)
            logger.info("Lightweight metadata backfill kept offline inference for %s (remote unavailable)", entry.repo_key)
            return False

        facts_only, scanned_count, caps, prov, compat = result
        if facts_only:
            if str(getattr(entry, "host", "") or "").lower() == "github.com":
                await self._detect_github_relocations(
                    host=entry.host, repo=entry.display_repo, url=entry.url,
                )
            return True
        wrote_any = False
        for cache_key, raw_data, rep in rows:
            if scanned_count > rep.files_scanned:
                rep.files_scanned = scanned_count
            if caps:
                rep.security_capabilities = caps
            rep.release_provenance = prov
            rep.compatibility = compat
            raw_data["report"] = _validation_report_to_dict(rep)
            encoded = json.dumps(raw_data, separators=(",", ":"), ensure_ascii=False)
            if self._cache_store.update_validation_cache_payload(cache_key, encoded):
                wrote_any = True
        if wrote_any and str(getattr(entry, "host", "") or "").lower() == "github.com":
            await self._detect_github_relocations(
                host=entry.host, repo=entry.display_repo, url=entry.url,
            )
        return wrote_any

    async def backfill_active_repo_metadata(
        self,
        *,
        concurrency: int = 2,
        per_repo_timeout: float = 180.0,
    ) -> int:
        """Pass 2 (background shallow-git pass, 0 LLM cost): upgrade active ledger entries to full scans.

        Finds all `status == 'active'` ledger entries whose cached report has not yet received a live
        whole-repo `COMPAT_SCHEMA_VERSION` scan (`v != COMPAT_SCHEMA_VERSION` or `offline_inferred` is
        True), performs a shallow 1-commit git read, and updates `validation_cache` in place.
        Idempotent: subsequent calls perform 0 git fetches once active rows reach `offline_inferred=False`.
        """
        if self._cache_store is None or not (
            hasattr(self._cache_store, "list_ledger_entries")
            and hasattr(self._cache_store, "iter_validation_cache_entries")
            and hasattr(self._cache_store, "update_validation_cache_payload")
        ):
            return 0

        from .repo_ledger import canonical_key_from_parts

        rows_by_key: dict[str, list[tuple[str, str, dict[str, Any], ValidationReport]]] = {}
        for cache_key, host, repo, _branch, head_sha, payload, _stored_at in self._cache_store.iter_validation_cache_entries():
            try:
                data = json.loads(payload)
                rep_dict = data.get("report") if isinstance(data, dict) else None
                if not isinstance(rep_dict, dict) or rep_dict.get("error"):
                    continue
                rep = _validation_report_from_dict(rep_dict)
            except Exception:
                continue
            rk, _, _, _ = canonical_key_from_parts(host or rep.host, rep.repo or repo, rep.url)
            norm_key = self._cache_store._norm_repo_key(rk)
            rows_by_key.setdefault(norm_key, []).append((cache_key, head_sha, data, rep))

        active_entries = self._cache_store.list_ledger_entries(status="active", limit=500)
        shared_dict_bytes = repo_facts.read_dict_bytes(self._facts_dir)
        targets: list[tuple[Any, list[tuple[str, dict[str, Any], ValidationReport]], str, bool]] = []
        for entry in active_entries:
            norm_key = self._cache_store._norm_repo_key(entry.repo_key)
            candidates = rows_by_key.get(norm_key) or []
            if not candidates:
                continue
            wanted_sha = str(entry.last_head_sha or "").strip()
            sha_rows = [r for r in candidates if wanted_sha and r[1] == wanted_sha]
            selected = sha_rows if sha_rows else [candidates[0]]
            primary_compat = selected[0][3].compatibility or {}
            compat_claim = f"compat-meta-v{platform_compat.COMPAT_SCHEMA_VERSION}:{entry.repo_key}"
            needs_compat = not (
                primary_compat.get("v") == platform_compat.COMPAT_SCHEMA_VERSION
                and not primary_compat.get("offline_inferred", False)
            )
            has_compat_claim = hasattr(self._cache_store, "has_resumed_once") and self._cache_store.has_resumed_once(compat_claim)
            facts_claim = f"repo-facts-v{repo_facts.FACTS_SCHEMA_VERSION}:{entry.repo_key}:{(wanted_sha or 'head')[:12]}"
            existing_facts = (
                repo_facts.load_facts(
                    self._facts_dir,
                    norm_key,
                    expected_sha=wanted_sha,
                    dict_bytes=shared_dict_bytes,
                )
                if self._facts_dir is not None
                else None
            )
            needs_facts = (
                self._facts_dir is not None
                and (existing_facts is None or existing_facts.version < repo_facts.FACTS_SCHEMA_VERSION)
            )
            has_facts_claim = hasattr(self._cache_store, "has_resumed_once") and self._cache_store.has_resumed_once(facts_claim)
            if not ((needs_compat and not has_compat_claim) or (needs_facts and not has_facts_claim)):
                continue
            targets.append((entry, [(ck, d, rep) for ck, _sha, d, rep in selected], facts_claim, bool(needs_compat and not has_compat_claim)))

        if not targets:
            return 0

        logger.info(
            "Lightweight metadata & RepoFacts v%d backfill starting for %d/%d active ledger repo(s) (0 LLM calls)",
            repo_facts.FACTS_SCHEMA_VERSION,
            len(targets),
            len(active_entries),
        )
        sem = asyncio.Semaphore(max(1, concurrency))
        cpu_lock = asyncio.Lock()
        upgraded = 0

        async def _worker(entry: Any, entry_rows: list[tuple[str, dict[str, Any], ValidationReport]], f_claim: str, row_needs_compat: bool) -> bool:
            async with sem:
                ok = await self._backfill_one_active_repo(
                    entry,
                    entry_rows,
                    per_repo_timeout=per_repo_timeout,
                    needs_compat=row_needs_compat,
                    cpu_lock=cpu_lock,
                )
                if hasattr(self._cache_store, "claim_resumed_once"):
                    still_active = True
                    if hasattr(self._cache_store, "get_ledger_entry"):
                        cur = self._cache_store.get_ledger_entry(entry.repo_key)
                        still_active = cur is not None and str(getattr(cur, "status", "")).lower() == "active"
                    # INVARIANT: only claim `compat-meta-vN` after a successful live git read (or
                    # once the repo is no longer active) so transient fetch failures retry instead
                    # of stranding active repos on `offline_inferred=True` forever.
                    if ok or not still_active:
                        self._cache_store.claim_resumed_once(
                            f"compat-meta-v{platform_compat.COMPAT_SCHEMA_VERSION}:{entry.repo_key}"
                        )
                        self._cache_store.claim_resumed_once(f_claim)
                await asyncio.sleep(0.15)
                return ok

        results = await asyncio.gather(*(_worker(e, r, fc, nc) for e, r, fc, nc in targets), return_exceptions=True)
        for res in results:
            if res is True:
                upgraded += 1
        logger.info("Lightweight metadata & RepoFacts backfill upgraded %d/%d active repo(s)", upgraded, len(targets))
        repo_facts.clear_writer_index(self._facts_dir)
        if upgraded > 0 and self._facts_dir is not None:
            await self.recompute_all_from_facts_async(force=True)
        return upgraded

    def _load_saved(self, cache_key: str) -> _SavedRun | None:
        if self._cache_store is None:
            return None
        try:
            payload = self._cache_store.get_validation_cache(cache_key)
            return self._decode_saved(payload) if payload else None
        except Exception as exc:
            logger.warning("Validation cache read failed: %s", exc)
            return None

    @staticmethod
    def _decode_saved(payload: str) -> _SavedRun:
        data = json.loads(payload)
        return _SavedRun(
            report=_validation_report_from_dict(data["report"]),
            source_shas={str(path): str(sha) for path, sha in data["source_blobs"]},
            unfinished=[str(part) for part in data["unfinished"]],
            rules=str(data["rules"]),
            settings_rules=str(data["settings_rules"]),
            settings_files=str(data["settings_files"]),
            anchors={str(spec): str(head) for spec, head in data["anchors"].items()},
            meta=str(data["meta"]),
        )

    def _latest_validation_baseline(
        self, scope_key: str, current_head: str
    ) -> tuple[str, ValidationReport, dict[str, str]] | None:
        """`(commit, report, file map)` of the last result for an earlier commit, as a starting point."""
        if self._cache_store is None:
            return None
        try:
            row = self._cache_store.get_latest_validation_cache(scope_key, exclude_head_sha=current_head)
            if not row:
                return None
            saved = self._decode_saved(row[1])
            return row[0], saved.report, saved.source_shas
        except Exception as exc:
            logger.warning("Validation baseline read failed: %s", exc)
            return None

    @staticmethod
    def _changed_source_paths(source_blobs: list[tuple[str, str, int]], previous_shas: dict[str, str]) -> list[str]:
        """Existing source paths whose Git blob SHA differs from the earlier result."""
        return sorted(
            path for path, sha, _size in source_blobs
            if not sha or previous_shas.get(path) != sha
        )

    def _store_run(
        self,
        run: _Run,
        report: ValidationReport,
        source_blobs: list[tuple[str, str, int]],
        settings_files: str,
        unfinished: list[str],
        *,
        host: str,
        repo: str,
    ) -> None:
        """Store the result. An unfinished one is kept too, but only so its finished parts can be reused."""
        if report.error or self._cache_store is None:
            return
        payload = json.dumps(
            {
                "report": _validation_report_to_dict(report),
                "source_blobs": [[path, sha] for path, sha, _size in source_blobs],
                "unfinished": unfinished,
                "rules": _RULES,
                "settings_rules": _SETTINGS_RULES,
                "settings_files": settings_files,
                "anchors": run.anchors,
                "meta": run.meta,
            },
            separators=(",", ":"),
            ensure_ascii=False,
        )
        if unfinished:
            logger.info("Unfinished parts for %s@%s: %s", repo, run.head_sha[:12], ", ".join(unfinished))
        try:
            self._cache_store.put_validation_cache(
                cache_key=run.cache_key,
                scope_key=run.scope_key,
                host=host.lower(),
                repo=repo.lower(),
                branch=report.default_branch,
                head_sha=run.head_sha,
                payload=payload,
                max_entries=_RESULT_CACHE_MAX_ENTRIES,
            )
            # Also record the latest validation summary in the persistent repo ledger.
            if hasattr(self._cache_store, "record_ledger_validation"):
                from .repo_ledger import canonical_key_from_parts, canonical_repo_identity
                repo_key, display_repo, norm_host, norm_url = canonical_key_from_parts(host, report.repo or repo, report.url)
                fidelity = None if (report.is_mod or report.fidelity_unverified) else report.fidelity_score
                self._cache_store.record_ledger_validation(
                    repo_key=repo_key,
                    display_repo=display_repo,
                    host=norm_host,
                    url=norm_url,
                    verdict=report.overall_status,
                    fidelity=fidelity,
                    dmca_risk=report.dmca_risk_score,
                    novel_pct=None if report.is_mod else report.novel_code_pct,
                    license_spdx=report.license_spdx,
                    branch=report.default_branch,
                    head_sha=run.head_sha,
                )
                # Auto-link docs/releases-only mirrors to their resolved canonical repository
                # so the ledger and web dashboard collapse duplicate mirror rows automatically.
                if report.resolved_target_spec and hasattr(self._cache_store, "link_repo_relocation"):
                    target_ident = canonical_repo_identity(report.resolved_target_spec)
                    if target_ident is not None:
                        to_key, to_display, to_host, to_url = target_ident
                        if to_key != repo_key:
                            self._cache_store.link_repo_relocation(
                                from_key=repo_key,
                                from_display=display_repo,
                                from_host=norm_host,
                                from_url=norm_url,
                                to_key=to_key,
                                to_display=to_display,
                                to_host=to_host,
                                to_url=to_url,
                                reason="mirror",
                                added_by="validator",
                            )
        except Exception as exc:
            logger.warning("Validation cache write failed: %s", exc)

    async def _anchor_heads(
        self, extra_anchors: list[tuple[str, str]] | None, parent: str = ""
    ) -> dict[str, str]:
        """Current commit of every repository this one is compared with; "" when it cannot be reached."""
        specs = dict.fromkeys([*(spec for _, spec in self._anchor_list(extra_anchors)), *([parent] if parent else [])])
        heads = await asyncio.gather(*(self._anchor_head(spec) for spec in specs))
        return dict(zip(specs, heads))

    async def _anchor_head(self, spec: str) -> str:
        """Current commit of a comparison repository, or its saved snapshot, or ""."""
        try:
            head = await find_commit(_git_source(spec)[0])
            if head:
                return head
        except GitError as exc:
            logger.debug("Commit lookup failed for %s: %s", spec, exc)
        snapshot = self._snapshot(spec)
        return f"snapshot:{snapshot.commit}" if snapshot is not None else ""

    async def _load_anchor(self, spec: str, head: str) -> _Anchor | None:
        """The version `head` of a comparison repository, downloaded only when it changed."""
        key = spec.lower()
        versions = self._anchor_versions.get(key, {})
        current = versions.get("")
        if not head or (current and current.commit == head.removeprefix("snapshot:")):
            return current
        url, slug = _git_source(spec)
        if head.startswith("snapshot:"):
            # The live repository is gone or blocked: compare with our saved fingerprints instead.
            snapshot = self._snapshot(spec)
            assert snapshot is not None  # `head` came from it
            # Exclude vendored libraries and replacement-shader dumps from anchor SHAs/paths.
            non_excluded = [(p, sha) for p, sha in snapshot.file_shas() if not _is_overlap_excluded_path(p)]
            anchor = _Anchor(
                snapshot,
                slug,
                snapshot.commit,
                {sha for _, sha in non_excluded},
                self._path_map(p for p, _ in non_excluded),
            )
        else:
            repo = GitRepo(url)
            try:
                anchor = await self._read_anchor(repo, slug, await repo.fetch(head))
            except GitError as exc:
                logger.warning("Comparison repository %s could not be read: %s", spec, exc)
                repo.close()
                return current
        # The replaced copy is not closed here: another check may still read it. It is deleted with its
        # last user, because `TemporaryDirectory` cleans up when it is garbage collected.
        self._anchor_versions[key] = {"": anchor}
        self._anchor_older.pop(key, None)
        return anchor

    @staticmethod
    def _path_map(paths: Iterable[str]) -> dict[str, str]:
        found: dict[str, str] = {}
        for path in paths:
            found.setdefault(_normalize_path(path), path)
        return found

    async def _read_anchor(self, repo: GitRepo, slug: str, commit: str) -> _Anchor:
        # Exclude vendored libraries and replacement-shader dumps from anchor SHAs/paths.
        files = [f for f in await repo.files(commit) if not _is_overlap_excluded_path(f.path)]
        return _Anchor(repo, slug, commit, {f.sha for f in files}, self._path_map(f.path for f in files))

    async def _older_anchors(self, spec: str, current: _Anchor) -> list[_Anchor]:
        """Up to 3 earlier versions, for repositories that were copied from one of them."""
        if not isinstance(current.source, GitRepo):
            return []  # a snapshot has no older releases
        key = spec.lower()
        versions = self._anchor_versions.setdefault(key, {"": current})
        found: list[_Anchor] = []
        try:
            if key not in self._anchor_older:
                self._anchor_older[key] = await current.source.older_versions(current.commit)
            for ref in self._anchor_older[key]:
                if ref not in versions:
                    versions[ref] = await self._read_anchor(current.source, current.slug, await current.source.fetch(ref))
                found.append(versions[ref])
        except GitError as exc:
            logger.warning("Older versions of %s could not be read: %s", spec, exc)
        return found

    def _snapshot(self, slug: str) -> anchor_snapshot.AnchorSnapshot | None:
        """Load a saved anchor once and keep it for the life of the process."""
        key = slug.lower()
        if key not in self._snapshots:
            self._snapshots[key] = anchor_snapshot.load(slug)
        return self._snapshots[key]

    @staticmethod
    def _anchor_list(extra_anchors: list[tuple[str, str]] | None) -> list[tuple[str, str]]:
        """Built-in and custom comparison repositories, one per label."""
        anchors: dict[str, tuple[str, str]] = {}
        for label, spec in [*REFERENCE_REPOS, *(extra_anchors or [])]:
            anchors.setdefault(label.lower(), (label, spec))
        return list(anchors.values())

    async def _load_anchors(
        self, run: _Run, extra_anchors: list[tuple[str, str]] | None, parent_spec: str
    ) -> dict[str, tuple[str, _Anchor]]:
        """`label -> (spec, current version)` of everything this repository is compared with."""
        wanted = self._anchor_list(extra_anchors)
        if parent_spec and parent_spec.lower() not in {spec.lower() for _, spec in wanted}:
            wanted.append((f"Upstream ({_git_source(parent_spec)[1]})", parent_spec))
        result: dict[str, tuple[str, _Anchor]] = {}
        for label, spec in wanted:
            head = run.anchors.get(spec, "")
            anchor = await self._load_anchor(spec, head)
            if anchor is not None:
                result[label] = (spec, anchor)
            # Record only what was really compared, so a missed anchor is caught up next time.
            if anchor is None or anchor.commit != head.removeprefix("snapshot:"):
                run.anchors[spec] = ""
        return result

    async def _compute_line_verified_overlap(
        self,
        target: GitRepo,
        target_slug: str,
        source_blobs: list[tuple[str, str, int]],
        anchors: dict[str, tuple[str, _Anchor]],
        *,
        min_pct: float = 5.0,
        problems: set[str] | None = None,
        family_out: list[dict[str, Any]] | None = None,
        repo_files: Any = None,
    ) -> tuple[list[tuple[str, str, int, int, float]], float | None]:
        """Compute per-anchor line-verified shared LOC% and deduplicated novel code %.

        - Collapses intra-repo duplicate Git blob SHAs so copied subtrees cannot double-count.
        - Weights files by meaningful non-comment LOC (when `repo_files` is supplied, falling
          back to `~bytes/45` otherwise).
        - Exact Git blob-SHA matches count as 100% shared without downloading.
        - Matches normalized paths (`0.15`), unique `src/<subdir>/...` or `<parent>/<file>` tail
          paths (`0.20`), unique non-generic basenames (`0.25`), plus anchor-wide distinctive-line
          corpus matching (`0.30`) for split, merged, or completely renamed files.
        - Deduplicated novel code % takes the per-file max shared ratio across ALL active anchors.
        """
        all_src = [(p, s, max(1, sz)) for p, s, sz in source_blobs if _is_source_file(p)]
        if not all_src:
            return [], None
        # Exclude vendored libraries, shader files, and replacement-asset dumps from the
        # overlap/novelty denominator unless every source file falls in an excluded path.
        non_excluded = [row for row in all_src if not _is_overlap_excluded_path(row[0])]
        deduped_raw = repo_facts.dedupe_source_blobs(non_excluded or all_src)

        # Cache fetched target texts & hashed line counts across multiple reference comparisons.
        target_text_cache: dict[str, str] = {}
        target_hash_cache: dict[str, Counter[str]] = {}
        if repo_files is not None and hasattr(repo_files, "text"):
            for p, _, _ in deduped_raw:
                txt = repo_files.text(p)
                if isinstance(txt, str) and txt:
                    target_text_cache[p] = txt

        def _hashed_target(path: str) -> Counter[str]:
            cached = target_hash_cache.get(path)
            if cached is not None:
                return cached
            txt = target_text_cache.get(path, "")
            if not txt:
                return Counter()
            hashed: Counter[str] = Counter()
            for line, count in clean_line_counts(txt).items():
                hashed[anchor_snapshot.line_key(line)] += count
            target_hash_cache[path] = hashed
            return hashed

        src_blobs: list[tuple[str, str, int]] = []
        for p, sha, byte_sz in deduped_raw:
            if p in target_text_cache:
                loc = sum(_hashed_target(p).values())
                src_blobs.append((p, sha, repo_facts.loc_weight(loc, byte_sz)))
            else:
                src_blobs.append((p, sha, repo_facts.loc_weight(0, byte_sz)))

        total_files = len(src_blobs)
        total_bytes = sum(sz for _, _, sz in src_blobs)
        target_lower = target_slug.lower()

        async def _text(repo: GitRepo, name: str) -> str:
            try:
                # INVARIANT (overlap-byte-ceiling): must match `anchor_snapshot.py` and
                # `repo_facts._MAX_FINGERPRINT_CHARS` (8 MiB) so live GitRepos and offline
                # AnchorSnapshots hash the exact same byte prefix on large generated shaders.
                return await repo.text(name, 8_388_608)
            except GitError as exc:
                logger.warning("Comparison could not read %s: %s", name, exc)
                # An unread file counts as not shared, so the figure must not be kept as final.
                if problems is not None:
                    problems.add("code comparison")
                return ""

        # Generic basenames that should NOT be used for moved-file basename fallback
        generic_names = repo_facts._GENERIC_BASENAMES

        def _unique_basenames(norm_map: dict[str, str]) -> dict[str, str]:
            counts: Counter[str] = Counter()
            first: dict[str, str] = {}
            for orig in norm_map.values():
                base = orig.rsplit("/", 1)[-1].lower()
                if base in generic_names or not _is_source_file(base):
                    continue
                counts[base] += 1
                first.setdefault(base, orig)
            return {b: p for b, p in first.items() if counts[b] == 1}

        target_shas = {path: sha for path, sha, _ in src_blobs}
        # Deduplicated per-file max shared ratio across all anchors (for Est. Novel Code %)
        best_file_shared: dict[str, float] = {}
        # Per-file max shared ratio within each Core family (for exclusive 100% composition breakdown)
        per_file_family: dict[str, dict[str, float]] = {}
        matches: list[tuple[str, str, int, int, float]] = []

        from . import lineage as _lineage

        def _record_family_ratio(path: str, fam_id: str, ratio: float) -> None:
            if ratio <= 0.0:
                return
            slot = per_file_family.setdefault(path, {})
            if ratio > slot.get(fam_id, 0.0):
                slot[fam_id] = ratio

        target_nid = _lineage.own_backbone_node(target_slug, repo_key=str(getattr(target, "url", "") or ""))
        # Collect per-anchor verified file ratios first so families whose repo-wide raw overlap
        # is < `min_pct` (5.0%) are excluded from `best_file_shared` and `per_file_family`.
        anchor_contributions: list[tuple[str, dict[str, float]]] = []
        facts_dict_bytes = repo_facts.read_dict_bytes(self._facts_dir) if self._facts_dir is not None else b""

        for label, (spec, anchor) in anchors.items():
            if anchor.slug.lower() == target_lower and not (
                target_nid is None and _lineage.anchor_to_node(label, anchor.slug) is not None
            ):
                continue
            anc_nid = _lineage.anchor_to_node(label, anchor.slug)
            # INVARIANT (strict-ancestor-only): within a backbone node's own Core family, never
            # compare against itself, its descendants, or later/sibling branches.
            if _lineage.should_skip_anchor_for_target(target_nid, anc_nid):
                continue
            fam_id = anc_nid or _lineage.anchor_to_family(label, anchor.slug)

            # Version-drift check: if target has substantial path overlap with this anchor but
            # <80% exact SHA matches against its current version, look at up to 3 older versions and
            # use whichever has the most exact Git blob-SHA matches.
            head_exact = sum(1 for _, sha, _ in src_blobs if sha in anchor.shas)
            head_path = sum(1 for p, sha, _ in src_blobs if sha not in anchor.shas and _normalize_path(p) in anchor.paths)
            if (head_exact + head_path) >= 20 and head_exact < 0.80 * (head_exact + head_path):
                candidates = [anchor, *await self._older_anchors(spec, anchor)]
                anchor = max(candidates, key=lambda a: sum(1 for _, sha, _ in src_blobs if sha in a.shas))
            ref_slug, ref_shas, ref_norm_map = anchor.slug, anchor.shas, anchor.paths

            uniq_tail = repo_facts.unique_tail_map(list(ref_norm_map.values()), _is_source_file)
            uniq_base = _unique_basenames(ref_norm_map)
            distinctive: frozenset[str] = frozenset()
            if isinstance(anchor.source, anchor_snapshot.AnchorSnapshot):
                distinctive = anchor.source.distinctive_lines()
            elif self._facts_dir is not None:
                from .repo_ledger import canonical_key_from_parts

                anc_host = _git_source(spec)[0]
                anc_host_netloc = urlsplit(anc_host).netloc.lower() if "://" in anc_host else "github.com"
                anc_key, _, _, _ = canonical_key_from_parts(anc_host_netloc, ref_slug, "")
                anc_facts = repo_facts.load_facts(
                    self._facts_dir, anc_key, dict_bytes=facts_dict_bytes,
                )
                if anc_facts is not None:
                    distinctive = anc_facts.distinctive_lines()

            exact_bytes = 0
            exact_files = 0
            # (target_path, ref_path, weight, min_threshold)
            modified: list[tuple[str, str, int, float]] = []
            unmatched_for_corpus: list[tuple[str, int]] = []
            anchor_file_ratios: dict[str, float] = {}

            for path, sha, sz in src_blobs:
                if sha and sha in ref_shas:
                    exact_bytes += sz
                    exact_files += 1
                    anchor_file_ratios[path] = 1.0
                else:
                    ref_orig = ref_norm_map.get(_normalize_path(path))
                    if ref_orig:
                        modified.append((path, ref_orig, sz, 0.15))
                    else:
                        t_tail = repo_facts.tail_match_key(path)
                        ref_tail = uniq_tail.get(t_tail) if t_tail else None
                        if ref_tail:
                            modified.append((path, ref_tail, sz, 0.20))
                        else:
                            ref_base = uniq_base.get(path.rsplit("/", 1)[-1].lower())
                            if ref_base:
                                modified.append((path, ref_base, sz, 0.25))
                            elif distinctive:
                                unmatched_for_corpus.append((path, sz))

            # When anchor is an offline AnchorSnapshot and target texts are already in memory,
            # diff ALL modified files with zero network cost; otherwise sample top 40 largest.
            full_offline = isinstance(anchor.source, anchor_snapshot.AnchorSnapshot) and bool(repo_files is not None)
            modified.sort(key=lambda x: -x[2])
            sampled = modified if full_offline else modified[:40]
            rest = [] if full_offline else modified[40:]

            path_sampled_shared = 0.0
            path_sampled_total = 0
            base_sampled_shared = 0.0
            base_sampled_total = 0
            shared_mod_files = 0
            if sampled:
                diff_sem = asyncio.Semaphore(12)

                async def _pair_ratio(
                    t_path: str,
                    r_path: str,
                    sz: int,
                    min_thr: float,
                    anchor: _Anchor = anchor,
                    gate: asyncio.Semaphore = diff_sem,
                ) -> tuple[str, float, int, float, int, int]:
                    async with gate:
                        if t_path not in target_text_cache:
                            target_text_cache[t_path] = await _text(target, target_shas[t_path])
                        t_txt = target_text_cache[t_path]
                        if isinstance(anchor.source, anchor_snapshot.AnchorSnapshot):
                            hashed = _hashed_target(t_path)
                            rc = anchor.source.line_counts(r_path)
                            ov = sum((hashed & rc).values())
                            t_tot = sum(hashed.values())
                            return (t_path, (ov / t_tot) if t_tot else 0.0, sz, min_thr, ov, sum(rc.values()))
                        r_txt = await _text(anchor.source, f"{anchor.commit}:{r_path}")
                    if not t_txt or not r_txt:
                        return (t_path, 0.0, sz, min_thr, 0, 0)
                    tc = clean_line_counts(t_txt)
                    rc = clean_line_counts(r_txt)
                    ov = sum((tc & rc).values())
                    t_tot = sum(tc.values())
                    return (t_path, (ov / t_tot) if t_tot else 0.0, sz, min_thr, ov, sum(rc.values()))

                results = await asyncio.gather(*(_pair_ratio(tp, rp, sz, thr) for tp, rp, sz, thr in sampled))
                for t_path, raw_ratio, sz, min_thr, ov_lines, r_loc in results:
                    # INVARIANT (boilerplate-noise-floor + containment-rescue): accept target-ratio
                    # >= min_thr OR >= 20 shared lines covering >= 35% of the upstream paired file.
                    passes_containment = (
                        min_thr <= 0.20
                        and ov_lines >= repo_facts.CONTAINMENT_MIN_SHARED_LINES
                        and r_loc > 0
                        and (ov_lines / r_loc) >= repo_facts.CONTAINMENT_MIN_REF_RATIO
                    )
                    ratio = raw_ratio if (raw_ratio >= min_thr or passes_containment) else 0.0
                    if distinctive and ratio < 1.0 and t_path in target_text_cache:
                        hashed = _hashed_target(t_path)
                        t_loc = sum(hashed.values())
                        if t_loc >= repo_facts.CORPUS_MIN_TARGET_LINES:
                            hits = sum(cnt for h, cnt in hashed.items() if h in distinctive)
                            if hits >= repo_facts.CORPUS_MIN_SHARED_HITS:
                                c_ratio = hits / t_loc
                                if c_ratio >= repo_facts.CORPUS_MIN_RATIO and c_ratio > ratio:
                                    ratio = c_ratio
                    is_base = min_thr >= 0.25
                    if is_base:
                        base_sampled_shared += ratio * sz
                        base_sampled_total += sz
                    else:
                        path_sampled_shared += ratio * sz
                        path_sampled_total += sz
                    if ratio > 0.0:
                        shared_mod_files += 1
                        if ratio > anchor_file_ratios.get(t_path, 0.0):
                            anchor_file_ratios[t_path] = ratio

            # Compute extrapolated modified ratios separately for path/tail vs basename matches.
            avg_path_ratio = (path_sampled_shared / path_sampled_total) if path_sampled_total else 0.0
            avg_base_ratio = (base_sampled_shared / base_sampled_total) if base_sampled_total else 0.0
            if avg_path_ratio < 0.15:
                avg_path_ratio = 0.0
            if avg_base_ratio < 0.25:
                avg_base_ratio = 0.0

            rest_shared_bytes = 0.0
            for t_path, _, sz, min_thr in rest:
                extrap = avg_base_ratio if min_thr >= 0.25 else avg_path_ratio
                if extrap >= 0.15:
                    shared_mod_files += 1
                    rest_shared_bytes += sz * extrap
                    if extrap > anchor_file_ratios.get(t_path, 0.0):
                        anchor_file_ratios[t_path] = extrap

            corpus_shared_bytes = 0.0
            if distinctive and unmatched_for_corpus:
                for t_path, sz in unmatched_for_corpus:
                    if t_path not in target_text_cache and repo_files is None:
                        continue
                    hashed = _hashed_target(t_path)
                    t_loc = sum(hashed.values())
                    if t_loc < repo_facts.CORPUS_MIN_TARGET_LINES:
                        continue
                    hits = sum(cnt for h, cnt in hashed.items() if h in distinctive)
                    if hits >= repo_facts.CORPUS_MIN_SHARED_HITS:
                        c_ratio = hits / t_loc
                        if c_ratio >= repo_facts.CORPUS_MIN_RATIO:
                            shared_mod_files += 1
                            corpus_shared_bytes += sz * c_ratio
                            if c_ratio > anchor_file_ratios.get(t_path, 0.0):
                                anchor_file_ratios[t_path] = c_ratio

            sampled_shared_bytes = path_sampled_shared + base_sampled_shared
            total_shared_bytes = exact_bytes + sampled_shared_bytes + rest_shared_bytes + corpus_shared_bytes
            pct = (100.0 * total_shared_bytes) / total_bytes if total_bytes else 0.0
            shared_files = exact_files + shared_mod_files
            anc_min_pct = (
                0.5
                if (
                    anc_nid
                    and anc_nid in _lineage.NODE_BY_ID
                    and _lineage.is_verified_ancestor_family(
                        target_nid, _lineage.NODE_BY_ID[anc_nid]["family"]
                    )
                )
                else min_pct
            )
            if pct >= anc_min_pct:
                matches.append((label, ref_slug, shared_files, total_files, pct))
            if anchor_file_ratios:
                anchor_contributions.append((fam_id, anchor_file_ratios))

        # Exclude families whose repo-wide raw overlap is < min_pct (5.0%) from best_file_shared
        # and per_file_family so <5% boilerplate noise never erodes novel_pct or leaks phantom slices.
        fam_per_file: dict[str, dict[str, float]] = {}
        for fam_id, file_ratios in anchor_contributions:
            core_fid = _lineage.NODE_BY_ID[fam_id]["family"] if fam_id in _lineage.NODE_BY_ID else fam_id
            fmap = fam_per_file.setdefault(core_fid, {})
            for t_path, ratio in file_ratios.items():
                if ratio > fmap.get(t_path, 0.0):
                    fmap[t_path] = ratio

        active_fams: set[str] = set()
        if total_bytes > 0:
            for core_fid, fmap in fam_per_file.items():
                fam_bytes = sum(sz * fmap.get(p, 0.0) for p, _, sz in src_blobs)
                fam_thr = 0.5 if _lineage.is_verified_ancestor_family(target_nid, core_fid) else min_pct
                if (100.0 * fam_bytes / total_bytes) >= fam_thr:
                    active_fams.add(core_fid)

        for fam_id, file_ratios in anchor_contributions:
            core_fid = _lineage.NODE_BY_ID[fam_id]["family"] if fam_id in _lineage.NODE_BY_ID else fam_id
            if core_fid not in active_fams:
                continue
            for t_path, ratio in file_ratios.items():
                if ratio > best_file_shared.get(t_path, 0.0):
                    best_file_shared[t_path] = ratio
                _record_family_ratio(t_path, fam_id, ratio)

        matches.sort(key=lambda item: (-item[4], item[0]))
        union_shared_bytes = sum(sz * best_file_shared.get(p, 0.0) for p, _, sz in src_blobs)
        novel_pct = max(0.0, min(100.0, 100.0 * (1.0 - (union_shared_bytes / total_bytes)))) if total_bytes else None
        if family_out is not None:
            family_out[:] = _lineage.build_exclusive_family_breakdown(
                src_blobs,
                best_file_shared,
                per_file_family,
                target_node_id=target_nid,
            )
        return matches, novel_pct

    def check_cooldown(self, channel_id: str) -> float:
        """Return remaining cooldown seconds (0.0 if ready)."""
        now = time.monotonic()
        prev = self._last_run.get(channel_id, 0.0)
        rem = CHANNEL_COOLDOWN_SECONDS - (now - prev)
        return max(0.0, rem)

    async def validate(
        self,
        repo_slug: str,
        *,
        channel_id: str = "",
        deep: bool = False,
        deepseek: Any = None,
        extra_anchors: list[tuple[str, str]] | None = None,
        mode: str = "auto",
        allow_mod_scans: bool = True,
        dev_mode: bool = False,
        force_refresh: bool = False,
        require_ecosystem_relevance: bool = False,
        progress_cb: Callable[[str, int], None] | None = None,
    ) -> ValidationReport:
        """Fetch metadata/tree/key files and run Axion's validation rules."""
        if is_off_topic_blocklisted(repo_slug):
            return ValidationReport(
                repo=repo_slug,
                default_branch="",
                license_spdx="",
                files_scanned=0,
                tree_entries=0,
                error="Rejected: this is a general-purpose upstream project, not an Xbox/console compatibility runtime or mod.",
            )
        tok = _REQUIRE_ECOSYSTEM_RELEVANCE.set(bool(require_ecosystem_relevance))
        prog_tok = _PROGRESS_CALLBACK.set(progress_cb)
        try:
            _emit_progress("Resolving repository", 8)
            return await self._validate_inner(
                repo_slug,
                channel_id=channel_id,
                deep=deep,
                deepseek=deepseek,
                extra_anchors=extra_anchors,
                mode=mode,
                allow_mod_scans=allow_mod_scans,
                dev_mode=dev_mode,
                force_refresh=force_refresh,
            )
        finally:
            _PROGRESS_CALLBACK.reset(prog_tok)
            _REQUIRE_ECOSYSTEM_RELEVANCE.reset(tok)

    async def _validate_inner(
        self,
        repo_slug: str,
        *,
        channel_id: str = "",
        deep: bool = False,
        deepseek: Any = None,
        extra_anchors: list[tuple[str, str]] | None = None,
        mode: str = "auto",
        allow_mod_scans: bool = True,
        dev_mode: bool = False,
        force_refresh: bool = False,
    ) -> ValidationReport:
        if channel_id:
            self._last_run[channel_id] = time.monotonic()

        # Refuse explicit `--mod` requests in guilds where mod scans are disabled.
        if mode == "mod" and not allow_mod_scans:
            return ValidationReport(
                repo=repo_slug,
                default_branch="",
                license_spdx="",
                files_scanned=0,
                tree_entries=0,
                is_mod=True,
                error="Mod/plugin scans are disabled in this server. Axion Validator only audits full compatibility runners here.",
            )

        # Radicle HTTP seed node (`radicle://<seed>/rad:<rid>[@<ref>]` or direct URL/RID)
        rad_spec_m = _RADICLE_SPEC_RE.match(repo_slug)
        rad_m = (
            rad_spec_m
            or _RADICLE_APP_RE.match(repo_slug)
            or _RADICLE_SEED_RE.match(repo_slug)
        )
        if rad_m:
            seed_l = rad_m.group(1).lower()
            # `parse_validate_options` normalizes bare `rad:<rid>` inputs to `radicle://seed.radicle.xyz/rad:<rid>`;
            # enable multi-seed fallback when `radicle://seed.radicle.xyz/...` is passed (while explicit
            # `https://seed.radicle.xyz/...` URLs keep strict single-seed behavior).
            return await self._validate_radicle(
                seed_host=seed_l,
                rid=rad_m.group(2),
                requested_ref=(rad_m.group(3) or "").strip("/"),
                deep=deep,
                deepseek=deepseek,
                extra_anchors=extra_anchors,
                mode=mode,
                allow_mod_scans=allow_mod_scans,
                dev_mode=dev_mode,
                allow_seed_fallback=bool(rad_spec_m and seed_l == _DEFAULT_RADICLE_SEED),
                force_refresh=force_refresh,
            )
        rad_uri_m = _RADICLE_URI_RE.match(repo_slug)
        if rad_uri_m:
            return await self._validate_radicle(
                seed_host=_DEFAULT_RADICLE_SEED,
                rid=rad_uri_m.group(1),
                requested_ref=(rad_uri_m.group(2) or "").strip("/"),
                deep=deep,
                deepseek=deepseek,
                extra_anchors=extra_anchors,
                mode=mode,
                allow_mod_scans=allow_mod_scans,
                dev_mode=dev_mode,
                allow_seed_fallback=True,
                force_refresh=force_refresh,
            )

        # Parse host, owner/repo (or GitLab group/sub/repo), and optional `@branch`
        host = "github.com"
        slug = repo_slug
        requested_branch = ""
        gl_m = _GITLAB_URL_RE.match(repo_slug)
        if gl_m and (_is_gitlab_host(gl_m.group(1)) or "/-/tree/" in repo_slug or gl_m.group(2).count("/") >= 2):
            host = gl_m.group(1).lower()
            slug = gl_m.group(2).rstrip("/")
            requested_branch = (gl_m.group(3) or "").strip("/")
            if slug.endswith(".git"):
                slug = slug[:-4]
            return await self._validate_gitlab(
                host=host,
                slug=slug,
                requested_branch=requested_branch,
                deep=deep,
                deepseek=deepseek,
                extra_anchors=extra_anchors,
                mode=mode,
                allow_mod_scans=allow_mod_scans,
                dev_mode=dev_mode,
                force_refresh=force_refresh,
            )

        custom_m = _CUSTOM_HOST_RE.match(repo_slug)
        if custom_m:
            host = custom_m.group(1).lower()
            slug = custom_m.group(2).rstrip("/")
            requested_branch = (custom_m.group(3) or "").strip("/")
            if slug.endswith(".git"):
                slug = slug[:-4]
            if _is_gitlab_host(host):
                return await self._validate_gitlab(
                    host=host,
                    slug=slug,
                    requested_branch=requested_branch,
                    deep=deep,
                    deepseek=deepseek,
                    extra_anchors=extra_anchors,
                    mode=mode,
                    allow_mod_scans=allow_mod_scans,
                    dev_mode=dev_mode,
                    force_refresh=force_refresh,
                )
        else:
            gh_m = _GH_SLUG_RE.match(repo_slug)
            if gh_m:
                slug = gh_m.group(1).rstrip("/")
                requested_branch = (gh_m.group(2) or "").strip("/")
                if slug.endswith(".git"):
                    slug = slug[:-4]
        is_github = host == "github.com"

        # INVARIANT (primary-ssrf-guard): validate non-GitHub hosts against the unified public-IP guard
        # before issuing any outbound HTTP or git request (blocks localhost, RFC1918, CGNAT, NAT64).
        if not is_github and not await net_guard.async_is_safe_public_host(host, allowed_ports=(443,)):
            return ValidationReport(
                repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                host=host,
                error=f"Refused non-public or unresolvable host `{host}`.",
            )

        token = self._own_token if is_github and slug.lower() in self._own_repos else ""
        headers = {
            "Accept": "application/vnd.github+json" if is_github else "application/json",
            "User-Agent": "axion-fluxer-bot-validator/1.0",
        }
        api_repo_url = (
            f"https://api.github.com/repos/{slug}"
            if is_github
            else f"https://{host}/api/v1/repos/{slug}"
        )
        async with httpx.AsyncClient(timeout=15.0, headers=headers, follow_redirects=False) as client:
            # Follow at most 2 redirects on unauthenticated lookups with per-hop SSRF validation so
            # renamed/DMCA-blocked repos resolve safely. Never follow redirects with `own_token`.
            try:
                meta_resp = await net_guard.safe_http_get(
                    client, api_repo_url, max_redirects=2, allowed_schemes=("https",), allowed_ports=(443,),
                )
            except ValueError as exc:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error=str(exc),
                )
            # Not needed once the repository is public, so the token is tried only after the plain
            # request was refused (404: GitHub's answer for a private one; 403/429: request limit).
            if token and meta_resp.status_code in (403, 404, 429):
                meta_resp = await client.get(api_repo_url, headers={"Authorization": f"Bearer {token}"}, follow_redirects=False)
            # Transparent fallback for self-hosted GitLab instances on arbitrary domains
            # when Forgejo/Gitea `/api/v1/repos/` returns 404.
            if meta_resp.status_code == 404 and not is_github:
                gl_probe = await self._validate_gitlab(
                    host=host,
                    slug=slug,
                    requested_branch=requested_branch,
                    deep=deep,
                    deepseek=deepseek,
                    extra_anchors=extra_anchors,
                    mode=mode,
                    allow_mod_scans=allow_mod_scans,
                    dev_mode=dev_mode,
                    force_refresh=force_refresh,
                )
                if not gl_probe.error or "not found" not in gl_probe.error.lower():
                    return gl_probe
                # Transparent fallback for `git-bt` hosts (e.g. `git.dumawtf.com/<owner>/<repo>`)
                # that expose a `.torrent` with an HTTPS webseed `l0.bundle`.
                from .git_source import fetch_bt_webseed_bundle

                bt_res = await fetch_bt_webseed_bundle(host, slug, client)
                if bt_res is not None:
                    bt_tmp, bt_bundle, bt_branch = bt_res
                    try:
                        return await self._check_repository(
                            host=host,
                            repo=slug,
                            git_url=str(bt_bundle),
                            branch=requested_branch or bt_branch,
                            branch_requested=bool(requested_branch),
                            license_spdx="",
                            description="",
                            parent_spec="",
                            deep=deep,
                            deepseek=deepseek,
                            extra_anchors=extra_anchors,
                            mode=mode,
                            allow_mod_scans=allow_mod_scans,
                            dev_mode=dev_mode,
                            display=slug,
                            url=f"https://{host}/{slug}",
                            details_known=False,
                            force_refresh=force_refresh,
                        )
                    finally:
                        bt_tmp.cleanup()
            if meta_resp.status_code == 404:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error="Repository not found or is private (only public repositories can be validated).",
                )
            # The API limits requests; git does not. Only the description and fork parent are then missing.
            if meta_resp.status_code in (403, 429):
                return await self._check_repository(
                    host=host, repo=slug, git_url=f"https://{host}/{slug}.git", branch=requested_branch,
                    branch_requested=bool(requested_branch), license_spdx="NONE", description="", parent_spec="",
                    details_known=False, deep=deep, deepseek=deepseek, extra_anchors=extra_anchors, mode=mode,
                    allow_mod_scans=allow_mod_scans, dev_mode=dev_mode, force_refresh=force_refresh,
                )
            if meta_resp.status_code == 451:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error="Repository unavailable due to a DMCA / legal takedown (HTTP 451).",
                )
            if meta_resp.status_code >= 400:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error=f"{host} API returned HTTP {meta_resp.status_code}.",
                )

            meta: dict[str, Any] = meta_resp.json()
            private = meta.get("private") is True
            if private and not token:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error="Private repositories are never audited.",
                )

            resolved_full = str(meta.get("full_name") or "").strip().strip("/")
            if is_github and "/" in resolved_full and resolved_full.lower() != slug.lower():
                if self._cache_store is not None and hasattr(self._cache_store, "link_repo_relocation"):
                    from .repo_ledger import canonical_key_from_parts
                    old_k, old_d, old_h, old_u = canonical_key_from_parts(host, slug, f"https://{host}/{slug}")
                    new_k, new_d, new_h, new_u = canonical_key_from_parts(host, resolved_full, f"https://{host}/{resolved_full}")
                    if old_k != new_k:
                        self._cache_store.link_repo_relocation(
                            from_key=old_k, from_display=old_d, from_host=old_h, from_url=old_u,
                            to_key=new_k, to_display=new_d, to_host=new_h, to_url=new_u,
                            reason="GitHub org transfer / rename", added_by="validator",
                        )
                slug = resolved_full

            lic = meta.get("license")
            if isinstance(lic, dict):
                license_spdx = str(lic.get("spdx_id") or lic.get("key") or "NONE")
            elif isinstance(lic, str) and lic.strip():
                license_spdx = lic.strip()
            else:
                license_spdx = "NONE"
            parent = meta.get("parent") if isinstance(meta.get("parent"), dict) else {}
            parent_slug = str(parent.get("full_name") or "").strip()

        git_url = f"https://{host}/{slug}.git"
        with private_access(git_url, token if private else ""):
            return await self._check_repository(
                host=host, repo=slug, git_url=git_url,
                branch=requested_branch or str(meta.get("default_branch") or "main"), branch_requested=bool(requested_branch),
                license_spdx=license_spdx, description=str(meta.get("description") or ""),
                parent_spec=(parent_slug if is_github else f"https://{host}/{parent_slug}") if parent_slug else "",
                deep=deep, deepseek=deepseek, extra_anchors=extra_anchors, mode=mode,
                allow_mod_scans=allow_mod_scans, dev_mode=dev_mode, force_refresh=force_refresh,
            )

    async def _resolve_fallback_source(
        self,
        *,
        host: str,
        repo: str,
        copy: GitRepo,
        files: list[RepoFile],
        description: str,
    ) -> tuple[Any, list[RepoFile], list[tuple[str, str, int]], str, bool] | None:
        """Resolve real source code when a repo has 0 source files across all branches (1 hop max).

        Order:
        1. Named source archive attached to this repository's own public Releases.
        2. Linked mirror/upstream repository from `README*` or description (checking its Releases
           for a named source archive first, then its default git branch).

        Returns `(source_obj, files, source_blobs, resolved_label, from_archive, target_spec)` or `None`.
        """
        def _sources(items: list[RepoFile]) -> list[tuple[str, str, int]]:
            return [(f.path, f.sha, f.size) for f in items if _is_source_file(f.path)]

        async def _try_release_archive(
            target_host: str, target_slug: str, *, scheme: str = "https", is_mirror: bool = False,
        ) -> tuple[Any, list[RepoFile], list[tuple[str, str, int]], str, bool, str] | None:
            asset = await source_resolver.find_release_source_asset(target_host, target_slug, scheme=scheme)
            if asset is None:
                return None
            arch: source_resolver.ArchiveSource | None = None
            try:
                arch = await source_resolver.download_release_archive(asset)
                arch_files = await arch.files()
                arch_sources = _sources(arch_files)
                if arch_sources:
                    logger.info("Resolved %s/%s via release archive %s (%d source files)", host, repo, asset.label, len(arch_sources))
                    target_spec = f"{scheme}://{target_host}/{target_slug}" if is_mirror else ""
                    return arch, arch_files, arch_sources, f"release archive {asset.label}", True, target_spec
                arch.close()
                return None
            except GitError as exc:
                logger.warning("Release archive fallback failed for %s: %s", asset.label, exc)
                if arch is not None:
                    arch.close()
                return None

        # Step 1: check this repository's own public Releases for a named source archive.
        own_arch = await _try_release_archive(host, repo, is_mirror=False)
        if own_arch is not None:
            return own_arch

        # Step 2: extract up to 3 mirror candidates from README files + project description.
        readme_files = [
            f for f in files
            if "/" not in f.path and f.path.lower().startswith("readme")
        ][:3]
        readme_texts: list[str] = []
        for rf in readme_files:
            try:
                readme_texts.append(await copy.text(rf.sha, _MAX_FILE_BYTES))
            except GitError:
                continue

        candidates = source_resolver.extract_mirror_candidates(
            host, repo, readme_texts, description, max_candidates=3,
        )
        for cand in candidates:
            if not source_resolver.is_safe_public_host(cand.host):
                continue
            if is_off_topic_blocklisted(cand.host, cand.slug):
                logger.info("Skipping off-topic README mirror candidate %s/%s for %s/%s", cand.host, cand.slug, host, repo)
                continue
            # Prefer a named source release archive on the mirror (handles repos where the git tree is stale/empty).
            cand_arch = await _try_release_archive(cand.host, cand.slug, scheme=cand.scheme, is_mirror=True)
            if cand_arch is not None:
                return cand_arch
            # Fall back to the mirror's git tree over HTTPS (matching git_source.py's HTTPS-only policy).
            if cand.scheme != "https":
                continue
            mirror_copy: GitRepo | None = None
            try:
                mirror_branch = await remote_default_branch(cand.git_url)
                mirror_head = await find_commit(cand.git_url, mirror_branch)
                if not mirror_head:
                    continue
                mirror_copy = GitRepo(cand.git_url)
                mirror_files = await mirror_copy.files(await mirror_copy.fetch(mirror_head))
                mirror_sources = _sources(mirror_files)
                if mirror_sources:
                    label = f"mirror {cand.host}/{cand.slug}@{mirror_branch or 'HEAD'}"
                    logger.info("Resolved %s/%s via %s (%d source files)", host, repo, label, len(mirror_sources))
                    return mirror_copy, mirror_files, mirror_sources, label, False, cand.url
                mirror_copy.close()
            except GitError as exc:
                logger.debug("Mirror git fallback failed for %s: %s", cand.url, exc)
                if mirror_copy is not None:
                    mirror_copy.close()
        return None

    async def _check_repository(
        self,
        *,
        host: str,
        repo: str,
        git_url: str,
        branch: str,
        branch_requested: bool,
        license_spdx: str,
        description: str,
        parent_spec: str,
        deep: bool,
        deepseek: Any,
        extra_anchors: list[tuple[str, str]] | None,
        mode: str,
        allow_mod_scans: bool,
        dev_mode: bool,
        display: str = "",
        url: str = "",
        details_known: bool = True,
        force_refresh: bool = False,
    ) -> ValidationReport:
        """Download one repository and check it. The same for every host.

        INVARIANT: callers refuse private repositories, and git has no credentials except for the
        project's own ones, so a download that works proves that it may be shown. `details_known` is False when the
        host's API did not answer.
        """
        display = display or repo
        details = json.dumps([license_spdx, display, description, parent_spec]) if details_known else ""

        def _failed(message: str, **details: Any) -> ValidationReport:
            return ValidationReport(**{
                "repo": display, "default_branch": branch, "license_spdx": license_spdx, "files_scanned": 0,
                "tree_entries": 0, "host": host, "url": url, "error": message, **details,
            })

        async def _open(branch_name: str, commit: str) -> tuple[_Run, ValidationReport | None]:
            return await self._open_run(
                host=host, repo=repo, branch=branch_name, head_sha=commit,
                meta=details, parent=parent_spec,
                deep=deep, deepseek=deepseek, extra_anchors=extra_anchors, mode=mode,
                allow_mod_scans=allow_mod_scans, dev_mode=dev_mode, force_refresh=force_refresh,
            )

        def _sources(files: list[RepoFile]) -> list[tuple[str, str, int]]:
            return [(f.path, f.sha, f.size) for f in files if _is_source_file(f.path)]

        dag_commits: list[tuple[str, tuple[str, ...], int, int]] = []
        dag_history_complete: bool = False
        copy: GitRepo | None = None
        try:
            _emit_progress("Fetching commit & tree", 20)
            branch = branch or await remote_default_branch(git_url)
            head = await find_commit(git_url, branch)
            if not head:
                return _failed(f"Branch, tag or full commit `{branch}` was not found, or the repository is empty.")
            run, stored = await _open(branch, head)
            if stored is not None:
                # Never resurrect a stale cached report whose resolved mirror/source is now blocklisted.
                if not (
                    is_off_topic_blocklisted(stored.resolved_target_spec)
                    or is_off_topic_blocklisted(stored.resolved_source)
                ):
                    _emit_progress("Loaded cached audit", 96)
                    return stored
            copy = GitRepo(git_url)
            files = await copy.files(await copy.fetch(head))
            source_blobs = _sources(files)

            # A default branch without source code is often just a landing page: look for the real one.
            if not source_blobs and not branch_requested:
                names = [name.removeprefix("refs/heads/") for name in await remote_refs(git_url, "refs/heads/*")]
                best = branch
                for name in [n for n in names if n != branch][:5]:
                    other = await copy.files(await copy.fetch(f"refs/heads/{name}"))
                    if len(_sources(other)) > len(source_blobs):
                        best, files, source_blobs = name, other, _sources(other)
                if best != branch:
                    branch = best
                    # Read again, so that the files belong to the commit the result is stored under.
                    head = await copy.fetch(f"refs/heads/{branch}")
                    files = await copy.files(head)
                    source_blobs = _sources(files)
                    run, stored = await _open(branch, head)
                    if stored is not None:
                        return stored

            # Still no source code across all branches: check own Releases and README mirror links (1 hop max).
            resolved_source = ""
            resolved_from_archive = False
            resolved_target_spec = ""
            if not source_blobs and not branch_requested:
                fallback = await self._resolve_fallback_source(
                    host=host, repo=repo, copy=copy, files=files, description=description,
                )
                if fallback is not None:
                    fb_copy, fb_files, fb_sources, resolved_source, resolved_from_archive, resolved_target_spec = fallback
                    copy.close()
                    copy = fb_copy
                    files = fb_files
                    source_blobs = fb_sources

            if not details_known:
                run.problems.add("repository details")
            tree_paths = [f.path for f in files]
            shas = {f.path: f.sha for f in files}
            file_contents = {
                path: await copy.text(shas[path], _MAX_FILE_BYTES)
                for path in _select_files_to_fetch(tree_paths, deep=deep)
            }
            if license_spdx == "NONE":
                license_spdx = _infer_license_from_files(file_contents)

            is_mod = (mode == "mod") or (mode == "auto" and _is_mod_repo(tree_paths, file_contents, repo=display))
            if is_mod and not allow_mod_scans:
                return _failed(
                    "Mod/plugin scans are disabled in this server. Axion Validator only audits full compatibility "
                    "runners here (pass `--runner` to override if this repository is a full runner).",
                    files_scanned=len(file_contents), tree_entries=len(tree_paths), is_mod=True,
                )
            check = scan_mod_tree_and_files if is_mod else scan_tree_and_files
            _emit_progress("Scanning files & DMCA triggers", 35)
            report = check(display, branch, license_spdx, tree_paths, file_contents)
            if resolved_source:
                report.resolved_source = resolved_source
                report.resolved_target_spec = resolved_target_spec
                if resolved_from_archive:
                    report.findings.append(
                        Finding(
                            category="dmca",
                            severity="WARN",
                            location="release-archive",
                            detail=(
                                f"Submitted git tree had no source code; audited release archive `{resolved_source}` "
                                "(release archives cannot be verified against git commit history)."
                            ),
                            risk_points=0,
                        )
                    )
            scan = await name_scan.scan_repository(copy, files, extra_names=(display, description))
            if self._provenance_store is not None and not is_mod and hasattr(copy, "fetch_commit_dag"):
                try:
                    dag_commits, dag_history_complete = await copy.fetch_commit_dag(head)
                except GitError as dag_exc:
                    logger.debug("Commit DAG fetch skipped for %s/%s: %s", host, repo, dag_exc)
            if not is_mod:
                _emit_progress("Computing code overlap", 50)
                anchors = await self._load_anchors(run, extra_anchors, parent_spec)
                report.overlap_matches, report.novel_code_pct = await self._compute_line_verified_overlap(
                    copy,
                    repo,
                    source_blobs,
                    anchors,
                    problems=run.problems,
                    family_out=report.family_breakdown,
                    repo_files=scan.files,
                )
        except GitError as exc:
            logger.warning("Reading %s failed: %s", git_url, exc)
            return _failed(f"The repository could not be downloaded from {host}; try again later.")
        finally:
            if copy is not None:
                copy.close()

        report.host = host
        report.url = url
        report.deep = deep
        report.dev_mode = dev_mode
        report.source_files = len(source_blobs)
        report.parent_spec = parent_spec
        if _REQUIRE_ECOSYSTEM_RELEVANCE.get():
            rel_ok, rel_reason = is_ecosystem_relevant_repo(
                host=host,
                repo=repo,
                display=display,
                description=description,
                tree_paths=tree_paths,
                file_contents=file_contents,
                overlap_matches=report.overlap_matches,
                is_mod=report.is_mod,
            )
            if not rel_ok:
                logger.info("Rejected off-topic submission %s/%s (%s)", host, repo, rel_reason)
                return _failed(
                    "Rejected: this repository does not appear to be an Xbox / console compatibility "
                    "runtime, launcher, or mod (no Xbox/GDK/D3D12X/ecosystem markers or corpus overlap found).",
                    files_scanned=len(file_contents),
                    tree_entries=len(tree_paths),
                )
        return await self._finish_run(
            run, report, scan, file_contents, deepseek,
            host=host, repo=repo, tree_paths=tree_paths, source_blobs=source_blobs,
            dag_commits=dag_commits, dag_history_complete=dag_history_complete,
        )

    async def _validate_gitlab(
        self,
        *,
        host: str,
        slug: str,
        requested_branch: str = "",
        deep: bool = False,
        deepseek: Any = None,
        extra_anchors: list[tuple[str, str]] | None = None,
        mode: str = "auto",
        allow_mod_scans: bool = True,
        dev_mode: bool = False,
        force_refresh: bool = False,
    ) -> ValidationReport:
        """Validate a public GitLab repository via GitLab REST API v4.

        // INVARIANT (public-only-validation): never sends PRIVATE-TOKEN or Authorization
        // headers, and rejects any project whose visibility is not `public`.
        """
        repo_url = f"https://{host}/{slug}"
        if not await net_guard.async_is_safe_public_host(host, allowed_ports=(443,)):
            return ValidationReport(
                repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                host=host, url=repo_url,
                error=f"Refused non-public or unresolvable host `{host}`.",
            )
        encoded_slug = quote(slug, safe="")
        headers = {
            "Accept": "application/json",
            "User-Agent": "axion-fluxer-bot-validator/1.0",
        }
        async with httpx.AsyncClient(timeout=15.0, headers=headers, follow_redirects=False) as client:
            try:
                meta_resp = await net_guard.safe_http_get(
                    client,
                    f"https://{host}/api/v4/projects/{encoded_slug}",
                    max_redirects=2,
                    allowed_schemes=("https",),
                    allowed_ports=(443,),
                    params={"license": "true"},
                )
            except ValueError as exc:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host, url=repo_url,
                    error=str(exc),
                )
            if meta_resp.status_code == 404:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host, url=repo_url,
                    error="Repository not found or is private (only public repositories can be validated).",
                )
            # The API limits requests; git does not. Only the description and fork parent are then missing.
            if meta_resp.status_code in (403, 429):
                return await self._check_repository(
                    host=host, repo=slug, git_url=f"https://{host}/{slug}.git", url=repo_url, branch=requested_branch,
                    branch_requested=bool(requested_branch), license_spdx="NONE", description="", parent_spec="",
                    details_known=False, deep=deep, deepseek=deepseek, extra_anchors=extra_anchors, mode=mode,
                    allow_mod_scans=allow_mod_scans, dev_mode=dev_mode, force_refresh=force_refresh,
                )
            if meta_resp.status_code == 451:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error="Repository unavailable due to a DMCA / legal takedown (HTTP 451).",
                )
            if meta_resp.status_code >= 400:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host, url=repo_url,
                    error=f"{host} API returned HTTP {meta_resp.status_code}.",
                )

            try:
                meta: dict[str, Any] = meta_resp.json()
            except ValueError:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host, url=repo_url,
                    error=f"{host} returned a non-JSON response (may require browser verification or is not a GitLab API host).",
                )
            if not isinstance(meta, dict):
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host, url=repo_url,
                    error=f"{host} returned an unexpected project metadata payload.",
                )
            if str(meta.get("visibility") or "").lower() != "public":
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host, url=repo_url,
                    error="Private repositories are never audited.",
                )

            forked = meta.get("forked_from_project") if isinstance(meta.get("forked_from_project"), dict) else {}
            parent_slug = str(forked.get("path_with_namespace") or "").strip()

        return await self._check_repository(
            host=host, repo=slug, url=repo_url, git_url=f"{repo_url}.git",
            branch=requested_branch or str(meta.get("default_branch") or "main"), branch_requested=bool(requested_branch),
            license_spdx=_normalize_gitlab_license(meta.get("license")), description=str(meta.get("description") or ""),
            parent_spec=f"https://{host}/{parent_slug}" if parent_slug else "",
            deep=deep, deepseek=deepseek, extra_anchors=extra_anchors, mode=mode,
            allow_mod_scans=allow_mod_scans, dev_mode=dev_mode, force_refresh=force_refresh,
        )

    def _radicle_seed_candidates(self, primary_seed: str) -> list[str]:
        """Ordered seed hosts to probe: only `primary_seed` when explicitly chosen, or public fallbacks for bare RIDs."""
        seed_l = primary_seed.lower()
        if seed_l != _DEFAULT_RADICLE_SEED:
            return [seed_l]
        seeds: list[str] = [seed_l]
        if self._cache_store is not None and hasattr(self._cache_store, "list_ledger_entries"):
            try:
                for entry in self._cache_store.list_ledger_entries(limit=500):
                    rk = str(getattr(entry, "repo_key", "") or "").lower()
                    eh = str(getattr(entry, "host", "") or "").lower()
                    if rk.startswith("radicle://") and eh and eh not in seeds and source_resolver.is_safe_public_host(eh):
                        seeds.append(eh)
            except Exception:
                pass
        for fb in _FALLBACK_RADICLE_SEEDS:
            if fb not in seeds:
                seeds.append(fb)
        return seeds

    async def _validate_radicle(
        self,
        *,
        seed_host: str,
        rid: str,
        requested_ref: str = "",
        deep: bool = False,
        deepseek: Any = None,
        extra_anchors: list[tuple[str, str]] | None = None,
        mode: str = "auto",
        allow_mod_scans: bool = True,
        dev_mode: bool = False,
        allow_seed_fallback: bool = False,
        force_refresh: bool = False,
    ) -> ValidationReport:
        """Validate a public Radicle repository: details from the seed's JSON API, files through git.

        When `allow_seed_fallback` is True (e.g. a bare `rad:<rid>` submission that defaulted to
        `seed.radicle.xyz`), automatically probes known public community seed nodes (`oak.radicle.garden`,
        `iris.radicle.xyz`, etc.) on HTTP 404 or seed connection error.
        """
        candidates = self._radicle_seed_candidates(seed_host) if allow_seed_fallback else [seed_host.lower()]
        # INVARIANT (primary-ssrf-guard): filter Radicle seed hosts through the public-IP guard.
        safe_candidates = [
            c for c in candidates
            if await net_guard.async_is_safe_public_host(c, allowed_ports=(443,))
        ]
        if not safe_candidates:
            return ValidationReport(
                repo=rid, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                host=seed_host.lower(),
                error=f"Refused non-public or unresolvable Radicle seed `{seed_host}`.",
            )
        candidates = safe_candidates
        headers = {
            "Accept": "application/json",
            "User-Agent": "axion-fluxer-bot-validator/1.0",
        }
        meta_resp: httpx.Response | None = None
        resolved_seed = candidates[0]
        tried_seeds: list[str] = []
        async with httpx.AsyncClient(timeout=15.0, headers=headers, follow_redirects=False) as client:
            for cand_seed in candidates:
                tried_seeds.append(cand_seed)
                try:
                    resp = await net_guard.safe_http_get(
                        client,
                        f"https://{cand_seed}/api/v1/repos/{rid}",
                        max_redirects=2,
                        allowed_schemes=("https",),
                        allowed_ports=(443,),
                    )
                except (httpx.HTTPError, ValueError) as exc:
                    logger.debug("Radicle seed probe failed on %s for %s: %s", cand_seed, rid, exc)
                    if len(candidates) == 1:
                        explorer_url = f"https://radicle.network/nodes/{cand_seed}/{rid}"
                        return ValidationReport(
                            repo=rid, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                            host=cand_seed, url=explorer_url,
                            error=f"Radicle seed `{cand_seed}` could not be reached.",
                        )
                    continue
                if resp.status_code == 404 and len(candidates) > 1:
                    continue
                meta_resp = resp
                resolved_seed = cand_seed
                break

            seed_host = resolved_seed
            explorer_url = f"https://radicle.network/nodes/{seed_host}/{rid}"
            if meta_resp is None or meta_resp.status_code == 404:
                seeds_str = ", ".join(f"`{s}`" for s in tried_seeds[:3])
                more_str = f" (+{len(tried_seeds) - 3} more)" if len(tried_seeds) > 3 else ""
                hint = (
                    f" Paste the full `https://radicle.network/nodes/<seed>/{rid}` link if it lives on a custom seed."
                    if len(tried_seeds) > 1
                    else ""
                )
                return ValidationReport(
                    repo=rid, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=seed_host, url=explorer_url,
                    error=f"Radicle repository not found on {seeds_str}{more_str} (or not seeded publicly).{hint}",
                )
            if meta_resp.status_code == 451:
                return ValidationReport(
                    repo=rid, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=seed_host, url=explorer_url,
                    error="Repository unavailable due to a DMCA / legal takedown (HTTP 451).",
                )
            if meta_resp.status_code >= 400:
                return ValidationReport(
                    repo=rid, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=seed_host, url=explorer_url,
                    error=f"Radicle seed `{seed_host}` returned HTTP {meta_resp.status_code}.",
                )

            meta: dict[str, Any] = meta_resp.json()
            vis = meta.get("visibility") if isinstance(meta.get("visibility"), dict) else {}
            if str(vis.get("type") or "").lower() == "private":
                return ValidationReport(
                    repo=rid, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=seed_host, url=explorer_url,
                    error="Private repositories are never audited.",
                )

            payloads = meta.get("payloads") if isinstance(meta.get("payloads"), dict) else {}
            proj = payloads.get("xyz.radicle.project") if isinstance(payloads.get("xyz.radicle.project"), dict) else {}
            proj_data = proj.get("data") if isinstance(proj.get("data"), dict) else {}

            repo_name = str(proj_data.get("name") or rid).strip() or rid
            display_repo = f"{repo_name} ({rid})" if repo_name != rid else rid

        return await self._check_repository(
            host=seed_host, repo=rid, display=display_repo, url=explorer_url, git_url=_git_source(f"radicle://{seed_host}/{rid}")[0],
            branch=requested_ref or str(proj_data.get("defaultBranch") or "main"), branch_requested=bool(requested_ref),
            license_spdx="NONE", description=str(proj_data.get("description") or ""), parent_spec="",
            deep=deep, deepseek=deepseek, extra_anchors=extra_anchors, mode=mode,
            allow_mod_scans=allow_mod_scans, dev_mode=dev_mode, force_refresh=force_refresh,
        )


async def _run_deep_audit(
    report: ValidationReport,
    file_contents: dict[str, str],
    deepseek: Any,
    *,
    tree_paths: list[str] | None = None,
    previous_summary: str = "",
    previous_head: str = "",
    changed_paths: list[str] | None = None,
) -> str:
    """Run a concise DeepSeek V4.1 semantic audit covering novelty, fidelity/DMCA, and security/privacy."""
    deep_re = re.compile(
        r"render_scale|resolution_scale|downscale|frame_?gen|fsr|dlss|upscal|mip_bias|lod_bias|"
        r"fp16|half_float|relaxed_precision|ray_count|max_bounces|skip_draw|skip_pass|streaming_budget",
        re.IGNORECASE,
    )
    sec_re = re.compile(
        r"reqwest|ureq|httpx|urllib|fetch\(|https?://|webhook|telemetry|analytics|crash_?report|"
        r"sentry|posthog|upload|Command::new|powershell|cmd\.exe|eval\(|exec\(|base64|"
        r"keyring|credential|cookie|discord\.com/api|auto_?update",
        re.IGNORECASE,
    )

    fidelity_snippets: list[str] = []
    security_snippets: list[str] = []
    readme_excerpt = ""

    for path, text in file_contents.items():
        low = path.lower()
        if low in ("readme.md", "readme.txt") and not readme_excerpt:
            # Strip badge/image lines so the excerpt focuses on actual project features & lineage
            clean_lines = [
                ln.strip()
                for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith(("[![", "!["))
            ]
            readme_excerpt = "\n".join(clean_lines)[:1200]
            continue

        f_hits: list[str] = []
        s_hits: list[str] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            if len(f_hits) < 5 and deep_re.search(line):
                f_hits.append(f"L{idx}: {line.strip()[:120]}")
            if len(s_hits) < 5 and sec_re.search(line):
                s_hits.append(f"L{idx}: {line.strip()[:120]}")
            if len(f_hits) >= 5 and len(s_hits) >= 5:
                break
        if f_hits and len(fidelity_snippets) < 6:
            fidelity_snippets.append(f"## {path}\n" + "\n".join(f_hits))
        if s_hits and len(security_snippets) < 6:
            security_snippets.append(f"## {path}\n" + "\n".join(s_hits))

    # Summarize top-level layout (crates, apps, mods, patches) so the AI sees what's novel vs upstream
    layout_summary = ""
    if tree_paths:
        top_dirs: set[str] = set()
        for p in tree_paths:
            parts = p.split("/")
            if len(parts) >= 2 and parts[0] in ("crates", "apps", "mods", "patches"):
                top_dirs.add(f"{parts[0]}/{parts[1]}")
            elif len(parts) >= 2:
                top_dirs.add(parts[0])
        layout_summary = ", ".join(sorted(top_dirs)[:30])

    overlap_text = (
        ", ".join(f"{lbl} {pct:.0f}% shared LOC" for lbl, _, _, _, pct in report.overlap_matches[:3])
        if report.overlap_matches
        else "<5% shared LOC vs configured anchors/upstream"
    )
    if report.novel_code_pct is not None:
        overlap_text += f" | Est. Novel Code: ~{report.novel_code_pct:.0f}% (deduplicated)"
    findings_text = "\n".join(
        f"- [{f.severity}] ({f.category}) {f.location}: {f.detail}" for f in report.findings[:10]
    ) or "None"

    caps_text = (
        "; ".join(f"{name} ({desc})" for name, desc in report.security_capabilities)
        if report.security_capabilities
        else "None detected"
    )
    compat_prompt = _compat_summary_text(report)
    compat_block = f"Platform & Release Provenance:\n{compat_prompt}\n" if compat_prompt else ""
    prior_context = ""
    if previous_summary:
        head = f" at prior commit {previous_head[:12]}" if previous_head else ""
        changed = ""
        if changed_paths is not None:
            if changed_paths:
                shown = changed_paths[:30]
                more = f" (+{len(changed_paths) - len(shown)} more)" if len(changed_paths) > 30 else ""
                changed = " Changed source files since then: " + ", ".join(shown) + more + "."
            else:
                changed = " No source files changed since then."
        prior_context = (
            f"Previous audit summary{head} (use it as a baseline and update only what current evidence contradicts):\n"
            f"{previous_summary[:1200]}{changed}\n\n"
        )
    if report.is_mod:
        mod_bullets = [
            "• **Security & Trust (ELI5):** Lead with what this mod can access on the user's PC (unsandboxed native DLL/memory hooks, outbound HTTP/update checks, shell/subprocess calls), whether remote code execution or data collection is present in sampled code, and the trust risk of prebuilt binaries vs building from source.",
            "• **What It Does & Targets:** Briefly summarize what this mod/tool does and which runner(s) or platform it targets.",
            "• **Install Safety & DMCA:** Note whether it builds cleanly from source vs ships prebuilt binaries, and clarify any DMCA/asset risk (omit DMCA detail if 0/100 clean).",
        ]
        prompt = (
            f"Audit public mod/plugin repo `{report.repo}` (license: `{report.license_spdx}`, {report.tree_entries} files, {report.source_files} src).\n"
            f"Security Risk: {report.security_risk_score}/100 | DMCA Risk: {report.dmca_risk_score}/100\n"
            f"Detected Security Capabilities: {caps_text}\n"
            f"Top-level layout: {layout_summary or '(unknown)'}\n"
            f"Deterministic findings:\n{findings_text}\n\n"
            f"README excerpt:\n{readme_excerpt or '(none)'}\n\n"
            f"Network/security/script snippets:\n" + ("\n\n".join(security_snippets) if security_snippets else "(none)") + "\n\n"
            + prior_context
            + f"Reply in EXACTLY {len(mod_bullets)} tight plain-English bullets (total <= 850 chars, NO code blocks, NO headings):\n"
            + "\n".join(mod_bullets)
            + "\nBe strictly fair, do not invent findings not present in the snippets, and cite file names only when directly confirmed."
        )
    else:
        # Launch settings that were read are already explained in their own section; this pass sees only
        # sampled snippets and would contradict it.
        has_fidelity_issues = report.fidelity_score < 100 and not report.default_settings
        has_dmca_issues = report.dmca_risk_score > 0
        bullet_specs = [
            "• **Security & Trust (ELI5):** Note any malware/RCE red flags, unsandboxed native/shell/network capabilities, detached background workers (`CREATE_NO_WINDOW`), admin/driver mutations, auto-updaters, or owner-uploaded non-CI releases (explain in plain English what users are trusting, or state cleanly if none were spotted in repository source).",
            "• **Novel / Upstream:** What makes this build notable, its OS/GPU platform support, and how it differs from upstream (or if it's a thin fork/patchset).",
        ]
        if has_fidelity_issues and has_dmca_issues:
            bullet_specs.append(
                "• **Fidelity & DMCA:** Confirm whether the flagged fidelity shortcuts are default-on vs opt-in, and whether DMCA risk is Microsoft vs Publisher."
            )
        elif has_fidelity_issues:
            bullet_specs.append(
                "• **Fidelity:** Confirm whether the flagged fidelity shortcuts (downscaling, frame-gen, fp16/ray-count clamps, skipped passes) are default-on vs opt-in."
            )
        elif has_dmca_issues:
            bullet_specs.append(
                "• **DMCA:** Clarify whether the flagged files are Microsoft (platform/SDK/tables) or Publisher (game assets) and whether provenance looks benign."
            )

        fidelity_section = (
            f"Rendering/config snippets:\n" + ("\n\n".join(fidelity_snippets) if fidelity_snippets else "(none)") + "\n\n"
            if has_fidelity_issues
            else ""
        )
        prompt = (
            f"Audit public repo `{report.repo}` (license: `{report.license_spdx}`, {report.tree_entries} files, {report.source_files} src).\n"
            f"Codebase overlap: {overlap_text}\n"
            f"Detected Security Capabilities: {caps_text}\n"
            f"{compat_block}"
            f"Top-level layout: {layout_summary or '(unknown)'}\n"
            f"Deterministic findings:\n{findings_text}\n\n"
            f"README excerpt:\n{readme_excerpt or '(none)'}\n\n"
            f"{fidelity_section}"
            f"Network/security/telemetry snippets:\n" + ("\n\n".join(security_snippets) if security_snippets else "(none)") + "\n\n"
            + prior_context
            + f"Reply in EXACTLY {len(bullet_specs)} tight plain-English bullets (total <= 850 chars, NO code blocks, NO headings):\n"
            + "\n".join(bullet_specs)
            + "\nBe strictly fair, do not expound on clean 100/100 fidelity or 0/100 DMCA scores, and cite file names only when directly confirmed."
        )
    try:
        # Reasoning models (e.g. DeepSeek V4.1) count reasoning_content + final content against
        # max_tokens. Use 6144 tokens up front and retry once at 12288 if reasoning exhausts the
        # first budget so large repos (like AxionRuntime/Axion) never end up with empty content.
        system_msg = (
            "You are a fair, concise ELI5 security and code auditor. "
            "Never invent findings not present in the provided snippets."
        )
        for budget in (6144, 12288):
            out = await deepseek._chat(system_msg, prompt, max_tokens=budget, timeout=90.0)
            if out and out.strip():
                return out.strip()
        logger.warning("Deep audit returned empty content for %s", report.repo)
        if previous_summary and not previous_summary.startswith(_AUDIT_FAILED_PREFIX):
            return previous_summary
        return "Deep AI audit returned an empty response; deterministic scores above still apply."
    except Exception as exc:
        logger.warning("Deep audit failed for %s: %r", report.repo, exc)
        if previous_summary and not previous_summary.startswith(_AUDIT_FAILED_PREFIX):
            return previous_summary
        return "Deep AI audit unavailable right now; deterministic scores above still apply."


def _deterministic_remediation(report: ValidationReport) -> str:
    """Build seeded, actionable developer remediation steps for common findings & capabilities."""
    steps: list[str] = []
    sec = [f for f in report.findings if f.category == "security"]
    named = [f for f in report.findings if f.max_risk]
    # Name mentions get their own line: they are not restricted files.
    dmca = [f for f in report.findings if f.category == "dmca" and not f.max_risk]
    lic = [f for f in report.findings if f.category == "license"]
    parity = [f for f in report.findings if f.category == "parity"]
    fg = [f for f in report.findings if f.category == "framegen"]
    cap_names = {n for n, _ in report.security_capabilities}

    if report.tree_entries > 0 and report.source_files == 0:
        steps.append(
            "• **Source Code:** Push the full source tree (binary-only/docs repos cannot be verified for safety, fidelity, or shared LOC)."
        )
    if named:
        steps.append(
            f"• **Game Name:** Remove every mention of the commercial game from file names, code, comments and docs. {named[0].detail}"
        )
    if dmca:
        hard_dmca = [f for f in dmca if f.severity == "FAIL"]
        warn_dmca = [f for f in dmca if f.severity == "WARN"]
        if hard_dmca:
            sample = ", ".join(f"`{f.location}`" for f in hard_dmca[:2])
            steps.append(
                f"• **DMCA / Assets:** Remove tracked game/proprietary files ({sample}); generate/cache thumbnails or load assets locally from the user's own install at runtime."
            )
        elif warn_dmca:
            sample = ", ".join(f"`{f.location}`" for f in warn_dmca[:2])
            steps.append(
                f"• **Binary Tables:** Replace opaque `.bin` / decode tables ({sample}) with clean-room source or document deterministic generation so provenance is auditable."
            )
    if sec or (report.is_mod and cap_names):
        added_sec_step = False
        if "Prebuilt Binaries" in cap_names:
            steps.append(
                "• **Precompiled Binaries:** Remove committed `.asi`/`.dll`/`.exe`/`.so` files from Git; keep the repo source-only and publish releases via reproducible CI with GitHub build-provenance attestations (`actions/attest-build-provenance`)."
            )
            added_sec_step = True
        if ("Outbound Network" in cap_names or "Shell / Subprocess" in cap_names) and (
            "Native DLL/ASI" in cap_names or "Memory / Hooks" in cap_names
        ):
            steps.append(
                "• **Security Surface:** Drop unnecessary outbound network/update-check or shell-exec APIs from native DLLs (or isolate behind a sandboxed script/plugin API)."
            )
            added_sec_step = True
        elif any(f.severity == "FAIL" for f in sec):
            steps.append(
                f"• **Security:** Remove obfuscated execution or credential/webhook access (`{sec[0].location}`) before distributing."
            )
            added_sec_step = True
        if not added_sec_step and ("Native DLL/ASI" in cap_names or "Memory / Hooks" in cap_names or sec):
            steps.append(
                "• **Native Hooks / Trust:** Inline-hook DLLs/ASIs run unsandboxed with full user privileges; keep Git source-only, publish releases with GitHub build-provenance attestations (`actions/attest-build-provenance`), or use a runner's sandboxed script/plugin API if available."
            )
    if lic:
        if any(f.severity == "FAIL" for f in lic):
            steps.append(
                f"• **License:** Align manifest dependencies with `{report.license_spdx}` or relicense to resolve the copyleft conflict (`{lic[0].location}`)."
            )
        else:
            steps.append(
                "• **License:** Add a standard SPDX `LICENSE` file at the repository root (e.g. `MIT`, `Apache-2.0`, or `GPL-3.0`) so automated checks detect it."
            )
    if parity:
        steps.append(
            f"• **Fidelity:** Start at console level (render scale 0.67 or higher, full textures, no skipped draws) in `{parity[0].location}` and make performance tweaks opt-in."
        )
    if fg:
        steps.append(
            f"• **Frame-Gen:** Default frame generation / aggressive upscaling to `Off`/`false` in `{fg[0].location}` so users explicitly opt in."
        )
    if not steps:
        return "No remediation needed — repository passes all deterministic checks."
    return "\n".join(steps)


def _needs_ai_remediation(report: ValidationReport) -> bool:
    """True only when findings warrant tailored AI analysis beyond seeded common remediations."""
    if any(f.severity == "FAIL" for f in report.findings):
        return True
    cap_names = {n for n, _ in report.security_capabilities}
    if report.is_mod and ("Outbound Network" in cap_names or "Shell / Subprocess" in cap_names):
        return True
    return False


async def _run_dev_remediation(
    report: ValidationReport,
    file_contents: dict[str, str],
    deepseek: Any,
) -> str:
    """Generate concrete developer remediation guidance (`--dev`), using seeded steps for common issues."""
    seeded = _deterministic_remediation(report)
    if not report.findings and not (report.is_mod and report.security_capabilities):
        return seeded
    if (not _needs_ai_remediation(report)) or deepseek is None or not getattr(deepseek, "enabled", False):
        return seeded

    findings_text = "\n".join(
        f"- [{f.severity}] ({f.category}) {f.location}: {f.detail}" for f in report.findings[:12]
    ) or "None"
    caps_text = (
        "; ".join(f"{n} ({d})" for n, d in report.security_capabilities)
        if report.security_capabilities
        else "None"
    )
    prompt = (
        f"You are advising the developer of `{report.repo}` (mode: {'mod' if report.is_mod else 'runner'}, license: `{report.license_spdx}`).\n"
        f"Detected Security Capabilities: {caps_text}\n"
        f"Findings:\n{findings_text}\n\n"
        f"Seeded baseline remediations (preserve these core points and tailor with repo-specific file paths):\n{seeded}\n\n"
        "Reply in 2 to 4 concrete, actionable remediation bullets (total <= 850 chars, NO code blocks, NO headings) "
        "explaining exactly how the developer can fix each flagged issue while keeping the project working. "
        "Cite exact file paths from the findings above."
    )
    try:
        out = await deepseek._chat(
            "You are a constructive, concise security and engineering advisor helping open-source devs pass audits.",
            prompt,
            max_tokens=2048,
        )
        if out and out.strip():
            return out.strip()
    except Exception as exc:
        logger.warning("Dev remediation AI failed for %s: %s", report.repo, exc)
    return seeded


async def _populate_ai_sections(
    report: ValidationReport,
    file_contents: dict[str, str],
    deepseek: Any,
    *,
    tree_paths: list[str],
    deep: bool,
    dev_mode: bool,
    previous_report: ValidationReport | None = None,
    previous_head: str = "",
    changed_paths: list[str] | None = None,
    reuse: ValidationReport | None = None,
) -> None:
    """Run Deep Audit and optional `--dev` remediation in parallel so `--dev` adds no extra latency.

    `reuse` is an earlier report built from the same input; its finished texts are taken over.
    """
    previous_summary = previous_report.deep_summary if previous_report is not None else ""
    if previous_summary.startswith(_AUDIT_FAILED_PREFIX):
        previous_summary = ""
    can_ai = deepseek is not None and getattr(deepseek, "enabled", False)

    async def _summary() -> None:
        if reuse is not None and reuse.deep_summary and not reuse.deep_summary.startswith(_AUDIT_FAILED_PREFIX):
            report.deep_summary = reuse.deep_summary
            return
        report.deep_summary = await _run_deep_audit(
            report, file_contents, deepseek, tree_paths=tree_paths,
            previous_summary=previous_summary, previous_head=previous_head, changed_paths=changed_paths,
        )

    async def _advice() -> None:
        if reuse is not None and reuse.remediation not in ("", _deterministic_remediation(report)):
            report.remediation = reuse.remediation
            return
        report.remediation = await _run_dev_remediation(report, file_contents, deepseek)

    jobs = [_summary()] if deep and can_ai else []
    if dev_mode:
        jobs.append(_advice())
    await asyncio.gather(*jobs)
