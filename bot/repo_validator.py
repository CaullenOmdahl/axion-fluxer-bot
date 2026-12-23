"""
Public GitHub repository validator (`@bot !validate owner/repo`) for Axion's Fluxer bot.

Audits any *public* GitHub repository against Axion's own engineering & legal standards:
1. DMCA / Asset-Policy & Provenance Risk (proprietary dumps/binaries/captures, leaked SDK markers)
2. License / Copyleft Hygiene (GPL / LGPL / AGPL contamination)
3. Engineering Parity & No-FPS-Cheats (hardcoded downscaling, mip/LOD drops, budget clamps, skipped draws)
4. Frame-Gen & Upscaling Defaults (frame generation or aggressive upscaling enabled by default)

// INVARIANT (public-only-validation): This module MUST NEVER send `GITHUB_TOKEN` or any
// private credential to GitHub. All fetches use unauthenticated public endpoints and
// reject any repo where `private` is true, so external Fluxer servers can never probe
// private repositories.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import quote

import httpx

from . import anchor_snapshot, default_settings, name_scan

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
_GITLAB_MAX_TREE_PAGES = 25
_FORGEJO_MAX_TREE_PAGES = 10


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
_RADICLE_MAX_TREE_DIRS = 1000
_VALIDATE_CMD_RE = re.compile(
    r"(?:^|\s)!validate(?:\s+(.*))?$",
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
_SUSPICIOUS_ASSET_EXTS: frozenset[str] = frozenset({
    # Console images, ROMs, dumps & captures
    ".xvd", ".xex", ".iso", ".rom", ".nsp", ".xci", ".cia", ".pkg",
    ".dmp", ".rdc", ".bik", ".bk2", ".dxbc", ".dxil", ".cso", ".spv", ".fxc",
    # Bundled proprietary binaries & archives
    ".dll", ".exe", ".so", ".dylib", ".lib", ".pdb", ".msi", ".cab",
    ".zip", ".7z", ".rar",
    # Game asset / audio / texture / video containers
    ".rpf", ".pak", ".vpk", ".wad", ".dds", ".bnk", ".wem", ".xma", ".fsb", ".usm",
    # Firmware, BIOS, microcode & console executables (generic `.bin` handled separately below)
    ".fw", ".elf", ".prx", ".sprx", ".self", ".nro", ".nso",
})
# Clearly benign UI/HUD binary assets (e.g. bitmap font atlases) that are not DMCA/game dumps
_BENIGN_BIN_RE = re.compile(
    r"(?:^|/)(?:font|glyph|atlas|icon|cursor|palette|lut|ui_?font)[^/]*\.bin$",
    re.IGNORECASE,
)
_SUSPICIOUS_PATH_RE = re.compile(
    r"(?:^|/)(?:prod\.keys|title\.keys|keyset|bootrom|bios|firmware|"
    r"bcpack_?tables?|decode_?tables?|d3d12_xs\.h|xg_xs\.h|dstorage_xs\.h|acphal|bink2|"
    r"gdkx|scarlett|durango|anaconda|lockhart|game_dumps?|captures?/[^/]+\.(?:png|jpg|rdc|bin))",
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
# Cached in-memory for 6 hours so reference lookups cost at most 2 API calls per 6 hours.
REFERENCE_REPOS: tuple[tuple[str, str], ...] = (
    ("Vodka", "skuza-oss/vodka"),
    ("Larp", "larp-more-better/larp-more-better"),
)
_REF_CACHE_TTL_SECONDS = 6 * 3600.0
# Full validation reports cached on the volume-backed SQLite store per resolved HEAD so repeat
# `!validate` calls on an unchanged commit reuse the expensive file/model pass. A new commit
# loads the latest prior report for the same scope as investigation context plus changed files.
# Options, custom anchors, and the AI model are part of the key; bump the version when scoring
# rules or prompts change.
_RESULT_CACHE_TTL_SECONDS = 6 * 3600.0
_RESULT_CACHE_BASELINE_TTL_SECONDS = 14 * 24 * 3600.0
_RESULT_CACHE_MAX_ENTRIES = 256
_RESULT_CACHE_VERSION = "validation-v2"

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
        """DMCA / legal risk score from 0 (100% clean-room zero risk) to 100 (clear violation).

        Additions (clamped to [0, 100]):
        - DMCA / proprietary asset / SDK fingerprint (`dmca` FAIL): +35 each
        - DMCA warning (`dmca` WARN): +15 each
        - License conflict / copyleft contamination (`license` FAIL): +25 each
        - The commercial game is named anywhere in the repository: always 100
        """
        if any(f.max_risk for f in self.findings):
            return 100
        dmca_fail = 35 * sum(1 for f in self.findings if f.category == "dmca" and f.severity == "FAIL")
        dmca_warn = 15 * sum(1 for f in self.findings if f.category == "dmca" and f.severity == "WARN")
        lic_fail = 25 * sum(1 for f in self.findings if f.category == "license" and f.severity == "FAIL")
        return min(100, dmca_fail + dmca_warn + lic_fail)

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
                }
                for s in report.default_settings
            ]
            if report.default_settings is not None
            else None
        ),
        "settings_attempted": report.settings_attempted,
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
        novel_code_pct=float(data["novel_code_pct"]) if data.get("novel_code_pct") is not None else None,
        is_mod=bool(data.get("is_mod")),
        security_capabilities=capabilities,
        dev_mode=bool(data.get("dev_mode")),
        remediation=str(data.get("remediation") or ""),
        name_scan_complete=bool(data.get("name_scan_complete", True)),
        default_settings=settings_list,
        settings_attempted=bool(data.get("settings_attempted")),
    )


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
    # - Prepend `https://` for schemeless host URLs (`github.com/a/b`, `codeberg.org/a/b`,
    #   `www.github.com/a/b`, `codefloe.com/a/b`, `radicle.network/nodes/...`, etc.).
    # - Normalize `www.github.com` / `www.gitlab.com` and strip common browser subpages
    #   (`/releases/...`, `/issues`, `/pulls`, `/commits/...`, `/blob/...`, `/actions`, `/wiki`).
    repo_token = repo_token.split("#", 1)[0].split("?", 1)[0].rstrip("/.,;)")
    if not re.match(r"^(?:https?://|radicle://|rad:)", repo_token, re.IGNORECASE):
        first_seg = repo_token.split("/", 1)[0]
        if "/" in repo_token and "." in first_seg and not first_seg.startswith("."):
            repo_token = f"https://{repo_token}"
    repo_token = re.sub(r"^https?://www\.(github\.com|gitlab\.com)/", r"https://\1/", repo_token, flags=re.IGNORECASE)
    if re.match(r"^https?://", repo_token, re.IGNORECASE) and "/nodes/" not in repo_token:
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


def format_help_embed(*, is_external_guild: bool = False) -> dict[str, Any]:
    """Build a Fluxer rich embed listing available bot commands."""
    prefix = "@Axion " if is_external_guild else ""
    fields: list[dict[str, Any]] = [
        {
            "name": "Repository Validator",
            "value": (
                f"• `{prefix}!validate [--dev] <repo>` — audit Hardware Fidelity, DMCA Risk, Line-Verified Shared LOC, and AI Deep Audit (pass `--dev` for concrete issue remediation advice; auto-detects mods/plugins where enabled).\n"
                "• **Supported hosts:** GitHub (`owner/repo`, `owner/repo@branch`), GitLab (`https://gitlab.com/...`), "
                "Forgejo/Gitea (`https://codeberg.org/owner/repo`), and Radicle (`https://radicle.network/nodes/<seed>/rad:<rid>` or `rad:<rid>`).\n"
                "• **Roles:** Helper, Moderator, Admin, Lead Dev, Veteran Tester, or bot owner."
            ),
            "inline": False,
        },
        {
            "name": "Anchor Repos (LOC Overlap)",
            "value": (
                f"• `{prefix}!anchor list` — show built-in (`Vodka`, `Larp`) and custom anchor repos.\n"
                f"• `{prefix}!anchor add [label] <repo_or_url>` — add a GitHub, GitLab, Forgejo, or Radicle anchor *(Moderator / Admin / Lead Dev)*.\n"
                f"• `{prefix}!anchor remove <label>` — remove a custom anchor *(Moderator / Admin / Lead Dev)*."
            ),
            "inline": False,
        },
    ]
    if not is_external_guild:
        fields.append(
            {
                "name": "Axion Community",
                "value": (
                    "• `!link <github_username>` — link Fluxer ↔ GitHub and mint a Contributor Kit code (best in DM).\n"
                    "• `!whoami` — show your linked GitHub account.\n"
                    "• `!mystrikes` — check your moderation strike count.\n"
                    "• Mention `@Axion` with a question to ask the Axion help-desk assistant."
                ),
                "inline": False,
            }
        )
    return {
        "author": {"name": "Axion Validator"},
        "title": "Command Reference",
        "url": "https://github.com/CaullenOmdahl/axion-fluxer-bot",
        "color": 0x3498DB,
        "fields": fields,
        "footer": {
            "text": "Open-source rubric & code: github.com/CaullenOmdahl/axion-fluxer-bot"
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
    # - Missing license -> WARN.
    # - Non-copyleft repo referencing GPL/LGPL/AGPL in manifests -> FAIL (contamination).
    # - Copyleft-licensed repo -> allowed to declare/use its own copyleft license.
    repo_is_copyleft = bool(license_spdx and _COPYLEFT_SPDX_RE.search(license_spdx))
    if not license_spdx or license_spdx.upper() in ("NONE", "NOASSERTION", "UNKNOWN"):
        report.findings.append(
            Finding(
                category="license",
                severity="WARN",
                location="LICENSE",
                detail="No standard SPDX license detected on the repository.",
            )
        )

    # 2. Tree-level DMCA / asset-policy & provenance check
    # - Known console/game/SDK/executable extensions -> FAIL (+35 each).
    # - Generic `.bin` files:
    #   * Benign UI/HUD assets (`font.bin`, `atlas.bin`, etc.) -> ignored.
    #   * `bcpack` decode tables -> WARN (+15, Microsoft).
    #   * Restricted path fingerprints (`bootrom.bin`, `bios.bin`, `captures/*.bin`) -> FAIL (+35).
    #   * Other opaque `.bin` data tables -> single grouped WARN (+15) so custom index/hash tables
    #     don't stack to a false 100/100 DMCA FAIL.
    opaque_bins: list[str] = []
    for path in tree_paths:
        lower = path.lower()
        for ext in _SUSPICIOUS_ASSET_EXTS:
            if lower.endswith(ext):
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="FAIL",
                        location=path,
                        detail=f"Tracked proprietary/binary/capture asset (`{ext}`).",
                    )
                )
                break
        else:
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

            # Skip clean-room HLE/loader source files (e.g. `acphal.rs`, `bcpack_tables.rs`)
            # when matching path-keyword fingerprints; only flag non-source assets/headers/keys/dumps.
            is_clean_source = lower.endswith((".rs", ".py", ".ts", ".js", ".go", ".zig", ".md"))
            if (not is_clean_source) and _SUSPICIOUS_PATH_RE.search(path):
                is_bcpack_path = "bcpack" in lower
                report.findings.append(
                    Finding(
                        category="dmca",
                        severity="WARN" if is_bcpack_path else "FAIL",
                        location=path,
                        detail=(
                            "Tracked BCPack decode table (Microsoft; WARN-only)."
                            if is_bcpack_path
                            else "Path matches restricted SDK/key/capture/codename fingerprint."
                        ),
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

    # 3. Content-level checks (copyleft deps, downscaling/FPS cheats, framegen defaults)
    for path, text in file_contents.items():
        lower = path.lower()
        is_manifest = lower.endswith(("cargo.toml", "package.json", "pyproject.toml"))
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

    report.security_capabilities = detect_security_capabilities(tree_paths, file_contents)
    return report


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

    # 1. License hygiene
    repo_is_copyleft = bool(license_spdx and _COPYLEFT_SPDX_RE.search(license_spdx))
    if not license_spdx or license_spdx.upper() in ("NONE", "NOASSERTION", "UNKNOWN"):
        report.findings.append(
            Finding(
                category="license",
                severity="WARN",
                location="LICENSE",
                detail="No standard SPDX license detected on the repository.",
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

    report.security_capabilities = detect_security_capabilities(tree_paths, file_contents)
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
    r"\b(?:larp|vodka|boxon|darner|yotikz|clancy|vcrr|bogdy|vx|omega)_",
    re.IGNORECASE,
)


def _normalize_path(path: str) -> str:
    """Normalize nested prefixes & crate/app renames (e.g. `third_party/runner/crates/darner-hle/...`
    -> `crates/<pkg>-hle/...`) so vendored or renamed forks still match structural file layout."""
    return _CRATE_PREFIX_RE.sub(r"\1<pkg>-", path.lower())


def clean_line_counts(text: str) -> Counter[str]:
    """Count meaningful source lines, with known fork prefixes normalized."""
    counts: Counter[str] = Counter()
    for raw in text.splitlines():
        s = raw.strip()
        if not s or len(s) < 6 or s.startswith(("//", "#", "/*", "*", "*/")):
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
        src_blobs = [(p, s, max(1, sz)) for p, s, sz in target_source_blobs if _is_source_file(p)]
        if not src_blobs:
            return []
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
) -> None:
    """Score the picture quality a fresh launch starts with. Mods have no fidelity score."""
    if report.is_mod or report.source_files == 0:
        return
    report.settings_attempted = True
    previous_settings = None
    if previous_report is not None and previous_report.default_settings is not None:
        previous_settings = previous_report.default_settings
    report.default_settings = await default_settings.read_defaults(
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
    for setting in report.default_settings or []:
        if setting.points:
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
            detail=f"Names the commercial game: {sample}{more}.",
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
    elif cap_names and (report.is_mod or "Prebuilt Binaries" in cap_names):
        cap_list = ", ".join(f"**{n}**" for n in cap_names)
        trust_note = (
            "Runs unsandboxed with your full OS user permissions; prebuilt releases cannot be verified against source — build from source or only run if you trust the dev and their GitHub account."
            if ("Native DLL/ASI" in cap_names or "Memory / Hooks" in cap_names or "Prebuilt Binaries" in cap_names)
            else "Runs unsandboxed under your user account — review scripts/network calls before running."
        )
        bullets.append(f"• **Security & Trust:** {cap_list}. No active malware found in sampled source. {trust_note}")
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

    if report.fidelity_unverified:
        bullets.append(f"• **Fidelity not scored:** {report.fidelity_unverified[0].lower()}{report.fidelity_unverified[1:]}.")

    if not bullets:
        if report.is_mod:
            return "Clean — no security threats, high-privilege hooks, or DMCA red flags detected in sampled files."
        return "Looks clean — no copyrighted assets, license conflicts, downscaling tricks, or frame-gen defaults found."

    return "\n".join(bullets)


def format_validation_embed(report: ValidationReport) -> dict[str, Any]:
    """Build a polished, color-coded Fluxer rich embed with an ELI5 summary."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).isoformat()
    if report.error:
        if report.is_mod:
            return {
                "author": {"name": "Axion Validator"},
                "title": f"🚫 Mod Scan Disabled — {report.repo}",
                "description": report.error,
                "color": 0xE67E22,
                "timestamp": now_iso,
                "footer": {"text": "Runner Audits Only"},
            }
        return {
            "author": {"name": "Axion Validator"},
            "title": f"🔴 Validation Error — {report.repo}",
            "description": report.error,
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
            {
                "name": "ELI5 Summary",
                "value": _eli5_summary(report),
                "inline": False,
            },
        ]
        if report.deep and report.deep_summary:
            fields.append({
                "name": "Deep Audit (AI)",
                "value": report.deep_summary[:1000],
                "inline": False,
            })
        if report.dev_mode and report.remediation:
            fields.append({
                "name": "Remediation Advice (--dev)",
                "value": report.remediation[:1000],
                "inline": False,
            })
        dev_tag = " · --dev" if report.dev_mode else ""
        mode_label = (
            f"Mod Audit (DeepSeek V4.1{dev_tag}) · {report.tree_entries} files · {report.files_scanned} sampled"
            if report.deep
            else f"Mod Audit (Deterministic v1{dev_tag}) · {report.tree_entries} files scanned"
        )
        return {
            "author": {"name": "Axion Validator · Mod Audit"},
            "title": f"{report.repo} ({report.default_branch})",
            "url": report.url or f"https://{report.host}/{report.repo}",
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
        else f"**`{report.fidelity_score}/100`**\n{_score_bar(report.fidelity_score, invert=False)}"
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
        {
            "name": "ELI5 Summary",
            "value": _eli5_summary(report),
            "inline": False,
        },
    ]

    if report.default_settings:
        fields.append({
            "name": "Launch Quality Settings",
            "value": _settings_lines(report)[:1000],
            "inline": False,
        })

    if no_source:
        fields.append({
            "name": "Codebase Overlap",
            "value": "Unverifiable (`0` source code files — binary-only / docs repo).",
            "inline": False,
        })
    elif report.overlap_matches:
        overlap_str = " · ".join(
            f"**{label}** `{pct:.0f}%` shared LOC ({shared}/{total} src files)"
            for label, _slug, shared, total, pct in report.overlap_matches[:3]
        )
        if report.novel_code_pct is not None:
            overlap_str += f"\nEst. Novel Code: **`~{report.novel_code_pct:.0f}%`** *(deduplicated vs anchors)*"
        overlap_str += "\n*Note: compares vs HEAD + last 3 releases; older forks may share more code.*"
        fields.append({
            "name": "Codebase Overlap",
            "value": overlap_str,
            "inline": False,
        })
    elif report.tree_entries > 0:
        novel_note = (
            f" · Est. Novel Code: **`~{report.novel_code_pct:.0f}%`**"
            if report.novel_code_pct is not None
            else ""
        )
        fields.append({
            "name": "Codebase Overlap",
            "value": (
                f"Original / `<5%` shared source LOC vs configured anchors or advertised upstream{novel_note}.\n"
                "*Note: compares vs HEAD + last 3 releases; older forks may share more code.*"
            ),
            "inline": False,
        })

    if report.deep and report.deep_summary:
        fields.append({
            "name": "Deep Audit (AI)",
            "value": report.deep_summary[:1000],
            "inline": False,
        })
    if report.dev_mode and report.remediation:
        fields.append({
            "name": "Remediation Advice (--dev)",
            "value": report.remediation[:1000],
            "inline": False,
        })

    dev_tag = " · --dev" if report.dev_mode else ""
    mode_label = (
        f"Deep Audit (DeepSeek V4.1{dev_tag}) · {report.tree_entries} files · {report.files_scanned} sampled"
        if report.deep
        else f"Deterministic Rubric v1{dev_tag} · {report.tree_entries} files scanned"
    )
    return {
        "author": {"name": "Axion Validator"},
        "title": f"{report.repo} ({report.default_branch})",
        "url": report.url or f"https://{report.host}/{report.repo}",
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
        f"Hardware Fidelity: **`{'N/A' if report.fidelity_unverified else str(report.fidelity_score) + '/100'}`** · DMCA Risk: **`{report.dmca_risk_score}/100`** · License: `{report.license_spdx}` · Tree: `{report.tree_entries}` files · Sampled: `{report.files_scanned}` files",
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

    def __init__(self, cache_store: Any = None) -> None:
        self._last_run: dict[str, float] = {}
        # Per-anchor (spec_lower, ref) cache: (fetched_at, ref_host, ref_slug, ref_branch, shas, norm_path -> orig_path)
        self._ref_cache: dict[tuple[str, str], tuple[float, str, str, str, set[str], dict[str, str]]] = {}
        # Historical snapshot refs cache: (ref_host, ref_slug) -> (fetched_at, [(tag_or_short, ref_oid), ...])
        self._snap_refs_cache: dict[tuple[str, str], tuple[float, list[tuple[str, str]]]] = {}
        # Saved fingerprints of anchors that are no longer online, by lower-case slug.
        self._snapshots: dict[str, anchor_snapshot.AnchorSnapshot | None] = {}
        # Volume-backed SQLite cache for full reports and prior-HEAD source blob maps.
        self._cache_store = cache_store

    def _result_cache_scope_tuple(
        self,
        *,
        host: str,
        repo: str,
        branch: str,
        deep: bool,
        deepseek: Any,
        extra_anchors: list[tuple[str, str]] | None,
        mode: str,
        allow_mod_scans: bool,
        dev_mode: bool,
    ) -> tuple[Any, ...]:
        """Build the stable repo/options scope shared by all HEADs of one validation config."""
        model = str(getattr(deepseek, "_model", "") or "") if deepseek is not None else ""
        enabled = bool(getattr(deepseek, "enabled", False)) if deepseek is not None else False
        anchors = tuple(sorted({(str(label).lower(), str(spec).lower()) for label, spec in (extra_anchors or [])}))
        return (
            _RESULT_CACHE_VERSION,
            host.lower(),
            repo.lower(),
            branch,
            bool(deep),
            str(mode),
            bool(allow_mod_scans),
            bool(dev_mode),
            anchors,
            (model, enabled),
        )

    def _result_cache_ids(
        self,
        *,
        head_sha: str,
        host: str,
        repo: str,
        branch: str,
        deep: bool,
        deepseek: Any,
        extra_anchors: list[tuple[str, str]] | None,
        mode: str,
        allow_mod_scans: bool,
        dev_mode: bool,
    ) -> tuple[str, str]:
        """Return `(exact_head_key, repo_scope_key)` for the SQLite cache."""
        scope = self._result_cache_scope_tuple(
            host=host,
            repo=repo,
            branch=branch,
            deep=deep,
            deepseek=deepseek,
            extra_anchors=extra_anchors,
            mode=mode,
            allow_mod_scans=allow_mod_scans,
            dev_mode=dev_mode,
        )
        scope_key = json.dumps(scope, separators=(",", ":"), ensure_ascii=False)
        cache_key = json.dumps([*scope, head_sha.lower()], separators=(",", ":"), ensure_ascii=False)
        return cache_key, scope_key

    @staticmethod
    def _decode_cached_payload(payload: str) -> tuple[ValidationReport, dict[str, str]] | None:
        """Decode one cached payload into `(report, source_path -> blob_sha)`."""
        try:
            data = json.loads(payload)
            if not isinstance(data, dict):
                return None
            report = _validation_report_from_dict(data.get("report") or {})
            source_shas: dict[str, str] = {}
            for item in data.get("source_blobs") or []:
                if isinstance(item, list) and len(item) >= 2:
                    source_shas[str(item[0])] = str(item[1])
            return report, source_shas
        except Exception as exc:
            logger.warning("Ignoring corrupt validation cache payload: %s", exc)
            return None

    def _cached_validation(self, cache_key: str) -> tuple[ValidationReport, dict[str, str]] | None:
        """Return a cached report + file map when still fresh; misses on expiry or corrupt rows."""
        if self._cache_store is None or not hasattr(self._cache_store, "get_validation_cache"):
            return None
        try:
            row = self._cache_store.get_validation_cache(cache_key)
        except Exception as exc:
            logger.warning("Validation cache read failed: %s", exc)
            return None
        if not row:
            return None
        stored_at, payload = row
        if (time.time() - stored_at) >= _RESULT_CACHE_TTL_SECONDS:
            return None
        return self._decode_cached_payload(payload)

    def _latest_validation_baseline(
        self, scope_key: str, current_head: str
    ) -> tuple[str, ValidationReport, dict[str, str]] | None:
        """Return `(prior_head, report, file_map)` for the latest cached prior HEAD in this scope."""
        if self._cache_store is None or not hasattr(self._cache_store, "get_latest_validation_cache"):
            return None
        try:
            row = self._cache_store.get_latest_validation_cache(
                scope_key,
                exclude_head_sha=current_head.lower(),
                min_stored_at=int(time.time() - _RESULT_CACHE_BASELINE_TTL_SECONDS),
            )
        except Exception as exc:
            logger.warning("Validation baseline read failed: %s", exc)
            return None
        if not row:
            return None
        prior_head, _stored_at, payload = row
        decoded = self._decode_cached_payload(payload)
        if decoded is None:
            return None
        return prior_head, decoded[0], decoded[1]

    @staticmethod
    def _changed_source_paths(source_blobs: list[tuple[str, str, int]], previous_shas: dict[str, str]) -> list[str]:
        """Existing source paths whose Git blob SHA differs from the prior HEAD snapshot."""
        return sorted(
            path for path, sha, _size in source_blobs
            if not sha or previous_shas.get(path) != sha
        )

    def _remember_validation(
        self,
        cache_key: str,
        scope_key: str,
        *,
        host: str,
        repo: str,
        branch: str,
        head_sha: str,
        report: ValidationReport,
        source_blobs: list[tuple[str, str, int]],
    ) -> None:
        """Persist one successful report and its source blob map in the bounded SQLite cache."""
        if report.error or self._cache_store is None or not hasattr(self._cache_store, "put_validation_cache"):
            return
        payload = json.dumps(
            {
                "report": _validation_report_to_dict(report),
                "source_blobs": [[str(p), str(s), int(sz)] for p, s, sz in source_blobs],
            },
            separators=(",", ":"),
            ensure_ascii=False,
        )
        try:
            self._cache_store.put_validation_cache(
                cache_key=cache_key,
                scope_key=scope_key,
                host=host.lower(),
                repo=repo.lower(),
                branch=branch,
                head_sha=head_sha.lower(),
                payload=payload,
                stored_at=int(time.time()),
                ttl_seconds=_RESULT_CACHE_BASELINE_TTL_SECONDS,
                max_entries=_RESULT_CACHE_MAX_ENTRIES,
            )
        except Exception as exc:
            logger.warning("Validation cache write failed: %s", exc)

    async def _resolve_head_sha(
        self,
        client: httpx.AsyncClient,
        *,
        host: str,
        slug: str,
        branch: str,
        is_github: bool,
        is_gitlab: bool = False,
    ) -> str:
        """Resolve the current commit SHA for `branch` on GitHub, GitLab, or Forgejo/Gitea.

        Returns an empty string when the host cannot resolve the ref; callers then skip caching
        rather than failing the validation run.
        """
        try:
            if is_github:
                resp = await client.get(
                    f"https://api.github.com/repos/{slug}/commits",
                    params={"sha": branch, "per_page": "1"},
                )
            elif is_gitlab:
                resp = await client.get(
                    f"https://{host}/api/v4/projects/{quote(slug, safe='')}/repository/commits",
                    params={"ref_name": branch, "per_page": "1"},
                )
            else:
                resp = await client.get(
                    f"https://{host}/api/v1/repos/{slug}/commits",
                    params={"sha": branch, "limit": "1"},
                )
            if resp.status_code != 200:
                return ""
            data = resp.json()
            if isinstance(data, list) and data and isinstance(data[0], dict):
                return str(data[0].get("sha") or data[0].get("id") or "")
            if isinstance(data, dict):
                return str(data.get("sha") or data.get("id") or "")
        except Exception as exc:
            logger.debug("HEAD lookup failed for %s/%s@%s: %s", host, slug, branch, exc)
        return ""

    async def _list_historical_anchor_refs(
        self, client: httpx.AsyncClient, ref_host: str, ref_slug: str, current_ref: str
    ) -> list[tuple[str, str]]:
        """Return up to 3 older release tags or commit checkpoints for version-drift matching (6h TTL)."""
        key = (ref_host.lower(), ref_slug.lower())
        now = time.monotonic()
        cached = self._snap_refs_cache.get(key)
        if cached and (now - cached[0]) < _REF_CACHE_TTL_SECONDS:
            return cached[1]

        snaps: list[tuple[str, str]] = []
        try:
            if ref_host.startswith("radicle://"):
                seed = ref_host[len("radicle://"):]
                r = await client.get(
                    f"https://{seed}/api/v1/repos/{ref_slug}/commits",
                    params={"perPage": "30"},
                    headers={"Accept": "application/json"},
                )
                if r.status_code == 200 and isinstance(r.json(), list):
                    commits = [c for c in r.json() if isinstance(c, dict) and c.get("id") and c["id"] != current_ref]
                    # Prefer commits whose summary looks like a version/release (`0.x`, `v0.x`, `release`)
                    rel_re = re.compile(r"\b(?:v?\d+\.\d+(?:\.\d+)?|release)\b", re.IGNORECASE)
                    rel_picks = [
                        (f"@{c['id'][:7]}", str(c["id"]))
                        for c in commits
                        if rel_re.search(str(c.get("summary") or ""))
                    ]
                    if rel_picks:
                        snaps = rel_picks[:3]
                    else:
                        for idx in (4, 12, 24):
                            if idx < len(commits):
                                cid = str(commits[idx]["id"])
                                snaps.append((f"@{cid[:7]}", cid))
            elif ref_host == "github.com":
                gh_h = {"Accept": "application/vnd.github+json", "User-Agent": "axion-fluxer-bot-validator/1.0"}
                tr = await client.get(f"https://api.github.com/repos/{ref_slug}/tags", params={"per_page": "8"}, headers=gh_h)
                if tr.status_code == 200 and isinstance(tr.json(), list) and tr.json():
                    for t in tr.json()[:4]:
                        name = str(t.get("name") or "")
                        if name and name != current_ref:
                            snaps.append((name, name))
                    snaps = snaps[:3]
                else:
                    cr = await client.get(f"https://api.github.com/repos/{ref_slug}/commits", params={"per_page": "40"}, headers=gh_h)
                    if cr.status_code == 200 and isinstance(cr.json(), list):
                        commits = cr.json()
                        for idx in (10, 22, 35):
                            if idx < len(commits) and isinstance(commits[idx], dict) and commits[idx].get("sha"):
                                sha = str(commits[idx]["sha"])
                                snaps.append((f"@{sha[:7]}", sha))
            elif _is_gitlab_host(ref_host):
                enc = quote(ref_slug, safe="")
                tr = await client.get(f"https://{ref_host}/api/v4/projects/{enc}/repository/tags", params={"per_page": "6"}, headers={"Accept": "application/json"})
                if tr.status_code == 200 and isinstance(tr.json(), list) and tr.json():
                    for t in tr.json()[:3]:
                        name = str(t.get("name") or "")
                        if name and name != current_ref:
                            snaps.append((name, name))
            else:
                # Forgejo / Gitea
                tr = await client.get(f"https://{ref_host}/api/v1/repos/{ref_slug}/tags", params={"limit": "6"}, headers={"Accept": "application/json"})
                if tr.status_code == 200 and isinstance(tr.json(), list) and tr.json():
                    for t in tr.json()[:3]:
                        name = str(t.get("name") or "")
                        if name and name != current_ref:
                            snaps.append((name, name))
        except Exception as exc:
            logger.debug("Snapshot ref lookup failed for %s/%s: %s", ref_host, ref_slug, exc)

        self._snap_refs_cache[key] = (now, snaps)
        return snaps

    async def _fetch_single_anchor_tree(
        self, client: httpx.AsyncClient, ref_spec: str, *, ref_override: str = ""
    ) -> tuple[str, str, str, set[str], dict[str, str]] | None:
        """Fetch `(ref_host, ref_slug, ref_branch, shas, norm_map)` for GitHub, Forgejo, GitLab, or Radicle."""
        # 1. Radicle (`radicle://<seed>/rad:<rid>`)
        rad_m = _RADICLE_SPEC_RE.match(ref_spec) or _RADICLE_APP_RE.match(ref_spec) or _RADICLE_SEED_RE.match(ref_spec)
        if rad_m:
            seed = rad_m.group(1).lower()
            rid = rad_m.group(2)
            head_oid = ref_override
            if not head_oid:
                meta_r = await client.get(f"https://{seed}/api/v1/repos/{rid}", headers={"Accept": "application/json"})
                if meta_r.status_code != 200:
                    return None
                meta = meta_r.json()
                proj = (meta.get("payloads") or {}).get("xyz.radicle.project") or {}
                head_oid = str((proj.get("meta") or {}).get("head") or "")
            if not head_oid:
                return None
            shas: set[str] = set()
            norm_map: dict[str, str] = {}
            sem = asyncio.Semaphore(24)
            queue: list[str] = [""]
            visited = 0
            skip_dirs = frozenset({".git", "node_modules", "target", ".venv", "venv"})

            def _prio(p: str) -> tuple[int, int, str]:
                lo = p.lower()
                if lo in ("crates", "apps", "src", "mods") or lo.startswith(("crates/", "apps/", "src/", "mods/")):
                    return (0, lo.count("/"), lo)
                return (1, lo.count("/"), lo)

            async def _dir(d: str) -> list[dict[str, Any]]:
                u = f"https://{seed}/api/v1/repos/{rid}/tree/{head_oid}/{d}" if d else f"https://{seed}/api/v1/repos/{rid}/tree/{head_oid}/"
                async with sem:
                    try:
                        r = await client.get(u, headers={"Accept": "application/json"})
                        if r.status_code == 200:
                            e = r.json().get("entries")
                            return e if isinstance(e, list) else []
                    except Exception:
                        pass
                return []

            while queue and visited < _RADICLE_MAX_TREE_DIRS:
                queue.sort(key=_prio)
                batch = queue[: min(24, _RADICLE_MAX_TREE_DIRS - visited)]
                queue = queue[len(batch):]
                visited += len(batch)
                for entries in await asyncio.gather(*(_dir(d) for d in batch)):
                    for item in entries:
                        if not isinstance(item, dict) or not item.get("path"):
                            continue
                        p = str(item["path"])
                        if item.get("kind") == "tree":
                            if p.rsplit("/", 1)[-1].lower() not in skip_dirs:
                                queue.append(p)
                        elif item.get("kind") == "blob":
                            if item.get("oid"):
                                shas.add(str(item["oid"]))
                            norm_map.setdefault(_normalize_path(p), p)
            return (f"radicle://{seed}", rid, head_oid, shas, norm_map) if (shas or norm_map) else None

        # 2. GitLab (`https://gitlab.com/...`)
        gl_m = _GITLAB_URL_RE.match(ref_spec)
        if gl_m and (_is_gitlab_host(gl_m.group(1)) or gl_m.group(2).count("/") >= 2):
            host = gl_m.group(1).lower()
            slug = gl_m.group(2).rstrip("/")
            enc = quote(slug, safe="")
            branch = ref_override
            if not branch:
                mr = await client.get(f"https://{host}/api/v4/projects/{enc}", headers={"Accept": "application/json"})
                if mr.status_code != 200:
                    return None
                branch = str(mr.json().get("default_branch") or "main")
            shas, norm_map = set(), {}
            for page in range(1, 8):
                tr = await client.get(
                    f"https://{host}/api/v4/projects/{enc}/repository/tree",
                    params={"ref": branch, "recursive": "true", "per_page": "100", "page": str(page)},
                    headers={"Accept": "application/json"},
                )
                if tr.status_code != 200:
                    break
                items = tr.json()
                if not isinstance(items, list) or not items:
                    break
                for item in items:
                    if isinstance(item, dict) and item.get("type") == "blob" and item.get("path"):
                        p = str(item["path"])
                        if item.get("id"):
                            shas.add(str(item["id"]))
                        norm_map.setdefault(_normalize_path(p), p)
                if len(items) < 100:
                    break
            return (host, slug, branch, shas, norm_map) if (shas or norm_map) else None

        # 3. Forgejo / Gitea (`https://<host>/<owner>/<repo>`)
        custom_m = _CUSTOM_HOST_RE.match(ref_spec)
        if custom_m and custom_m.group(1).lower() != "github.com":
            host = custom_m.group(1).lower()
            slug = custom_m.group(2).rstrip("/")
            branch = ref_override
            if not branch:
                mr = await client.get(f"https://{host}/api/v1/repos/{slug}", headers={"Accept": "application/json"})
                if mr.status_code != 200:
                    return None
                branch = str(mr.json().get("default_branch") or "main")
            shas, norm_map = set(), {}
            for page in range(1, _FORGEJO_MAX_TREE_PAGES + 1):
                params: dict[str, str] = {"recursive": "1"}
                if page > 1:
                    params["page"] = str(page)
                tr = await client.get(
                    f"https://{host}/api/v1/repos/{slug}/git/trees/{branch}",
                    params=params,
                    headers={"Accept": "application/json"},
                )
                if tr.status_code != 200:
                    break
                data = tr.json()
                items = data.get("tree") or []
                if not items:
                    break
                for item in items:
                    if isinstance(item, dict) and item.get("type") == "blob" and item.get("path"):
                        p = str(item["path"])
                        if item.get("sha"):
                            shas.add(str(item["sha"]))
                        norm_map.setdefault(_normalize_path(p), p)
                if not data.get("truncated"):
                    break
            return (host, slug, branch, shas, norm_map) if (shas or norm_map) else None

        # 4. GitHub (`owner/repo`)
        target_ref = ref_override or "HEAD"
        resp = await client.get(
            f"https://api.github.com/repos/{ref_spec}/git/trees/{target_ref}",
            params={"recursive": "1"},
            headers={"Accept": "application/vnd.github+json", "User-Agent": "axion-fluxer-bot-validator/1.0"},
        )
        if resp.status_code != 200:
            return None
        shas, norm_map = set(), {}
        for item in (resp.json().get("tree") or []):
            if isinstance(item, dict) and item.get("type") == "blob":
                if item.get("sha"):
                    shas.add(str(item["sha"]))
                if item.get("path"):
                    orig = str(item["path"])
                    norm_map.setdefault(_normalize_path(orig), orig)
        return ("github.com", ref_spec, target_ref, shas, norm_map) if (shas or norm_map) else None

    async def _get_cached_anchor_tree(
        self, client: httpx.AsyncClient, ref_spec: str, *, ref_override: str = ""
    ) -> tuple[str, str, str, set[str], dict[str, str]] | None:
        key = (ref_spec.lower(), ref_override)
        now = time.monotonic()
        cached = self._ref_cache.get(key)
        if cached and (now - cached[0]) < _REF_CACHE_TTL_SECONDS:
            return (cached[1], cached[2], cached[3], cached[4], cached[5])
        try:
            fetched = await self._fetch_single_anchor_tree(client, ref_spec, ref_override=ref_override)
            if fetched is not None:
                self._ref_cache[key] = (now, *fetched)
                return fetched
        except Exception as exc:
            logger.debug("Skipped reference tree %s@%s: %s", ref_spec, ref_override or "HEAD", exc)
            if cached:
                return (cached[1], cached[2], cached[3], cached[4], cached[5])
        # The live repository is gone or blocked: compare with our saved fingerprints instead.
        # Only for the current version; a snapshot has no older releases.
        if not ref_override:
            snapshot = self._snapshot(ref_spec)
            if snapshot is not None:
                norm_map: dict[str, str] = {}
                for path in snapshot.paths:
                    norm_map.setdefault(_normalize_path(path), path)
                tree = (anchor_snapshot.SNAPSHOT_HOST, ref_spec, snapshot.commit, snapshot.shas, norm_map)
                self._ref_cache[key] = (now, *tree)
                return tree
        return None

    def _snapshot(self, slug: str) -> anchor_snapshot.AnchorSnapshot | None:
        """Load a saved anchor once and keep it for the life of the process."""
        key = slug.lower()
        if key not in self._snapshots:
            self._snapshots[key] = anchor_snapshot.load(slug)
        return self._snapshots[key]

    async def _get_reference_trees(
        self,
        client: httpx.AsyncClient,
        extra_anchors: list[tuple[str, str]] | None = None,
    ) -> dict[str, tuple[str, str, str, set[str], dict[str, str]]]:
        """Fetch and cache Git blob SHAs + normalized-path maps for built-in + custom anchor repos (6h TTL)."""
        anchors: list[tuple[str, str]] = list(REFERENCE_REPOS)
        seen_labels = {lbl.lower() for lbl, _ in anchors}
        for label, slug in (extra_anchors or []):
            if label.lower() not in seen_labels:
                anchors.append((label, slug))
                seen_labels.add(label.lower())

        result: dict[str, tuple[str, str, str, set[str], dict[str, str]]] = {}
        for label, ref_spec in anchors:
            fetched = await self._get_cached_anchor_tree(client, ref_spec)
            if fetched is not None:
                result[label] = fetched
        return result

    async def _compute_line_verified_overlap(
        self,
        client: httpx.AsyncClient,
        target_host: str,
        target_slug: str,
        target_branch: str,
        source_blobs: list[tuple[str, str, int]],
        ref_trees: dict[str, tuple[str, str, str, set[str], dict[str, str]]],
        *,
        min_pct: float = 5.0,
        target_raw_url_fn: Callable[[str], str] | None = None,
    ) -> tuple[list[tuple[str, str, int, int, float]], float | None]:
        """Compute per-anchor line-verified shared LOC% and deduplicated novel code %.

        - Exact Git blob-SHA matches count as 100% shared without downloading.
        - Path-matched (or unique-basename moved) files with different SHAs have their top-40
          largest files fetched in parallel and line-diffed (`line_overlap_ratio`).
        - Deduplicated novel code % takes the per-file max shared ratio across ALL anchors
          (preventing double-counting when a repo vendors multiple anchors).
        """
        src_blobs = [(p, s, max(1, sz)) for p, s, sz in source_blobs if _is_source_file(p)]
        if not src_blobs:
            return [], None

        total_files = len(src_blobs)
        total_bytes = sum(sz for _, _, sz in src_blobs)
        target_lower = target_slug.lower()
        target_is_gh = target_host == "github.com"

        async def _fetch_raw(host: str, slug: str, branch: str, path: str, *, is_target: bool = False) -> str:
            if is_target and target_raw_url_fn is not None:
                url = target_raw_url_fn(path)
            elif host.startswith("radicle://"):
                seed = host[len("radicle://"):]
                url = f"https://{seed}/raw/{slug}/{branch}/{path}"
            elif host == "github.com":
                url = f"https://raw.githubusercontent.com/{slug}/{branch}/{path}"
            elif _is_gitlab_host(host):
                url = f"https://{host}/api/v4/projects/{quote(slug, safe='')}/repository/files/{quote(path, safe='')}/raw?ref={quote(branch, safe='')}"
            else:
                url = f"https://{host}/{slug}/raw/branch/{branch}/{path}"
            try:
                r = await client.get(url)
                if r.status_code == 200:
                    return r.text[:1_048_576]
            except Exception:
                pass
            return ""

        # Generic basenames that should NOT be used for moved-file basename fallback
        generic_names = frozenset({
            "mod.rs", "lib.rs", "main.rs", "build.rs", "config.rs", "settings.rs",
            "types.rs", "utils.rs", "util.rs", "error.rs", "errors.rs", "tests.rs",
            "index.ts", "index.js", "app.rs", "state.rs", "init.py", "__init__.py",
        })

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

        # Cache fetched target files across multiple reference comparisons
        target_text_cache: dict[str, str] = {}
        # Deduplicated per-file max shared ratio across all anchors (for Est. Novel Code %)
        best_file_shared: dict[str, float] = {}
        matches: list[tuple[str, str, int, int, float]] = []

        for label, (ref_host, ref_slug, ref_branch, ref_shas, ref_norm_map) in ref_trees.items():
            if ref_slug.lower() == target_lower:
                continue

            # Version-drift check: if target has substantial path overlap with this anchor but
            # <80% exact SHA matches against HEAD, check up to 3 cached older snapshots and lock
            # onto whichever snapshot has the highest exact Git blob-SHA match count.
            head_exact = sum(1 for _, sha, _ in src_blobs if sha and sha in ref_shas)
            head_path = sum(1 for p, sha, _ in src_blobs if not (sha and sha in ref_shas) and _normalize_path(p) in ref_norm_map)
            display_label = label
            if ref_host != anchor_snapshot.SNAPSHOT_HOST and (head_exact + head_path) >= 20 and head_exact < 0.80 * (head_exact + head_path):
                ref_spec = (
                    f"{ref_host}/{ref_slug}"
                    if ref_host.startswith("radicle://")
                    else (ref_slug if ref_host == "github.com" else f"https://{ref_host}/{ref_slug}")
                )
                hist_refs = await self._list_historical_anchor_refs(client, ref_host, ref_slug, ref_branch)
                best_exact = head_exact
                for snap_tag, snap_oid in hist_refs:
                    cand = await self._get_cached_anchor_tree(client, ref_spec, ref_override=snap_oid)
                    if cand is None:
                        continue
                    c_exact = sum(1 for _, sha, _ in src_blobs if sha and sha in cand[3])
                    if c_exact > best_exact:
                        best_exact = c_exact
                        ref_host, ref_slug, ref_branch, ref_shas, ref_norm_map = cand
                        display_label = f"{label} ({snap_tag})"

            uniq_base = _unique_basenames(ref_norm_map)
            exact_bytes = 0
            exact_files = 0
            modified: list[tuple[str, str, int]] = []  # (target_path, ref_path, size)

            for path, sha, sz in src_blobs:
                if sha and sha in ref_shas:
                    exact_bytes += sz
                    exact_files += 1
                    best_file_shared[path] = 1.0
                else:
                    ref_orig = ref_norm_map.get(_normalize_path(path))
                    if not ref_orig:
                        ref_orig = uniq_base.get(path.rsplit("/", 1)[-1].lower())
                    if ref_orig:
                        modified.append((path, ref_orig, sz))

            # Sample top 40 largest modified path-matched files in parallel for accurate line diffing
            modified.sort(key=lambda x: -x[2])
            sampled = modified[:40]
            rest = modified[40:]

            sampled_shared_bytes = 0.0
            sampled_total_bytes = 0
            if sampled:
                diff_sem = asyncio.Semaphore(12)

                async def _pair_ratio(t_path: str, r_path: str, sz: int) -> tuple[str, float, int]:
                    async with diff_sem:
                        if t_path not in target_text_cache:
                            target_text_cache[t_path] = await _fetch_raw(
                                target_host, target_slug, target_branch, t_path, is_target=True
                            )
                        t_txt = target_text_cache[t_path]
                        if ref_host == anchor_snapshot.SNAPSHOT_HOST:
                            snapshot = self._snapshot(ref_slug)
                            if not t_txt or snapshot is None:
                                return (t_path, 0.0, sz)
                            hashed: Counter[str] = Counter()
                            for line, count in clean_line_counts(t_txt).items():
                                hashed[anchor_snapshot.line_key(line)] += count
                            return (t_path, _shared_line_ratio(hashed, snapshot.line_counts(r_path)), sz)
                        r_txt = await _fetch_raw(ref_host, ref_slug, ref_branch, r_path)
                    if not t_txt or not r_txt:
                        return (t_path, 0.0, sz)
                    return (t_path, line_overlap_ratio(t_txt, r_txt), sz)

                results = await asyncio.gather(*(_pair_ratio(tp, rp, sz) for tp, rp, sz in sampled))
                for t_path, ratio, sz in results:
                    sampled_shared_bytes += ratio * sz
                    sampled_total_bytes += sz
                    if ratio > best_file_shared.get(t_path, 0.0):
                        best_file_shared[t_path] = ratio

            avg_mod_ratio = (sampled_shared_bytes / sampled_total_bytes) if sampled_total_bytes else 0.0
            for t_path, _, _ in rest:
                if avg_mod_ratio > best_file_shared.get(t_path, 0.0):
                    best_file_shared[t_path] = avg_mod_ratio
            rest_shared_bytes = sum(sz for _, _, sz in rest) * avg_mod_ratio
            total_shared_bytes = exact_bytes + sampled_shared_bytes + rest_shared_bytes
            pct = (100.0 * total_shared_bytes) / total_bytes if total_bytes else 0.0
            shared_files = exact_files + len(modified)
            if pct >= min_pct:
                matches.append((label, ref_slug, shared_files, total_files, pct))

        matches.sort(key=lambda item: (-item[4], item[0]))
        union_shared_bytes = sum(sz * best_file_shared.get(p, 0.0) for p, _, sz in src_blobs)
        novel_pct = max(0.0, min(100.0, 100.0 * (1.0 - (union_shared_bytes / total_bytes)))) if total_bytes else None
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
    ) -> ValidationReport:
        """Fetch public metadata/tree/key files and run Axion's validation rules."""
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
        rad_m = (
            _RADICLE_SPEC_RE.match(repo_slug)
            or _RADICLE_APP_RE.match(repo_slug)
            or _RADICLE_SEED_RE.match(repo_slug)
        )
        if rad_m:
            return await self._validate_radicle(
                seed_host=rad_m.group(1).lower(),
                rid=rad_m.group(2),
                requested_ref=(rad_m.group(3) or "").strip("/"),
                deep=deep,
                deepseek=deepseek,
                extra_anchors=extra_anchors,
                mode=mode,
                allow_mod_scans=allow_mod_scans,
                dev_mode=dev_mode,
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
                )
        else:
            gh_m = _GH_SLUG_RE.match(repo_slug)
            if gh_m:
                slug = gh_m.group(1).rstrip("/")
                requested_branch = (gh_m.group(2) or "").strip("/")
                if slug.endswith(".git"):
                    slug = slug[:-4]
        is_github = host == "github.com"

        # INVARIANT (public-only-validation): never send Authorization headers.
        headers = {
            "Accept": "application/vnd.github+json" if is_github else "application/json",
            "User-Agent": "axion-fluxer-bot-validator/1.0",
        }
        api_repo_url = (
            f"https://api.github.com/repos/{slug}"
            if is_github
            else f"https://{host}/api/v1/repos/{slug}"
        )
        cache_key: str | None = None
        scope_key: str | None = None
        head_sha = ""
        baseline: tuple[str, ValidationReport, dict[str, str]] | None = None
        changed_paths: list[str] = []
        async with httpx.AsyncClient(timeout=15.0, headers=headers) as client:
            meta_resp = await client.get(api_repo_url)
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
                )
                if not gl_probe.error or "not found" not in gl_probe.error.lower():
                    return gl_probe
            if meta_resp.status_code == 404:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error="Repository not found or is private (only public repositories can be validated).",
                )
            if meta_resp.status_code == 403:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error=f"{host} public API rate limit reached; try again shortly.",
                )
            if meta_resp.status_code >= 400:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error=f"{host} API returned HTTP {meta_resp.status_code}.",
                )

            meta: dict[str, Any] = meta_resp.json()
            if meta.get("private") is True:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host,
                    error="Private repositories are never audited.",
                )

            default_branch = requested_branch or str(meta.get("default_branch") or "main")
            lic = meta.get("license")
            if isinstance(lic, dict):
                license_spdx = str(lic.get("spdx_id") or lic.get("key") or "NONE")
            elif isinstance(lic, str) and lic.strip():
                license_spdx = lic.strip()
            else:
                license_spdx = "NONE"

            head_sha = await self._resolve_head_sha(
                client, host=host, slug=slug, branch=default_branch, is_github=is_github
            )
            if head_sha:
                cache_key, scope_key = self._result_cache_ids(
                    host=host,
                    repo=slug,
                    branch=default_branch,
                    head_sha=head_sha,
                    deep=deep,
                    deepseek=deepseek,
                    extra_anchors=extra_anchors,
                    mode=mode,
                    allow_mod_scans=allow_mod_scans,
                    dev_mode=dev_mode,
                )
                cached = self._cached_validation(cache_key)
                if cached is not None:
                    logger.info("Validation cache hit for %s@%s (%s)", slug, default_branch, head_sha[:12])
                    return cached[0]

            async def _fetch_tree(branch_name: str) -> tuple[list[str], set[str], list[tuple[str, str, int]]]:
                t_url = (
                    f"https://api.github.com/repos/{slug}/git/trees/{branch_name}"
                    if is_github
                    else f"https://{host}/api/v1/repos/{slug}/git/trees/{branch_name}"
                )
                t_paths: list[str] = []
                t_shas: set[str] = set()
                t_src: list[tuple[str, str, int]] = []
                max_pages = 1 if is_github else _FORGEJO_MAX_TREE_PAGES
                for page in range(1, max_pages + 1):
                    params: dict[str, str] = {"recursive": "1"}
                    if not is_github and page > 1:
                        params["page"] = str(page)
                    t_resp = await client.get(t_url, params=params)
                    if t_resp.status_code != 200:
                        break
                    data = t_resp.json()
                    items = data.get("tree") or []
                    if not items:
                        break
                    for item in items:
                        if isinstance(item, dict) and item.get("type") == "blob" and item.get("path"):
                            p = str(item["path"])
                            s = str(item.get("sha") or "")
                            sz = int(item.get("size") or 0)
                            t_paths.append(p)
                            if s:
                                t_shas.add(s)
                            if _is_source_file(p):
                                t_src.append((p, s, sz))
                    if is_github or not data.get("truncated"):
                        break
                return t_paths, t_shas, t_src

            tree_paths, tree_shas, source_blobs = await _fetch_tree(default_branch)

            # Auto-fallback: if the default branch is just a landing page (0 source files)
            # and no explicit branch was requested, check other branches for the real source code.
            if not source_blobs and not requested_branch:
                branches_url = (
                    f"https://api.github.com/repos/{slug}/branches"
                    if is_github
                    else f"https://{host}/api/v1/repos/{slug}/branches"
                )
                try:
                    bresp = await client.get(branches_url, params={"per_page": "10"})
                    if bresp.status_code == 200 and isinstance(bresp.json(), list):
                        alt_names = [
                            str(b["name"])
                            for b in bresp.json()
                            if isinstance(b, dict) and b.get("name") and str(b["name"]) != default_branch
                        ]
                        best_branch = default_branch
                        best_tuple = (tree_paths, tree_shas, source_blobs)
                        for bname in alt_names[:5]:
                            cand = await _fetch_tree(bname)
                            if len(cand[2]) > len(best_tuple[2]):
                                best_branch = bname
                                best_tuple = cand
                        if best_branch != default_branch:
                            default_branch = best_branch
                            tree_paths, tree_shas, source_blobs = best_tuple
                            head_sha = await self._resolve_head_sha(
                                client, host=host, slug=slug, branch=default_branch, is_github=is_github
                            )
                            if head_sha:
                                cache_key, scope_key = self._result_cache_ids(
                                    host=host,
                                    repo=slug,
                                    branch=default_branch,
                                    head_sha=head_sha,
                                    deep=deep,
                                    deepseek=deepseek,
                                    extra_anchors=extra_anchors,
                                    mode=mode,
                                    allow_mod_scans=allow_mod_scans,
                                    dev_mode=dev_mode,
                                )
                                cached = self._cached_validation(cache_key)
                                if cached is not None:
                                    logger.info("Validation cache hit for %s@%s (%s)", slug, default_branch, head_sha[:12])
                                    return cached[0]
                            else:
                                cache_key = None
                                scope_key = None
                except Exception as exc:
                    logger.debug("Branch fallback check failed for %s: %s", slug, exc)

            if cache_key is not None and scope_key is not None and head_sha:
                baseline = self._latest_validation_baseline(scope_key, head_sha)
                if baseline is not None:
                    changed_paths = self._changed_source_paths(source_blobs, baseline[2])
                    logger.info(
                        "Using prior validation for %s@%s as baseline for %s (%d changed source paths)",
                        slug, baseline[0][:12], head_sha[:12], len(changed_paths),
                    )

            file_contents: dict[str, str] = {}
            fetch_sem = asyncio.Semaphore(8)

            async def _grab_file(path: str) -> None:
                raw_url = (
                    f"https://raw.githubusercontent.com/{slug}/{default_branch}/{path}"
                    if is_github
                    else f"https://{host}/{slug}/raw/branch/{default_branch}/{path}"
                )
                async with fetch_sem:
                    try:
                        fresp = await client.get(raw_url)
                        if fresp.status_code == 200:
                            file_contents[path] = fresp.text[:_MAX_FILE_BYTES]
                    except Exception as exc:
                        logger.debug("Skipped fetching %s: %s", raw_url, exc)

            await asyncio.gather(*(_grab_file(p) for p in _select_files_to_fetch(tree_paths, deep=deep)))

            is_mod = (mode == "mod") or (mode == "auto" and _is_mod_repo(tree_paths, file_contents, repo=slug))
            if is_mod and not allow_mod_scans:
                return ValidationReport(
                    repo=slug,
                    default_branch=default_branch,
                    license_spdx=license_spdx,
                    files_scanned=len(file_contents),
                    tree_entries=len(tree_paths),
                    host=host,
                    is_mod=True,
                    error=(
                        "Mod/plugin scans are disabled in this server. Axion Validator only audits full compatibility "
                        "runners here (pass `--runner` to override if this repository is a full runner)."
                    ),
                )
            overlap_matches: list[tuple[str, str, int, int, float]] = []
            novel_code_pct: float | None = None
            if not is_mod:
                ref_trees = dict(await self._get_reference_trees(client, extra_anchors=extra_anchors))

                # If this repo is an advertised fork, also compare against its upstream parent tree.
                parent_info = meta.get("parent") if isinstance(meta.get("parent"), dict) else None
                parent_slug = str(parent_info.get("full_name") or "").strip() if parent_info else ""
                if parent_slug and parent_slug.lower() not in {s.lower() for _, s, _, _, _ in ref_trees.values()}:
                    parent_branch = str(parent_info.get("default_branch") or "HEAD")
                    parent_tree_url = (
                        f"https://api.github.com/repos/{parent_slug}/git/trees/{parent_branch}"
                        if is_github
                        else f"https://{host}/api/v1/repos/{parent_slug}/git/trees/{parent_branch}"
                    )
                    try:
                        presp = await client.get(parent_tree_url, params={"recursive": "1"})
                        if presp.status_code == 200:
                            pshas: set[str] = set()
                            pnorm: dict[str, str] = {}
                            for item in (presp.json().get("tree") or []):
                                if isinstance(item, dict) and item.get("type") == "blob":
                                    if item.get("sha"):
                                        pshas.add(str(item["sha"]))
                                    if item.get("path"):
                                        orig = str(item["path"])
                                        pnorm.setdefault(_normalize_path(orig), orig)
                            if pshas or pnorm:
                                ref_trees[f"Upstream ({parent_slug})"] = (host, parent_slug, parent_branch, pshas, pnorm)
                    except Exception as exc:
                        logger.debug("Skipped parent tree %s: %s", parent_slug, exc)

                overlap_matches, novel_code_pct = await self._compute_line_verified_overlap(
                    client, host, slug, default_branch, source_blobs, ref_trees
                )

            ref_part = quote(default_branch, safe="/")
            scan = await name_scan.scan_repository(
                client,
                archive_url=(
                    f"https://codeload.github.com/{slug}/tar.gz/{ref_part}"
                    if is_github
                    else f"https://{host}/{slug}/archive/{ref_part}.tar.gz"
                ),
                raw_url=lambda path: (
                    f"https://raw.githubusercontent.com/{slug}/{ref_part}/{quote(path, safe='/')}"
                    if is_github
                    else f"https://{host}/{slug}/raw/branch/{ref_part}/{quote(path, safe='/')}"
                ),
                tree_paths=tree_paths,
                text_exts=_CODE_EXTS | _SOURCE_ONLY_EXTS,
                extra_names=(slug, str(meta.get("description") or "")),
            )

        if license_spdx == "NONE":
            license_spdx = _infer_license_from_files(file_contents)
        report = (
            scan_mod_tree_and_files(slug, default_branch, license_spdx, tree_paths, file_contents)
            if is_mod
            else scan_tree_and_files(slug, default_branch, license_spdx, tree_paths, file_contents)
        )
        report.host = host
        report.deep = deep
        report.dev_mode = dev_mode
        report.source_files = len(source_blobs)
        report.overlap_matches = overlap_matches
        report.novel_code_pct = novel_code_pct
        apply_name_scan(report, scan)
        prior_report = baseline[1] if baseline is not None else None
        prior_head = baseline[0] if baseline is not None else ""
        prior_changed = changed_paths if baseline is not None else None
        await apply_default_settings(
            report, scan, deepseek,
            previous_report=prior_report,
            previous_head=prior_head,
            changed_paths=prior_changed,
        )
        await _populate_ai_sections(
            report, file_contents, deepseek, tree_paths=tree_paths, deep=deep, dev_mode=dev_mode,
            previous_report=prior_report, previous_head=prior_head, changed_paths=prior_changed,
        )
        if cache_key is not None and scope_key is not None and head_sha:
            self._remember_validation(
                cache_key, scope_key, host=host, repo=slug, branch=default_branch,
                head_sha=head_sha, report=report, source_blobs=source_blobs,
            )
        return report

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
    ) -> ValidationReport:
        """Validate a public GitLab repository via GitLab REST API v4.

        // INVARIANT (public-only-validation): never sends PRIVATE-TOKEN or Authorization
        // headers, and rejects any project whose visibility is not `public`.
        """
        repo_url = f"https://{host}/{slug}"
        encoded_slug = quote(slug, safe="")
        headers = {
            "Accept": "application/json",
            "User-Agent": "axion-fluxer-bot-validator/1.0",
        }
        cache_key: str | None = None
        scope_key: str | None = None
        head_sha = ""
        baseline: tuple[str, ValidationReport, dict[str, str]] | None = None
        changed_paths: list[str] = []
        async with httpx.AsyncClient(timeout=15.0, headers=headers, follow_redirects=True) as client:
            meta_resp = await client.get(
                f"https://{host}/api/v4/projects/{encoded_slug}",
                params={"license": "true"},
            )
            if meta_resp.status_code == 404:
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host, url=repo_url,
                    error="Repository not found or is private (only public repositories can be validated).",
                )
            if meta_resp.status_code in (403, 429):
                return ValidationReport(
                    repo=slug, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=host, url=repo_url,
                    error=f"{host} public API rate limit reached; try again shortly.",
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

            default_branch = requested_branch or str(meta.get("default_branch") or "main")
            license_spdx = _normalize_gitlab_license(meta.get("license"))

            head_sha = await self._resolve_head_sha(
                client, host=host, slug=slug, branch=default_branch, is_github=False, is_gitlab=True
            )
            if head_sha:
                cache_key, scope_key = self._result_cache_ids(
                    host=host,
                    repo=slug,
                    branch=default_branch,
                    head_sha=head_sha,
                    deep=deep,
                    deepseek=deepseek,
                    extra_anchors=extra_anchors,
                    mode=mode,
                    allow_mod_scans=allow_mod_scans,
                    dev_mode=dev_mode,
                )
                cached = self._cached_validation(cache_key)
                if cached is not None:
                    logger.info("Validation cache hit for %s@%s (%s)", slug, default_branch, head_sha[:12])
                    return cached[0]

            async def _fetch_gl_tree(
                proj_slug: str, branch_name: str
            ) -> tuple[list[str], set[str], list[tuple[str, str, int]]]:
                enc = quote(proj_slug, safe="")
                t_url = f"https://{host}/api/v4/projects/{enc}/repository/tree"
                t_paths: list[str] = []
                t_shas: set[str] = set()
                t_src: list[tuple[str, str, int]] = []

                def _consume(items: Any) -> None:
                    if not isinstance(items, list):
                        return
                    for item in items:
                        if isinstance(item, dict) and item.get("type") == "blob" and item.get("path"):
                            p = str(item["path"])
                            s = str(item.get("id") or "")
                            t_paths.append(p)
                            if s:
                                t_shas.add(s)
                            if _is_source_file(p):
                                # GitLab tree API omits byte size; weight uniformly by file.
                                t_src.append((p, s, 1))

                first = await client.get(
                    t_url,
                    params={"ref": branch_name, "recursive": "true", "per_page": "100", "page": "1"},
                )
                if first.status_code != 200:
                    return t_paths, t_shas, t_src
                _consume(first.json())

                try:
                    total_pages = int(first.headers.get("x-total-pages") or "1")
                except ValueError:
                    total_pages = 1
                total_pages = min(total_pages, _GITLAB_MAX_TREE_PAGES)
                if total_pages > 1:
                    sem = asyncio.Semaphore(8)

                    async def _fetch_page(page_num: int) -> Any:
                        async with sem:
                            try:
                                r = await client.get(
                                    t_url,
                                    params={
                                        "ref": branch_name,
                                        "recursive": "true",
                                        "per_page": "100",
                                        "page": str(page_num),
                                    },
                                )
                                return r.json() if r.status_code == 200 else []
                            except Exception:
                                return []

                    rest_pages = await asyncio.gather(*(_fetch_page(p) for p in range(2, total_pages + 1)))
                    for page_items in rest_pages:
                        _consume(page_items)
                return t_paths, t_shas, t_src

            tree_paths, tree_shas, source_blobs = await _fetch_gl_tree(slug, default_branch)

            # Auto-fallback: if the default branch has 0 source files and no explicit branch was
            # requested, inspect other branches to locate the real source branch.
            if not source_blobs and not requested_branch:
                try:
                    bresp = await client.get(
                        f"https://{host}/api/v4/projects/{encoded_slug}/repository/branches",
                        params={"per_page": "10"},
                    )
                    if bresp.status_code == 200 and isinstance(bresp.json(), list):
                        alt_names = [
                            str(b["name"])
                            for b in bresp.json()
                            if isinstance(b, dict) and b.get("name") and str(b["name"]) != default_branch
                        ]
                        best_branch = default_branch
                        best_tuple = (tree_paths, tree_shas, source_blobs)
                        for bname in alt_names[:5]:
                            cand = await _fetch_gl_tree(slug, bname)
                            if len(cand[2]) > len(best_tuple[2]):
                                best_branch = bname
                                best_tuple = cand
                        if best_branch != default_branch:
                            default_branch = best_branch
                            tree_paths, tree_shas, source_blobs = best_tuple
                            head_sha = await self._resolve_head_sha(
                                client, host=host, slug=slug, branch=default_branch, is_github=False, is_gitlab=True
                            )
                            if head_sha:
                                cache_key, scope_key = self._result_cache_ids(
                                    host=host,
                                    repo=slug,
                                    branch=default_branch,
                                    head_sha=head_sha,
                                    deep=deep,
                                    deepseek=deepseek,
                                    extra_anchors=extra_anchors,
                                    mode=mode,
                                    allow_mod_scans=allow_mod_scans,
                                    dev_mode=dev_mode,
                                )
                                cached = self._cached_validation(cache_key)
                                if cached is not None:
                                    logger.info("Validation cache hit for %s@%s (%s)", slug, default_branch, head_sha[:12])
                                    return cached[0]
                            else:
                                cache_key = None
                                scope_key = None
                except Exception as exc:
                    logger.debug("GitLab branch fallback check failed for %s: %s", slug, exc)

            if cache_key is not None and scope_key is not None and head_sha:
                baseline = self._latest_validation_baseline(scope_key, head_sha)
                if baseline is not None:
                    changed_paths = self._changed_source_paths(source_blobs, baseline[2])
                    logger.info(
                        "Using prior validation for %s@%s as baseline for %s (%d changed source paths)",
                        slug, baseline[0][:12], head_sha[:12], len(changed_paths),
                    )

            def _gitlab_raw_url(path: str) -> str:
                return f"https://{host}/{slug}/-/raw/{default_branch}/{quote(path, safe='/')}"

            file_contents: dict[str, str] = {}
            for path in _select_files_to_fetch(tree_paths, deep=deep):
                raw_url = _gitlab_raw_url(path)
                try:
                    fresp = await client.get(raw_url)
                    if fresp.status_code == 200:
                        file_contents[path] = fresp.text[:_MAX_FILE_BYTES]
                except Exception as exc:
                    logger.debug("Skipped fetching GitLab raw %s: %s", raw_url, exc)

            is_mod = (mode == "mod") or (mode == "auto" and _is_mod_repo(tree_paths, file_contents, repo=slug))
            if is_mod and not allow_mod_scans:
                return ValidationReport(
                    repo=slug,
                    default_branch=default_branch,
                    license_spdx=license_spdx,
                    files_scanned=len(file_contents),
                    tree_entries=len(tree_paths),
                    host=host,
                    url=repo_url,
                    is_mod=True,
                    error=(
                        "Mod/plugin scans are disabled in this server. Axion Validator only audits full compatibility "
                        "runners here (pass `--runner` to override if this repository is a full runner)."
                    ),
                )
            overlap_matches: list[tuple[str, str, int, int, float]] = []
            novel_code_pct: float | None = None
            if not is_mod:
                ref_trees = dict(await self._get_reference_trees(client, extra_anchors=extra_anchors))

                # If this GitLab project is a fork, also compare against its upstream parent tree.
                forked = meta.get("forked_from_project") if isinstance(meta.get("forked_from_project"), dict) else None
                parent_slug = str(forked.get("path_with_namespace") or "").strip() if forked else ""
                if parent_slug and parent_slug.lower() not in {s.lower() for _, s, _, _, _ in ref_trees.values()}:
                    parent_branch = str(forked.get("default_branch") or "main")
                    try:
                        p_paths, p_shas, _ = await _fetch_gl_tree(parent_slug, parent_branch)
                        p_norm = {_normalize_path(p): p for p in p_paths}
                        if p_shas or p_norm:
                            ref_trees[f"Upstream ({parent_slug})"] = (host, parent_slug, parent_branch, p_shas, p_norm)
                    except Exception as exc:
                        logger.debug("Skipped GitLab parent tree %s: %s", parent_slug, exc)

                overlap_matches, novel_code_pct = await self._compute_line_verified_overlap(
                    client,
                    host,
                    slug,
                    default_branch,
                    source_blobs,
                    ref_trees,
                    target_raw_url_fn=_gitlab_raw_url,
                )

            scan = await name_scan.scan_repository(
                client,
                archive_url=f"https://{host}/{slug}/-/archive/{quote(default_branch, safe='')}/source.tar.gz",
                raw_url=_gitlab_raw_url,
                tree_paths=tree_paths,
                text_exts=_CODE_EXTS | _SOURCE_ONLY_EXTS,
                extra_names=(slug, str(meta.get("description") or "")),
            )

        if license_spdx == "NONE":
            license_spdx = _infer_license_from_files(file_contents)
        report = (
            scan_mod_tree_and_files(slug, default_branch, license_spdx, tree_paths, file_contents)
            if is_mod
            else scan_tree_and_files(slug, default_branch, license_spdx, tree_paths, file_contents)
        )
        report.host = host
        report.url = repo_url
        report.deep = deep
        report.dev_mode = dev_mode
        report.source_files = len(source_blobs)
        report.overlap_matches = overlap_matches
        report.novel_code_pct = novel_code_pct
        apply_name_scan(report, scan)
        prior_report = baseline[1] if baseline is not None else None
        prior_head = baseline[0] if baseline is not None else ""
        prior_changed = changed_paths if baseline is not None else None
        await apply_default_settings(
            report, scan, deepseek,
            previous_report=prior_report,
            previous_head=prior_head,
            changed_paths=prior_changed,
        )
        await _populate_ai_sections(
            report, file_contents, deepseek, tree_paths=tree_paths, deep=deep, dev_mode=dev_mode,
            previous_report=prior_report, previous_head=prior_head, changed_paths=prior_changed,
        )
        if cache_key is not None and scope_key is not None and head_sha:
            self._remember_validation(
                cache_key, scope_key, host=host, repo=slug, branch=default_branch,
                head_sha=head_sha, report=report, source_blobs=source_blobs,
            )
        return report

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
    ) -> ValidationReport:
        """Validate a public Radicle repository via `radicle-httpd` public JSON & raw endpoints.

        Uses:
        - `GET https://{seed_host}/api/v1/repos/{rid}` for project metadata & HEAD OID
        - `GET https://{seed_host}/api/v1/repos/{rid}/tree/{oid}/{dir}` (BFS, capped at 60 dirs)
        - `GET https://{seed_host}/raw/{rid}/{oid}/{path}` for sampled source files & line diffing
        """
        explorer_url = f"https://app.radicle.xyz/nodes/{seed_host}/{rid}"
        headers = {
            "Accept": "application/json",
            "User-Agent": "axion-fluxer-bot-validator/1.0",
        }
        cache_key: str | None = None
        scope_key: str | None = None
        baseline: tuple[str, ValidationReport, dict[str, str]] | None = None
        changed_paths: list[str] = []
        async with httpx.AsyncClient(timeout=15.0, headers=headers) as client:
            meta_resp = await client.get(f"https://{seed_host}/api/v1/repos/{rid}")
            if meta_resp.status_code == 404:
                return ValidationReport(
                    repo=rid, default_branch="", license_spdx="", files_scanned=0, tree_entries=0,
                    host=seed_host, url=explorer_url,
                    error=f"Radicle repository not found on `{seed_host}` (or not seeded publicly).",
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
            proj_meta = proj.get("meta") if isinstance(proj.get("meta"), dict) else {}

            repo_name = str(proj_data.get("name") or rid).strip() or rid
            display_repo = f"{repo_name} ({rid})" if repo_name != rid else rid
            default_branch = requested_ref or str(proj_data.get("defaultBranch") or "main")

            # Resolve commit OID for tree/raw endpoints (supports branch name or 40-char commit SHA)
            head_oid = str(proj_meta.get("head") or "")
            if requested_ref:
                refs_map = (meta.get("refs") or {}).get("refs") or {}
                if isinstance(refs_map, dict) and f"refs/heads/{requested_ref}" in refs_map:
                    head_oid = str(refs_map[f"refs/heads/{requested_ref}"])
                elif re.fullmatch(r"[0-9a-fA-F]{7,40}", requested_ref):
                    head_oid = requested_ref

            if not head_oid:
                return ValidationReport(
                    repo=display_repo, default_branch=default_branch, license_spdx="NONE",
                    files_scanned=0, tree_entries=0, host=seed_host, url=explorer_url,
                    error=f"Could not resolve HEAD commit on Radicle seed `{seed_host}`.",
                )

            cache_key, scope_key = self._result_cache_ids(
                host=seed_host,
                repo=rid,
                branch=default_branch,
                head_sha=head_oid,
                deep=deep,
                deepseek=deepseek,
                extra_anchors=extra_anchors,
                mode=mode,
                allow_mod_scans=allow_mod_scans,
                dev_mode=dev_mode,
            )
            cached = self._cached_validation(cache_key)
            if cached is not None:
                logger.info("Validation cache hit for %s@%s (%s)", rid, default_branch, head_oid[:12])
                return cached[0]

            # Walk the Radicle git tree breadth-first (bounded concurrency & directory cap).
            # Prioritize `crates/` and `apps/` so core Rust source trees are always walked first
            # before auxiliary dirs (`assets/`, `docs/`, `nix/`, `mods/`, etc.).
            tree_paths: list[str] = []
            source_blobs: list[tuple[str, str, int]] = []
            sem = asyncio.Semaphore(24)
            queue: list[str] = [""]
            visited_dirs = 0
            skip_dirs = frozenset({".git", "node_modules", "target", ".venv", "venv"})

            def _dir_priority(path: str) -> tuple[int, int, str]:
                low = path.lower()
                if low in ("crates", "apps", "src", "mods") or low.startswith(("crates/", "apps/", "src/", "mods/")):
                    return (0, low.count("/"), low)
                return (1, low.count("/"), low)

            async def _fetch_dir(dir_path: str) -> list[dict[str, Any]]:
                url = (
                    f"https://{seed_host}/api/v1/repos/{rid}/tree/{head_oid}/{dir_path}"
                    if dir_path
                    else f"https://{seed_host}/api/v1/repos/{rid}/tree/{head_oid}/"
                )
                async with sem:
                    try:
                        r = await client.get(url)
                        if r.status_code == 200:
                            entries = r.json().get("entries")
                            return entries if isinstance(entries, list) else []
                    except Exception as exc:
                        logger.debug("Radicle tree dir %s failed: %s", dir_path, exc)
                return []

            while queue and visited_dirs < _RADICLE_MAX_TREE_DIRS:
                queue.sort(key=_dir_priority)
                batch = queue[: min(24, _RADICLE_MAX_TREE_DIRS - visited_dirs)]
                queue = queue[len(batch):]
                visited_dirs += len(batch)
                results = await asyncio.gather(*(_fetch_dir(d) for d in batch))
                for entries in results:
                    for item in entries:
                        if not isinstance(item, dict) or not item.get("path"):
                            continue
                        p = str(item["path"])
                        kind = str(item.get("kind") or "")
                        if kind == "tree":
                            leaf = p.rsplit("/", 1)[-1].lower()
                            if leaf not in skip_dirs:
                                queue.append(p)
                        elif kind == "blob":
                            oid = str(item.get("oid") or "")
                            tree_paths.append(p)
                            if _is_source_file(p):
                                # radicle-httpd tree entries omit byte size; weight uniformly by file.
                                source_blobs.append((p, oid, 1))

            if cache_key is not None and scope_key is not None:
                baseline = self._latest_validation_baseline(scope_key, head_oid)
                if baseline is not None:
                    changed_paths = self._changed_source_paths(source_blobs, baseline[2])
                    logger.info(
                        "Using prior validation for %s@%s as baseline for %s (%d changed source paths)",
                        rid, baseline[0][:12], head_oid[:12], len(changed_paths),
                    )

            def _radicle_raw_url(path: str) -> str:
                return f"https://{seed_host}/raw/{rid}/{head_oid}/{path}"

            file_contents: dict[str, str] = {}
            for path in _select_files_to_fetch(tree_paths, deep=deep):
                raw_url = _radicle_raw_url(path)
                try:
                    fresp = await client.get(raw_url)
                    if fresp.status_code == 200:
                        file_contents[path] = fresp.text[:_MAX_FILE_BYTES]
                except Exception as exc:
                    logger.debug("Skipped fetching Radicle raw %s: %s", raw_url, exc)

            is_mod = (mode == "mod") or (mode == "auto" and _is_mod_repo(tree_paths, file_contents, repo=display_repo))
            if is_mod and not allow_mod_scans:
                return ValidationReport(
                    repo=display_repo,
                    default_branch=default_branch,
                    license_spdx=_infer_license_from_files(file_contents),
                    files_scanned=len(file_contents),
                    tree_entries=len(tree_paths),
                    host=seed_host,
                    url=explorer_url,
                    is_mod=True,
                    error=(
                        "Mod/plugin scans are disabled in this server. Axion Validator only audits full compatibility "
                        "runners here (pass `--runner` to override if this repository is a full runner)."
                    ),
                )
            overlap_matches: list[tuple[str, str, int, int, float]] = []
            novel_code_pct: float | None = None
            if not is_mod:
                ref_trees = dict(await self._get_reference_trees(client, extra_anchors=extra_anchors))
                overlap_matches, novel_code_pct = await self._compute_line_verified_overlap(
                    client,
                    seed_host,
                    rid,
                    default_branch,
                    source_blobs,
                    ref_trees,
                    target_raw_url_fn=_radicle_raw_url,
                )

            scan = await name_scan.scan_repository(
                client,
                archive_url="",
                raw_url=_radicle_raw_url,
                tree_paths=tree_paths,
                text_exts=_CODE_EXTS | _SOURCE_ONLY_EXTS,
                extra_names=(repo_name, str(proj_data.get("description") or "")),
            )

        license_spdx = _infer_license_from_files(file_contents)
        report = (
            scan_mod_tree_and_files(display_repo, default_branch, license_spdx, tree_paths, file_contents)
            if is_mod
            else scan_tree_and_files(display_repo, default_branch, license_spdx, tree_paths, file_contents)
        )
        report.host = seed_host
        report.url = explorer_url
        report.deep = deep
        report.dev_mode = dev_mode
        report.source_files = len(source_blobs)
        report.overlap_matches = overlap_matches
        report.novel_code_pct = novel_code_pct
        apply_name_scan(report, scan)
        prior_report = baseline[1] if baseline is not None else None
        prior_head = baseline[0] if baseline is not None else ""
        prior_changed = changed_paths if baseline is not None else None
        await apply_default_settings(
            report, scan, deepseek,
            previous_report=prior_report,
            previous_head=prior_head,
            changed_paths=prior_changed,
        )
        await _populate_ai_sections(
            report, file_contents, deepseek, tree_paths=tree_paths, deep=deep, dev_mode=dev_mode,
            previous_report=prior_report, previous_head=prior_head, changed_paths=prior_changed,
        )
        if cache_key is not None and scope_key is not None:
            self._remember_validation(
                cache_key, scope_key, host=seed_host, repo=rid, branch=default_branch,
                head_sha=head_oid, report=report, source_blobs=source_blobs,
            )
        return report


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
            "• **Security & Trust (ELI5):** Note any malware/RCE red flags, unsandboxed native/shell/network capabilities, auto-updaters, telemetry, or crash reporting (explain in plain English what users are trusting, or state cleanly if none were spotted in sampled files).",
            "• **Novel / Upstream:** What makes this build notable or how it differs from upstream (or if it's a thin fork/patchset).",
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
        # 2048 tokens leaves ample headroom for reasoning_content + final 3-bullet content
        # on reasoning models (e.g. DeepSeek V4.1 via Command Code) so content is never empty.
        out = await deepseek._chat(
            "You are a fair, concise ELI5 security and code auditor. Never invent findings not present in the provided snippets.",
            prompt,
            max_tokens=2048,
        )
        if out and out.strip():
            return out.strip()
        logger.warning("Deep audit returned empty content for %s", report.repo)
        return "Deep AI audit returned an empty response; deterministic scores above still apply."
    except Exception as exc:
        logger.warning("Deep audit failed for %s: %s", report.repo, exc)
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
) -> None:
    """Run Deep Audit and optional `--dev` remediation in parallel so `--dev` adds no extra latency."""
    previous_summary = previous_report.deep_summary if previous_report is not None else ""
    if previous_summary.startswith("Deep AI audit"):
        previous_summary = ""
    can_ai = deepseek is not None and getattr(deepseek, "enabled", False)
    if deep and can_ai and dev_mode:
        report.deep_summary, report.remediation = await asyncio.gather(
            _run_deep_audit(
                report, file_contents, deepseek, tree_paths=tree_paths,
                previous_summary=previous_summary, previous_head=previous_head, changed_paths=changed_paths,
            ),
            _run_dev_remediation(report, file_contents, deepseek),
        )
    elif deep and can_ai:
        report.deep_summary = await _run_deep_audit(
            report, file_contents, deepseek, tree_paths=tree_paths,
            previous_summary=previous_summary, previous_head=previous_head, changed_paths=changed_paths,
        )
    elif dev_mode:
        report.remediation = await _run_dev_remediation(report, file_contents, deepseek)
