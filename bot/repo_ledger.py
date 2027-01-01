"""Repository validation ledger & cross-repo relocation linking (`!ledger`).

Tracks every validated repository's canonical key, lifecycle status (`active`, `dmca_removed`,
`relocated`, `archived`, `private`, `unreachable`), last validation summary, and directed
cross-repo relocation edges (e.g. GitHub -> Forgejo/Codeberg -> Radicle after a DMCA takedown).
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .repo_validator import _validation_report_from_dict, parse_validate_args
from .source_sanitize import sanitize_chat_sources, strip_repo_source_label

logger = logging.getLogger("axion.repo_ledger")

_LEDGER_CMD_RE = re.compile(r"(?:^|\s)!ledger(?:\s+(.*))?$", re.IGNORECASE)

VALID_STATUSES: frozenset[str] = frozenset({
    "active",
    "dmca_removed",
    "relocated",
    "archived",
    "private",
    "unreachable",
})

_STATUS_ALIASES: dict[str, str] = {
    "active": "active",
    "ok": "active",
    "live": "active",
    "dmca": "dmca_removed",
    "dmca_removed": "dmca_removed",
    "takedown": "dmca_removed",
    "removed": "dmca_removed",
    "relocated": "relocated",
    "moved": "relocated",
    "archived": "archived",
    "dead": "archived",
    "private": "private",
    "unreachable": "unreachable",
    "404": "unreachable",
    "missing": "unreachable",
}

_STATUS_BADGE: dict[str, str] = {
    "active": "🟢 active",
    "dmca_removed": "🔴 dmca_removed",
    "relocated": "🔀 relocated",
    "archived": "📦 archived",
    "private": "🔒 private",
    "unreachable": "⚠️ unreachable",
}


@dataclass(frozen=True)
class LedgerEntry:
    """One tracked repository row from `repo_ledger`."""

    repo_key: str
    display_repo: str
    host: str
    url: str
    status: str
    last_verdict: str
    last_fidelity: int | None
    last_dmca_risk: int | None
    last_novel_pct: float | None
    last_license: str
    last_branch: str
    last_head_sha: str
    last_validated_at: int
    validation_count: int
    notes: str
    updated_at: int


@dataclass(frozen=True)
class RelocationEdge:
    """A directed relocation link from `from_repo_key` to `to_repo_key`."""

    from_repo_key: str
    to_repo_key: str
    reason: str
    added_by: str
    created_at: int


def normalize_status(raw: str) -> str:
    """Map user-friendly status aliases (`dmca`, `moved`, `404`) to canonical ledger statuses."""
    return _STATUS_ALIASES.get((raw or "").strip().lower(), "")


def is_dmca_takedown_error(error: str) -> bool:
    """Return True iff a validation error reports an HTTP 451 / DMCA legal takedown.

    INVARIANT (reject-nonexistent-only-accept-dmca): nonexistent/404/private repositories are
    rejected and never inserted into `repo_ledger`; ONLY confirmed DMCA takedowns are accepted as
    unavailable `dmca_removed` entries.
    """
    err_l = (error or "").strip().lower()
    if not err_l:
        return False
    return "451" in err_l or "dmca" in err_l or "legal takedown" in err_l


def canonical_repo_identity(raw_spec: str) -> tuple[str, str, str, str] | None:
    """Normalize any GitHub/GitLab/Forgejo/Radicle repo spec into `(repo_key, display_repo, host, url)`.

    INVARIANT: strips `@branch` so ledger identity stays stable across branch changes, and
    lowercases `repo_key` so GitHub/Forgejo casing differences never create duplicate rows.
    """
    parsed = parse_validate_args(f"!validate {(raw_spec or '').strip()}")
    if not parsed:
        return None
    spec, _deep = parsed
    if not spec:
        return None
    # Strip optional `@branch` suffix (Radicle specs may have `@ref` after the RID).
    base = spec.rsplit("@", 1)[0] if "@" in spec else spec
    if base.lower().startswith("radicle://"):
        rest = base[len("radicle://"):]
        seed, _, raw_rid = rest.partition("/")
        seed_l = seed.lower()
        rid = raw_rid.removeprefix("rad:").removeprefix("RAD:")
        repo_key = f"radicle://{seed_l}/{rid}"
        display = f"rad:{rid}" if rid else base
        url = f"https://app.radicle.xyz/nodes/{seed_l}/rad:{rid}" if rid else ""
        return (repo_key, display, seed_l, url)
    if base.lower().startswith(("https://", "http://")):
        stripped = re.sub(r"^https?://", "", base, flags=re.IGNORECASE).rstrip("/")
        host, _, slug = stripped.partition("/")
        host_l = host.lower()
        repo_key = f"{host_l}/{slug.lower()}"
        url = f"https://{host_l}/{slug}"
        return (repo_key, slug, host_l, url)
    slug = base.strip("/")
    repo_key = f"github.com/{slug.lower()}"
    return (repo_key, slug, "github.com", f"https://github.com/{slug}")


def canonical_key_from_parts(host: str, repo: str, url: str = "") -> tuple[str, str, str, str]:
    """Build `(repo_key, display_repo, host, url)` directly from validator `(host, repo, url)`."""
    host_l = (host or "github.com").strip().lower()
    display = (repo or "").strip().rstrip("/")
    if display.lower().startswith("radicle://"):
        ident = canonical_repo_identity(display)
        if ident:
            return ident
    if display.lower().startswith("rad:"):
        rid = display[4:]
        return (f"radicle://{host_l}/{rid}", display, host_l, url or f"https://app.radicle.xyz/nodes/{host_l}/{display}")
    clean_slug = re.sub(r"^https?://[^/]+/", "", display, flags=re.IGNORECASE).strip("/")
    repo_key = f"{host_l}/{clean_slug.lower()}"
    resolved_url = url or (f"https://{host_l}/{clean_slug}" if clean_slug else "")
    return (repo_key, clean_slug or display, host_l, resolved_url)


def _build_cnf_curated_report() -> dict[str, Any]:
    """Build the Zword-verified binary-RE launch-fidelity report for `direct/cnf` (`cnf-ee424ca0e9`).

    Priced strictly through `default_settings.price()` so `reprice_cached_fidelity()` stays
    idempotent across rubric weight updates. Source/DMCA/lineage/malware remain unvalidated
    because CNF is distributed as a closed-source binary without a public repository.
    """
    from . import default_settings
    from .platform_compat import COMPAT_SCHEMA_VERSION
    from .repo_validator import Finding, ValidationReport, _PRICE_RULES, _validation_report_to_dict

    raw_rows: tuple[tuple[str, str, str, float, str, str, list[str]], ...] = (
        (
            "render_scale",
            "upscaler_quality",
            "quality (0.667x width/height; 44% pixels)",
            0.667,
            "cnf.exe:sub_7ff7003de360",
            "Fresh launch defaults to upscaler=auto + upscaler_quality=quality (66.7%, console 1440p->4K level).",
            [
                "cnf.exe:sub_7ff7003de360: rcx[6] = 0x200 (Settings+0x18 upscaler=0 auto, Settings+0x19 upscaler_quality=2 quality)",
                "cnf.exe:0x7ff7005fb810: Pixels rendered: Native 100%, Ultra Quality 64%, Quality 44%, Balanced 34%, Performance 25%, Ultra Performance 11%.",
            ],
        ),
        (
            "mip_skip",
            "mip_skip",
            "0",
            0.0,
            "cnf.exe:sub_7ff700287580",
            "No static top mip levels dropped at launch.",
            ["bin/settings.md:570: Each default is the Series X boot value."],
        ),
        (
            "mip_bias",
            "texture_mip_bias",
            "0",
            0.0,
            "cnf.exe:sub_7ff700287580",
            "User texture mip bias defaults to 0 (no extra positive blur bias).",
            [
                "cnf.exe:sub_7ff700287580: rcx[0x26] = 0 (texture_mip_bias = 0.0)",
                "bin/settings.md:339: At 0, the default, textures are as sharp as the output resolution shows without shimmer.",
            ],
        ),
        (
            "secondary_mip_bias",
            "texture_mip_bias (upscaler bias)",
            "log2(render/output) + 0 (title: -1)",
            0.5,
            "bin/settings.md:337",
            "Softens console FidelityFX upscaler mip bias by +1 level (drops extra -1 to avoid shimmer).",
            [
                "bin/settings.md:337: the sampler's own + log2(render width / output width) + texture_mip_bias",
                "bin/settings.md:341: The title's own on this path is log2(render / output) - 1 in place of the sampler's own bias.",
            ],
        ),
        (
            "texture_scale",
            "texture_scale",
            "1.0",
            1.0,
            "cnf.exe:sub_7ff700287580",
            "Full texture resolution kept.",
            ["bin/settings.md:570: Each default is the Series X boot value."],
        ),
        (
            "texture_max_size",
            "texture_max_size",
            "0 (uncapped)",
            0.0,
            "cnf.exe:sub_7ff700287580",
            "No artificial texture resolution cap.",
            ["bin/settings.md:570: Each default is the Series X boot value."],
        ),
        (
            "texture_budget_mb",
            "stream_budget",
            "auto (scaled from adapter VRAM vs Series X 1855 MiB)",
            0.0,
            "cnf.exe:sub_7ff70028cc10",
            "Automatic VRAM-scaled pool; 16 GB card gets full Series X (1855 MiB+) texture budget.",
            [
                "cnf.exe:sub_7ff70028cc10: stream budget: {} MiB at first, textures {} MiB (the Series X's: {} MiB, {} MiB) [0x185c, 0x73f]",
            ],
        ),
        (
            "detail_distance",
            "lod_scale / tex_lod_scale_global",
            "1.0 / 1.0",
            1.0,
            "cnf.exe:sub_7ff700287580",
            "Full console object and texture LOD distance.",
            [
                "cnf.exe:sub_7ff700287580: rcx[0xf] = 0x3f800000 (lod_scale = 1.0), rcx[0x1d] = 0x3f800000 (tex_lod_scale_global = 1.0)",
            ],
        ),
        (
            "effect_scale",
            "[picture] Series X defaults",
            "1.0 (Series X)",
            1.0,
            "cnf.exe:sub_7ff700287580",
            "Series X shadow/GI/water/volumetric defaults; vrs/coarse_fog/lean_shadow_masks off.",
            [
                "cnf.exe:sub_7ff700287580: directional_shadow=high(2048), local_shadow=high, gi=medium, bvh=high, vrs=off",
                "bin/settings.md:726: lean_post and lean_water are on by default; coarse_fog, lean_shadow_masks, simple_glass_blur are off.",
            ],
        ),
        (
            "ui_scale",
            "resolution (UI layer)",
            "3840x2160 (1.0)",
            1.0,
            "bin/settings.md:99",
            "Interface renders at full 3840x2160 console resolution and scales to display.",
            ["bin/settings.md:99: The interface is drawn separately at 3840x2160, as on the console."],
        ),
        (
            "console_profile",
            "picture_preset",
            "Series X (default)",
            1.0,
            "cnf.exe:sub_7ff70032f480",
            "Boot defaults match Series X preset; Series S and PS5 Pro presets are opt-in in menu.",
            [
                "cnf.exe:sub_7ff70032f480: rdx==1 Series X default; rdx==0 Series S; rdx==2 PS5 Pro",
                "bin/settings.md:570: Each default is the Series X boot value.",
            ],
        ),
        (
            "anisotropy_override",
            "anisotropic_filtering",
            "off (0; game's 4x/8x kept)",
            0.0,
            "cnf.exe:sub_7ff700287580",
            "Leaves the title's own 4x/8x anisotropic samplers intact; 8x/16x override is opt-in.",
            ["bin/settings.md:316: off, the default, leaves them as they are. Most surfaces' colour and normal maps have 4x or 8x."],
        ),
        (
            "ray_tracing",
            "rt_dynamic_shadows / GI / reflections",
            "on (1)",
            1.0,
            "cnf.exe:sub_7ff700287580",
            "Keeps console RT GI, RT reflections, and rt_dynamic_shadows active at launch.",
            [
                "cnf.exe:sub_7ff700287580: rcx[7] = 0x01000000 (rt_dynamic_shadows=1), rcx[8] = 1 (gi=medium), rcx[0x24] = 2 (bvh=high)",
            ],
        ),
        (
            "rt_completeness",
            "bvh_quality",
            "high (Series X; full)",
            1.0,
            "cnf.exe:sub_7ff700287580",
            "Full Series X BVH reach with no runtime BLAS/TLAS geometry dropping.",
            ["cnf.exe:sub_7ff700287580: rcx[0x24] = 2 (bvh_quality = high); PS5 Pro/PC Ultra raises to 3."],
        ),
        (
            "frame_generation",
            "frame_generation",
            "off (0)",
            0.0,
            "cnf.exe:sub_7ff7003de360",
            "DLSS/FSR frame generation is off by default.",
            [
                "cnf.exe:sub_7ff7003de360: *(uint8_t*)(rcx + 0x28) = 0 (frame_generation = off)",
                "bin/settings.md:294: Off by default. It works with either upscaler.",
            ],
        ),
        (
            "dynamic_mip_thinning",
            "dynamic_mip_thinning",
            "0 (none)",
            0.0,
            "bin/settings.md:355",
            "No automatic VRAM-pressure mip dropping active by default.",
            ["bin/settings.md:355: The texture streaming follows the bias, so that the levels that the samplers read are the ones loaded."],
        ),
        (
            "mip_streaming_throttle",
            "mip_streaming_throttle",
            "0 (game's own)",
            0.0,
            "bin/settings.md:357",
            "Game's own mip streaming distance/rate kept at default bias 0.",
            ["bin/settings.md:357: At native resolution and 0 the streaming is the title's."],
        ),
        (
            "shader_replacements",
            "bin/shaders.bin (custom HLSL)",
            "active (1; 599 MB bundle)",
            1.0,
            "bin/shaders.bin",
            "Ships precompiled custom/modified HLSL shaders active by default (lean_post, lean_water, RT/reflection fixes).",
            [
                "cnf-ee424ca0e9.7z: cnf-ee424ca0e9/bin/shaders.bin (599,027,184 bytes)",
                "bin/settings.md:726: By the owner's decision lean_post and lean_water are on by default; the others are off.",
            ],
        ),
    )

    settings_objs: list[default_settings.DefaultSetting] = []
    findings: list[Finding] = []
    for kind, name, shown, val, loc, why, quotes in raw_rows:
        pts, eff = default_settings.price(kind, val)
        settings_objs.append(
            default_settings.DefaultSetting(
                kind=kind,
                name=name,
                shown=shown,
                effect=eff,
                points=pts,
                location=loc,
                why=why,
                unsettled=False,
                judged=True,
                quotes=quotes,
                value=val,
            )
        )
        if pts:
            findings.append(
                Finding(
                    category="framegen" if kind == "frame_generation" else "parity",
                    severity="FAIL" if pts >= 15 else "WARN",
                    location=loc,
                    detail=f"{default_settings.LABELS[kind]} (`{name}` = `{shown}`): {eff}. {why}",
                    points=pts,
                )
            )
    settings_objs.sort(key=lambda s: (-s.points, s.kind))

    deep_summary = (
        "Binary reverse-engineering audit of closed-source build `cnf-ee424ca0e9` (`cnf.exe` + `bin/settings.md`, "
        "via Zword; source repo unavailable so DMCA/lineage/malware remain UNVALIDATED).\n\n"
        "**Launch Fidelity (16 GB card baseline): 90/100**\n"
        "- Fresh launch uses **Series X** `[picture]` defaults (`sub_7ff700287580`), `upscaler = auto` + "
        "`upscaler_quality = quality` (66.7% width/height = console level, `0` penalty), `frame_generation = off`, "
        "full 4K UI, and full console RT GI/reflections/BVH.\n"
        "- Deductions under the 18-kind rubric: **`-5`** `secondary_mip_bias` (shifts console FidelityFX "
        "`log2(render/output) - 1` bias by `+1` level to `log2(render/output) + 0` to eliminate shimmer) and **`-5`** "
        "`shader_replacements` (ships 599 MB precompiled `bin/shaders.bin` with custom/modified HLSL shaders active by "
        "default, including `lean_post = on`, `lean_water = on`, `ray_traced_reflection_shadows = on`, and "
        "`distant_tree_reflections = on`).\n\n"
        "**Preset Fidelity Ladder (`sub_7ff70032f480`):**\n"
        "1. **Perf Shortcuts (opt-in):** `vrs`, `coarse_fog`, `bounced_light_detail=low`, `lean_shadow_masks`, `simple_glass_blur`.\n"
        "2. **Series S (`rdx=0`):** 1280 sun shadows, low local/BVH/tessellation/trees/terrain/volumetrics/particles, RT shadows off.\n"
        "3. **Series X (`rdx=1`, boot default):** 2048 sun shadows, high local/BVH/tessellation/hair/water, medium GI/trees/terrain.\n"
        "4. **PS5 Pro (`rdx=2`):** Full RT shadows ON (`rt_directional/local/lod_light_shadows`, with CNF finishing/fixing the "
        "title's unfinished local & LOD RT shadow shaders), `bvh_quality=ultra`, `gi=high`, 1536 raster sun shadow fallback.\n"
        "5. **PC Ultra / Beyond-Console:** `full_resolution_reflections=on` / DLSS Ray Reconstruction (100% opaque rays), "
        "`gi=ultra` (profile 3), `bounced_light_detail=ultra` (8 px probes), 4096 sun/alpha shadows, 50 m soft shadows, "
        "2x tree distance, 1024 water sim, `rough_reflection_highlights=on`, 16x AF, `hair_look=sharp` (DLSS).\n\n"
        "**Upscaler Ranking (`sub_7ff7003c07d0`, `sub_7ff7003c3a70`):** "
        "DLSS + Ray Reconstruction (Model F) > DLSS SR (K/M/L) > FSR 4 > FSR 3 > Title TAA."
    )

    compat = {
        "v": COMPAT_SCHEMA_VERSION,
        "offline_inferred": False,
        "os": {"windows": "native", "linux": "wrapper", "macos": "none"},
        "gpus": {"nvidia": "targeted", "amd": "targeted", "intel": "targeted", "apple": "none"},
        "shader_pipeline": {
            "wave32": True,
            "wave64": True,
            "wave64_only": False,
            "intel_explicit": False,
            "nvidia_lock": False,
            "amd_spv_ext_only": False,
        },
        "apis": ["D3D12"],
        "upscalers": ["DLSS", "DLSS-FG", "DLSS-RR", "FSR", "FSR-FG"],
        "series_s_mode": True,
        "min_vram_gb": 12,
        "notes": [
            "Windows x64 native D3D12 (requires SM 6.7, mesh shaders, RT Tier 1.1, VRS Tier 2).",
            "Linux ships `launch.sh` / `proton.sh` wrapping `cnf.exe` via GE-Proton11-16.",
            "Defaults to Series X profile (12 GB+ VRAM); Series S preset available in F11 menu.",
        ],
        "evidence": [
            "README.txt:7 (Windows 10/11 x64 or Linux x64 via GE-Proton11-16)",
            "README.txt:9 (D3D12 SM 6.7, mesh shaders, RT tier 1.1, VRS tier 2)",
            "README.txt:39 (Streamline DLSS/DLSS-FG/DLSS-RR/Reflex + FidelityFX FSR/FSR-FG)",
            "cnf.exe:sub_7ff70032f480 (Series S / Series X / PS5 Pro presets)",
        ],
    }

    report = ValidationReport(
        repo="cnf",
        default_branch="binary",
        license_spdx="NONE",
        files_scanned=0,
        tree_entries=0,
        findings=findings,
        deep=True,
        deep_summary=deep_summary,
        host="direct",
        url="",
        source_files=0,
        is_mod=False,
        default_settings=settings_objs,
        settings_attempted=True,
        compatibility=compat,
    )
    return {
        "report": _validation_report_to_dict(report),
        "price_rules": _PRICE_RULES,
        "source": "binary_re_zword",
    }


CURATED_LEDGER_ENTRIES: tuple[dict[str, Any], ...] = (
    {
        "repo_key": "direct/cnf",
        "display_repo": "CNF",
        "host": "direct",
        "url": "",
        "status": "active",
        "verdict": "UNVALIDATED",
        "fidelity": 90,
        "head_sha": "ee424ca0e9",
        "notes": (
            "Closed-source direct binary build by CNF (build ee424ca0e9) — no public repository. Distributed only "
            "via CNF's Fluxer server; DMCA risk, codebase lineage, and full malware verification remain UNVALIDATED. "
            "Launch Hardware Fidelity scored 90/100 (16 GB baseline) via Zword binary RE of cnf.exe + bin/settings.md: "
            "boots to Series X defaults + Quality (66.7%) upscaling, with -5 for softened upscaler mip bias (+1 level) "
            "and -5 for precompiled custom HLSL shader bundle (bin/shaders.bin, lean_post/lean_water on by default). "
            "Includes Series S, Series X, PS5 Pro (full finished RT shadows), and beyond-console PC Ultra options. "
            "Users find and try it at their own risk; this entry records availability and RE fidelity only, not endorsement."
        ),
        "registry_notes": (
            "Curated: CNF — closed-source direct binary distributed via CNF's Fluxer only; no repo/source; "
            "verdict UNVALIDATED, binary-RE launch fidelity 90/100 (ee424ca0e9)."
        ),
        "reason": (
            "Curated entry: CNF is a closed-source direct binary distributed only via CNF's Fluxer server; "
            "no repo/source; DMCA/lineage unvalidated; binary-RE launch fidelity 90/100 (ee424ca0e9); find and try at own risk."
        ),
        "report_builder": _build_cnf_curated_report,
    },
)


def seed_curated_ledger_entries(memory: Any) -> None:
    """Ensure curated non-repository build entries exist in the durable ledger + registry.

    `INSERT OR IGNORE` keeps manual operator edits authoritative once a row exists, while
    unvalidated curated stubs (`validation_count = 0`) refresh their curated fidelity, head SHA,
    notes, and cached binary-RE report idempotently on startup.
    """
    import json

    now = int(time.time())
    conn = memory._conn
    tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    for entry in CURATED_LEDGER_ENTRIES:
        fid = entry.get("fidelity")
        head_sha = str(entry.get("head_sha") or "")
        conn.execute(
            """
            INSERT OR IGNORE INTO repo_ledger (
                repo_key, display_repo, host, url, status, last_verdict,
                last_fidelity, last_dmca_risk, last_novel_pct, last_license,
                last_branch, last_head_sha, last_validated_at, validation_count, notes, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, '', 'binary', ?, 0, 0, ?, ?)
            """,
            (
                entry["repo_key"], entry["display_repo"], entry["host"], entry["url"],
                entry["status"], entry["verdict"], fid, head_sha, entry["notes"], now,
            ),
        )
        # Upgrade existing curated stubs (`validation_count = 0`) when curated RE findings update.
        conn.execute(
            """
            UPDATE repo_ledger
            SET last_fidelity = ?, last_head_sha = ?, last_branch = 'binary', notes = ?, updated_at = ?
            WHERE repo_key = ? AND validation_count = 0
            """,
            (fid, head_sha, entry["notes"], now, entry["repo_key"]),
        )
        if "repo_registry" in tables:
            conn.execute(
                """
                INSERT OR IGNORE INTO repo_registry (
                    repo_id, display_repo, primary_host, primary_url,
                    discovered_via, quarantined, repo_created_at, first_seen_at, notes, updated_at
                ) VALUES (?, ?, ?, ?, 'curated', 0, NULL, ?, ?, ?)
                """,
                (
                    entry["repo_key"], entry["display_repo"], entry["host"], entry["url"],
                    now, entry["registry_notes"], now,
                ),
            )
        if "repo_status_overrides" in tables:
            conn.execute(
                """
                INSERT OR IGNORE INTO repo_status_overrides (
                    repo_id, status, is_manual_lock, reason, set_by, updated_at
                ) VALUES (?, ?, 1, ?, 'curated', ?)
                """,
                (entry["repo_key"], entry["status"], entry["reason"], now),
            )
        builder = entry.get("report_builder")
        if callable(builder) and "validation_cache" in tables and hasattr(memory, "put_validation_cache"):
            payload_obj = builder()
            memory.put_validation_cache(
                cache_key=f"curated:{entry['repo_key']}:{head_sha or 'latest'}",
                scope_key=entry["repo_key"],
                host=entry["host"],
                repo=entry["repo_key"].split("/", 1)[-1],
                branch="binary",
                head_sha=head_sha,
                payload=json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")),
                max_entries=500,
            )
    conn.commit()


@dataclass(frozen=True)
class LedgerCommand:
    """Parsed `!ledger` subcommand."""

    action: str  # list | show | status | link | unlink | help
    args: tuple[str, ...] = ()


def parse_ledger_command(
    content: str,
    bot_user_id: str = "",
    *,
    require_mention: bool = False,
) -> LedgerCommand | None:
    """Parse `!ledger [list|show|status|link|unlink|help] ...`."""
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
    m = _LEDGER_CMD_RE.search(cleaned)
    if not m:
        return None
    tokens = [tok.strip().strip("<>`\"'") for tok in (m.group(1) or "").split() if tok.strip()]
    if not tokens:
        return LedgerCommand("list", ())
    sub = tokens[0].lower()
    if sub in ("list", "ls"):
        return LedgerCommand("list", tuple(tokens[1:]))
    if sub in ("show", "info", "get"):
        return LedgerCommand("show", tuple(tokens[1:]))
    if sub in ("status", "state", "mark"):
        return LedgerCommand("status", tuple(tokens[1:]))
    if sub in ("link", "relocate", "move"):
        return LedgerCommand("link", tuple(tokens[1:]))
    if sub in ("unlink", "unrelocate"):
        return LedgerCommand("unlink", tuple(tokens[1:]))
    if sub in ("help", "?"):
        return LedgerCommand("help", ())
    # Shorthand: `!ledger owner/repo` -> show that repo
    return LedgerCommand("show", tuple(tokens))


def _fmt_age(ts: int) -> str:
    if not ts:
        return "never"
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def _fmt_scores(entry: LedgerEntry) -> str:
    parts: list[str] = []
    if entry.last_verdict:
        parts.append(f"**{entry.last_verdict}**")
    if entry.last_fidelity is not None:
        parts.append(f"Fid `{entry.last_fidelity}`")
    if entry.last_dmca_risk is not None:
        parts.append(f"DMCA `{entry.last_dmca_risk}`")
    if entry.last_novel_pct is not None:
        parts.append(f"Novel `{entry.last_novel_pct:.0f}%`")
    return " · ".join(parts) if parts else "unvalidated"


def format_ledger_list_embed(
    entries: list[LedgerEntry],
    relocations: dict[str, list[RelocationEdge]],
    *,
    status_filter: str = "",
) -> dict[str, Any]:
    """Render tracked repositories as a compact Fluxer embed."""
    title = f"Repository Ledger ({status_filter})" if status_filter else "Repository Ledger"
    if not entries:
        desc = "No repositories recorded yet. Run `!validate <repo>` or `!ledger status <repo> <state>` to populate it."
    else:
        lines: list[str] = []
        for e in entries[:25]:
            badge = _STATUS_BADGE.get(e.status, e.status)
            label = f"`{strip_repo_source_label(e.display_repo or e.repo_key)}`"
            line = f"• {label} — {badge} · {_fmt_scores(e)} · {_fmt_age(e.last_validated_at)}"
            outs = relocations.get(e.repo_key) or []
            if outs:
                dests = ", ".join(f"`{strip_repo_source_label(edge.to_repo_key)}` ({edge.reason})" for edge in outs[:2])
                line += f"\n  ↳ relocated → {dests}"
            lines.append(line)
        if len(entries) > 25:
            lines.append(f"*…and {len(entries) - 25} more tracked repo(s).*")
        desc = "\n".join(lines)[:3900]
    return {
        "author": {"name": "Axion Validator Ledger"},
        "title": title,
        "description": desc,
        "color": 0x3498DB,
        "timestamp": datetime.fromtimestamp(time.time(), tz=timezone.utc).isoformat(),
        "footer": {"text": f"{len(entries)} tracked repo(s) · !ledger show <repo> for full lineage"},
    }


def format_ledger_entry_embed(
    entry: LedgerEntry,
    *,
    predecessors: list[tuple[RelocationEdge, LedgerEntry | None]],
    successors: list[tuple[RelocationEdge, LedgerEntry | None]],
) -> dict[str, Any]:
    """Render one repository's full ledger state and cross-repo relocation chain."""
    badge = _STATUS_BADGE.get(entry.status, entry.status)
    fields: list[dict[str, Any]] = [
        {"name": "State", "value": badge, "inline": True},
        {"name": "Last Validation", "value": f"{_fmt_scores(entry)}\n{_fmt_age(entry.last_validated_at)}", "inline": True},
        {
            "name": "Metadata",
            "value": (
                f"Branch: `{entry.last_branch or 'n/a'}` · Commit: `{entry.last_head_sha[:12] if entry.last_head_sha else 'n/a'}`\n"
                f"License: `{entry.last_license or 'NONE'}` · Runs: `{entry.validation_count}`"
            ),
            "inline": False,
        },
    ]
    if entry.notes:
        fields.append({"name": "Notes", "value": sanitize_chat_sources(entry.notes)[:1000], "inline": False})
    if predecessors:
        prev_lines = []
        for edge, prev_entry in predecessors[:10]:
            extra = f" ({_STATUS_BADGE.get(prev_entry.status, prev_entry.status)}, {_fmt_scores(prev_entry)})" if prev_entry else ""
            prev_lines.append(f"• `{strip_repo_source_label(edge.from_repo_key)}` — *{edge.reason}*{extra}")
        fields.append({"name": "Prior Location(s) / Relocated From", "value": "\n".join(prev_lines)[:1024], "inline": False})
    if successors:
        next_lines = []
        for edge, next_entry in successors[:10]:
            extra = f" ({_STATUS_BADGE.get(next_entry.status, next_entry.status)}, {_fmt_scores(next_entry)})" if next_entry else ""
            next_lines.append(f"• `{strip_repo_source_label(edge.to_repo_key)}` — *{edge.reason}*{extra}")
        fields.append({"name": "New Location(s) / Relocated To", "value": "\n".join(next_lines)[:1024], "inline": False})

    clean_title = strip_repo_source_label(entry.display_repo or entry.repo_key)
    return {
        "author": {"name": "Axion Validator Ledger"},
        "title": clean_title,
        "color": 0xE74C3C if entry.status == "dmca_removed" else (0xF39C12 if entry.status == "relocated" else 0x2ECC71),
        "fields": fields,
        "timestamp": datetime.fromtimestamp(time.time(), tz=timezone.utc).isoformat(),
        "footer": {"text": f"Build: {clean_title}"},
    }


def backfill_ledger_from_cache(memory: Any) -> int:
    """Idempotently seed `repo_ledger` from historical `validation_cache` rows not yet in the ledger.

    Uses the newest cached validation per canonical `repo_key` and preserves its original
    `stored_at` timestamp. Existing `repo_ledger` rows (including manual statuses) are never overwritten.
    """
    rows = memory.iter_validation_cache_rows()
    added = 0
    seen_keys: set[str] = set()
    for host, repo, branch, head_sha, payload, stored_at in rows:
        try:
            data = json.loads(payload)
            rep_dict = data.get("report") if isinstance(data, dict) else None
            if not isinstance(rep_dict, dict):
                continue
            report = _validation_report_from_dict(rep_dict)
            if report.error:
                continue
        except Exception:
            continue
        repo_key, display_repo, norm_host, norm_url = canonical_key_from_parts(
            host or report.host, report.repo or repo, report.url
        )
        norm_key = memory._norm_repo_key(repo_key)
        if norm_key in seen_keys:
            continue
        seen_keys.add(norm_key)
        if memory.get_ledger_entry(norm_key) is not None:
            continue
        fidelity = None if (report.is_mod or report.fidelity_unverified) else report.fidelity_score
        memory.record_ledger_validation(
            repo_key=norm_key,
            display_repo=display_repo,
            host=norm_host,
            url=norm_url,
            verdict=report.overall_status,
            fidelity=fidelity,
            dmca_risk=report.dmca_risk_score,
            novel_pct=None if report.is_mod else report.novel_code_pct,
            license_spdx=report.license_spdx,
            branch=branch or report.default_branch,
            head_sha=head_sha,
            validated_at=int(stored_at),
        )
        added += 1
    if added:
        logger.info("Backfilled %d repo(s) into repo_ledger from validation_cache", added)
    return added
