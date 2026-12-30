"""Genealogy tree backbone and exclusive per-family composition breakdown.

Maps comparison anchors (both built-in Core roots/branch heads and custom anchors)
onto empirically verified Core families so every validated repository gets:
  1. Vertical lineage placement (which Core family and branch it descends from),
  2. Horizontal port attribution (code ported in from OTHER Core families), and
  3. An exclusive, non-double-counted 100% composition breakdown (Primary Lineage +
     Horizontal Ports + Original / Novel Code) suitable for a donut/pie chart.
"""

from __future__ import annotations

import re
from typing import Any

_RAD_RID_RE = re.compile(r"(?:radicle://[^/]+/|rad:)([a-z0-9]{10,64})", re.IGNORECASE)

# Empirically verified Core families (ordered by prominence in the ecosystem).
# Colors are chosen to stay legible on both dark and light themes.
CORE_FAMILIES: tuple[dict[str, Any], ...] = (
    {
        "id": "victory",
        "label": "VIctory",
        "root_slug": "marvisak/victory",
        "color": "#3b82f6",
        "description": "Original Marvisak/VIctory lineage (hyphenn, Larp, Vodka, ReVIctory, and derivatives)",
    },
    {
        "id": "leonida",
        "label": "Leonida",
        "root_slug": "itsnotrexed/leonida",
        "color": "#a855f7",
        "description": "Original ItsNotRexed/Leonida native recompilation lineage",
    },
    {
        "id": "xcl",
        "label": "xcl",
        "root_slug": "ivall/xcl",
        "color": "#06b6d4",
        "description": "ivall/xcl Xbox Series compatibility layer lineage",
    },
    {
        "id": "xbox2windows",
        "label": "Xbox2Windows",
        "root_slug": "r0y00/xbox2windows",
        "color": "#f59e0b",
        "description": "R0Y00/Xbox2Windows static recompilation lineage",
    },
    {
        "id": "tuxbox",
        "label": "TuxBox",
        "root_slug": "brcly/tuxbox",
        "color": "#ec4899",
        "description": "brcly/TuxBox Linux & Windows compatibility layer lineage",
    },
    {
        "id": "kelvaroq",
        "label": "Kelvaroq (Rust)",
        "root_slug": "stellarr-studio/kelvaroq",
        "color": "#d97706",
        "description": "Independent Rust runtime lineage (stellarr-studio/kelvaroq)",
    },
    {
        "id": "independent",
        "label": "Independent / Clean-Room",
        "root_slug": "",
        "color": "#22c55e",
        "description": "Original codebases with no significant overlap against any Core root",
    },
)

ORIGINAL_COLOR = "#22c55e"
OTHER_COLOR = "#64748b"

FAMILY_BY_ID: dict[str, dict[str, Any]] = {f["id"]: f for f in CORE_FAMILIES}

# Backbone nodes within each Core family (ordered root -> branches).
# `aliases` match normalized `owner/repo` slugs or anchor labels (lowercased).
BACKBONE_NODES: tuple[dict[str, Any], ...] = (
    {
        "id": "victory",
        "family": "victory",
        "label": "VIctory",
        "slug": "Marvisak/VIctory",
        "host": "github.com",
        "parent": None,
        "depth": 0,
        "color": "#3b82f6",
        "aliases": ("victory", "marvisak/victory"),
    },
    {
        "id": "hyphenn",
        "family": "victory",
        "label": "hyphenn",
        "slug": "fxceless/victory-fork",
        "host": "github.com",
        "parent": "victory",
        "depth": 1,
        "color": "#0284c7",
        "aliases": ("hyphenn", "fxceless/victory-fork"),
    },
    {
        "id": "larp",
        "family": "victory",
        "label": "Larp",
        "slug": "larpcity/larp",
        "host": "github.com",
        "parent": "victory",
        "depth": 1,
        "color": "#6366f1",
        "aliases": ("larp", "larpcity", "larpcity/larp"),
    },
    {
        "id": "lmb",
        "family": "victory",
        "label": "Larp-More-Better",
        "slug": "larp-more-better/larp-more-better",
        "host": "github.com",
        "parent": "larp",
        "depth": 2,
        "color": "#818cf8",
        "aliases": ("lmb", "larp-more-better", "larp-more-better/larp-more-better"),
    },
    {
        "id": "vodka",
        "family": "victory",
        "label": "Vodka",
        "slug": "skuza-oss/vodka",
        "host": "github.com",
        "parent": "larp",
        "depth": 2,
        "color": "#0ea5e9",
        "aliases": ("vodka", "skuza-oss/vodka"),
    },
    {
        "id": "cointosser",
        "family": "victory",
        "label": "Hustler (CoinTosser)",
        "slug": "skodar/CoinTosser",
        "host": "git.gtahub.st",
        "parent": "vodka",
        "depth": 3,
        "color": "#14b8a6",
        "aliases": ("hustler", "hustler (cointosser)", "cointosser", "skodar/cointosser"),
    },
    {
        "id": "vodka_continued",
        "family": "victory",
        "label": "Vodka Continued",
        "slug": "clemesbot1/vodka-continued",
        "host": "git.gtahub.st",
        "parent": "vodka",
        "depth": 3,
        "merged_ancestors": ("cointosser",),
        "color": "#38bdf8",
        "aliases": ("vodka continued", "vodka-continued", "clemesbot1/vodka-continued"),
    },
    {
        "id": "darner",
        "family": "victory",
        "label": "Darner",
        "slug": "TrustNo1/Darner",
        "host": "git.gtahub.st",
        "parent": "larp",
        "depth": 2,
        "merged_ancestors": ("vodka", "cointosser"),
        "color": "#10b981",
        "aliases": ("darner", "trustno1/darner", "isitrunningonounce/darner", "tyr0nsur/darner"),
    },
    {
        "id": "larpsandwich",
        "family": "victory",
        "label": "LarpSandwich Native",
        "slug": "LarpSandwich/LarpSandwich_Native",
        "host": "git.gtahub.st",
        "parent": "cointosser",
        "depth": 4,
        "color": "#2dd4bf",
        "aliases": (
            "larpsandwich",
            "larpsandwich native",
            "larpsandwich/larpsandwich_native",
            "mochamishu/larpsandwich_native",
        ),
    },
    {
        "id": "kelvaroq_vodka",
        "family": "victory",
        "label": "Kelvaroq",
        "slug": "fablinoo/kelvaroq",
        "host": "github.com",
        "parent": "larp",
        "depth": 2,
        "color": "#f97316",
        "aliases": ("kelvaroq", "fablinoo/kelvaroq"),
    },
    {
        "id": "revictory",
        "family": "victory",
        "label": "ReVIctory",
        "slug": "ReTerryDavis/ReVIctory",
        "host": "github.com",
        "parent": "hyphenn",
        "depth": 2,
        "color": "#8b5cf6",
        "aliases": ("revictory", "reterrydavis/revictory", "github/reterrydavis--revictory"),
    },
    {
        "id": "leonida",
        "family": "leonida",
        "label": "Leonida",
        "slug": "ItsNotRexed/Leonida",
        "host": "github.com",
        "parent": None,
        "depth": 0,
        "color": "#a855f7",
        "aliases": ("leonida", "itsnotrexed/leonida"),
    },
    {
        "id": "xcl",
        "family": "xcl",
        "label": "xcl",
        "slug": "ivall/xcl",
        "host": "github.com",
        "parent": None,
        "depth": 0,
        "color": "#06b6d4",
        "aliases": ("xcl", "ivall/xcl", "xcl-dev/xcl", "github/xcl-dev--xcl", "gmanka/xcl"),
    },
    {
        "id": "xbox2windows",
        "family": "xbox2windows",
        "label": "Xbox2Windows",
        "slug": "R0Y00/Xbox2Windows",
        "host": "github.com",
        "parent": None,
        "depth": 0,
        "color": "#f59e0b",
        "aliases": ("xbox2windows", "r0y00/xbox2windows"),
    },
    {
        "id": "tuxbox",
        "family": "tuxbox",
        "label": "TuxBox",
        "slug": "brcly/TuxBox",
        "host": "github.com",
        "parent": None,
        "depth": 0,
        "color": "#ec4899",
        "aliases": ("tuxbox", "brcly/tuxbox"),
    },
    {
        "id": "kelvaroq",
        "family": "kelvaroq",
        "label": "Kelvaroq (Archive Rust)",
        "slug": "stellarr-studio/kelvaroq",
        "host": "github.com",
        "parent": None,
        "depth": 0,
        "color": "#d97706",
        "aliases": ("stellarr-studio/kelvaroq",),
    },
    {
        "id": "pengvin",
        "family": "victory",
        "label": "PengVIn",
        "slug": "rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b",
        "host": "oak.radicle.garden",
        "parent": "victory",
        "depth": 1,
        "color": "#14b8a6",
        "aliases": (
            "pengvin",
            "rad:z2k8fticzsezb5pf9ydfk2ghy3v3b",
            "pengvin (rad:z2k8fticzsezb5pf9ydfk2ghy3v3b)",
        ),
    },
)

NODE_BY_ID: dict[str, dict[str, Any]] = {n["id"]: n for n in BACKBONE_NODES}

_ALIAS_TO_NODE: dict[str, str] = {}
for _node in BACKBONE_NODES:
    for _alias in _node["aliases"]:
        _ALIAS_TO_NODE[_alias.lower()] = _node["id"]


def _norm_slug(value: str) -> str:
    s = (value or "").strip().lower()
    for prefix in ("https://", "http://"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    # Strip any `<host>/` prefix (github.com, gitlab.com, codeberg.org, codefloe.com, IP/custom host).
    parts = s.strip("/").split("/")
    if len(parts) >= 3 and ("." in parts[0] or ":" in parts[0]):
        s = "/".join(parts[1:])
    return s.strip("/")


def anchor_to_node(label: str, repo_slug: str = "") -> str | None:
    """Resolve an anchor `owner/repo` slug or label to a backbone node ID, or None.

    // INVARIANT (slug-before-label): prevents an arbitrary custom anchor labeled e.g. `"Larp"`
    // from hijacking the canonical backbone node when `repo_slug` is a non-backbone repository,
    // while preserving historical cached matches labeled `"Larp"` whose `repo_slug` is a
    // same-family backbone node (e.g. `"larp-more-better/larp-more-better"`).
    """
    m = _RAD_RID_RE.search(f"{repo_slug} {label}")
    rad_cand = f"rad:{m.group(1).lower()}" if m else ""
    slug_norm = _norm_slug(repo_slug)
    slug_nid: str | None = None
    for candidate in (slug_norm, rad_cand):
        if candidate and candidate in _ALIAS_TO_NODE:
            slug_nid = _ALIAS_TO_NODE[candidate]
            break

    lbl = (label or "").strip().lower()
    lbl_nid = _ALIAS_TO_NODE.get(lbl) if lbl else None
    if slug_nid is not None:
        # Preserve historical same-family label mapping (e.g. label "Larp" on lmb slug).
        if lbl_nid is not None and NODE_BY_ID[lbl_nid]["family"] == NODE_BY_ID[slug_nid]["family"]:
            return lbl_nid
        return slug_nid
    if lbl_nid is not None and not slug_norm:
        return lbl_nid
    return None


def _extract_host(value: str) -> str:
    s = (value or "").strip().lower()
    for prefix in ("https://", "http://", "radicle://"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    parts = s.strip("/").split("/")
    if len(parts) >= 2 and ("." in parts[0] or ":" in parts[0]) and not parts[0].startswith("rad:"):
        return parts[0]
    return ""


def own_backbone_node(repo_slug: str, *, host: str = "", repo_key: str = "") -> str | None:
    """Return a backbone node ID ONLY when the target repository IS that canonical upstream
    (matching its canonical host, e.g. `github.com/larpcity/larp`, so a later continuation on
    another host like `git.larpcity.xyz/larpcity/larp` is still diffed against `Larp`).
    """
    nid = anchor_to_node("", repo_slug or repo_key)
    if nid is None:
        return None
    if "rad:" in f"{repo_slug} {repo_key}".lower():
        return nid
    eff_host = (host or _extract_host(repo_key) or _extract_host(repo_slug)).strip().lower()
    canon_host = str(NODE_BY_ID[nid].get("host") or "").strip().lower()
    if eff_host and canon_host and eff_host != canon_host:
        return None
    return nid


def _allowed_same_family_ancestors(target_nid: str) -> set[str]:
    """Return all chronologically earlier same-family ancestors (`parent` + `merged_ancestors`).

    INVARIANT (chronological-dag): `BACKBONE_NODES` `parent` and `merged_ancestors` edges form a
    strict DAG ordered by verified git-commit fork/merge dates so no upstream node can ever inherit
    backwards in time from a later fork (e.g. `VIctory` from Dec-10 `PengVIn`, or `Larp` from `Darner`).
    """
    allowed: set[str] = set()
    stack: list[str] = []
    start = NODE_BY_ID.get(target_nid)
    if not start:
        return allowed
    if start.get("parent"):
        stack.append(str(start["parent"]))
    for m in start.get("merged_ancestors") or ():
        stack.append(str(m))
    while stack:
        cur = stack.pop()
        if cur == target_nid or cur in allowed or cur not in NODE_BY_ID:
            continue
        allowed.add(cur)
        node = NODE_BY_ID[cur]
        if node.get("parent"):
            stack.append(str(node["parent"]))
        for m in node.get("merged_ancestors") or ():
            stack.append(str(m))
    return allowed


def is_verified_ancestor_family(target_nid: str | None, core_fid: str) -> bool:
    """True when `target_nid` is a non-root backbone child whose verified parent belongs to `core_fid`."""
    if not target_nid or target_nid not in NODE_BY_ID:
        return False
    node = NODE_BY_ID[target_nid]
    return node.get("parent") is not None and node.get("family") == core_fid


def should_skip_anchor_for_target(target_nid: str | None, anc_nid: str | None) -> bool:
    """True when `target_nid` is a canonical backbone node and `anc_nid` is NOT an allowed
    chronological ancestor within the same Core family (prevents self, descendant, and later-branch loops).
    """
    if not target_nid or not anc_nid:
        return False
    if target_nid == anc_nid:
        return True
    t_node = NODE_BY_ID.get(target_nid)
    a_node = NODE_BY_ID.get(anc_nid)
    if t_node and a_node and t_node["family"] == a_node["family"]:
        return anc_nid not in _allowed_same_family_ancestors(target_nid)
    return is_descendant_of(anc_nid, target_nid)


# Minimum raw-overlap gain (in percentage points) a deeper descendant node must achieve over EVERY
# matched vertical ancestor to claim `parent_node` / pedigree head. Prevents a downstream fork that
# merely inherits an ancestor's code (or 1-2 cherry-picked files, e.g. `Darner 40.5%` vs `Larp 40.3%`
# on `git.larpcity.xyz/larpcity/larp`, or `Vodka Continued 82.8%` vs `CoinTosser 87.1%` on `anachronic`)
# from hijacking lineage placement.
MIN_DESCENDANT_GAIN_PCT = 2.5


def _select_pedigree_head(
    node_pcts: dict[str, float],
    primary_family: str,
    *,
    threshold_pct: float = 15.0,
    min_gain_pct: float = MIN_DESCENDANT_GAIN_PCT,
) -> tuple[str, float] | None:
    """Select `(chosen_node_id, raw_pct)` within `primary_family` enforcing monotonic ancestor gain."""
    cands = {
        nid: pct
        for nid, pct in node_pcts.items()
        if nid in NODE_BY_ID and NODE_BY_ID[nid]["family"] == primary_family and pct >= threshold_pct
    }
    if not cands:
        return None
    valid: list[tuple[str, float, int]] = []
    for nid, pct in cands.items():
        anc_pcts = [ap for a, ap in cands.items() if a != nid and is_descendant_of(nid, a)]
        if any((pct + 1e-6) < (ap + min_gain_pct) for ap in anc_pcts):
            continue
        valid.append((nid, pct, int(NODE_BY_ID[nid]["depth"])))
    if not valid:
        valid = [(nid, pct, int(NODE_BY_ID[nid]["depth"])) for nid, pct in cands.items()]
    chosen = max(valid, key=lambda c: (round(c[1], 2), c[2], c[0]))
    return chosen[0], chosen[1]


def anchor_to_family(label: str, repo_slug: str = "") -> str:
    """Resolve an anchor label or `owner/repo` slug to a Core family ID (or `custom:<label>`)."""
    node_id = anchor_to_node(label, repo_slug)
    if node_id is not None:
        return NODE_BY_ID[node_id]["family"]
    clean = (label or _norm_slug(repo_slug) or "other").strip().lower()
    return f"custom:{clean}"


def family_meta(family_id: str) -> tuple[str, str]:
    """Return `(display_label, hex_color)` for any Core or custom family ID."""
    if family_id == "original":
        return ("Original code", ORIGINAL_COLOR)
    if family_id in FAMILY_BY_ID:
        f = FAMILY_BY_ID[family_id]
        return (f["label"], f["color"])
    if family_id.startswith("custom:"):
        return (family_id[len("custom:") :], OTHER_COLOR)
    return (family_id, OTHER_COLOR)


def node_meta(node_or_fam_id: str) -> tuple[str, str]:
    """Return `(display_label, hex_color)` for a backbone node, Core family, or custom ID."""
    if node_or_fam_id == "original":
        return ("Original code", ORIGINAL_COLOR)
    if node_or_fam_id in NODE_BY_ID:
        n = NODE_BY_ID[node_or_fam_id]
        return (n["label"], n["color"])
    return family_meta(node_or_fam_id)


def node_path(node_id: str) -> list[dict[str, str]]:
    """Return the chain of backbone nodes from Core Root down to `node_id`."""
    chain: list[dict[str, str]] = []
    cur: str | None = node_id
    seen: set[str] = set()
    while cur and cur in NODE_BY_ID and cur not in seen:
        seen.add(cur)
        n = NODE_BY_ID[cur]
        chain.append({"id": n["id"], "label": n["label"], "slug": n["slug"], "color": n["color"]})
        cur = n["parent"]
    chain.reverse()
    return chain


def build_exclusive_family_breakdown(
    src_blobs: list[tuple[str, str, int]],
    best_file_shared: dict[str, float],
    per_file_node: dict[str, dict[str, float]],
    *,
    primary_threshold_pct: float = 15.0,
    target_node_id: str | None = None,
) -> list[dict[str, Any]]:
    """Compute an exclusive, byte-weighted 100% per-layer ancestry breakdown (schema v3).

    INVARIANT: Every byte of every source file is attributed to exactly ONE bucket:
      - Families with < 5.0% raw repo-wide share are dropped before bucketing so boilerplate
        noise never leaks phantom slices or erodes `Original code`.
      - `original` gets `sz * (1 - shared)` and keeps `orig_pct = round(100 * original_bytes / total_bytes, 1)`
        so `Original code % == round(novel_pct, 1)` always holds (any ±0.1% rounding residual is
        absorbed on the largest non-original slice).
      - Each file's shared bytes go to the earliest matching ancestor on the primary pedigree
        within `max(max_r - 0.05, max_r * 0.90)` of the file's best ratio.
    """
    total_bytes = sum(sz for _, _, sz in src_blobs)
    if total_bytes <= 0:
        return []

    def _node_family(nid: str) -> str:
        return NODE_BY_ID[nid]["family"] if nid in NODE_BY_ID else nid

    def _node_depth(nid: str) -> int:
        return int(NODE_BY_ID[nid]["depth"]) if nid in NODE_BY_ID else 99

    # 1. Compute family-level raw shared bytes and drop families with < 5.0% raw share.
    family_raw_bytes: dict[str, float] = {}
    for path, _, sz in src_blobs:
        per_fam: dict[str, float] = {}
        for nid, ratio in per_file_node.get(path, {}).items():
            if ratio > 0.0:
                fid = _node_family(nid)
                if ratio > per_fam.get(fid, 0.0):
                    per_fam[fid] = ratio
        for fid, r in per_fam.items():
            family_raw_bytes[fid] = family_raw_bytes.get(fid, 0.0) + (sz * r)

    active_fams = {
        fid
        for fid, b in family_raw_bytes.items()
        if (100.0 * b / total_bytes)
        >= (0.5 if is_verified_ancestor_family(target_node_id, fid) else 5.0)
    }

    primary_family: str | None = None
    if active_fams:
        best_fam = max(active_fams, key=lambda fid: (family_raw_bytes[fid], fid))
        eff_primary_thr = (
            0.5 if is_verified_ancestor_family(target_node_id, best_fam) else primary_threshold_pct
        )
        if (100.0 * family_raw_bytes[best_fam] / total_bytes) >= eff_primary_thr:
            primary_family = best_fam

    # 2. Compute primary pedigree `path_ids` first (>= primary_threshold_pct, monotonic ancestor gain).
    # If the target is itself a known backbone node in `primary_family`, honor its own pedigree
    # rather than letting a sibling node claim its ancestor-shared bytes.
    path_ids: set[str] = set()
    if primary_family is not None:
        if (
            target_node_id
            and target_node_id in NODE_BY_ID
            and NODE_BY_ID[target_node_id]["family"] == primary_family
        ):
            path_ids = {n["id"] for n in node_path(target_node_id)}
        else:
            node_raw_pcts: dict[str, float] = {}
            for path, _, sz in src_blobs:
                for nid, ratio in per_file_node.get(path, {}).items():
                    if ratio > 0.0 and nid in NODE_BY_ID and NODE_BY_ID[nid]["family"] == primary_family:
                        node_raw_pcts[nid] = node_raw_pcts.get(nid, 0.0) + (100.0 * sz * ratio / total_bytes)
            chosen_head = _select_pedigree_head(
                node_raw_pcts,
                primary_family,
                threshold_pct=primary_threshold_pct,
            )
            if chosen_head is not None:
                path_ids = {n["id"] for n in node_path(chosen_head[0])}

    # 3. Attribute each file's shared bytes to the earliest matching ancestor on the pedigree.
    buckets: dict[str, float] = {}
    original_bytes = 0.0
    for path, _, sz in src_blobs:
        nodes = {
            nid: r
            for nid, r in per_file_node.get(path, {}).items()
            if r > 0.0 and _node_family(nid) in active_fams
        }
        raw_shared = max(0.0, min(1.0, best_file_shared.get(path, 0.0)))
        shared = min(raw_shared, max(nodes.values())) if nodes else 0.0
        original_bytes += sz * (1.0 - shared)
        if shared <= 0.0 or not nodes:
            continue
        max_r = max(nodes.values())
        near = [(nid, r) for nid, r in nodes.items() if r >= max(max_r - 0.05, max_r * 0.90)]
        winner = min(
            near,
            key=lambda kv: (
                0 if _node_family(kv[0]) == primary_family else 1,
                0 if kv[0] in path_ids else 1,
                _node_depth(kv[0]) if kv[0] in path_ids else 99,
                -kv[1],
                kv[0],
            ),
        )[0]
        buckets[winner] = buckets.get(winner, 0.0) + (sz * shared)

    # 4. Fold < 0.5% generation dust into the largest active node of the same family before rounding.
    dust_threshold = 0.005 * total_bytes
    kept_buckets = {nid: b for nid, b in buckets.items() if b >= dust_threshold}
    for nid, b in buckets.items():
        if b < dust_threshold:
            fid = _node_family(nid)
            same_fam = [k for k in kept_buckets if _node_family(k) == fid]
            if same_fam:
                target_nid = max(same_fam, key=lambda k: (kept_buckets[k], k))
                kept_buckets[target_nid] += b

    slices: list[dict[str, Any]] = []
    for nid, b in sorted(kept_buckets.items(), key=lambda kv: (-kv[1], kv[0])):
        pct = round(100.0 * b / total_bytes, 1)
        if pct < 0.5:
            continue
        label, color = node_meta(nid)
        role = "primary" if _node_family(nid) == primary_family else "horizontal"
        slices.append({"id": nid, "label": label, "pct": pct, "role": role, "color": color, "v": 3})

    orig_pct = round(100.0 * original_bytes / total_bytes, 1)
    if orig_pct >= 0.5 or not slices:
        slices.append(
            {"id": "original", "label": "Original code", "pct": orig_pct, "role": "original", "color": ORIGINAL_COLOR, "v": 3}
        )

    # INVARIANT (original-novel-parity): absorb any ±0.1% rounding residual on the largest
    # non-original slice so `Original code % == round(novel_pct, 1)` always holds.
    total_pct = round(sum(s["pct"] for s in slices), 1)
    if slices and total_pct != 100.0:
        non_orig = [s for s in slices if s["id"] != "original"]
        target_slice = max(non_orig, key=lambda s: s["pct"]) if non_orig else slices[0]
        target_slice["pct"] = round(max(0.0, target_slice["pct"] + (100.0 - total_pct)), 1)

    return slices


def _fallback_composition(
    overlap_matches: list[dict[str, Any]],
    novel_pct: float | None,
    primary_family: str | None,
    path: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Synthesize a per-generation 100% composition when v3 `family_breakdown` isn't cached yet.

    Walks the vertical pedigree from oldest -> newest so each generation gets ONLY its incremental
    additions above earlier ancestors (e.g. Larp 16.9%, Vodka +58.0%, Kelvaroq +17.8%, Original 7.3%)
    rather than attributing the entire stack to the earliest Core root.
    """
    node_pcts: dict[str, float] = {}
    horiz_by_fam: dict[str, tuple[str, float, int]] = {}  # fid -> (key, pct, depth)
    for m in overlap_matches:
        pct = float(m.get("shared_pct") or 0.0)
        if pct <= 0.0:
            continue
        anc = str(m.get("anchor") or "")
        rep = str(m.get("repo") or "")
        nid = anchor_to_node(anc, rep)
        fid = anchor_to_family(anc, rep)
        if primary_family and fid == primary_family and nid is not None:
            if pct > node_pcts.get(nid, 0.0):
                node_pcts[nid] = pct
        else:
            key = nid or fid
            depth = int(NODE_BY_ID[nid]["depth"]) if nid and nid in NODE_BY_ID else 0
            prev = horiz_by_fam.get(fid)
            if prev is None or (pct, depth) > (prev[1], prev[2]):
                horiz_by_fam[fid] = (key, pct, depth)

    horiz_fams: dict[str, float] = {k: p for k, p, _ in horiz_by_fam.values()}
    if novel_pct is None and not node_pcts and not horiz_fams:
        return []

    max_pct = max([*node_pcts.values(), *horiz_fams.values()], default=0.0)
    orig = max(0.0, min(100.0, float(novel_pct))) if novel_pct is not None else max(0.0, 100.0 - max_pct)
    shared_budget = max(0.0, 100.0 - orig)

    # Compute incremental per-layer shares along the vertical pedigree (oldest -> newest).
    ordered_ids = [n["id"] for n in (path or []) if n["id"] in node_pcts]
    for nid in sorted(node_pcts, key=lambda x: NODE_BY_ID[x]["depth"]):
        if nid not in ordered_ids:
            ordered_ids.append(nid)

    # Clamp ancestor values along `ordered_ids` to `node_pcts[parent_node]` so a slightly
    # higher ancestor overlap cannot starve the deepest attached branch.
    deepest_id = path[-1]["id"] if path and path[-1]["id"] in node_pcts else None
    deepest_cap = node_pcts[deepest_id] if deepest_id is not None else None

    raw_layers: list[tuple[str, float, str]] = []  # (id, raw_weight, role)
    cum = 0.0
    for nid in ordered_ids:
        val = node_pcts[nid]
        if deepest_cap is not None and nid != deepest_id and is_descendant_of(deepest_id, nid):
            val = min(val, deepest_cap)
        delta = max(0.0, val - cum)
        if delta > 0.0:
            raw_layers.append((nid, delta, "primary"))
            cum = val

    # If the union shared budget (`100 - novel`) exceeds the deepest anchor's raw %
    # (because some files came from sibling/branch deltas), attribute the remainder to the
    # deepest matched layer in the vertical chain when there are no horizontal ports.
    if raw_layers and not horiz_fams and shared_budget > cum:
        last_id, last_w, last_role = raw_layers[-1]
        raw_layers[-1] = (last_id, last_w + (shared_budget - cum), last_role)

    for hkey, hval in sorted(horiz_fams.items(), key=lambda kv: (-kv[1], kv[0])):
        raw_layers.append((hkey, hval, "horizontal"))

    raw_sum = sum(w for _, w, _ in raw_layers)
    scale = (shared_budget / raw_sum) if (raw_sum > 0.0 and shared_budget > 0.0) else 0.0

    slices: list[dict[str, Any]] = []
    for sid, w, role in sorted(raw_layers, key=lambda item: (-item[1], item[0])):
        pct = round(w * scale, 1)
        if pct < 0.5:
            continue
        label, color = node_meta(sid)
        slices.append({"id": sid, "label": label, "pct": pct, "role": role, "color": color})

    orig_r = round(orig, 1)
    if orig_r >= 0.5 or not slices:
        slices.append(
            {"id": "original", "label": "Original code", "pct": orig_r, "role": "original", "color": ORIGINAL_COLOR}
        )

    total_pct = round(sum(s["pct"] for s in slices), 1)
    if slices and total_pct != 100.0:
        non_orig = [s for s in slices if s["id"] != "original"]
        target_slice = max(non_orig, key=lambda s: s["pct"]) if non_orig else slices[0]
        target_slice["pct"] = round(max(0.0, target_slice["pct"] + (100.0 - total_pct)), 1)
    return slices


def is_descendant_of(candidate_id: str, ancestor_id: str) -> bool:
    """Return True if `candidate_id` descends from `ancestor_id` via `parent` or `merged_ancestors`."""
    if not candidate_id or not ancestor_id or candidate_id not in NODE_BY_ID:
        return False
    return ancestor_id in _allowed_same_family_ancestors(candidate_id)


def _lca(u: str | None, v: str | None) -> str | None:
    """Return the deepest common ancestor backbone node of `u` and `v` (honoring `merged_ancestors`)."""
    if not u or not v or u not in NODE_BY_ID or v not in NODE_BY_ID:
        return None
    if NODE_BY_ID[u]["family"] != NODE_BY_ID[v]["family"]:
        return None
    anc_u = {u} | _allowed_same_family_ancestors(u)
    anc_v = {v} | _allowed_same_family_ancestors(v)
    common = anc_u & anc_v
    if not common:
        return None
    return max(common, key=lambda nid: (int(NODE_BY_ID[nid]["depth"]), nid))


def _enrich_composition(
    composition: list[dict[str, Any]],
    overlap_matches: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Copy composition slices and attach raw anchor file-match metadata without cross-node leakage.

    INVARIANT (tooltip-isolation): `match_by_node[nid]` is kept separate from `match_by_family[fid]`;
    backbone node slices only look up `match_by_node`, never falling back to a sibling/descendant
    anchor in `match_by_family`.
    """
    match_by_node: dict[str, dict[str, Any]] = {}
    match_by_family: dict[str, dict[str, Any]] = {}
    for m in overlap_matches:
        anc = str(m.get("anchor") or "")
        rep = str(m.get("repo") or "")
        nid = anchor_to_node(anc, rep)
        fid = anchor_to_family(anc, rep)
        pct = float(m.get("shared_pct") or 0.0)
        if nid is not None:
            prev = match_by_node.get(nid)
            if prev is None or pct > float(prev.get("shared_pct") or 0.0):
                match_by_node[nid] = m
        prev_f = match_by_family.get(fid)
        if prev_f is None or pct > float(prev_f.get("shared_pct") or 0.0):
            match_by_family[fid] = m

    enriched: list[dict[str, Any]] = []
    for raw_s in composition:
        s = dict(raw_s)
        sid = str(s.get("id") or "")
        if sid:
            label, color = node_meta(sid)
            s["label"] = label
            s["color"] = color
        m = match_by_node.get(sid)
        if m is None and sid not in NODE_BY_ID:
            m = match_by_family.get(sid)
        if m:
            s["repo"] = str(m.get("repo") or "")
            s["shared_files"] = int(m.get("shared_files") or 0)
            s["total_files"] = int(m.get("total_files") or 0)
            s["raw_pct"] = round(float(m.get("shared_pct") or 0.0), 1)
        enriched.append(s)
    return enriched


def analyze_repo_lineage(item: dict[str, Any]) -> dict[str, Any]:
    """Compute vertical lineage placement, horizontal ports, and 100% composition for one build."""
    repo_slug = _norm_slug(str(item.get("display_repo") or item.get("repo_key") or ""))
    overlap_matches = list(item.get("overlap_matches") or [])
    novel_pct = item.get("novel_pct")
    raw_breakdown = list(item.get("family_breakdown") or [])

    # Only trust v3 per-layer cached `family_breakdown` (ignore older v1/v2 breakdowns).
    if raw_breakdown and not all(s.get("v") == 3 for s in raw_breakdown):
        raw_breakdown = []

    verdict_u = str(item.get("verdict") or "").upper()
    status_l = str(item.get("status") or "").lower()
    if verdict_u == "UNVALIDATED" and status_l != "dmca_removed" and not overlap_matches and not raw_breakdown:
        return {
            "primary_family": "unvalidated",
            "primary_family_label": "Unvalidated",
            "primary_family_color": OTHER_COLOR,
            "parent_node": None,
            "parent_label": "Unvalidated",
            "parent_pct": None,
            "is_core_root": False,
            "is_backbone_self": False,
            "path": [],
            "horizontal_ports": [],
            "composition": [],
            "exact_breakdown": False,
        }
    own_node_id = own_backbone_node(
        str(item.get("display_repo") or repo_slug),
        host=str(item.get("host") or ""),
        repo_key=str(item.get("repo_key") or ""),
    )

    # Generalize backbone self-placement to ALL canonical backbone nodes (both Core Roots and
    # intermediate branch heads like hyphenn, Larp, Larp-More-Better, Vodka, Darner, ReVIctory).
    if own_node_id is not None:
        fam_id = NODE_BY_ID[own_node_id]["family"]
        fam_label, fam_color = family_meta(fam_id)
        is_core_root = NODE_BY_ID[own_node_id]["parent"] is None
        path_nodes = node_path(own_node_id)

        # INVARIANT (strict-ancestor-only): within a backbone node's own Core family, never
        # attribute its code to itself, its descendants, or later/sibling branches.
        non_desc_matches = [
            m
            for m in overlap_matches
            if not should_skip_anchor_for_target(
                own_node_id,
                anchor_to_node(str(m.get("anchor") or ""), str(m.get("repo") or "")),
            )
        ]
        filtered_breakdown = [
            s
            for s in raw_breakdown
            if not (
                (sid := str(s.get("id") or "")) in NODE_BY_ID
                and should_skip_anchor_for_target(own_node_id, sid)
            )
        ]

        if (verdict_u == "UNVALIDATED" or novel_pct is None) and not non_desc_matches and not filtered_breakdown:
            return {
                "primary_family": fam_id,
                "primary_family_label": fam_label,
                "primary_family_color": fam_color,
                "parent_node": own_node_id,
                "parent_label": NODE_BY_ID[own_node_id]["label"],
                "parent_pct": None,
                "is_core_root": is_core_root,
                "is_backbone_self": True,
                "path": path_nodes,
                "horizontal_ports": [],
                "composition": [],
                "exact_breakdown": False,
            }

        if filtered_breakdown and len(filtered_breakdown) == len(raw_breakdown):
            composition = _enrich_composition(filtered_breakdown, non_desc_matches)
            exact_bd = True
        else:
            sum_non_desc = min(100.0, sum(float(m.get("shared_pct") or 0.0) for m in non_desc_matches))
            eff_novel = max(float(novel_pct or 0.0), 100.0 - sum_non_desc)
            base_comp = _fallback_composition(
                non_desc_matches,
                eff_novel,
                None if is_core_root else fam_id,
                None if is_core_root else path_nodes[:-1],
            )
            composition = _enrich_composition(base_comp, non_desc_matches)
            exact_bd = is_core_root and not non_desc_matches

        horizontal = [
            {"id": s["id"], "label": s["label"], "pct": s["pct"], "color": s["color"]}
            for s in composition
            if s.get("role") == "horizontal" and float(s.get("pct") or 0.0) >= 5.0
        ]
        return {
            "primary_family": fam_id,
            "primary_family_label": fam_label,
            "primary_family_color": fam_color,
            "parent_node": own_node_id,
            "parent_label": NODE_BY_ID[own_node_id]["label"],
            "parent_pct": None,
            "is_core_root": is_core_root,
            "is_backbone_self": True,
            "path": path_nodes,
            "horizontal_ports": horizontal,
            "composition": composition,
            "exact_breakdown": exact_bd,
        }

    # Unvalidated repositories (never audited or unreachable stubs) must NEVER be labeled
    # "Independent / Clean-Room".
    if (verdict_u == "UNVALIDATED" or novel_pct is None) and not overlap_matches and not raw_breakdown:
        return {
            "primary_family": "unvalidated",
            "primary_family_label": "Unvalidated",
            "primary_family_color": "#94a3b8",
            "parent_node": None,
            "parent_label": "Unvalidated",
            "parent_pct": None,
            "is_core_root": False,
            "is_backbone_self": False,
            "path": [{"id": "unvalidated", "label": "Unvalidated", "slug": "", "color": "#94a3b8"}],
            "horizontal_ports": [],
            "composition": [],
            "exact_breakdown": False,
        }

    # Map each overlap match to its family and backbone node.
    fam_best: dict[str, float] = {}
    node_best: dict[str, float] = {}
    for m in overlap_matches:
        pct = float(m.get("shared_pct") or 0.0)
        if pct <= 0.0:
            continue
        anc = str(m.get("anchor") or "")
        rep = str(m.get("repo") or "")
        fam_id = anchor_to_family(anc, rep)
        if pct > fam_best.get(fam_id, 0.0):
            fam_best[fam_id] = pct
        nid = anchor_to_node(anc, rep)
        if nid is not None and pct > node_best.get(nid, 0.0):
            node_best[nid] = pct

    # Determine primary family (from exact v3 breakdown if available, else highest overlap >= 15%).
    primary_family: str | None = None
    for s in raw_breakdown:
        if s.get("role") == "primary":
            sid = str(s.get("id") or "")
            primary_family = NODE_BY_ID[sid]["family"] if sid in NODE_BY_ID else sid
            break
    if not primary_family and fam_best:
        best_fam, best_pct = max(fam_best.items(), key=lambda kv: kv[1])
        if best_pct >= 15.0 and (best_fam in FAMILY_BY_ID or best_fam.startswith("custom:")):
            primary_family = best_fam

    if not primary_family or (primary_family not in FAMILY_BY_ID and not primary_family.startswith("custom:")):
        primary_family = "independent"

    fam_label, fam_color = family_meta(primary_family)
    # INVARIANT (clean-room-label): never label a repository with >= 5% matched anchor overlap
    # as "Independent / Clean-Room" — classify it under `primary_family = "partial"`.
    has_partial_overlap = (
        primary_family == "independent"
        and (
            bool(fam_best and max(fam_best.values()) >= 5.0)
            or (novel_pct is not None and float(novel_pct) <= 95.0 and bool(overlap_matches))
        )
    )
    if has_partial_overlap:
        primary_family = "partial"
        fam_label = "Partial overlap"
        fam_color = OTHER_COLOR

    # Pick the matching backbone node within the primary Core family enforcing monotonic ancestor gain.
    parent_node: str | None = None
    parent_pct: float | None = None
    if primary_family in FAMILY_BY_ID and primary_family != "independent":
        chosen_head = _select_pedigree_head(node_best, primary_family, threshold_pct=15.0)
        if chosen_head is not None:
            parent_node, parent_pct = chosen_head[0], round(chosen_head[1], 1)
        else:
            # Attach to the family's root node if matched via family_breakdown only.
            root_nodes = [n["id"] for n in BACKBONE_NODES if n["family"] == primary_family and n["parent"] is None]
            parent_node = root_nodes[0] if root_nodes else None
    elif primary_family.startswith("custom:") and primary_family in fam_best:
        parent_pct = round(fam_best[primary_family], 1)

    path_nodes = (
        node_path(parent_node)
        if parent_node
        else [{"id": primary_family, "label": fam_label, "slug": "", "color": fam_color}]
    )

    base_composition = (
        raw_breakdown
        if raw_breakdown
        else _fallback_composition(
            overlap_matches,
            novel_pct,
            None if primary_family in ("independent", "partial") else primary_family,
            path_nodes if parent_node else None,
        )
    )
    composition = _enrich_composition(base_composition, overlap_matches)

    horizontal = [
        {"id": s["id"], "label": s["label"], "pct": s["pct"], "color": s["color"]}
        for s in composition
        if s.get("role") == "horizontal" and float(s.get("pct") or 0.0) >= 5.0
    ]

    return {
        "primary_family": primary_family,
        "primary_family_label": fam_label,
        "primary_family_color": fam_color,
        "parent_node": parent_node,
        "parent_label": NODE_BY_ID[parent_node]["label"] if parent_node and parent_node in NODE_BY_ID else fam_label,
        "parent_pct": parent_pct,
        "is_core_root": False,
        "is_backbone_self": False,
        "path": path_nodes,
        "horizontal_ports": horizontal,
        "composition": composition,
        "exact_breakdown": bool(raw_breakdown),
    }


def _extract_rad_rid(entry: dict[str, Any]) -> str:
    """Return lowercased Radicle RID if present in `repo_key` or `display_repo`, else ''."""
    text = f"{entry.get('repo_key', '')} {entry.get('display_repo', '')}"
    m = _RAD_RID_RE.search(text)
    return m.group(1).lower() if m else ""


def compute_closest_relatives(
    target: dict[str, Any],
    all_entries: list[dict[str, Any]],
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Find the closest related builds in the ledger for a 23andMe-style 'Closest Relatives' list.

    - Excludes collapsed mirrors, relocation edges of `target`, and duplicate Radicle RIDs.
    - For a Core Root (e.g. `Marvisak/VIctory`), ranks downstream builds in the same Core family.
    - For other builds, computes vertical shared ancestry per Core family at `LCA(u_target, u_other)`
      plus `min` on matching horizontal/custom nodes, treating a backbone entry's cumulative share
      at its own `own_node_id` as 100.0% without clamping by `100 - o_nov`.
    - For Independent / Clean-Room builds with no shared anchors, returns an empty list.
    """
    t_key = str(target.get("repo_key") or "").lower()
    t_slug = _norm_slug(str(target.get("display_repo") or target.get("repo_key") or ""))
    t_own = own_backbone_node(
        t_slug,
        host=str(target.get("host") or ""),
        repo_key=str(target.get("repo_key") or ""),
    )
    t_lin = target.get("lineage") or analyze_repo_lineage(target)
    t_fam = str(t_lin.get("primary_family") or "independent")
    t_parent = t_lin.get("parent_node")
    t_is_root = bool(t_lin.get("is_core_root"))
    t_path_ids = {n["id"] for n in (t_lin.get("path") or []) if n.get("id")}
    t_rid = _extract_rad_rid(target)

    # Exclude target itself, its mirrors, and its direct relocation edges.
    excluded_keys: set[str] = {t_key}
    for m in (target.get("mirrors") or []):
        mk = str(m.get("repo_key") or "").lower()
        if mk:
            excluded_keys.add(mk)
    for r in (target.get("relocations_in") or []):
        rk = str(r.get("from_repo_key") or "").lower()
        if rk:
            excluded_keys.add(rk)
    for r in (target.get("relocations_out") or []):
        rk = str(r.get("to_repo_key") or "").lower()
        if rk:
            excluded_keys.add(rk)

    def _entry_profile(
        entry: dict[str, Any], lin: dict[str, Any], own_nid: str | None
    ) -> tuple[dict[str, float], dict[str, str], dict[str, float]]:
        """Return `(node_slices, deepest_node_by_fam, custom_slices)` for one build."""
        node_slices: dict[str, float] = {}
        custom_slices: dict[str, float] = {}
        for s in (lin.get("composition") or []):
            sid = str(s.get("id") or "")
            if not sid or sid == "original":
                continue
            pct = float(s.get("pct") or 0.0)
            if pct <= 0.0:
                continue
            if sid in NODE_BY_ID:
                node_slices[sid] = node_slices.get(sid, 0.0) + pct
            else:
                custom_slices[sid] = custom_slices.get(sid, 0.0) + pct

        if not node_slices and not custom_slices:
            for m in (entry.get("overlap_matches") or []):
                pct = float(m.get("shared_pct") or 0.0)
                if pct <= 0.0:
                    continue
                anc = str(m.get("anchor") or "")
                rep = str(m.get("repo") or "")
                nid = anchor_to_node(anc, rep)
                fid = anchor_to_family(anc, rep)
                if nid is not None:
                    if pct > node_slices.get(nid, 0.0):
                        node_slices[nid] = pct
                elif pct > custom_slices.get(fid, 0.0):
                    custom_slices[fid] = pct

        # Deepest backbone node per Core family (for LCA computation).
        deepest_by_fam: dict[str, str] = {}
        for nid in node_slices:
            fid = NODE_BY_ID[nid]["family"]
            prev = deepest_by_fam.get(fid)
            if prev is None or int(NODE_BY_ID[nid]["depth"]) > int(NODE_BY_ID[prev]["depth"]):
                deepest_by_fam[fid] = nid
        pnode = lin.get("parent_node")
        if pnode and pnode in NODE_BY_ID:
            fid = NODE_BY_ID[pnode]["family"]
            prev = deepest_by_fam.get(fid)
            if prev is None or int(NODE_BY_ID[pnode]["depth"]) >= int(NODE_BY_ID[prev]["depth"]):
                deepest_by_fam[fid] = pnode
        if own_nid and own_nid in NODE_BY_ID:
            fid = NODE_BY_ID[own_nid]["family"]
            deepest_by_fam[fid] = own_nid

        return node_slices, deepest_by_fam, custom_slices

    def _cum_share_at(node_slices: dict[str, float], own_nid: str | None, anc_id: str) -> float:
        """Cumulative ancestry share of a build at backbone node `anc_id`."""
        if own_nid == anc_id:
            return 100.0
        anc_path = {n["id"] for n in node_path(anc_id)}
        return sum(pct for nid, pct in node_slices.items() if nid in anc_path)

    def _fam_totals(node_slices: dict[str, float], custom_slices: dict[str, float]) -> dict[str, float]:
        out: dict[str, float] = dict(custom_slices)
        for nid, pct in node_slices.items():
            fid = NODE_BY_ID[nid]["family"]
            out[fid] = out.get(fid, 0.0) + pct
        return out

    t_nodes, t_deepest, t_custom = _entry_profile(target, t_lin, t_own)
    t_fam_vec = _fam_totals(t_nodes, t_custom)
    if not t_fam_vec and not t_is_root and t_own is None:
        return []

    scored: list[tuple[float, float, dict[str, Any]]] = []
    for other in all_entries:
        o_key = str(other.get("repo_key") or "").lower()
        if not o_key or o_key in excluded_keys or other.get("is_mod") or other.get("collapsed_into"):
            continue
        if t_rid and _extract_rad_rid(other) == t_rid:
            continue

        o_slug = _norm_slug(str(other.get("display_repo") or other.get("repo_key") or ""))
        o_own = own_backbone_node(
            o_slug,
            host=str(other.get("host") or ""),
            repo_key=str(other.get("repo_key") or ""),
        )
        o_lin = other.get("lineage") or analyze_repo_lineage(other)
        o_fam = str(o_lin.get("primary_family") or "independent")
        o_parent = o_lin.get("parent_node")
        o_nodes, o_deepest, o_custom = _entry_profile(other, o_lin, o_own)
        o_fam_vec = _fam_totals(o_nodes, o_custom)
        tie = 0.0

        if t_is_root:
            # For a Core Root, rank builds that belong to this family or pulled code from it.
            if o_fam != t_fam and t_fam not in o_fam_vec:
                continue
            direct_pct = o_fam_vec.get(t_fam, 0.0)
            sim = direct_pct if direct_pct > 0.0 else (
                float(o_lin.get("parent_pct") or 0.0) if o_fam == t_fam else 0.0
            )
            if sim < 5.0:
                continue
            path_labels = " → ".join(n["label"] for n in (o_lin.get("path") or []))
            rel = f"Descendant · {path_labels}" if o_fam == t_fam else f"Cross-family port ({direct_pct:.1f}%)"
        else:
            # Compute vertical shared ancestry per Core family at LCA(u_target, u_other)
            # plus `min` on matching custom/non-backbone slices.
            shared_ancestry = 0.0
            top_shared_contrib = 0.0
            top_shared_label = ""
            matched_t_own = False
            matched_o_own = False

            shared_core_fams = set(t_deepest) & set(o_deepest)
            for fid in shared_core_fams:
                lca_id = _lca(t_deepest[fid], o_deepest[fid])
                if not lca_id:
                    continue
                t_share = _cum_share_at(t_nodes, t_own, lca_id)
                o_share = _cum_share_at(o_nodes, o_own, lca_id)
                contrib = min(t_share, o_share)
                if contrib > 0.0:
                    shared_ancestry += contrib
                    if t_own == lca_id:
                        matched_t_own = True
                    if o_own == lca_id:
                        matched_o_own = True
                    if contrib > top_shared_contrib:
                        top_shared_contrib = contrib
                        top_shared_label = node_meta(lca_id)[0]

            for ckey in set(t_custom) & set(o_custom):
                contrib = min(t_custom[ckey], o_custom[ckey])
                if contrib > 0.0:
                    shared_ancestry += contrib
                    if contrib > top_shared_contrib:
                        top_shared_contrib = contrib
                        top_shared_label = node_meta(ckey)[0]

            # INVARIANT (bounded-shared-ancestry): cap by each build's non-novel share,
            # except for a backbone entry matched directly at its own `own_node_id` (100% self).
            t_nov = target.get("novel_pct")
            o_nov = other.get("novel_pct")
            if t_nov is not None and not matched_t_own:
                shared_ancestry = min(shared_ancestry, max(0.0, 100.0 - float(t_nov)))
            if o_nov is not None and not matched_o_own:
                shared_ancestry = min(shared_ancestry, max(0.0, 100.0 - float(o_nov)))

            sim = round(shared_ancestry, 1)
            if sim < 5.0:
                continue

            all_keys = set(t_fam_vec) | set(o_fam_vec)
            den = sum(max(t_fam_vec.get(k, 0.0), o_fam_vec.get(k, 0.0)) for k in all_keys)
            tie = (shared_ancestry / den) if den > 0.0 else 0.0

            if o_own and o_own in t_path_ids:
                rel = f"Upstream ancestor · {NODE_BY_ID[o_own]['label']}"
            elif t_parent and o_parent == t_parent:
                rel = f"Sibling · both forked from {t_lin.get('parent_label')}"
            elif o_fam == t_fam and o_fam not in ("independent", "partial", "unvalidated"):
                rel = f"Cousin · {t_lin.get('primary_family_label')} family ({o_lin.get('parent_label')})"
            else:
                o_lbl = str(o_lin.get("primary_family_label") or "")
                if o_lbl == "Partial overlap" and top_shared_label:
                    rel = f"Shared ancestry · {top_shared_label}"
                else:
                    rel = f"Shared ancestry · {o_lbl or top_shared_label}"

        scored.append(
            (
                sim,
                tie,
                {
                    "repo_key": other.get("repo_key", ""),
                    "display_repo": other.get("display_repo") or other.get("repo_key", ""),
                    "verdict": other.get("verdict", "UNVALIDATED"),
                    "status": other.get("status", "active"),
                    "similarity_pct": round(sim, 1),
                    "relationship": rel,
                },
            )
        )

    scored.sort(key=lambda item: (-item[0], -item[1], item[2]["display_repo"].lower()))
    return [entry for _, _, entry in scored[:limit]]


def build_lineage_payload(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Assemble the full genealogy tree payload for `/api/lineage` and `/lineage`."""
    # Group builds by (family_id, parent_node_id)
    by_node: dict[str, list[dict[str, Any]]] = {}
    independent_builds: list[dict[str, Any]] = []
    partial_builds: list[dict[str, Any]] = []
    family_counts: dict[str, int] = {f["id"]: 0 for f in CORE_FAMILIES}
    family_counts["partial"] = 0
    hybrid_count = 0

    for item in items:
        if item.get("is_mod"):
            continue
        lin = item.get("lineage") or analyze_repo_lineage(item)
        fam = lin["primary_family"]
        if fam == "unvalidated":
            continue
        count_key = "partial" if (fam == "partial" or fam.startswith("custom:")) else fam
        family_counts[count_key] = family_counts.get(count_key, 0) + 1
        if lin.get("horizontal_ports"):
            hybrid_count += 1

        leaf = {
            "repo_key": item.get("repo_key", ""),
            "display_repo": item.get("display_repo") or item.get("repo_key", ""),
            "host": item.get("host", ""),
            "verdict": item.get("verdict", "UNVALIDATED"),
            "status": item.get("status", "active"),
            "fidelity": item.get("fidelity"),
            "dmca_risk": item.get("dmca_risk"),
            "novel_pct": item.get("novel_pct"),
            "parent_pct": lin.get("parent_pct"),
            "is_core_root": bool(lin.get("is_core_root")),
            "horizontal_ports": lin.get("horizontal_ports") or [],
            "composition": lin.get("composition") or [],
        }

        if fam == "independent":
            independent_builds.append(leaf)
        elif fam == "partial" or fam.startswith("custom:") or not lin.get("parent_node"):
            partial_builds.append(leaf)
        else:
            by_node.setdefault(lin["parent_node"], []).append(leaf)

    def _sort_builds(builds: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(
            builds,
            key=lambda b: (
                0 if b["is_core_root"] else 1,
                -(b["parent_pct"] if b["parent_pct"] is not None else -1.0),
                b["display_repo"].lower(),
            ),
        )

    def _build_branch(node: dict[str, Any]) -> dict[str, Any]:
        children = [_build_branch(c) for c in BACKBONE_NODES if c["parent"] == node["id"]]
        direct = _sort_builds(by_node.get(node["id"], []))
        subtree_count = len(direct) + sum(c["subtree_count"] for c in children)
        return {
            "id": node["id"],
            "label": node["label"],
            "slug": node["slug"],
            "depth": node["depth"],
            "builds": direct,
            "children": children,
            "subtree_count": subtree_count,
        }

    families: list[dict[str, Any]] = []
    for fam in CORE_FAMILIES:
        fid = fam["id"]
        if fid == "independent":
            # Emit dedicated "Partial Overlap & Other Upstreams" section before Clean-Room.
            part = _sort_builds(partial_builds)
            if part:
                families.append(
                    {
                        "id": "partial",
                        "label": "Partial Overlap & Other Upstreams",
                        "color": OTHER_COLOR,
                        "description": "Builds with 5%–14.9% partial overlap against Core anchors or custom upstream matches",
                        "total_builds": len(part),
                        "roots": [
                            {
                                "id": "partial",
                                "label": "Partial Overlap & Other Upstreams",
                                "slug": "",
                                "depth": 0,
                                "builds": part,
                                "children": [],
                                "subtree_count": len(part),
                            }
                        ],
                    }
                )
            ind = _sort_builds(independent_builds)
            families.append(
                {
                    "id": fid,
                    "label": fam["label"],
                    "color": fam["color"],
                    "description": fam["description"],
                    "total_builds": len(ind),
                    "roots": [
                        {
                            "id": "independent",
                            "label": "Independent / Clean-Room",
                            "slug": "",
                            "depth": 0,
                            "builds": ind,
                            "children": [],
                            "subtree_count": len(ind),
                        }
                    ],
                }
            )
            continue

        roots = [_build_branch(n) for n in BACKBONE_NODES if n["family"] == fid and n["parent"] is None]
        families.append(
            {
                "id": fid,
                "label": fam["label"],
                "color": fam["color"],
                "description": fam["description"],
                "total_builds": sum(r["subtree_count"] for r in roots),
                "roots": roots,
            }
        )

    return {
        "families": families,
        "stats": {
            "total_builds": sum(family_counts.values()),
            "independent": family_counts.get("independent", 0),
            "partial": family_counts.get("partial", 0),
            "hybrid": hybrid_count,
            "family_counts": family_counts,
        },
    }
