"""Genealogy tree backbone and exclusive per-family composition breakdown.

Maps comparison anchors (both built-in Core roots/branch heads and custom anchors)
onto empirically verified Core families so every validated repository gets:
  1. Vertical lineage placement (which Core family and branch it descends from),
  2. Horizontal port attribution (code ported in from OTHER Core families), and
  3. An exclusive, non-double-counted 100% composition breakdown (Primary Lineage +
     Horizontal Ports + Original / Novel Code) suitable for a donut/pie chart.
"""

from __future__ import annotations

from typing import Any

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
        "color": "#f97316",
        "description": "Independent Rust runtime lineage (stellarr-studio/kelvaroq, fablinoo/kelvaroq)",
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
        "parent": None,
        "depth": 0,
        "color": "#2563eb",
        "aliases": ("victory", "marvisak/victory"),
    },
    {
        "id": "hyphenn",
        "family": "victory",
        "label": "hyphenn",
        "slug": "fxceless/victory-fork",
        "parent": "victory",
        "depth": 1,
        "color": "#0284c7",
        "aliases": ("hyphenn", "fxceless/victory-fork"),
    },
    {
        "id": "larp",
        "family": "victory",
        "label": "Larp",
        "slug": "larp-more-better/larp-more-better",
        "parent": "victory",
        "depth": 1,
        "color": "#6366f1",
        "aliases": ("larp", "larpcity", "larpcity/larp", "larp-more-better/larp-more-better"),
    },
    {
        "id": "vodka",
        "family": "victory",
        "label": "Vodka",
        "slug": "skuza-oss/vodka",
        "parent": "larp",
        "depth": 2,
        "color": "#0ea5e9",
        "aliases": ("vodka", "skuza-oss/vodka"),
    },
    {
        "id": "kelvaroq_vodka",
        "family": "victory",
        "label": "Kelvaroq",
        "slug": "fablinoo/kelvaroq",
        "parent": "vodka",
        "depth": 3,
        "color": "#f97316",
        "aliases": ("kelvaroq", "fablinoo/kelvaroq"),
    },
    {
        "id": "revictory",
        "family": "victory",
        "label": "ReVIctory",
        "slug": "ReTerryDavis/ReVIctory",
        "parent": "victory",
        "depth": 1,
        "color": "#8b5cf6",
        "aliases": ("revictory", "reterrydavis/revictory"),
    },
    {
        "id": "leonida",
        "family": "leonida",
        "label": "Leonida",
        "slug": "ItsNotRexed/Leonida",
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
        "parent": None,
        "depth": 0,
        "color": "#06b6d4",
        "aliases": ("xcl", "ivall/xcl"),
    },
    {
        "id": "xbox2windows",
        "family": "xbox2windows",
        "label": "Xbox2Windows",
        "slug": "R0Y00/Xbox2Windows",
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
        "parent": None,
        "depth": 0,
        "color": "#ea580c",
        "aliases": ("stellarr-studio/kelvaroq",),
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
    for host in ("github.com/", "gitlab.com/", "codeberg.org/"):
        if s.startswith(host):
            s = s[len(host) :]
    return s.strip("/")


def anchor_to_node(label: str, repo_slug: str = "") -> str | None:
    """Resolve an anchor label or `owner/repo` slug to a backbone node ID, or None."""
    for candidate in (_norm_slug(repo_slug), (label or "").strip().lower()):
        if candidate and candidate in _ALIAS_TO_NODE:
            return _ALIAS_TO_NODE[candidate]
    return None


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
    primary_threshold_pct: float = 10.0,
) -> list[dict[str, Any]]:
    """Compute an exclusive, byte-weighted 100% per-layer ancestry breakdown.

    INVARIANT: Every byte of every source file is attributed to exactly ONE bucket:
      - `original` gets `sz * (1 - best_file_shared[path])`,
      - the shared fraction `sz * best_file_shared[path]` goes to the **earliest (lowest depth)
        ancestor** matching within 5% of that file's best ratio (so code present in VIctory is
        credited to VIctory, code added in Larp to Larp, code added in Vodka to Vodka, code added
        in Kelvaroq to Kelvaroq, and code ported from another Core family to that family as
        `role: "horizontal"`).
    Slices therefore sum to 100.0% without inflating an early root with downstream additions.
    """
    total_bytes = sum(sz for _, _, sz in src_blobs)
    if total_bytes <= 0:
        return []

    def _node_family(nid: str) -> str:
        return NODE_BY_ID[nid]["family"] if nid in NODE_BY_ID else nid

    def _node_depth(nid: str) -> int:
        return int(NODE_BY_ID[nid]["depth"]) if nid in NODE_BY_ID else 99

    # 1. Pick primary Core family by highest family-level shared bytes.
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

    primary_family: str | None = None
    if family_raw_bytes:
        best_fam, best_bytes = max(family_raw_bytes.items(), key=lambda kv: kv[1])
        if (100.0 * best_bytes / total_bytes) >= primary_threshold_pct:
            primary_family = best_fam

    # 2. Attribute each file's shared bytes to the earliest matching ancestor (or horizontal port).
    buckets: dict[str, float] = {}
    original_bytes = 0.0
    for path, _, sz in src_blobs:
        shared = max(0.0, min(1.0, best_file_shared.get(path, 0.0)))
        original_bytes += sz * (1.0 - shared)
        if shared <= 0.0:
            continue
        nodes = per_file_node.get(path)
        if not nodes:
            continue
        max_r = max(nodes.values())
        # Among anchors within 5% of the file's best match, credit the earliest ancestor
        # (lowest depth), preferring the primary family on ties.
        near = [(nid, r) for nid, r in nodes.items() if r >= max_r - 0.05]
        winner = min(
            near,
            key=lambda kv: (
                0 if _node_family(kv[0]) == primary_family else 1,
                _node_depth(kv[0]),
                -kv[1],
                kv[0],
            ),
        )[0]
        buckets[winner] = buckets.get(winner, 0.0) + (sz * shared)

    slices: list[dict[str, Any]] = []
    for nid, b in sorted(buckets.items(), key=lambda kv: (-kv[1], kv[0])):
        pct = round(100.0 * b / total_bytes, 1)
        if pct < 0.5:
            continue
        label, color = node_meta(nid)
        role = "primary" if _node_family(nid) == primary_family else "horizontal"
        slices.append({"id": nid, "label": label, "pct": pct, "role": role, "color": color, "v": 2})

    orig_pct = round(100.0 * original_bytes / total_bytes, 1)
    if orig_pct >= 0.5 or not slices:
        slices.append(
            {"id": "original", "label": "Original code", "pct": orig_pct, "role": "original", "color": ORIGINAL_COLOR, "v": 2}
        )

    total_pct = round(sum(s["pct"] for s in slices), 1)
    if slices and total_pct != 100.0:
        largest = max(slices, key=lambda s: s["pct"])
        largest["pct"] = round(max(0.0, largest["pct"] + (100.0 - total_pct)), 1)

    return slices


def _fallback_composition(
    overlap_matches: list[dict[str, Any]],
    novel_pct: float | None,
    primary_family: str | None,
    path: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Synthesize a per-generation 100% composition when v2 `family_breakdown` isn't cached yet.

    Walks the vertical pedigree from oldest -> newest so each generation gets ONLY its incremental
    additions above earlier ancestors (e.g. Larp 16.9%, Vodka +58.0%, Kelvaroq +17.8%, Original 7.3%)
    rather than attributing the entire stack to the earliest Core root.
    """
    node_pcts: dict[str, float] = {}
    horiz_fams: dict[str, float] = {}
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
            key = nid if (nid is not None and NODE_BY_ID[nid]["parent"] is None) else fid
            if pct > horiz_fams.get(key, 0.0):
                horiz_fams[key] = pct

    if novel_pct is None and not node_pcts and not horiz_fams:
        return []

    orig = max(0.0, min(100.0, float(novel_pct))) if novel_pct is not None else 0.0
    shared_budget = max(0.0, 100.0 - orig)

    # Compute incremental per-layer shares along the vertical pedigree (oldest -> newest).
    ordered_ids = [n["id"] for n in (path or []) if n["id"] in node_pcts]
    for nid in sorted(node_pcts, key=lambda x: NODE_BY_ID[x]["depth"]):
        if nid not in ordered_ids:
            ordered_ids.append(nid)

    raw_layers: list[tuple[str, float, str]] = []  # (id, raw_weight, role)
    cum = 0.0
    for nid in ordered_ids:
        val = node_pcts[nid]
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
        largest = max(slices, key=lambda s: s["pct"])
        largest["pct"] = round(max(0.0, largest["pct"] + (100.0 - total_pct)), 1)
    return slices


def is_descendant_of(candidate_id: str, ancestor_id: str) -> bool:
    """Return True if `candidate_id` is a downstream descendant of `ancestor_id`."""
    cur: str | None = candidate_id
    seen: set[str] = set()
    while cur and cur in NODE_BY_ID and cur not in seen:
        seen.add(cur)
        parent = NODE_BY_ID[cur]["parent"]
        if parent == ancestor_id:
            return True
        cur = parent
    return False


def analyze_repo_lineage(item: dict[str, Any]) -> dict[str, Any]:
    """Compute vertical lineage placement, horizontal ports, and 100% composition for one build."""
    repo_slug = _norm_slug(str(item.get("display_repo") or item.get("repo_key") or ""))
    overlap_matches = list(item.get("overlap_matches") or [])
    novel_pct = item.get("novel_pct")
    raw_breakdown = list(item.get("family_breakdown") or [])

    # Check if this repository IS one of the Core backbone roots itself.
    own_node_id = anchor_to_node("", repo_slug)
    if own_node_id is not None and NODE_BY_ID[own_node_id]["parent"] is None:
        fam_id = NODE_BY_ID[own_node_id]["family"]
        fam_label, fam_color = family_meta(fam_id)
        # Never attribute a Core Root's code to its own downstream descendants (e.g. VIctory
        # did not inherit from Vodka — Vodka inherited from VIctory).
        non_desc_matches = [
            m
            for m in overlap_matches
            if not (
                (nid := anchor_to_node(str(m.get("anchor") or ""), str(m.get("repo") or ""))) is not None
                and (nid == own_node_id or is_descendant_of(nid, own_node_id))
            )
        ]
        eff_novel = 100.0 if not non_desc_matches else novel_pct
        composition = _fallback_composition(non_desc_matches, eff_novel, None)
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
            "is_core_root": True,
            "path": node_path(own_node_id),
            "horizontal_ports": horizontal,
            "composition": composition,
            "exact_breakdown": True,
        }

    # Unvalidated repositories (never audited or unreachable stubs) must NEVER be labeled
    # "Independent / Clean-Room" — unless they are a known backbone node (e.g. hyphenn / Vodka),
    # in which case place them on their known backbone path.
    verdict_u = str(item.get("verdict") or "").upper()
    if (verdict_u == "UNVALIDATED" or novel_pct is None) and not overlap_matches and not raw_breakdown:
        if own_node_id is not None:
            fam_id = NODE_BY_ID[own_node_id]["family"]
            fam_label, fam_color = family_meta(fam_id)
            return {
                "primary_family": fam_id,
                "primary_family_label": fam_label,
                "primary_family_color": fam_color,
                "parent_node": own_node_id,
                "parent_label": NODE_BY_ID[own_node_id]["label"],
                "parent_pct": None,
                "is_core_root": False,
                "path": node_path(own_node_id),
                "horizontal_ports": [],
                "composition": [],
                "exact_breakdown": False,
            }
        return {
            "primary_family": "unvalidated",
            "primary_family_label": "Unvalidated",
            "primary_family_color": "#94a3b8",
            "parent_node": None,
            "parent_label": "Unvalidated",
            "parent_pct": None,
            "is_core_root": False,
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

    # Only trust v2 per-layer cached `family_breakdown` (ignore older v1 collapsed breakdowns).
    if raw_breakdown and not all(s.get("v") == 2 for s in raw_breakdown):
        raw_breakdown = []

    # Determine primary family (from exact v2 breakdown if available, else highest overlap >= 15%).
    primary_family: str | None = None
    for s in raw_breakdown:
        if s.get("role") == "primary":
            sid = str(s.get("id") or "")
            primary_family = NODE_BY_ID[sid]["family"] if sid in NODE_BY_ID else sid
            break
    if not primary_family and fam_best:
        best_fam, best_pct = max(fam_best.items(), key=lambda kv: kv[1])
        if best_pct >= 15.0 and best_fam in FAMILY_BY_ID:
            primary_family = best_fam

    if not primary_family or primary_family not in FAMILY_BY_ID:
        primary_family = "independent"

    fam_label, fam_color = family_meta(primary_family)
    # INVARIANT (clean-room-label): never label a repository with >= 5% matched anchor overlap
    # as "Independent / Clean-Room" — reserve Clean-Room strictly for < 5% overlap.
    has_partial_overlap = (
        primary_family == "independent"
        and (
            bool(fam_best and max(fam_best.values()) >= 5.0)
            or (novel_pct is not None and float(novel_pct) <= 95.0 and bool(overlap_matches))
        )
    )
    if has_partial_overlap:
        fam_label = "Partial overlap"
        fam_color = OTHER_COLOR

    # Pick the deepest matching backbone node within the primary family.
    parent_node: str | None = None
    parent_pct: float | None = None
    if primary_family != "independent":
        candidates = [
            (nid, pct, NODE_BY_ID[nid]["depth"])
            for nid, pct in node_best.items()
            if NODE_BY_ID[nid]["family"] == primary_family and pct >= 15.0
        ]
        if candidates:
            max_pct = max(c[1] for c in candidates)
            # Prefer a deeper branch when it is within 8 percentage points of the family max
            # (e.g., Vodka at 88% vs Larp at 90% -> attach under Vodka).
            near_best = [c for c in candidates if c[1] >= max_pct - 8.0]
            chosen = max(near_best, key=lambda c: (c[2], c[1]))
            parent_node, parent_pct = chosen[0], round(chosen[1], 1)
        else:
            # Attach to the family's root node if matched via family_breakdown only.
            root_nodes = [n["id"] for n in BACKBONE_NODES if n["family"] == primary_family and n["parent"] is None]
            parent_node = root_nodes[0] if root_nodes else None

    path_nodes = (
        node_path(parent_node)
        if parent_node
        else [{"id": "independent", "label": fam_label, "slug": "", "color": fam_color}]
    )

    composition = (
        raw_breakdown
        if raw_breakdown
        else _fallback_composition(
            overlap_matches,
            novel_pct,
            None if primary_family == "independent" else primary_family,
            path_nodes,
        )
    )

    # Attach raw anchor file-match details (`repo`, `shared_files`, `total_files`, `raw_pct`)
    # onto each composition slice so hovering a donut wedge shows exact file counts.
    match_by_node: dict[str, dict[str, Any]] = {}
    for m in overlap_matches:
        anc = str(m.get("anchor") or "")
        rep = str(m.get("repo") or "")
        nid = anchor_to_node(anc, rep)
        fid = anchor_to_family(anc, rep)
        for key in filter(None, (nid, fid)):
            prev = match_by_node.get(key)
            if prev is None or float(m.get("shared_pct") or 0.0) > float(prev.get("shared_pct") or 0.0):
                match_by_node[key] = m
    for s in composition:
        m = match_by_node.get(str(s.get("id") or ""))
        if m:
            s["repo"] = str(m.get("repo") or "")
            s["shared_files"] = int(m.get("shared_files") or 0)
            s["total_files"] = int(m.get("total_files") or 0)
            s["raw_pct"] = round(float(m.get("shared_pct") or 0.0), 1)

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
        "path": path_nodes,
        "horizontal_ports": horizontal,
        "composition": composition,
        "exact_breakdown": bool(raw_breakdown),
    }


def compute_closest_relatives(
    target: dict[str, Any],
    all_entries: list[dict[str, Any]],
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Find the closest related builds in the ledger for a 23andMe-style 'Closest Relatives' list.

    - For a Core Root (e.g. `Marvisak/VIctory`), ranks downstream builds in the same Core family.
    - For a derivative build, compares anchor-overlap profiles (weighted Jaccard / min-overlap
      similarity) against every other non-mod build so siblings sharing the same parent branch
      rise to the top.
    - For Independent / Clean-Room builds with no shared anchors, returns an empty list.
    """
    t_key = str(target.get("repo_key") or "").lower()
    t_lin = target.get("lineage") or analyze_repo_lineage(target)
    t_fam = str(t_lin.get("primary_family") or "independent")
    t_parent = t_lin.get("parent_node")
    t_is_root = bool(t_lin.get("is_core_root"))

    def _comp_vec(lin: dict[str, Any], entry: dict[str, Any]) -> dict[str, float]:
        """Return exclusive non-original ancestry shares grouped by Core family (sum <= 100 - novel_pct)."""
        out: dict[str, float] = {}
        for s in (lin.get("composition") or []):
            sid = str(s.get("id") or "")
            if not sid or sid == "original":
                continue
            pct = float(s.get("pct") or 0.0)
            if pct > 0.0:
                fid = NODE_BY_ID[sid]["family"] if sid in NODE_BY_ID else sid
                out[fid] = out.get(fid, 0.0) + pct
        if out:
            return out
        # Fallback if composition is empty: use raw anchor vector grouped by Core family.
        for m in (entry.get("overlap_matches") or []):
            pct = float(m.get("shared_pct") or 0.0)
            if pct <= 0.0:
                continue
            fid = anchor_to_family(str(m.get("anchor") or ""), str(m.get("repo") or ""))
            if pct > out.get(fid, 0.0):
                out[fid] = pct
        return out

    t_vec = _comp_vec(t_lin, target)
    if not t_vec and not t_is_root:
        return []

    scored: list[tuple[float, float, dict[str, Any]]] = []
    for other in all_entries:
        o_key = str(other.get("repo_key") or "").lower()
        if not o_key or o_key == t_key or other.get("is_mod"):
            continue
        o_lin = other.get("lineage") or analyze_repo_lineage(other)
        o_fam = str(o_lin.get("primary_family") or "independent")
        o_parent = o_lin.get("parent_node")
        o_vec = _comp_vec(o_lin, other)
        tie = 0.0

        if t_is_root:
            # For a Core Root, rank builds that belong to this family or pulled code from it.
            if o_fam != t_fam and t_parent not in o_vec:
                continue
            direct_pct = o_vec.get(str(t_parent or ""), 0.0)
            sim = direct_pct if direct_pct > 0.0 else (
                float(o_lin.get("parent_pct") or 0.0) if o_fam == t_fam else 0.0
            )
            if sim < 5.0:
                continue
            path_labels = " → ".join(n["label"] for n in (o_lin.get("path") or []))
            rel = f"Descendant · {path_labels}" if o_fam == t_fam else f"Cross-family port ({direct_pct:.1f}%)"
        else:
            # INVARIANT (bounded-shared-ancestry): compute shared ancestry over exclusive
            # non-original composition slices so `sim` is strictly bounded by
            # `min(100 - target_novel, 100 - other_novel)`. Two 85%-novel repos sharing 15%
            # of Larp therefore report <= 15% shared ancestry, never 86.6%.
            keys = set(t_vec) | set(o_vec)
            if not keys:
                continue
            shared_ancestry = sum(min(t_vec.get(k, 0.0), o_vec.get(k, 0.0)) for k in keys)
            # Also cap by each build's non-novel share if reported, in case composition fell back.
            t_nov = target.get("novel_pct")
            o_nov = other.get("novel_pct")
            if t_nov is not None:
                shared_ancestry = min(shared_ancestry, max(0.0, 100.0 - float(t_nov)))
            if o_nov is not None:
                shared_ancestry = min(shared_ancestry, max(0.0, 100.0 - float(o_nov)))
            sim = round(shared_ancestry, 1)
            if sim < 5.0:
                continue
            # Use profile closeness only as a tie-breaker when shared ancestry is equal.
            den = sum(max(t_vec.get(k, 0.0), o_vec.get(k, 0.0)) for k in keys)
            tie = (shared_ancestry / den) if den > 0.0 else 0.0
            if o_lin.get("is_core_root") and o_fam == t_fam:
                rel = f"Core ancestor · {o_lin.get('primary_family_label')}"
            elif t_parent and o_parent == t_parent:
                rel = f"Sibling · both forked from {t_lin.get('parent_label')}"
            elif o_fam == t_fam and o_fam != "independent":
                rel = f"Cousin · {t_lin.get('primary_family_label')} family ({o_lin.get('parent_label')})"
            else:
                rel = f"Shared ancestry · {o_lin.get('primary_family_label')}"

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
    family_counts: dict[str, int] = {f["id"]: 0 for f in CORE_FAMILIES}
    hybrid_count = 0

    for item in items:
        if item.get("is_mod"):
            continue
        lin = item.get("lineage") or analyze_repo_lineage(item)
        fam = lin["primary_family"]
        family_counts[fam] = family_counts.get(fam, 0) + 1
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

        if fam == "unvalidated":
            continue
        if fam == "independent" or not lin.get("parent_node"):
            independent_builds.append(leaf)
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
            "hybrid": hybrid_count,
            "family_counts": family_counts,
        },
    }
