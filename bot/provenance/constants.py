"""Locked `fp_version = 4` constants, synthetic-commit guards, and Tier 0 curated priors.

// INVARIANT (v6-spec-constants): any change to lexer rules, normalization sets, `KGRAM_K`,
// `WINNOW_W`, or winnow tie-breaking MUST bump `FP_VERSION` so `kgram_index` never compares
// incompatible fingerprints.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

# --- Fingerprint Schema & Winnowing Constants (`fp_version = 4`) ---
FP_VERSION: int = 4
SCANNER_VERSION: int = 1
KGRAM_K: int = 13               # Token k-gram width [i, i + 13)
WINNOW_W: int = 16              # Robust winnowing window; guarantees match for >= 28-token runs (K + W - 1), ~11.7% density
SMALL_FILE_MIN_TOKENS: int = 13 # 13..28 tokens emit 1 global min k-gram; 1..12 match via blob_exact only

# Cluster-scoped IDF stoplist (v6 high-fraction threshold; prevents squashed re-upload self-stoplisting)
IDF_CLUSTER_FRACTION: float = 0.60
IDF_CLUSTER_MIN_ABS: int = 3
IDF_MAX_INTRA_REPO_BLOBS: int = 32

# Colinear contiguous-run matching thresholds
MIN_CONTIGUOUS_RUN_M: int = 3
MAX_RUN_GAP_TOKENS: int = 32
MIN_MATCH_SPAN_TOKENS: int = 28

# Legacy v1 `line_multiset` fallback thresholds (for DMCA-removed snapshots without surviving clones)
V1_LINE_MAX_DOC_FREQ: int = 3
V1_LINE_MIN_ANCHOR_FILES: int = 10
V1_LINE_CORPUS_MIN_HITS: int = 6
V1_LINE_CORPUS_MIN_RATIO: float = 0.25

# Provenance & UI thresholds
BACKDATED_SLACK_SECS: int = 86_400
PRIMARY_FAMILY_MIN_PCT: float = 15.0
PARTIAL_OVERLAP_MIN_PCT: float = 5.0
HORIZONTAL_BADGE_MIN_PCT: float = 5.0
MINOR_SLICE_FOLD_PCT: float = 0.5
MAX_BLOB_BYTES: int = 8_388_608  # 8 MiB byte-first ceiling
MIN_FREE_DISK_BYTES: int = 64 * 1024 * 1024

# --- Live Data Hazard Guard (SPEC §3.1) ---
# Ten of the 19 v1 `.json.gz` snapshots recorded this synthetic archive-container commit SHA.
# INVARIANT (no-synthetic-dag-collision): NEVER insert these SHAs as shared git commits in `commits`.
SYNTHETIC_ARCHIVE_COMMITS: frozenset[str] = frozenset({
    "73afd1de054b6b00f0b637fc9bb53c6fb2ebde62",
})

# --- Source File Eligibility & Path Exclusions ---
FINGERPRINT_SOURCE_EXTS: frozenset[str] = frozenset({
    ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl",
    ".cs", ".py", ".ts", ".tsx", ".js", ".jsx", ".slint", ".go", ".zig",
    ".swift", ".m", ".mm", ".lua",
})

MANIFEST_AND_CONFIG_EXTS: frozenset[str] = frozenset({
    ".toml", ".json", ".yaml", ".yml", ".ini", ".cfg", ".cmake", ".sh", ".ps1", ".bat", ".cmd",
})

SHADER_SOURCE_EXTS: frozenset[str] = frozenset({
    ".hlsl", ".glsl", ".wgsl", ".metal", ".comp", ".vert", ".frag", ".slang",
})

VENDORED_DIR_RE = re.compile(
    r"(?:^|/)(?:third[_-]?party|3rd[_-]?party|vendor(?:ed)?|external|extern|deps|submodules|node_modules|target|dist|build|"
    r"nis|fsr|fsr2|fsr3|fidelityfx|dlss|xess|imgui|opus(?:-[0-9.]+)?|celt|spirv-cross|directx-headers)/",
    re.IGNORECASE,
)
THIRD_PARTY_SDK_FILE_RE = re.compile(
    r"(?:^|/)(?:nis_scaler\.h|ffx_[a-z0-9_]+\.[ch](?:pp)?|imgui(?:_[a-z0-9_]+)?\.(?:cpp|h)|imstb_[a-z0-9_]+\.h|"
    r"stb_[a-z0-9_]+\.h|miniz\.[ch]|lz4(?:hc)?\.[ch]|xxhash\.[ch]|zstd[a-z0-9_]*\.[ch])$",
    re.IGNORECASE,
)
REPLACEMENT_OVERLAP_DIR_RE = re.compile(
    r"(?:^|/)(?:shader[_-]?replace(?:ments?)?|shaders/disabled|replacement[_-]?assets)/",
    re.IGNORECASE,
)
NON_RUNTIME_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|benches|examples|fixtures|testdata|locales?|i18n)/"
    r"|(?:^|/)[^/]*_test\.(?:rs|go|py|ts|js)$"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|(?:^|/)tests\.rs$",
    re.IGNORECASE,
)


def is_denom_source_path(path: str) -> bool:
    """True when `path` is a denominator-eligible runtime source file (excludes vendor/shaders/tests/docs)."""
    low = (path or "").strip().lower()
    if not low:
        return False
    base = low.rsplit("/", 1)[-1]
    dot = base.rfind(".")
    ext = base[dot:] if dot >= 0 else ""
    if ext not in FINGERPRINT_SOURCE_EXTS or ext in SHADER_SOURCE_EXTS:
        return False
    if (
        VENDORED_DIR_RE.search(low)
        or THIRD_PARTY_SDK_FILE_RE.search(low)
        or REPLACEMENT_OVERLAP_DIR_RE.search(low)
        or NON_RUNTIME_PATH_RE.search(low)
    ):
        return False
    return True


def canonical_repo_id(host: str, slug: str, *, url: str = "") -> str:
    """Return canonical `repo_id`: `rad:<exactCaseBase58Rid>` for Radicle, else `<host>/<owner>/<repo>` lowercased."""
    combined = f"{slug} {url}".strip()
    m = re.search(r"rad:([A-Za-z0-9]{10,64})", combined)
    if m:
        return f"rad:{m.group(1)}"
    h = (host or "").strip().lower()
    s = (slug or "").strip().strip("/")
    for prefix in ("https://", "http://"):
        if s.lower().startswith(prefix):
            s = s[len(prefix):]
            if "/" in s:
                cand_h, rest = s.split("/", 1)
                if not h and ("." in cand_h or ":" in cand_h):
                    h = cand_h.lower()
                s = rest
    if s.lower().endswith(".git"):
        s = s[:-4]
    h = h or "github.com"
    return f"{h}/{s.lower().strip('/')}"


# --- Known Ecosystem Identifier Prefixes for Channel 1 (`norm`) ---
KNOWN_ECOSYSTEM_PREFIXES: frozenset[str] = frozenset({
    "axion", "boxon", "victory", "revictory", "hyphenn", "larp", "lmb", "vodka",
    "cointosser", "hustler", "darner", "larpsandwich", "kelvaroq", "leonida",
    "xcl", "xbox2windows", "tuxbox", "pengvin", "absidian", "mandy", "foxhound",
    "anyxboxx", "kestrel", "anachronic", "copperframe", "flamingo",
})


@dataclass(frozen=True)
class Tier0Prior:
    """Attested Tier 0 curated prior for a canonical backbone or archived snapshot repo."""

    snapshot_stem: str
    repo_id: str
    node_id: str | None
    family: str | None
    parent_node: str | None
    merged_ancestors: tuple[str, ...]
    epoch_rank: int
    attested_commit: str
    oid_algo: str = "sha1"
    source_note: str = ""


# Complete 19-snapshot + backbone Tier 0 curated seed table (SPEC §3.3).
TIER0_CURATED_PRIORS: tuple[Tier0Prior, ...] = (
    Tier0Prior("marvisak__victory", "github.com/marvisak/victory", "victory", "victory", None, (), 0, "ebfd933a45c2119249748d04fc70d1b742aab014", "sha1", "seed_report (v1 had synthetic 73afd1de)"),
    Tier0Prior("fxceless__victory-fork", "github.com/fxceless/victory-fork", "hyphenn", "victory", "victory", (), 1, "d527d3b78323b929b50aff39c537e405b9b30764", "sha1", "seed_report (v1 had synthetic 73afd1de)"),
    Tier0Prior("reterrydavis__revictory", "github.com/reterrydavis/revictory", "revictory", "victory", "hyphenn", (), 2, "dd307da3d8d33d38b29e1eb2dabd3cb9c9ac0967", "sha1", "seed_report (v1 had synthetic 73afd1de)"),
    Tier0Prior("rad__z2k8fticzsezb5pf9ydfk2ghy3v3b", "rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b", "pengvin", "victory", "victory", (), 1, "868b0c824a88fde6517187d9b02a0397a2e3ffbc", "sha1", "verified Radicle HEAD"),
    Tier0Prior("larpcity__larp", "github.com/larpcity/larp", "larp", "victory", "victory", (), 1, "82a3657af3d76bd4daaa305663344a59ff32d8b5", "sha1", "verified v1 HEAD"),
    Tier0Prior("larp-more-better__larp-more-better", "github.com/larp-more-better/larp-more-better", "lmb", "victory", "larp", (), 2, "8e9044a022072158ce0f7ff0b7ecd2151727cf10", "sha1", "verified v1 HEAD"),
    Tier0Prior("", "github.com/fablinoo/kelvaroq", "kelvaroq_vodka", "victory", "larp", (), 2, "", "sha1", "Tier 0 metadata node"),
    Tier0Prior("skuza-oss__vodka", "github.com/skuza-oss/vodka", "vodka", "victory", "larp", (), 2, "e71f45ab581e2a6e4562e3dd4413ee72a29add5b", "sha1", "verified v1 HEAD"),
    Tier0Prior("skodar__cointosser", "git.gtahub.st/skodar/cointosser", "cointosser", "victory", "vodka", (), 3, "9defafee4e0b46765a5570410f801e10ba3e9fa3", "sha1", "verified gtahub HEAD"),
    Tier0Prior("clemesbot1__vodka-continued", "git.gtahub.st/clemesbot1/vodka-continued", "vodka_continued", "victory", "vodka", ("cointosser",), 4, "0209b943fd2b52faa66b208bb5c160a4d9d41fc4", "sha1", "verified gtahub HEAD"),
    Tier0Prior("trustno1__darner", "git.gtahub.st/trustno1/darner", "darner", "victory", "larp", ("vodka", "cointosser"), 4, "ff37fe3ab4c2653c641c1792d7e5d363b0c464c4", "sha1", "verified gtahub HEAD"),
    Tier0Prior("larpsandwich__larpsandwich_native", "git.gtahub.st/larpsandwich/larpsandwich_native", "larpsandwich", "victory", "cointosser", (), 4, "e7430b2dfb331b952f47b5ff98c10cb7cc4ee318", "sha1", "verified gtahub HEAD"),
    Tier0Prior("itsnotrexed__leonida", "github.com/itsnotrexed/leonida", "leonida", "leonida", None, (), 0, "de4c37383cad386eaa851047628d7b92c51009c5", "sha1", "verified v1 HEAD"),
    Tier0Prior("ivall__xcl", "github.com/ivall/xcl", "xcl", "xcl", None, (), 0, "e99b0bdfcfa9a172c66a5be3b31f53a2940ed041", "sha1", "seed_report (v1 had synthetic 73afd1de)"),
    Tier0Prior("r0y00__xbox2windows", "github.com/r0y00/xbox2windows", "xbox2windows", "xbox2windows", None, (), 0, "920565c98909278b8a694cd05f977f5ac8db78b4", "sha1", "seed_report (v1 had synthetic 73afd1de)"),
    Tier0Prior("brcly__tuxbox", "github.com/brcly/tuxbox", "tuxbox", "tuxbox", None, (), 0, "9666c55024d3832313a28b1913ad3ba5c14f9e52", "sha1", "seed_report (v1 had synthetic 73afd1de)"),
    Tier0Prior("stellarr-studio__kelvaroq", "github.com/stellarr-studio/kelvaroq", "kelvaroq", "kelvaroq", None, (), 0, "snap_v1:github.com/stellarr-studio/kelvaroq", "snap_v1", "synthetic 73afd1de replaced with snap_v1 OID"),
    Tier0Prior("projectleonida__mandy", "github.com/projectleonida/mandy", None, "leonida", "leonida", (), 1, "snap_v1:github.com/projectleonida/mandy", "snap_v1", "archived v1 fork anchor"),
    Tier0Prior("loopersalty__anyxboxx", "github.com/loopersalty/anyxboxx", None, None, None, (), 1, "snap_v1:github.com/loopersalty/anyxboxx", "snap_v1", "archived v1 fork anchor"),
    Tier0Prior("readmet3xt-lab__foxhound", "github.com/readmet3xt-lab/foxhound", None, None, None, (), 1, "snap_v1:github.com/readmet3xt-lab/foxhound", "snap_v1", "archived v1 fork anchor"),
)

TIER0_BY_REPO_ID: dict[str, Tier0Prior] = {p.repo_id: p for p in TIER0_CURATED_PRIORS}
TIER0_BY_NODE_ID: dict[str, Tier0Prior] = {p.node_id: p for p in TIER0_CURATED_PRIORS if p.node_id}
TIER0_BY_STEM: dict[str, Tier0Prior] = {p.snapshot_stem: p for p in TIER0_CURATED_PRIORS if p.snapshot_stem}


def tier0_priors_digest() -> str:
    """Deterministic 16-hex SHA-256 digest of `TIER0_CURATED_PRIORS` for `authoritative_inputs_digest`."""
    payload: list[dict[str, Any]] = [
        {
            "repo_id": p.repo_id,
            "node_id": p.node_id,
            "family": p.family,
            "parent_node": p.parent_node,
            "merged_ancestors": list(p.merged_ancestors),
            "epoch_rank": p.epoch_rank,
            "attested_commit": p.attested_commit,
            "oid_algo": p.oid_algo,
        }
        for p in TIER0_CURATED_PRIORS
    ]
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]
