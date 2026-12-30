"""Deterministic content-addressed provenance engine (`bot/provenance/`).

Implements the v6 consensus architecture in `bot/provenance/SPEC.md`:
- `constants.py`: `fp_version = 1` lexer/winnowing/IDF constants, `SYNTHETIC_ARCHIVE_COMMITS`, Tier 0 priors.
- `db.py`: SQLite WAL writer actor, read-only pool, `/data` fail-closed guard, DDL & first-boot backfill.
- `lexer.py`: Language-aware state-machine lexers (Rust, C/C++, Python, Lua) + token-level `#[cfg(test)]` excision.
- `fingerprint.py`: Dual-channel (`raw` + `norm`) K=13, W=8 winnowing, `<QII` span packing & interval-union math.
- `snapshot_v2.py`: `.snap2.json.gz` builder/loader + v1 legacy `anchor_snapshots` adapter (`73afd1de...` guard).
- `ingest.py`: Bounded partial-clone ingestion + P0/P1/P2 priority blob streaming.
- `engine.py`: Phase A (non-circular IDF cluster freeze) -> Phase B (dual k-gram + v1 line_multiset + v6 directionality) -> `materialized_builds` & `materialized_lineage`.
"""

from __future__ import annotations

from .constants import FP_VERSION, SYNTHETIC_ARCHIVE_COMMITS, TIER0_CURATED_PRIORS

__all__ = [
    "FP_VERSION",
    "SYNTHETIC_ARCHIVE_COMMITS",
    "TIER0_CURATED_PRIORS",
]
