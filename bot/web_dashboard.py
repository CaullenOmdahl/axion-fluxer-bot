"""HTTP dashboard, JSON API & public submission endpoint for Axion Fluxer Bot validated builds.

Serves directly from the bot's existing asyncio event loop and SQLite `MemoryStore`
(`/data/axion-memory.db`) with zero external dependencies beyond Python's stdlib.

INVARIANT: Public read routes (`GET` / `HEAD`) only expose `repo_ledger`, `repo_relocations`,
and sanitized `validation_cache` report summaries — never conversation turns, memories,
contributor links, or credentials. `POST /api/submit` is rate-limited per IP, concurrency-capped,
single-flight deduplicated, and delegates to `PublicRepoValidator` (which enforces the `own_repos`
allowlist so `GITHUB_TOKEN` is never leaked to arbitrary repositories).
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import html as _html
import json
import logging
import os
import re
import secrets
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from .lineage import analyze_repo_lineage, build_lineage_payload, compute_closest_relatives
from .net_guard import BoundedRateLimiter, extract_client_ip
from .repo_ledger import canonical_key_from_parts, canonical_repo_identity, is_dmca_takedown_error
from .repo_merger import review_merge_candidates
from .repo_validator import _validation_report_from_dict, parse_validate_args
from .source_sanitize import strip_repo_source_label

logger = logging.getLogger("axion.web_dashboard")

# Maximum HTTP request header size accepted (16 KiB) to prevent abuse.
_MAX_REQUEST_BYTES = 16384
# Maximum JSON body accepted by POST /api/submit (4 KiB).
_SUBMIT_MAX_BODY_BYTES = 4096
# Per-IP cooldown between new validation submissions (seconds).
_SUBMIT_RATE_LIMIT_SECS = 60.0
# Maximum concurrent background validations triggered via the web UI.
_SUBMIT_MAX_CONCURRENT = 2
# Completed/errored submission jobs are evicted after 15 minutes.
_SUBMIT_JOB_TTL_SECS = 900.0
# Hard cap on queued + running web jobs to bound memory under load.
_SUBMIT_MAX_PENDING_JOBS = 20
# Per-repo cooldown for POST /api/refresh (12 hours).
_REFRESH_COOLDOWN_SECS = 43200.0
# Structured report dispute constants (Option 2 hybrid: zero user prose reaches any scoring LLM).
_DISPUTE_CATEGORIES = (
    "fidelity",
    "dmca_license",
    "lineage",
    "platform_compat",
    "merge_duplicate",
    "other",
)
_DISPUTE_RECHECK_CATEGORIES = frozenset({"fidelity", "platform_compat", "dmca_license", "lineage"})
_DISPUTE_LOCATION_RE = re.compile(r"^[A-Za-z0-9_./:-]{0,180}$")
_DISPUTE_RATE_LIMIT_SECS = 300.0
_DISPUTE_RECHECK_COOLDOWN_SECS = 86400.0
_DISPUTE_COMMENT_MIN_LEN = 10
_DISPUTE_COMMENT_MAX_LEN = 500


def _iso_utc(ts: int) -> str:
    if not ts:
        return ""
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _summarize_reason_tags(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Distill raw findings into concise, neutral, human-readable reason tags for the ledger table."""
    tags: list[dict[str, str]] = []
    seen: set[str] = set()

    def _add(label: str, tone: str) -> None:
        if label not in seen:
            seen.add(label)
            tags.append({"label": label, "tone": tone})

    for f in findings:
        cat = str(f.get("category") or "").lower()
        sev = str(f.get("severity") or "").upper()
        detail = str(f.get("detail") or "").lower()
        if f.get("max_risk"):
            _add("Names commercial title", "FAIL")
        elif cat == "dmca" and sev == "FAIL":
            _add("Proprietary files tracked", "FAIL")
        elif cat == "dmca" and "bcpack" in detail:
            _add("Decode tables tracked", "WARN")
        elif cat == "dmca" and sev == "WARN":
            _add("DMCA hygiene note", "WARN")
        elif cat == "framegen":
            _add("Frame-gen / upscaler default", "FAIL" if sev == "FAIL" else "WARN")
        elif cat == "parity":
            _add("Lowered default quality", "FAIL" if sev == "FAIL" else "WARN")
        elif cat == "license":
            _add("License conflict" if sev == "FAIL" else "License notice", sev if sev in ("FAIL", "WARN") else "OTHER")
    return tags[:4]


def _load_latest_reports_by_key(
    memory: Any,
    *,
    preferred_shas: dict[str, str] | None = None,
    only_key: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Build a map of canonical `repo_key -> sanitized report details` from `validation_cache`.

    `iter_validation_cache_rows()` returns rows newest-first (`ORDER BY stored_at DESC`).
    When `preferred_shas` is provided, a cache row whose `head_sha` matches `e.last_head_sha`
    is preferred over a newer or older row with a different SHA, falling back to the latest
    `stored_at` row if no SHA matches.
    """
    out: dict[str, dict[str, Any]] = {}
    sha_matched: set[str] = set()
    pref = preferred_shas or {}
    norm_only = memory._norm_repo_key(only_key) if only_key else None

    for host, repo, branch, head_sha, payload, stored_at in memory.iter_validation_cache_rows():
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

        repo_key, _display, _norm_host, _norm_url = canonical_key_from_parts(
            host or report.host, report.repo or repo, report.url
        )
        norm_key = memory._norm_repo_key(repo_key)
        if norm_only is not None and norm_key != norm_only:
            continue
        if norm_key in sha_matched:
            continue
        wanted_sha = pref.get(norm_key, "")
        is_exact_sha = bool(wanted_sha and head_sha and head_sha == wanted_sha)
        if norm_key in out and not is_exact_sha:
            continue
        if is_exact_sha:
            sha_matched.add(norm_key)

        findings = [
            {
                "category": f.category,
                "severity": f.severity,
                "location": f.location,
                "detail": f.detail,
                "max_risk": bool(f.max_risk),
                "points": f.points,
                "risk_points": f.risk_points,
            }
            for f in report.findings
        ]
        overlap = [
            {
                "anchor": str(m[0]),
                "repo": str(m[1]),
                "shared_files": int(m[2]),
                "total_files": int(m[3]),
                "shared_pct": round(float(m[4]), 1),
            }
            for m in (report.overlap_matches or [])
            if len(m) >= 5
        ]
        default_settings_list = [
            {
                "kind": s.kind,
                "name": s.name,
                "shown": s.shown,
                "effect": s.effect,
                "points": s.points,
                "location": s.location,
                "why": s.why,
                "unsettled": bool(s.unsettled),
                "judged": bool(s.judged),
                "quotes": list(s.quotes or []),
            }
            for s in (report.default_settings or [])
        ]
        security_caps = [
            {"name": str(c[0]), "detail": str(c[1])}
            for c in (report.security_capabilities or [])
            if len(c) >= 2
        ]
        out[norm_key] = {
            "files_scanned": report.files_scanned,
            "source_files": report.source_files,
            "tree_entries": report.tree_entries,
            "is_mod": report.is_mod,
            "dev_mode": report.dev_mode,
            "fidelity_unverified": report.fidelity_unverified,
            "name_scan_complete": report.name_scan_complete,
            "settings_attempted": report.settings_attempted,
            "findings_count": len(report.findings),
            "fail_count": sum(1 for f in report.findings if f.severity == "FAIL"),
            "warn_count": sum(1 for f in report.findings if f.severity == "WARN"),
            "findings": findings,
            "reason_tags": _summarize_reason_tags(findings),
            "overlap_matches": overlap,
            "family_breakdown": list(report.family_breakdown or []),
            "default_settings": default_settings_list,
            "security_capabilities": security_caps,
            "remediation": report.remediation,
            "deep_summary": report.deep_summary,
            "stored_at": int(stored_at),
            "cached_branch": branch or report.default_branch,
            "cached_head_sha": head_sha,
            "resolved_source": report.resolved_source,
            "release_provenance": dict(getattr(report, "release_provenance", None) or {}),
            "compatibility": dict(getattr(report, "compatibility", None) or {}),
        }
    return out


def build_dashboard_payload(
    memory: Any,
    *,
    include_findings: bool = False,
    collapse_mirrors: bool = True,
    provenance: Any = None,
) -> dict[str, Any]:
    """Assemble the complete JSON snapshot of all validated builds from `MemoryStore`.

    When `collapse_mirrors` is True, any repository linked via an outgoing `mirror` edge to
    another repository present in the ledger is folded into that canonical target's `mirrors`
    list instead of appearing as a duplicate row or inflating aggregate stats.
    """
    entries = memory.list_ledger_entries(limit=500)
    rel_out = memory.list_relocations_map()
    rel_in: dict[str, list[dict[str, Any]]] = {}
    for from_key, edges in rel_out.items():
        for edge in edges:
            rel_in.setdefault(edge.to_repo_key, []).append(
                {
                    "from_repo_key": edge.from_repo_key,
                    "reason": edge.reason,
                    "created_at": edge.created_at,
                }
            )

    preferred_shas = {e.repo_key: e.last_head_sha for e in entries if e.last_head_sha}
    cached_by_key = _load_latest_reports_by_key(memory, preferred_shas=preferred_shas)
    mat_by_rid: dict[str, dict[str, Any]] = {}
    if provenance is not None:
        try:
            mat_by_rid = provenance.load_materialized_builds()
        except Exception:
            logger.warning("Failed to load materialized provenance builds; falling back to legacy lineage", exc_info=True)

    items: list[dict[str, Any]] = []

    from . import anchor_snapshot
    from .platform_compat import detect_platform_compatibility
    from .provenance.constants import canonical_repo_id
    from .repo_validator import _is_source_file

    for e in entries:
        v = (e.last_verdict or "").upper()
        if e.status == "dmca_removed":
            v = "FAIL"

        cached = cached_by_key.get(e.repo_key)
        snap = anchor_snapshot.load(e.display_repo) if (not e.last_head_sha and e.status == "dmca_removed") else None
        head_sha = e.last_head_sha or (snap.commit if snap is not None else "")
        item: dict[str, Any] = {
            "repo_key": e.repo_key,
            "display_repo": e.display_repo,
            "host": e.host,
            "url": e.url,
            "status": e.status,
            "verdict": v or "UNVALIDATED",
            "fidelity": e.last_fidelity,
            "dmca_risk": 100 if e.status == "dmca_removed" else e.last_dmca_risk,
            "novel_pct": round(e.last_novel_pct, 1) if e.last_novel_pct is not None else None,
            "license": e.last_license or "NONE",
            "branch": e.last_branch,
            "head_sha": head_sha,
            "last_validated_at": e.last_validated_at,
            "last_validated_iso": _iso_utc(e.last_validated_at),
            "validation_count": e.validation_count,
            "notes": e.notes,
            "updated_at": e.updated_at,
            "relocations_out": [
                {
                    "to_repo_key": edge.to_repo_key,
                    "reason": edge.reason,
                    "created_at": edge.created_at,
                }
                for edge in (rel_out.get(e.repo_key) or [])
            ],
            "relocations_in": rel_in.get(e.repo_key) or [],
        }
        if snap is not None and not cached:
            item["source_files"] = sum(1 for p in snap.paths if _is_source_file(p))
            item["files_scanned"] = len(snap.paths)
            item["compatibility"] = detect_platform_compatibility(
                snap.paths, {}, is_mod=False, offline_inferred=True
            )
        if cached:
            item["source_files"] = cached["source_files"]
            item["files_scanned"] = cached["files_scanned"]
            item["is_mod"] = cached["is_mod"]
            item["fidelity_unverified"] = cached["fidelity_unverified"]
            if cached["is_mod"] or cached["fidelity_unverified"]:
                item["fidelity"] = None
            item["findings_count"] = cached["findings_count"]
            item["fail_count"] = cached["fail_count"]
            item["warn_count"] = cached["warn_count"]
            item["reason_tags"] = cached["reason_tags"]
            item["overlap_matches"] = cached["overlap_matches"]
            item["family_breakdown"] = cached["family_breakdown"]
            if cached.get("resolved_source"):
                item["resolved_source"] = cached["resolved_source"]
            if cached.get("release_provenance"):
                item["release_provenance"] = cached["release_provenance"]
            if cached.get("compatibility"):
                item["compatibility"] = cached["compatibility"]
            if include_findings:
                item["findings"] = cached["findings"]
                item["deep_summary"] = cached["deep_summary"]
                item["default_settings"] = cached["default_settings"]
                item["settings_attempted"] = cached["settings_attempted"]
                item["security_capabilities"] = cached["security_capabilities"]
                item["remediation"] = cached["remediation"]
                item["name_scan_complete"] = cached["name_scan_complete"]
                item["dev_mode"] = cached["dev_mode"]
        item["lineage"] = analyze_repo_lineage(item)
        # Phase C deterministic provenance read-model overlay (when materialized in `axion-provenance.db`).
        mat = None
        if mat_by_rid:
            cand_rid = canonical_repo_id(e.host or "", e.display_repo or e.repo_key, url=e.url or "")
            mat = mat_by_rid.get(cand_rid) or mat_by_rid.get(e.repo_key)
        if mat and int(mat.get("denom_tokens") or 0) > 0 and isinstance(mat.get("slices"), list):
            mat_slices = mat["slices"]
            denom_tok = int(mat.get("denom_tokens") or 0)
            from .lineage import BACKBONE_NODES
            from .provenance.constants import MINOR_SLICE_FOLD_PCT, TIER0_BY_REPO_ID

            _backbone_color_by_node = {str(n.get("id") or ""): str(n.get("color") or "#3b82f6") for n in BACKBONE_NODES}
            _peer_palette = (
                "#f59e0b", "#ec4899", "#14b8a6", "#8b5cf6", "#ef4444",
                "#06b6d4", "#eab308", "#f97316", "#a855f7", "#0ea5e9",
            )
            # Merge slices that belong to the same `repo_relocations` equivalence class
            # (e.g. `github.com/larpcity/larp` + `git.larpcity.xyz/larpcity/larp`) so a relocated
            # mirror never appears as two duplicate rows with the same label.
            _rel_adj: dict[str, set[str]] = {}
            for _src, _edges in rel_out.items():
                for _ed in _edges:
                    _a, _b = str(_src).strip().lower(), str(_ed.to_repo_key).strip().lower()
                    if _a and _b:
                        _rel_adj.setdefault(_a, set()).add(_b)
                        _rel_adj.setdefault(_b, set()).add(_a)

            def _canon_slice_id(raw_id: str) -> str:
                if raw_id in ("original", "minor_shared", "backbone_self") or raw_id.startswith("rad:"):
                    return raw_id
                low = raw_id.lower()
                if low not in _rel_adj:
                    return raw_id
                seen: set[str] = set()
                stack = [low]
                while stack:
                    cur = stack.pop()
                    if cur in seen:
                        continue
                    seen.add(cur)
                    stack.extend(_rel_adj.get(cur, ()))
                # Prefer a curated Tier 0 ID if present in the relocation component; else deterministic min.
                for cand in sorted(seen):
                    if cand in TIER0_BY_REPO_ID:
                        return cand
                return sorted(seen)[0]

            merged_by_canon: dict[str, dict[str, Any]] = {}
            merged_order: list[str] = []
            for sl in mat_slices:
                sid = str(sl.get("id") or "")
                cid = _canon_slice_id(sid)
                if cid not in merged_by_canon:
                    copy_sl = dict(sl)
                    copy_sl["id"] = cid
                    merged_by_canon[cid] = copy_sl
                    merged_order.append(cid)
                else:
                    ex = merged_by_canon[cid]
                    ex["tokens"] = int(ex.get("tokens") or 0) + int(sl.get("tokens") or 0)
                    ex["pct"] = round(
                        (100.0 * int(ex["tokens"]) / denom_tok)
                        if denom_tok > 0
                        else (float(ex.get("pct") or 0.0) + float(sl.get("pct") or 0.0)),
                        1,
                    )
            deduped_slices = [merged_by_canon[k] for k in merged_order]

            # Fold any legacy pre-fold `< 0.5%` co_origin/horizontal slices into `minor_shared`
            # at display time so older materialized rows never render 30+ `0.0%` dust slices.
            folded_slices: list[dict[str, Any]] = []
            minor_extra_tokens = 0
            minor_extra_pct = 0.0
            minor_idx: int | None = None
            for sl in deduped_slices:
                sid = str(sl.get("id") or "")
                role = str(sl.get("role") or "horizontal")
                tok = int(sl.get("tokens") or 0)
                pct_val = (100.0 * tok / denom_tok) if (tok > 0 and denom_tok > 0) else float(sl.get("pct") or 0.0)
                if sid == "minor_shared" or role in ("minor", "horizontal_minor"):
                    if minor_idx is None:
                        minor_idx = len(folded_slices)
                        folded_slices.append(dict(sl))
                    else:
                        folded_slices[minor_idx]["tokens"] = int(folded_slices[minor_idx].get("tokens") or 0) + tok
                        folded_slices[minor_idx]["pct"] = float(folded_slices[minor_idx].get("pct") or 0.0) + pct_val
                elif role in ("horizontal", "co_origin") and sid not in ("original", "backbone_self") and pct_val < MINOR_SLICE_FOLD_PCT:
                    minor_extra_tokens += tok
                    minor_extra_pct += pct_val
                else:
                    folded_slices.append(dict(sl))
            if minor_extra_tokens > 0 or minor_extra_pct > 0.0:
                if minor_idx is not None:
                    folded_slices[minor_idx]["tokens"] = int(folded_slices[minor_idx].get("tokens") or 0) + minor_extra_tokens
                    folded_slices[minor_idx]["pct"] = round(
                        (100.0 * int(folded_slices[minor_idx]["tokens"]) / denom_tok)
                        if denom_tok > 0
                        else (float(folded_slices[minor_idx].get("pct") or 0.0) + minor_extra_pct),
                        1,
                    )
                else:
                    folded_slices.append({
                        "v": 4,
                        "id": "minor_shared",
                        "label": "Minor Shared Upstream",
                        "role": "horizontal_minor",
                        "evidence_class": "kgram_dual",
                        "tokens": minor_extra_tokens,
                        "pct": round((100.0 * minor_extra_tokens / denom_tok) if denom_tok > 0 else minor_extra_pct, 1),
                    })
                # Keep `original` slice last in display order.
                folded_slices.sort(key=lambda s: (s.get("id") == "original", s.get("id") == "minor_shared", -int(s.get("tokens") or 0)))

            used_colors: set[str] = {"#22c55e", "#64748b"}
            palette_cursor = 0
            comp_v4: list[dict[str, Any]] = []
            for sl in folded_slices:
                sid = str(sl.get("id") or "")
                role = str(sl.get("role") or "horizontal")
                pct = round(float(sl.get("pct") or 0.0), 1)
                if sid == "original":
                    lbl = "Original code"
                    color = "#22c55e"
                elif sid == "minor_shared" or role in ("minor", "horizontal_minor"):
                    lbl = "Minor shared (<0.5%)"
                    color = "#64748b"
                elif sid == "backbone_self":
                    lbl = e.display_repo or sid
                    prior = TIER0_BY_REPO_ID.get(canonical_repo_id(e.host or "", e.display_repo or e.repo_key, url=e.url or ""))
                    color = _backbone_color_by_node.get(prior.node_id or "", "#3b82f6") if prior else "#3b82f6"
                else:
                    lbl = sid.split("/", 1)[1] if "/" in sid and not sid.startswith("rad:") else sid
                    prior = TIER0_BY_REPO_ID.get(sid)
                    color = _backbone_color_by_node.get(prior.node_id or "", "") if prior else ""
                    if not color or color in used_colors:
                        for _ in range(len(_peer_palette)):
                            cand = _peer_palette[palette_cursor % len(_peer_palette)]
                            palette_cursor += 1
                            if cand not in used_colors:
                                color = cand
                                break
                        else:
                            color = _peer_palette[palette_cursor % len(_peer_palette)]
                            palette_cursor += 1
                    used_colors.add(color)
                comp_v4.append({
                    "id": sid,
                    "label": lbl,
                    "pct": pct,
                    "role": role,
                    "color": color,
                    "v": 4,
                })
            if comp_v4:
                from .lineage import FAMILY_BY_ID, NODE_BY_ID, family_meta, node_path

                item["lineage"]["composition"] = comp_v4
                item["lineage"]["exact_breakdown"] = True
                v4_novel = round(float(mat.get("novel_pct") or 0.0), 1)
                item["novel_pct"] = v4_novel
                total_matched_pct = round(max(0.0, 100.0 - v4_novel), 1)
                lin_state = str(mat.get("lineage_state") or "")
                peer_comp = [
                    s for s in comp_v4
                    if s["id"] not in ("original", "minor_shared", "backbone_self")
                    and s["role"] not in ("original", "minor", "horizontal_minor")
                    and float(s["pct"] or 0.0) > 0.0
                ]

                # Drive `overlap_matches` from actual v4 provenance slices across ALL tracked repos
                # (preserving legacy file-count metadata when a peer also appeared in legacy anchors).
                legacy_om_by_slug = {
                    str(m.get("repo") or "").lower(): m
                    for m in (item.get("overlap_matches") or [])
                    if isinstance(m, dict)
                }
                v4_overlap: list[dict[str, Any]] = []
                for ps in peer_comp:
                    ps_label = str(ps["label"])
                    leg = legacy_om_by_slug.get(ps_label.lower()) or {}
                    v4_overlap.append({
                        "anchor": ps_label,
                        "repo": ps_label,
                        "repo_id": ps["id"],
                        "shared_files": int(leg.get("shared_files") or 0),
                        "total_files": int(leg.get("total_files") or item.get("source_files") or 0),
                        "shared_pct": round(float(ps["pct"]), 1),
                    })
                if v4_overlap:
                    item["overlap_matches"] = v4_overlap

                # Drive Direct Lineage (`path`, `parent_node`, `parent_pct`, `primary_family`) from
                # actual v4 provenance across all tracked repos, not just legacy 19-anchor matches.
                self_canon_rid = canonical_repo_id(e.host or "", e.display_repo or e.repo_key, url=e.url or "")
                self_t0 = TIER0_BY_REPO_ID.get(_canon_slice_id(self_canon_rid))
                if lin_state == "backbone_self" and self_t0 is not None and self_t0.node_id in NODE_BY_ID:
                    fam_id = self_t0.family or "victory"
                    fam_lbl, fam_col = family_meta(fam_id)
                    item["lineage"]["is_backbone_self"] = True
                    item["lineage"]["primary_family"] = fam_id
                    item["lineage"]["primary_family_label"] = fam_lbl
                    item["lineage"]["primary_family_color"] = fam_col
                    item["lineage"]["parent_node"] = self_t0.node_id
                    item["lineage"]["parent_pct"] = total_matched_pct if total_matched_pct > 0 else None
                    item["lineage"]["path"] = node_path(self_t0.node_id)
                elif peer_comp and total_matched_pct >= 5.0:
                    # 1. If commit-DAG history proved a 1:1 shared-commit fork parent (`dag_fork_parent_repo_id`),
                    #    honor it directly for vertical Direct Lineage (even if lateral overlap is larger).
                    dag_parent_raw = str(mat.get("dag_fork_parent_repo_id") or "")
                    dag_parent_canon = _canon_slice_id(dag_parent_raw) if dag_parent_raw else ""
                    dag_t0 = TIER0_BY_REPO_ID.get(dag_parent_canon) if dag_parent_canon else None

                    # Find deepest Tier 0 backbone node present in v4 slices (highest epoch_rank, tiebreak pct DESC).
                    t0_hits: list[tuple[int, float, Any]] = []
                    for ps in peer_comp:
                        pr = TIER0_BY_REPO_ID.get(ps["id"])
                        if pr is not None and pr.node_id and pr.node_id in NODE_BY_ID:
                            t0_hits.append((int(pr.epoch_rank), float(ps["pct"]), pr))
                    t0_total_pct = sum(h[1] for h in t0_hits)
                    top_peer = peer_comp[0]
                    top_is_non_t0 = (
                        top_peer["id"] not in TIER0_BY_REPO_ID
                        or (TIER0_BY_REPO_ID[top_peer["id"]].node_id not in NODE_BY_ID)
                    )

                    if dag_t0 is not None and dag_t0.node_id in NODE_BY_ID:
                        fam_id = dag_t0.family or "victory"
                        fam_lbl, fam_col = family_meta(fam_id)
                        item["lineage"]["primary_family"] = fam_id
                        item["lineage"]["primary_family_label"] = fam_lbl
                        item["lineage"]["primary_family_color"] = fam_col
                        item["lineage"]["parent_node"] = dag_t0.node_id
                        item["lineage"]["parent_pct"] = total_matched_pct
                        item["lineage"]["path"] = list(node_path(dag_t0.node_id))
                    elif t0_hits and t0_total_pct >= 5.0:
                        # Only step Direct Lineage down into a deeper child branch (`epoch_rank > 0`)
                        # when that branch contributes >= 10.0% exclusive tokens above its ancestors;
                        # smaller matches on deeper branches (e.g. 0.7% ReVIctory on Boxon) are lateral
                        # shared code, NEVER vertical Direct Lineage parents.
                        substantial_child_t0 = [h for h in t0_hits if h[0] > 0 and h[1] >= 10.0]
                        if substantial_child_t0:
                            substantial_child_t0.sort(key=lambda x: (-x[0], -x[1]))
                            deepest_t0 = substantial_child_t0[0][2]
                        else:
                            # Fall back to the highest-share Tier 0 root (`epoch_rank == 0`), or highest-share Tier 0 hit.
                            root_t0 = [h for h in t0_hits if h[0] == 0]
                            pool = root_t0 or t0_hits
                            pool.sort(key=lambda x: (-x[1], x[0]))
                            deepest_t0 = pool[0][2]
                        fam_id = deepest_t0.family or "victory"
                        fam_lbl, fam_col = family_meta(fam_id)
                        v4_path = list(node_path(deepest_t0.node_id))
                        # If the #1 largest actual donor is a non-anchor repo (>= 10%), append it to Direct Lineage.
                        if top_is_non_t0 and float(top_peer["pct"]) >= 10.0:
                            v4_path.append({
                                "id": top_peer["id"],
                                "label": top_peer["label"],
                                "slug": top_peer["label"],
                                "color": top_peer["color"],
                            })
                        item["lineage"]["primary_family"] = fam_id
                        item["lineage"]["primary_family_label"] = fam_lbl
                        item["lineage"]["primary_family_color"] = fam_col
                        item["lineage"]["parent_node"] = deepest_t0.node_id
                        item["lineage"]["parent_pct"] = total_matched_pct
                        item["lineage"]["path"] = v4_path
                    elif top_is_non_t0 and float(top_peer["pct"]) >= 5.0:
                        # Actual non-anchor upstream lineage (no Tier 0 backbone >= 5%)!
                        item["lineage"]["primary_family"] = f"custom:{top_peer['id']}"
                        item["lineage"]["primary_family_label"] = top_peer["label"]
                        item["lineage"]["primary_family_color"] = top_peer["color"]
                        item["lineage"]["parent_node"] = None
                        item["lineage"]["parent_pct"] = total_matched_pct
                        item["lineage"]["path"] = [{
                            "id": top_peer["id"],
                            "label": top_peer["label"],
                            "slug": top_peer["label"],
                            "color": top_peer["color"],
                        }]
                elif total_matched_pct < 5.0 and lin_state != "backbone_self":
                    item["lineage"]["primary_family"] = "independent"
                    item["lineage"]["primary_family_label"] = "Independent / Clean-Room"
                    item["lineage"]["primary_family_color"] = "#22c55e"
                    item["lineage"]["parent_node"] = None
                    item["lineage"]["parent_pct"] = None
                    item["lineage"]["path"] = [{
                        "id": "independent",
                        "label": "Independent / Clean-Room",
                        "slug": "",
                        "color": "#22c55e",
                    }]
            item["provenance"] = {
                "epoch": mat.get("provenance_epoch", ""),
                "fp_version": mat.get("fp_version", 4),
                "lineage_state": mat.get("lineage_state", ""),
                "primary_parent_repo_id": mat.get("primary_parent_repo_id"),
                "dag_fork_parent_repo_id": mat.get("dag_fork_parent_repo_id"),
                "dag_shared_commits": int(mat.get("dag_shared_commits") or 0),
                "denom_tokens": denom_tok,
                "slices": folded_slices,
            }
        else:
            # INVARIANT (novel-donut-parity): keep the homepage table's `novel_pct` in lockstep with
            # the report page's `OVERLAP & LINEAGE` donut `original` slice whenever lineage produced
            # a real composition (from `family_breakdown`, `overlap_matches`, `exact_breakdown`, or
            # an independent build whose sub-threshold noise was absorbed into 100% original).
            comp = item["lineage"].get("composition") or []
            has_lineage_evidence = bool(
                item.get("family_breakdown")
                or item.get("overlap_matches")
                or item["lineage"].get("exact_breakdown")
                or (
                    item["lineage"].get("primary_family") == "independent"
                    and item["novel_pct"] is not None
                    and item["novel_pct"] >= 95.0
                )
            )
            if item["novel_pct"] is not None and comp and has_lineage_evidence:
                orig_slice = next((s for s in comp if s.get("id") == "original"), None)
                item["novel_pct"] = round(float(orig_slice["pct"]), 1) if orig_slice is not None else 0.0
        item["mirrors"] = []
        items.append(item)

    # Fold `mirror`-linked, `ai-merged`, and `relocated` (e.g. GitHub org transfer / rename)
    # repos into their canonical target when the target is present in the ledger.
    by_key = {item["repo_key"]: item for item in items}
    collapsed_keys: set[str] = set()
    for item in items:
        for edge in item.get("relocations_out") or []:
            reason_l = str(edge.get("reason") or "").lower()
            is_mirror = "mirror" in reason_l
            is_merged = "merge" in reason_l
            is_relocated = item.get("status") == "relocated" or "transfer" in reason_l or "rename" in reason_l
            if not (is_mirror or is_merged or is_relocated):
                continue
            target_key = str(edge.get("to_repo_key") or "")
            # Follow transitive collapse chains (cycle-safe) so A -> B -> C attaches A to C.
            seen_chain = {item["repo_key"]}
            while target_key in by_key and target_key not in seen_chain:
                seen_chain.add(target_key)
                nxt_edges = by_key[target_key].get("relocations_out") or []
                nxt = next(
                    (
                        str(e2.get("to_repo_key") or "")
                        for e2 in nxt_edges
                        if any(tok in str(e2.get("reason") or "").lower() for tok in ("mirror", "merge", "transfer", "rename"))
                    ),
                    "",
                )
                if nxt and nxt in by_key and nxt not in seen_chain:
                    target_key = nxt
                else:
                    break
            target = by_key.get(target_key)
            if target is not None and target_key != item["repo_key"]:
                mirror_ref = {
                    "repo_key": item["repo_key"],
                    "display_repo": item["display_repo"],
                    "host": item["host"],
                    "url": item["url"],
                    "status": item["status"],
                }
                if all(m["repo_key"] != mirror_ref["repo_key"] for m in target["mirrors"]):
                    target["mirrors"].append(mirror_ref)
                item["collapsed_into"] = target_key
                collapsed_keys.add(item["repo_key"])
                break

    # Also hide duplicate `UNVALIDATED` Radicle seed stubs when the exact same `rad:<rid>`
    # is already validated on another seed host (e.g. `oak.radicle.garden` vs `seed.radicle.xyz`).
    validated_rids = {
        m.group(1).lower()
        for item in items
        if item.get("verdict") != "UNVALIDATED"
        for m in [re.search(r"(?:radicle://[^/]+/|rad:)([a-z0-9]{10,64})", f"{item.get('repo_key', '')} {item.get('display_repo', '')}", re.IGNORECASE)]
        if m
    }
    if validated_rids:
        for item in items:
            if item.get("verdict") != "UNVALIDATED":
                continue
            rm = re.search(r"(?:radicle://[^/]+/|rad:)([a-z0-9]{10,64})", f"{item.get('repo_key', '')} {item.get('display_repo', '')}", re.IGNORECASE)
            if rm and rm.group(1).lower() in validated_rids:
                collapsed_keys.add(item["repo_key"])

    # Auto-collapse active cross-host duplicates sharing the exact same `owner/repo` slug
    # (e.g. `codefloe.com/owner/repo` and `git.gtahub.st/owner/repo`) into the most recently
    # validated canonical host, attaching the secondary host(s) as mirror chips.
    # INVARIANT: only collapse `active` entries with an explicit `owner/repo` slug so historical
    # `dmca_removed` records and distinct-owner forks stay visible.
    if collapse_mirrors:
        active_by_slug: dict[str, list[dict[str, Any]]] = {}
        for item in items:
            if item["repo_key"] in collapsed_keys or item.get("status") != "active":
                continue
            slug = str(item.get("display_repo") or "").strip().lower()
            if "/" not in slug:
                continue
            active_by_slug.setdefault(slug, []).append(item)
        preferred_hosts = {"github.com", "codefloe.com", "gitlab.com"}
        for group in active_by_slug.values():
            if len(group) < 2:
                continue
            group.sort(
                key=lambda x: (
                    x.get("verdict") != "UNVALIDATED",
                    x.get("fidelity") is not None,
                    int(x.get("last_validated_at") or 0),
                    int(x.get("updated_at") or 0),
                    str(x.get("host") or "").lower() in preferred_hosts,
                    str(x.get("repo_key") or ""),
                ),
                reverse=True,
            )
            canonical = group[0]
            for dup in group[1:]:
                mirror_ref = {
                    "repo_key": dup["repo_key"],
                    "display_repo": dup["display_repo"],
                    "host": dup["host"],
                    "url": dup["url"],
                }
                if all(m["repo_key"] != mirror_ref["repo_key"] for m in canonical["mirrors"]):
                    canonical["mirrors"].append(mirror_ref)
                dup["collapsed_into"] = canonical["repo_key"]
                collapsed_keys.add(dup["repo_key"])

    if collapse_mirrors and collapsed_keys:
        items = [item for item in items if item["repo_key"] not in collapsed_keys]

    # Compute aggregate stats once with a unified filter regardless of whether mirrors collapsed.
    verdict_counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "OTHER": 0}
    status_counts: dict[str, int] = {}
    fidelity_vals: list[int] = []
    clean_room_count = 0
    for item in items:
        v = str(item.get("verdict") or "").upper()
        verdict_counts[v if v in ("PASS", "WARN", "FAIL") else "OTHER"] += 1
        st = str(item.get("status") or "active")
        status_counts[st] = status_counts.get(st, 0) + 1
        if item.get("fidelity") is not None and not item.get("is_mod") and not item.get("fidelity_unverified"):
            fidelity_vals.append(int(item["fidelity"]))
        if item.get("dmca_risk") == 0 and item.get("status") == "active":
            clean_room_count += 1

    return {
        "generated_at": _iso_utc(int(time.time())),
        "stats": {
            "total": len(items),
            "pass": verdict_counts["PASS"],
            "warn": verdict_counts["WARN"],
            "fail": verdict_counts["FAIL"],
            "other": verdict_counts["OTHER"],
            "clean_room": clean_room_count,
            "avg_fidelity": round(sum(fidelity_vals) / len(fidelity_vals), 1) if fidelity_vals else None,
            "by_status": status_counts,
        },
        "entries": items,
    }


def build_detail_payload(memory: Any, repo_key: str, *, provenance: Any = None) -> dict[str, Any] | None:
    """Return full detail + cached findings for one `repo_key`, or `None` if not found."""
    norm_key = memory._norm_repo_key(repo_key)
    entry = memory.get_ledger_entry(norm_key)
    if entry is None:
        return None
    # Avoid loading findings across all ledger entries; attach full findings only to the target.
    full = build_dashboard_payload(memory, include_findings=False, collapse_mirrors=False, provenance=provenance)
    for item in full["entries"]:
        if item["repo_key"] == entry.repo_key:
            pref = {entry.repo_key: entry.last_head_sha} if entry.last_head_sha else None
            cached = _load_latest_reports_by_key(memory, preferred_shas=pref, only_key=entry.repo_key).get(entry.repo_key)
            if cached:
                item["findings"] = cached["findings"]
                item["deep_summary"] = cached["deep_summary"]
                item["default_settings"] = cached["default_settings"]
                item["settings_attempted"] = cached["settings_attempted"]
                item["security_capabilities"] = cached["security_capabilities"]
                item["remediation"] = cached["remediation"]
                item["name_scan_complete"] = cached["name_scan_complete"]
                item["dev_mode"] = cached["dev_mode"]
            # Prefer actual v4 provenance peer slices (direct + reverse across all tracked repos)
            # for Closest Relatives; fall back to legacy anchor-vector similarity if unmaterialized.
            v4_rels: list[dict[str, Any]] = []
            if item.get("provenance") and isinstance(item["provenance"].get("slices"), list):
                from .provenance.constants import canonical_repo_id

                target_cid = canonical_repo_id(
                    item.get("host") or "",
                    item.get("display_repo") or item["repo_key"],
                    url=item.get("url") or "",
                )
                entry_by_cid: dict[str, dict[str, Any]] = {}
                for ent in full["entries"]:
                    ent_cid = canonical_repo_id(
                        ent.get("host") or "",
                        ent.get("display_repo") or ent["repo_key"],
                        url=ent.get("url") or "",
                    )
                    entry_by_cid[ent_cid] = ent
                    entry_by_cid[ent["repo_key"]] = ent

                rel_scores: dict[str, tuple[float, str, dict[str, Any]]] = {}
                for sl in item["provenance"]["slices"]:
                    sid = str(sl.get("id") or "")
                    if sid in ("original", "minor_shared", "backbone_self") or sid == target_cid:
                        continue
                    pct_v = round(float(sl.get("pct") or 0.0), 1)
                    peer_ent = entry_by_cid.get(sid)
                    if peer_ent is None or peer_ent["repo_key"] == item["repo_key"] or pct_v <= 0.0:
                        continue
                    role_lbl = {
                        "primary": "Direct upstream ancestor",
                        "co_origin": "Shared codebase peer",
                        "horizontal": "Ported code donor",
                    }.get(str(sl.get("role") or ""), "Shared code")
                    prev = rel_scores.get(peer_ent["repo_key"])
                    if prev is None or pct_v > prev[0]:
                        rel_scores[peer_ent["repo_key"]] = (pct_v, role_lbl, peer_ent)

                # Also include reverse matches (other tracked repos whose v4 slices cite this repo).
                for ent in full["entries"]:
                    if ent["repo_key"] == item["repo_key"]:
                        continue
                    ep = ent.get("provenance")
                    if not ep or not isinstance(ep.get("slices"), list):
                        continue
                    for sl in ep["slices"]:
                        if str(sl.get("id") or "") in (target_cid, item["repo_key"]):
                            pct_v = round(float(sl.get("pct") or 0.0), 1)
                            if pct_v >= 1.0:
                                prev = rel_scores.get(ent["repo_key"])
                                if prev is None or pct_v > prev[0]:
                                    rel_scores[ent["repo_key"]] = (pct_v, "Downstream / sibling build", ent)

                for _rk, (sc, rel_desc, peer_ent) in sorted(
                    rel_scores.items(), key=lambda kv: (-kv[1][0], kv[0])
                )[:5]:
                    v4_rels.append({
                        "repo_key": peer_ent["repo_key"],
                        "display_repo": peer_ent.get("display_repo") or peer_ent["repo_key"],
                        "verdict": peer_ent.get("verdict") or "UNVALIDATED",
                        "relationship": rel_desc,
                        "similarity_pct": sc,
                    })
            item["closest_relatives"] = v4_rels or compute_closest_relatives(item, full["entries"], limit=5)
            return item
    return None


def build_lineage_api_payload(memory: Any, *, provenance: Any = None) -> dict[str, Any]:
    """Return the genealogy tree and cross-family composition payload for `/api/lineage`."""
    dash = build_dashboard_payload(memory, include_findings=False, provenance=provenance)
    tree = build_lineage_payload(dash["entries"])
    return {"generated_at": dash["generated_at"], **tree}


# Pages and JSON may be stored but must be revalidated, so a new validation shows up at once
# while an unchanged report costs a bodyless 304. Errors and health checks are never stored.
_REVALIDATE = "public, no-cache"

_CSP_BASE = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"


def _http_response(
    status: int,
    reason: str,
    body: bytes,
    *,
    content_type: str,
    extra_headers: dict[str, str] | None = None,
    cache_control: str = "no-store",
    csp: str = _CSP_BASE,
    head: bool = False,
    if_none_match: str = "",
) -> bytes:
    """Serialize one response. `head` drops the body but keeps the GET `Content-Length` (RFC 9110)."""
    headers = [
        f"Content-Type: {content_type}",
        f"Cache-Control: {cache_control}",
        "Vary: Accept-Encoding",  # The CDN in front compresses per client.
        f"Content-Security-Policy: {csp}",
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: DENY",
        "Referrer-Policy: no-referrer",
        "Permissions-Policy: camera=(), geolocation=(), microphone=()",
        "Connection: close",
    ]
    if status == 200 and cache_control != "no-store":
        # Weak tag: the CDN may recompress the body, which would invalidate a strong one.
        etag = f'W/"{hashlib.sha256(body).hexdigest()[:32]}"'
        headers.append(f"ETag: {etag}")
        if etag in (tag.strip() for tag in if_none_match.split(",")):
            status, reason, head = 304, "Not Modified", True
    if status != 304:
        headers.append(f"Content-Length: {len(body)}")
    for k, v in (extra_headers or {}).items():
        headers.append(f"{k}: {v}")
    raw = "\r\n".join([f"HTTP/1.1 {status} {reason}", *headers]) + "\r\n\r\n"
    return raw.encode("ascii") + (b"" if head else body)


def _report_path(repo_key: str) -> str:
    """Site-relative report path. Keeps `/` inside canonical keys like `github.com/owner/repo`."""
    return "/report/" + "/".join(quote(part, safe="") for part in repo_key.strip().strip("/").split("/"))


def build_report_url(base_url: str, repo_key: str) -> str:
    """Build the canonical direct URL to a single build's full audit report page."""
    base = (base_url or "").strip().rstrip("/")
    key = (repo_key or "").strip().strip("/")
    if not base or not key:
        return ""
    return base + _report_path(key)


def _public_base() -> str:
    """Public origin for canonical and OpenGraph URLs (same variable the bot uses for report links)."""
    return os.environ.get("WEB_DASHBOARD_PUBLIC_URL", "https://builds.dumawtf.com").strip().rstrip("/")


def _fill(template: str, values: dict[str, str]) -> str:
    """Fill `__NAME__` placeholders in one pass.

    INVARIANT: never chain `str.replace` here. A repository may legally be called
    `__REPORT_JSON__`; a second pass would expand it inside `<title>` as unescaped markup.
    """
    return re.sub("|".join(map(re.escape, values)), lambda m: values[m.group(0)], template)


def _render_index_page() -> str:
    return _fill(_INDEX_HTML, {"__PAGE_URL__": _html.escape(_public_base() + "/")})


def _render_lineage_page() -> str:
    return _fill(_LINEAGE_HTML, {"__PAGE_URL__": _html.escape(_public_base() + "/lineage")})


def _render_compare_page() -> str:
    return _fill(_COMPARE_HTML, {"__PAGE_URL__": _html.escape(_public_base() + "/compare")})


def _render_not_found_page(path: str) -> str:
    """HTML 404 with a way back, for people who follow an old or mistyped report link."""
    if path.startswith("/report/"):
        heading = "No report for this build"
        message = "The Validator has no ledger entry under this name. It may be misspelled, or not checked yet."
        subject = unquote(path[len("/report/"):]).strip("/")
    else:
        heading = "Page not found"
        message = "There is nothing at this address."
        subject = unquote(path)
    return _fill(
        _NOT_FOUND_HTML,
        {
            "__HEADING__": heading,
            "__MESSAGE__": message,
            "__SUBJECT__": _html.escape(subject[:200]),
        },
    )


def _render_report_page(repo_key: str, detail: dict[str, Any] | None) -> str:
    """Render a dedicated full-page audit report for one build with OG preview metadata and embedded JSON."""
    display = str((detail or {}).get("display_repo") or repo_key)
    verdict = str((detail or {}).get("verdict") or "UNVALIDATED")
    fid = (detail or {}).get("fidelity")
    dmca = (detail or {}).get("dmca_risk")
    novel = (detail or {}).get("novel_pct")
    findings_n = (detail or {}).get("findings_count", len((detail or {}).get("findings") or []))
    title = f"AXION Validator — {display} ({verdict})"
    parts = [f"Verdict: {verdict}"]
    if fid is not None:
        parts.append(f"Fidelity: {fid}/100")
    if dmca is not None:
        parts.append(f"DMCA Risk: {dmca}/100")
    if novel is not None:
        parts.append(f"Novel Code: {novel}%")
    parts.append(f"Findings: {findings_n}")
    desc = " · ".join(parts)

    # Escape every HTML-significant character: `</script>` closes the tag, and `<!--<script`
    # would put the parser in a state where the real closing tag is ignored.
    safe_json = (
        json.dumps(detail or {"repo_key": repo_key}, separators=(",", ":"))
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return _fill(
        _REPORT_HTML,
        {
            "__PAGE_TITLE__": _html.escape(title),
            "__PAGE_DESC__": _html.escape(desc),
            "__PAGE_URL__": _html.escape(_public_base() + _report_path(repo_key)),
            "__REPORT_JSON__": safe_json,
        },
    )


def _safe_queue_label(repo_spec: str, norm_repo: str = "") -> str:
    """Return a clean, source-host-stripped `owner/repo` (or `rad:<rid>`) label for public queue display.

    INVARIANT (no-source-exposure): strips schemes, auth/credentials, query strings, and third-party
    git host domains so the public Validator Queue shows only clean project identifiers.
    """
    raw = (repo_spec or "").strip()
    ident = canonical_repo_identity(raw) if raw else None
    if ident is not None:
        rk, disp, _host, _url = ident
        cand = strip_repo_source_label(disp or rk)
        if cand:
            return cand
    if norm_repo:
        cand = strip_repo_source_label(norm_repo)
        if cand:
            return cand
    cand = strip_repo_source_label(raw)
    return cand or raw[:80] or "repository"


_QUEUE_STAGE_TOTAL = 8
_EXTERNAL_JOB_MAX_AGE_SECS = 1800.0

_STAGE_INDEX_MAP: tuple[tuple[str, int], ...] = (
    ("resolving", 1),
    ("fetching", 2),
    ("scanning files", 3),
    ("code overlap", 4),
    ("compatibility", 5),
    ("launch settings", 6),
    ("deep ai", 7),
    ("provenance", 8),
    ("reviewing merges", 8),
    ("cached audit", 8),
    ("complete", 8),
)


def _stage_to_index(status: str, stage: str, pct: int) -> int:
    """Map a live pipeline stage label / percentage to an honest 1..8 sector checkpoint (0 if queued)."""
    if status == "queued":
        return 0
    if status == "done":
        return _QUEUE_STAGE_TOTAL
    s = (stage or "").strip().lower()
    for needle, idx in _STAGE_INDEX_MAP:
        if needle in s:
            return idx
    if pct <= 0:
        return 1
    return max(1, min(_QUEUE_STAGE_TOTAL, int((pct + 12) // 13)))


def _sanitize_public_queue_error(err: str) -> str:
    """Map raw validator/network exceptions to safe public messages with zero hostnames or stack details.

    INVARIANT (no-source-exposure): `/api/queue` is public and must never expose third-party git
    host domains, Radicle seed addresses, or raw Python exception strings.
    """
    low = (err or "").strip().lower()
    if not low:
        return "Scan failed"
    if "dmca" in low or "takedown" in low or re.search(r"\bhttp\s*451\b|\b451\b(?!\s*[kmg]b\b)", low):
        return "Repository unavailable (DMCA takedown)"
    if "not found" in low or "private" in low or re.search(r"\b404\b", low):
        return "Repository not found or private"
    if "general-purpose upstream" in low or "does not appear to be" in low or "rejected" in low:
        return "Repository rejected (not a tracked runtime or mod)"
    if "mod/plugin scans are disabled" in low:
        return "Mod scans disabled"
    if "branch, tag or full commit" in low or "repository is empty" in low:
        return "Branch not found or repository is empty"
    if "timed out" in low or "timeout" in low:
        return "Scan timed out"
    if "cancelled" in low or "canceled" in low or "interrupted" in low:
        return "Scan interrupted"
    if (
        re.search(r"\bapi\b", low)
        or any(tok in low for tok in ("could not be downloaded", "returned http", "non-json", "refused", "unresolvable", "connection"))
    ):
        return "Source host unavailable"
    return "Scan failed"


class SubmissionManager:
    """Rate-limited, single-flight background validation queue for `POST /api/submit` and `/api/queue`.

    INVARIANT: Enforces per-IP cooldown (60s), max 2 concurrent validations via an asyncio
    Semaphore, single-flight deduplication on normalized repo key, 15-minute TTL cleanup,
    30-minute orphan expiry for external chat jobs, and real-time 8-stage progress tracking.
    """

    def __init__(
        self,
        memory: Any,
        validator: Any,
        deepseek: Any = None,
        *,
        rate_limit_secs: float = _SUBMIT_RATE_LIMIT_SECS,
        max_concurrent: int = _SUBMIT_MAX_CONCURRENT,
        job_ttl_secs: float = _SUBMIT_JOB_TTL_SECS,
        refresh_cooldown_secs: float = _REFRESH_COOLDOWN_SECS,
    ) -> None:
        self.memory = memory
        self.validator = validator
        self.deepseek = deepseek
        self.rate_limit_secs = rate_limit_secs
        self.max_concurrent = max_concurrent
        self.job_ttl_secs = job_ttl_secs
        self.refresh_cooldown_secs = refresh_cooldown_secs
        self._sem: asyncio.Semaphore | None = None
        self._jobs: dict[str, dict[str, Any]] = {}
        self._active_by_repo: dict[str, str] = {}
        self._ip_last_submit = BoundedRateLimiter(rate_limit_secs, max_entries=10_000)
        self._auto_refresh_last = BoundedRateLimiter(6 * 3600.0, max_entries=2_000)
        self._tasks: set[asyncio.Task[None]] = set()

    def _prune_old_jobs(self, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        # Safety expiry for orphaned external (chat) jobs so a crash/disconnect never wedges the queue.
        for jid, job in list(self._jobs.items()):
            if job.get("status") == "running" and not job.get("uses_worker_slot", True):
                started = float(job.get("started_at") or job.get("created_at") or ts)
                if (ts - started) >= _EXTERNAL_JOB_MAX_AGE_SECS:
                    job["status"] = "error"
                    job["stage"] = "Timed out"
                    job["error"] = "Scan timed out"
                    job["updated_at"] = int(ts)
                    job["finished_at"] = int(ts)
                    job["_finished_mono"] = ts
                    norm_repo = str(job.get("norm_repo") or "")
                    if norm_repo and self._active_by_repo.get(norm_repo) == jid:
                        self._active_by_repo.pop(norm_repo, None)
        expired = [
            jid
            for jid, job in self._jobs.items()
            if job.get("status") in ("done", "error")
            and (ts - float(job.get("_finished_mono") or ts)) >= self.job_ttl_secs
        ]
        for jid in expired:
            self._jobs.pop(jid, None)

    def _make_progress_cb(self, job_id: str) -> Callable[[str, int], None]:
        """Return a progress callback bound to `job_id` for `PublicRepoValidator.validate`."""
        def _cb(stage: str, pct: int) -> None:
            job = self._jobs.get(job_id)
            if job is None or job.get("status") in ("done", "error"):
                return
            job["stage"] = str(stage or "Scanning")[:96]
            job["progress_pct"] = max(0, min(100, int(pct)))
            job["updated_at"] = int(time.time())
        return _cb

    def _public_job(self, job: dict[str, Any], *, now: float | None = None, include_raw_repo: bool = True) -> dict[str, Any]:
        ts = int(time.time() if now is None else now)
        status = str(job.get("status") or "queued")
        created_at = int(job.get("created_at") or ts)
        started_at = int(job.get("started_at") or 0)
        finished_at = int(job.get("finished_at") or 0)
        updated_at = int(job.get("updated_at") or created_at)
        stage = str(job.get("stage") or ("Queued" if status == "queued" else "Scanning"))
        progress_pct = int(job.get("progress_pct") or 0)
        display_repo = str(job.get("display_repo") or _safe_queue_label(str(job.get("repo") or ""), str(job.get("norm_repo") or "")))
        # INVARIANT (queue-id-isolation): `/api/queue` publishes a separate opaque `public_id`
        # so observers cannot pass a public queue id into `/api/submit/status?id=` to read
        # unsanitized submission details (`repo` URL or raw error strings).
        public_id = str(job.setdefault("public_id", secrets.token_hex(8)))
        out: dict[str, Any] = {
            "id": job["id"] if include_raw_repo else public_id,
            "display_repo": display_repo,
            "status": status,
            "source": str(job.get("source") or "web"),
            "stage": stage,
            "stage_index": _stage_to_index(status, stage, progress_pct),
            "stage_total": _QUEUE_STAGE_TOTAL,
            "progress_pct": progress_pct,
            "uses_worker_slot": bool(job.get("uses_worker_slot", True)),
            "created_at": created_at,
            "updated_at": updated_at,
        }
        if include_raw_repo:
            out["repo"] = job["repo"]
            out["queue_id"] = public_id
        if status == "queued":
            queued_ids = [
                jid for jid, j in self._jobs.items() if j.get("status") == "queued"
            ]
            try:
                out["queue_position"] = queued_ids.index(job["id"]) + 1
            except ValueError:
                pass
            out["wait_seconds"] = max(0, ts - created_at)
        elif status == "running":
            if started_at > 0:
                out["started_at"] = started_at
                out["elapsed_seconds"] = max(0, ts - started_at)
            else:
                out["elapsed_seconds"] = max(0, ts - created_at)
        else:
            if started_at > 0:
                out["started_at"] = started_at
            if finished_at > 0:
                out["finished_at"] = finished_at
                base = started_at if started_at > 0 else created_at
                out["duration_seconds"] = max(0, finished_at - base)
        if job.get("repo_key") and (include_raw_repo or status == "done"):
            out["repo_key"] = job["repo_key"]
        if job.get("report_url") and (include_raw_repo or status == "done"):
            out["report_url"] = job["report_url"]
        if job.get("verdict"):
            out["verdict"] = job["verdict"]
        if job.get("error"):
            err_raw = str(job["error"])
            out["error"] = err_raw[:220] if include_raw_repo else _sanitize_public_queue_error(err_raw)
        return out

    def queue_snapshot(self, *, now: float | None = None, recent_limit: int = 8) -> dict[str, Any]:
        """Return a live, public-safe snapshot of running, queued, and recently finished scans.

        INVARIANT: Never exposes client IPs, private tokens, raw source-host URLs, or raw exceptions.
        """
        ts = time.time() if now is None else now
        self._prune_old_jobs(ts)

        running_jobs = sorted(
            (j for j in self._jobs.values() if j.get("status") == "running"),
            key=lambda j: (int(j.get("started_at") or j.get("created_at") or 0), str(j.get("id") or "")),
        )
        queued_jobs = sorted(
            (j for j in self._jobs.values() if j.get("status") == "queued"),
            key=lambda j: (int(j.get("created_at") or 0), str(j.get("id") or "")),
        )
        recent_jobs = sorted(
            (j for j in self._jobs.values() if j.get("status") in ("done", "error")),
            key=lambda j: (int(j.get("finished_at") or j.get("created_at") or 0), str(j.get("id") or "")),
            reverse=True,
        )[: max(1, int(recent_limit))]

        running_out = [self._public_job(j, now=ts, include_raw_repo=False) for j in running_jobs]
        queued_out = []
        for idx, j in enumerate(queued_jobs, start=1):
            item = self._public_job(j, now=ts, include_raw_repo=False)
            item["queue_position"] = idx
            queued_out.append(item)
        recent_out = [self._public_job(j, now=ts, include_raw_repo=False) for j in recent_jobs]

        worker_active = sum(1 for j in running_jobs if j.get("uses_worker_slot", True))
        external_active = len(running_jobs) - worker_active

        return {
            "server_time": int(ts),
            "max_concurrent": int(self.max_concurrent),
            "stage_total": _QUEUE_STAGE_TOTAL,
            "worker_active_count": min(int(self.max_concurrent), worker_active),
            "external_active_count": max(0, external_active),
            "active_count": len(running_out),
            "queued_count": len(queued_out),
            "running": running_out,
            "queued": queued_out,
            "recent": recent_out,
        }

    def begin_external_job(
        self,
        repo_spec: str,
        *,
        source: str = "chat",
        now: float | None = None,
    ) -> tuple[str, Callable[[str, int], None]]:
        """Register an out-of-band validation (e.g., chat `!validate`/`!v`) so it shows in `/api/queue`."""
        ts = time.time() if now is None else now
        self._prune_old_jobs(ts)
        ident = canonical_repo_identity(repo_spec)
        norm_repo = ident[0] if ident else (repo_spec or "").strip().lower()
        display_repo = _safe_queue_label(repo_spec, norm_repo)
        job_id = secrets.token_hex(8)
        job: dict[str, Any] = {
            "id": job_id,
            "repo": repo_spec,
            "display_repo": display_repo,
            "norm_repo": norm_repo,
            "status": "running",
            "source": source,
            "uses_worker_slot": False,
            "stage": "Resolving repository",
            "progress_pct": 8,
            "created_at": int(ts),
            "started_at": int(ts),
            "updated_at": int(ts),
            "finished_at": 0,
            "repo_key": norm_repo if ident else "",
            "report_url": "",
            "verdict": "",
            "error": "",
            "_finished_mono": 0.0,
        }
        self._jobs[job_id] = job
        if norm_repo and norm_repo not in self._active_by_repo:
            self._active_by_repo[norm_repo] = job_id
        return job_id, self._make_progress_cb(job_id)

    def finish_external_job(
        self,
        job_id: str,
        *,
        repo_key: str = "",
        verdict: str = "",
        error: str = "",
        now: float | None = None,
    ) -> None:
        """Mark a chat/external validation job as done or errored on `/api/queue`."""
        ts = time.time() if now is None else now
        job = self._jobs.get(job_id)
        if job is None:
            return
        if error:
            job["status"] = "error"
            job["stage"] = "Failed"
            job["error"] = str(error)[:220]
        else:
            job["status"] = "done"
            job["stage"] = "Complete"
            job["progress_pct"] = 100
            if repo_key:
                job["repo_key"] = repo_key
                job["report_url"] = _report_path(repo_key)
                job["display_repo"] = _safe_queue_label(repo_key, repo_key)
            job["verdict"] = str(verdict or "")
        job["updated_at"] = int(ts)
        job["finished_at"] = int(ts)
        job["_finished_mono"] = ts
        norm_repo = str(job.get("norm_repo") or "")
        if norm_repo and self._active_by_repo.get(norm_repo) == job_id:
            self._active_by_repo.pop(norm_repo, None)

    def submit(
        self,
        repo_raw: str,
        client_ip: str,
        *,
        source: str = "web",
        now: float | None = None,
    ) -> tuple[int, str, dict[str, Any], dict[str, str]]:
        """Validate, deduplicate, rate-limit, and enqueue a repository validation job."""
        ts = time.time() if now is None else now
        self._prune_old_jobs(ts)

        raw = (repo_raw or "").strip()
        if not raw or len(raw) > 512:
            return (400, "Bad Request", {"error": "Please enter a valid repository URL or owner/repo."}, {})

        # Reuse `parse_validate_args` so web submissions accept the exact same hosts/specs as `!validate`.
        parsed = parse_validate_args(f"!validate {raw}")
        if parsed is None or not parsed[0]:
            return (
                400,
                "Bad Request",
                {"error": "Unsupported or invalid repository URL. Try owner/repo, github.com/..., codefloe.com/..., codeberg.org/..., gitlab.com/..., radicle.network/nodes/<seed>/rad:..., or rad:..."},
                {},
            )
        repo_spec = parsed[0]
        ident = canonical_repo_identity(repo_spec)
        norm_repo = ident[0] if ident else repo_spec.lower()
        from .repo_validator import is_off_topic_blocklisted
        if is_off_topic_blocklisted(norm_repo):
            return (
                400,
                "Bad Request",
                {"error": "Rejected: general-purpose upstream projects (e.g. Proton, Wine, DXVK, Mesa) are not tracked here."},
                {},
            )

        # Single-flight dedup: return the existing queued/running job without consuming rate limit.
        existing_id = self._active_by_repo.get(norm_repo)
        if existing_id and existing_id in self._jobs:
            existing = self._jobs[existing_id]
            if existing.get("status") in ("queued", "running"):
                return (202, "Accepted", self._public_job(existing, now=ts), {})

        # Per-IP rate limit (1 new scan per 60s per IP, bounded TTL+LRU store).
        ip_key = (client_ip or "unknown").strip() or "unknown"
        retry_after = self._ip_last_submit.retry_after(ip_key, now=ts)
        if retry_after is not None:
            return (
                429,
                "Too Many Requests",
                {"error": f"Rate limit: please wait {retry_after}s before submitting another repository.", "retry_after": retry_after},
                {"Retry-After": str(retry_after)},
            )

        active_count = sum(1 for j in self._jobs.values() if j.get("status") in ("queued", "running"))
        if active_count >= _SUBMIT_MAX_PENDING_JOBS:
            return (
                429,
                "Too Many Requests",
                {"error": "Validation queue is currently full. Please try again in a minute.", "retry_after": 30},
                {"Retry-After": "30"},
            )

        self._ip_last_submit.record(ip_key, now=ts)
        job_id = secrets.token_hex(8)
        job: dict[str, Any] = {
            "id": job_id,
            "repo": repo_spec,
            "display_repo": _safe_queue_label(repo_spec, norm_repo),
            "norm_repo": norm_repo,
            "status": "queued",
            "source": source,
            "stage": "Waiting for worker slot",
            "progress_pct": 0,
            "created_at": int(ts),
            "started_at": 0,
            "updated_at": int(ts),
            "finished_at": 0,
            "repo_key": "",
            "report_url": "",
            "verdict": "",
            "error": "",
            "_finished_mono": 0.0,
        }
        self._jobs[job_id] = job
        self._active_by_repo[norm_repo] = job_id

        try:
            loop = asyncio.get_running_loop()
            task = loop.create_task(self._run_job(job_id, repo_spec, norm_repo, ip_key, force_refresh=False))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        except RuntimeError:
            # Synchronous unit tests without a running event loop still get the queued job state.
            pass

        return (202, "Accepted", self._public_job(job, now=ts), {})

    def force_recheck(
        self,
        repo_key: str,
        client_ip: str,
        *,
        dispute_id: int | None = None,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Enqueue a blind code-only `force_refresh=True` re-check for an existing ledger repo.

        INVARIANT (zero-prompt-injection-disputes): accepts ONLY a canonical `repo_key`, IP, and
        optional integer `dispute_id` — never any user-supplied dispute comment or location text.
        """
        ts = time.time() if now is None else now
        self._prune_old_jobs(ts)

        entry = self.memory.get_ledger_entry((repo_key or "").strip().lower())
        if entry is None or str(getattr(entry, "status", "") or "").lower() == "dmca_removed":
            return None

        repo_spec = (
            str(getattr(entry, "url", "") or "").strip()
            or str(getattr(entry, "display_repo", "") or "").strip()
            or entry.repo_key
        )
        norm_repo = entry.repo_key
        existing_id = self._active_by_repo.get(norm_repo)
        if existing_id and existing_id in self._jobs:
            existing = self._jobs[existing_id]
            if existing.get("status") in ("queued", "running"):
                return self._public_job(existing, now=ts)

        active_count = sum(1 for j in self._jobs.values() if j.get("status") in ("queued", "running"))
        if active_count >= _SUBMIT_MAX_PENDING_JOBS:
            return None

        ip_key = (client_ip or "unknown").strip() or "unknown"
        job_id = secrets.token_hex(8)
        job: dict[str, Any] = {
            "id": job_id,
            "repo": repo_spec,
            "display_repo": _safe_queue_label(repo_spec, norm_repo),
            "norm_repo": norm_repo,
            "status": "queued",
            "source": "dispute" if dispute_id is not None else "refresh",
            "stage": "Waiting for worker slot",
            "progress_pct": 0,
            "created_at": int(ts),
            "started_at": 0,
            "updated_at": int(ts),
            "finished_at": 0,
            "repo_key": norm_repo,
            "report_url": "",
            "verdict": "",
            "error": "",
            "_finished_mono": 0.0,
        }
        self._jobs[job_id] = job
        self._active_by_repo[norm_repo] = job_id

        try:
            loop = asyncio.get_running_loop()
            task = loop.create_task(
                self._run_job(job_id, repo_spec, norm_repo, ip_key, force_refresh=True, dispute_id=dispute_id)
            )
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        except RuntimeError:
            pass

        return self._public_job(job, now=ts)

    async def _run_job(
        self,
        job_id: str,
        repo_spec: str,
        norm_repo: str,
        client_ip: str,
        *,
        force_refresh: bool = False,
        dispute_id: int | None = None,
    ) -> None:
        if self._sem is None:
            self._sem = asyncio.Semaphore(self.max_concurrent)
        job = self._jobs.get(job_id)
        if job is None:
            return
        progress_cb = self._make_progress_cb(job_id)
        try:
            async with self._sem:
                now_start = int(time.time())
                job["status"] = "running"
                job["started_at"] = now_start
                job["updated_at"] = now_start
                job["stage"] = "Resolving repository"
                job["progress_pct"] = 8
                report = await self.validator.validate(
                    repo_spec,
                    channel_id=f"web:{client_ip}",
                    deep=True,
                    deepseek=self.deepseek,
                    extra_anchors=self.memory.list_anchors(),
                    force_refresh=force_refresh,
                    require_ecosystem_relevance=not force_refresh,
                    progress_cb=progress_cb,
                )
                if getattr(report, "error", ""):
                    err_text = str(report.error)
                    if is_dmca_takedown_error(err_text):
                        # INVARIANT (reject-nonexistent-only-accept-dmca): accept HTTP 451 / DMCA-removed
                        # repositories into `repo_ledger`; reject nonexistent/404/private repositories.
                        ident = canonical_repo_identity(repo_spec)
                        if ident is not None:
                            rk, disp, norm_h, norm_u = ident
                        else:
                            rk, disp, norm_h, norm_u = canonical_key_from_parts(
                                getattr(report, "host", ""), getattr(report, "repo", "") or repo_spec, getattr(report, "url", "")
                            )
                        self.memory.set_ledger_status(
                            repo_key=rk,
                            display_repo=disp,
                            host=norm_h,
                            url=norm_u,
                            status="dmca_removed",
                            notes="Repository unavailable due to a DMCA / legal takedown (HTTP 451).",
                        )
                        progress_cb("Reviewing merges", 97)
                        try:
                            await review_merge_candidates(
                                self.memory,
                                self.deepseek,
                                only_repo_key=rk,
                                facts_dir=getattr(self.validator, "_facts_dir", None),
                            )
                        except Exception:
                            logger.exception("AI merge review failed after DMCA submit %s", rk)
                        job["status"] = "done"
                        job["stage"] = "Complete"
                        job["progress_pct"] = 100
                        job["repo_key"] = rk
                        job["display_repo"] = _safe_queue_label(disp or rk, rk)
                        job["report_url"] = _report_path(rk)
                        job["verdict"] = "FAIL"
                    else:
                        job["status"] = "error"
                        job["stage"] = "Failed"
                        if "not found" in err_text.lower():
                            job["error"] = (
                                "Repository not found or unavailable. Only existing public repositories "
                                "and DMCA-removed repositories (HTTP 451) are accepted."
                            )
                        else:
                            job["error"] = err_text
                else:
                    repo_key, disp_key, _host, _url = canonical_key_from_parts(
                        getattr(report, "host", ""), getattr(report, "repo", "") or repo_spec, getattr(report, "url", "")
                    )
                    progress_cb("Reviewing merges", 97)
                    try:
                        await review_merge_candidates(
                            self.memory,
                            self.deepseek,
                            only_repo_key=repo_key,
                            facts_dir=getattr(self.validator, "_facts_dir", None),
                        )
                    except Exception:
                        logger.exception("AI merge review failed after web submit %s", repo_key)
                    job["status"] = "done"
                    job["stage"] = "Complete"
                    job["progress_pct"] = 100
                    job["repo_key"] = repo_key
                    job["display_repo"] = _safe_queue_label(disp_key or repo_key, repo_key)
                    job["report_url"] = _report_path(repo_key)
                    job["verdict"] = str(getattr(report, "verdict", None) or getattr(report, "overall_status", "") or "")
                    if dispute_id is not None and hasattr(self.memory, "update_dispute_recheck"):
                        fid = getattr(report, "fidelity_score", None)
                        dmca = getattr(report, "dmca_risk", None)
                        novel = getattr(report, "novel_code_pct", None)
                        summary = (
                            f"Blind re-check: verdict={job['verdict'] or 'DONE'}, "
                            f"fidelity={fid if fid is not None else 'N/A'}, "
                            f"dmca={dmca if dmca is not None else 'N/A'}, "
                            f"novel={novel if novel is not None else 'N/A'}%"
                        )
                        self.memory.update_dispute_recheck(dispute_id, recheck_summary=summary)
        except Exception as exc:
            logger.exception("Web submission validation failed for %s", repo_spec)
            job["status"] = "error"
            job["stage"] = "Failed"
            job["error"] = f"Validation failed: {exc}"
            if dispute_id is not None and hasattr(self.memory, "update_dispute_recheck"):
                self.memory.update_dispute_recheck(dispute_id, recheck_summary=f"Blind re-check error: {exc}"[:400])
        finally:
            done_ts = time.time()
            job["updated_at"] = int(done_ts)
            job["finished_at"] = int(done_ts)
            job["_finished_mono"] = done_ts
            if self._active_by_repo.get(norm_repo) == job_id:
                self._active_by_repo.pop(norm_repo, None)

    def get_status(self, job_id: str, *, now: float | None = None) -> dict[str, Any] | None:
        self._prune_old_jobs(now)
        job = self._jobs.get((job_id or "").strip())
        return self._public_job(job, now=now) if job is not None else None

    def refresh(
        self,
        repo_raw: str,
        client_ip: str,
        *,
        now: float | None = None,
    ) -> tuple[int, str, dict[str, Any], dict[str, str]]:
        """Enqueue a re-validation for an existing ledger repo if its 12h cooldown has elapsed."""
        ts = time.time() if now is None else now
        raw = (repo_raw or "").strip()
        if not raw or len(raw) > 512:
            return (400, "Bad Request", {"error": "Missing or invalid repo_key."}, {})

        entry = self.memory.get_ledger_entry(raw.lower())
        if entry is None:
            ident = canonical_repo_identity(raw)
            if ident is not None:
                entry = self.memory.get_ledger_entry(ident[0])
        if entry is None:
            return (404, "Not Found", {"error": "Repository not found in ledger."}, {})

        if str(getattr(entry, "status", "") or "").lower() == "dmca_removed":
            return (400, "Bad Request", {"error": "DMCA-removed repositories cannot be refreshed."}, {})

        last_val = int(getattr(entry, "last_validated_at", 0) or 0)
        if last_val > 0 and (ts - last_val) < self.refresh_cooldown_secs:
            rem = max(1, int(self.refresh_cooldown_secs - (ts - last_val)))
            return (
                429,
                "Too Many Requests",
                {"error": "Refresh cooldown active", "retry_after_seconds": rem},
                {"Retry-After": str(rem)},
            )

        repo_spec = str(getattr(entry, "url", "") or "").strip() or str(getattr(entry, "display_repo", "") or "").strip() or entry.repo_key
        return self.submit(repo_spec, client_ip, source="refresh", now=ts)

    def enqueue_stale_refresh(
        self,
        repo_key: str,
        *,
        max_age_secs: float = 24 * 3600.0,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Auto-queue a background `force_refresh=True` revalidation if a ledger repo is >24h stale.

        INVARIANT (stale-auto-refresh-dedup): Skips `dmca_removed` and URL-less `unvalidated`
        entries (e.g. `direct/cnf`), deduplicates against in-flight jobs via `_active_by_repo`,
        and enforces a per-repo 6h auto-refresh cooldown so repeated chat questions never flood
        the validation queue.
        """
        ts = time.time() if now is None else now
        self._prune_old_jobs(ts)

        raw = (repo_key or "").strip().lower()
        if not raw:
            return {"stale": False, "queued": False, "reason": "empty_key"}

        entry = self.memory.get_ledger_entry(raw)
        if entry is None:
            ident = canonical_repo_identity(raw)
            if ident is not None:
                entry = self.memory.get_ledger_entry(ident[0])
        if entry is None:
            return {"stale": False, "queued": False, "reason": "not_found"}

        status = str(getattr(entry, "status", "") or "").lower()
        if status in ("dmca_removed", "unvalidated"):
            return {"stale": False, "queued": False, "reason": status}

        last_val = int(getattr(entry, "last_validated_at", 0) or 0)
        age_secs = (ts - last_val) if last_val > 0 else float("inf")
        age_hours = round(age_secs / 3600.0, 1) if last_val > 0 else None
        if last_val > 0 and age_secs < max_age_secs:
            return {"stale": False, "queued": False, "age_hours": age_hours, "reason": "fresh"}

        repo_spec = str(getattr(entry, "url", "") or "").strip()
        if not repo_spec:
            if entry.repo_key.startswith("rad:"):
                repo_spec = entry.repo_key
            else:
                return {"stale": True, "queued": False, "age_hours": age_hours, "reason": "no_url"}

        parsed = parse_validate_args(f"!validate {repo_spec}")
        if parsed is None or not parsed[0]:
            return {"stale": True, "queued": False, "age_hours": age_hours, "reason": "invalid_spec"}
        clean_spec = parsed[0]
        ident = canonical_repo_identity(clean_spec)
        norm_repo = ident[0] if ident else entry.repo_key

        from .repo_validator import is_off_topic_blocklisted

        if is_off_topic_blocklisted(norm_repo):
            return {"stale": False, "queued": False, "reason": "blocklisted"}

        existing_id = self._active_by_repo.get(norm_repo)
        if existing_id and existing_id in self._jobs:
            existing = self._jobs[existing_id]
            if existing.get("status") in ("queued", "running"):
                return {
                    "stale": True,
                    "queued": True,
                    "already_queued": True,
                    "job_id": existing_id,
                    "age_hours": age_hours,
                }

        if self._auto_refresh_last.retry_after(norm_repo, now=ts) is not None:
            return {
                "stale": True,
                "queued": False,
                "cooldown": True,
                "age_hours": age_hours,
                "reason": "auto_cooldown",
            }

        active_count = sum(1 for j in self._jobs.values() if j.get("status") in ("queued", "running"))
        if active_count >= _SUBMIT_MAX_PENDING_JOBS:
            return {"stale": True, "queued": False, "age_hours": age_hours, "reason": "queue_full"}

        self._auto_refresh_last.record(norm_repo, now=ts)
        job_id = secrets.token_hex(8)
        job: dict[str, Any] = {
            "id": job_id,
            "repo": clean_spec,
            "display_repo": _safe_queue_label(clean_spec, norm_repo),
            "norm_repo": norm_repo,
            "status": "queued",
            "source": "auto-refresh",
            "stage": "Waiting for worker slot",
            "progress_pct": 0,
            "created_at": int(ts),
            "started_at": 0,
            "updated_at": int(ts),
            "finished_at": 0,
            "repo_key": entry.repo_key,
            "report_url": _report_path(entry.repo_key),
            "verdict": "",
            "error": "",
            "_finished_mono": 0.0,
        }
        self._jobs[job_id] = job
        self._active_by_repo[norm_repo] = job_id

        try:
            loop = asyncio.get_running_loop()
            task = loop.create_task(
                self._run_job(job_id, clean_spec, norm_repo, "auto-stale", force_refresh=True)
            )
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        except RuntimeError:
            # Synchronous unit tests without a running event loop still get the queued job state.
            pass

        return {
            "stale": True,
            "queued": True,
            "already_queued": False,
            "job_id": job_id,
            "age_hours": age_hours,
        }


class DisputeManager:
    """Structured report dispute handler with strict prompt-injection isolation.

    INVARIANT (zero-prompt-injection-disputes):
    - User dispute comments are persisted in SQLite (`repo_disputes`) and posted as plain-text
      embeds to the maintainer Fluxer mod-log channel.
    - User comment text is NEVER forwarded into `PublicRepoValidator.validate()`, DeepSeek
      scoring prompts, or AI merge prompts. Automated re-checks are strictly blind and code-only.
    """

    def __init__(
        self,
        memory: Any,
        *,
        submitter: SubmissionManager | None = None,
        fluxer: Any = None,
        mod_log_channel_id: str = "",
        deepseek: Any = None,
        rate_limit_secs: float = _DISPUTE_RATE_LIMIT_SECS,
        recheck_cooldown_secs: float = _DISPUTE_RECHECK_COOLDOWN_SECS,
    ) -> None:
        self.memory = memory
        self.submitter = submitter
        self.fluxer = fluxer
        self.mod_log_channel_id = (mod_log_channel_id or "").strip()
        self.deepseek = deepseek
        self.rate_limit_secs = rate_limit_secs
        self.recheck_cooldown_secs = recheck_cooldown_secs
        self._ip_last_dispute = BoundedRateLimiter(rate_limit_secs, max_entries=10_000)
        self._tasks: set[asyncio.Task[None]] = set()

    @staticmethod
    def _sanitize_embed_text(text: str) -> str:
        """Neutralize Fluxer pings and code-fence breakouts before posting to mod-log."""
        cleaned = (text or "").replace("```", "'''")
        cleaned = re.sub(r"@(everyone|here)", "@\u200b\\1", cleaned, flags=re.IGNORECASE)
        return cleaned

    def submit_dispute(
        self,
        payload: dict[str, Any],
        client_ip: str,
        *,
        now: float | None = None,
    ) -> tuple[int, str, dict[str, Any], dict[str, str]]:
        ts = time.time() if now is None else now

        # Silent honeypot trap for automated form spammers.
        honeypot = payload.get("website")
        if isinstance(honeypot, str) and honeypot.strip():
            return (
                202,
                "Accepted",
                {
                    "id": 0,
                    "status": "received",
                    "recheck_triggered": False,
                    "message": "Dispute received.",
                },
                {},
            )

        raw_repo = payload.get("repo_key")
        if not isinstance(raw_repo, str) or not raw_repo.strip() or len(raw_repo) > 512:
            return (400, "Bad Request", {"error": "Missing or invalid repo_key."}, {})

        raw_stripped = raw_repo.strip()
        # Preserve exact-case Radicle Base58 RIDs before falling back to lowercased lookup.
        entry = self.memory.get_ledger_entry(raw_stripped)
        if entry is None:
            entry = self.memory.get_ledger_entry(raw_stripped.lower())
        if entry is None:
            ident = canonical_repo_identity(raw_stripped)
            if ident is not None:
                entry = self.memory.get_ledger_entry(ident[0])
        if entry is None:
            return (404, "Not Found", {"error": "Repository not found in ledger."}, {})

        category = str(payload.get("category") or "").strip().lower()
        if category not in _DISPUTE_CATEGORIES:
            return (
                400,
                "Bad Request",
                {"error": f"Invalid category. Choose one of: {', '.join(_DISPUTE_CATEGORIES)}."},
                {},
            )

        raw_loc = payload.get("location")
        location = raw_loc.strip() if isinstance(raw_loc, str) else ""
        if location and not _DISPUTE_LOCATION_RE.match(location):
            return (
                400,
                "Bad Request",
                {"error": "Location must be a plain file path or file:line reference (no spaces or special characters)."},
                {},
            )

        raw_comment = payload.get("comment")
        if not isinstance(raw_comment, str):
            return (400, "Bad Request", {"error": "Missing string field: comment."}, {})
        # Strip non-printable control characters while keeping normal spaces/newlines.
        comment = "".join(ch for ch in raw_comment if ch in ("\n", "\t") or ord(ch) >= 32).strip()
        if len(comment) < _DISPUTE_COMMENT_MIN_LEN:
            return (
                400,
                "Bad Request",
                {"error": f"Please include at least {_DISPUTE_COMMENT_MIN_LEN} characters explaining what looks wrong."},
                {},
            )
        if len(comment) > _DISPUTE_COMMENT_MAX_LEN:
            return (
                400,
                "Bad Request",
                {"error": f"Comment must be {_DISPUTE_COMMENT_MAX_LEN} characters or fewer."},
                {},
            )

        ip_key = (client_ip or "unknown").strip() or "unknown"
        ip_hash = hashlib.sha256(f"dispute:{ip_key}".encode("utf-8")).hexdigest()[:32]

        retry_after = self._ip_last_dispute.retry_after(ip_key, now=ts)
        if retry_after is not None:
            return (
                429,
                "Too Many Requests",
                {"error": f"Please wait {retry_after}s before submitting another dispute.", "retry_after": retry_after},
                {"Retry-After": str(retry_after)},
            )

        if self.memory.has_open_dispute(entry.repo_key, ip_hash):
            return (
                409,
                "Conflict",
                {"error": "You already have an open dispute for this repository. A maintainer will review it."},
                {},
            )

        # Check 24h per-repo blind re-check cooldown BEFORE inserting the new dispute row.
        last_recheck = self.memory.last_dispute_recheck_at(entry.repo_key)
        cooldown_ready = last_recheck == 0 or (ts - last_recheck) >= self.recheck_cooldown_secs

        self._ip_last_dispute.record(ip_key, now=ts)
        dispute_id = self.memory.create_dispute(
            repo_key=entry.repo_key,
            display_repo=str(getattr(entry, "display_repo", "") or entry.repo_key),
            category=category,
            location=location,
            comment=comment,
            ip_hash=ip_hash,
            created_at=int(ts),
        )

        recheck_triggered = False
        recheck_job_id = ""
        recheck_note = ""
        is_dmca = str(getattr(entry, "status", "") or "").lower() == "dmca_removed"

        if category in _DISPUTE_RECHECK_CATEGORIES and not is_dmca and self.submitter is not None:
            if cooldown_ready:
                job = self.submitter.force_recheck(entry.repo_key, ip_key, dispute_id=dispute_id, now=ts)
                if job is not None and job.get("id"):
                    recheck_triggered = True
                    recheck_job_id = str(job["id"])
                    self.memory.update_dispute_recheck(dispute_id, recheck_job_id=recheck_job_id)
                    recheck_note = "A blind code-only re-check was also queued automatically."
            else:
                recheck_note = "A blind re-check already ran for this repository within the last 24h; logged for maintainer review."
        elif category == "merge_duplicate" and self.deepseek is not None and cooldown_ready:
            recheck_triggered = True
            recheck_job_id = f"merge-{dispute_id}"
            self.memory.update_dispute_recheck(dispute_id, recheck_job_id=recheck_job_id)
            recheck_note = "Triggered a blind duplicate-merge review for maintainer verification."
            self._schedule_bg(self._run_blind_merge_review(entry.repo_key, dispute_id))

        if self.fluxer is not None and self.mod_log_channel_id:
            self._schedule_bg(
                self._notify_mod_log(
                    dispute_id=dispute_id,
                    repo_key=entry.repo_key,
                    display_repo=str(getattr(entry, "display_repo", "") or entry.repo_key),
                    category=category,
                    location=location,
                    comment=comment,
                    recheck_triggered=recheck_triggered,
                )
            )

        msg = f"Dispute #{dispute_id} logged for maintainer review."
        if recheck_note:
            msg = f"{msg} {recheck_note}"

        return (
            201,
            "Created",
            {
                "id": dispute_id,
                "repo_key": entry.repo_key,
                "category": category,
                "status": "open",
                "recheck_triggered": recheck_triggered,
                "recheck_job_id": recheck_job_id,
                "message": msg,
            },
            {},
        )

    def _schedule_bg(self, coro: Any) -> None:
        try:
            loop = asyncio.get_running_loop()
            task = loop.create_task(coro)
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        except RuntimeError:
            coro.close()

    async def _run_blind_merge_review(self, repo_key: str, dispute_id: int) -> None:
        try:
            facts_dir = getattr(getattr(self.submitter, "validator", None), "_facts_dir", None)
            merged = await review_merge_candidates(
                self.memory, self.deepseek, only_repo_key=repo_key, facts_dir=facts_dir,
            )
            summary = (
                f"Blind merge review: {len(merged)} merge(s) applied"
                if merged
                else "Blind merge review: no merge applied (kept separate or no candidate)"
            )
            self.memory.update_dispute_recheck(dispute_id, recheck_summary=summary)
        except Exception as exc:
            logger.exception("Blind merge review failed for dispute #%d (%s)", dispute_id, repo_key)
            self.memory.update_dispute_recheck(dispute_id, recheck_summary=f"Blind merge review error: {exc}"[:400])

    async def _notify_mod_log(
        self,
        *,
        dispute_id: int,
        repo_key: str,
        display_repo: str,
        category: str,
        location: str,
        comment: str,
        recheck_triggered: bool,
    ) -> None:
        try:
            report_url = build_report_url(_public_base(), repo_key)
            safe_comment = self._sanitize_embed_text(comment)
            fields = [
                {"name": "Repository", "value": f"`{display_repo}`\n{report_url}"[:900], "inline": True},
                {"name": "Category", "value": f"`{category}`", "inline": True},
                {"name": "Blind Re-check", "value": "Queued (code-only)" if recheck_triggered else "Not triggered", "inline": True},
            ]
            if location:
                fields.append({"name": "Location", "value": f"`{location}`", "inline": False})
            embed = {
                "title": f"Report Dispute #{dispute_id} — {display_repo}"[:240],
                "description": f"**Untrusted public comment (never sent to scoring LLM):**\n```\n{safe_comment}\n```",
                "color": 0xF59E0B,
                "fields": fields,
                "footer": {"text": "Use Axion Bot (requeue_validation / resolve_dispute) to handle."},
            }
            await self.fluxer.send_message(self.mod_log_channel_id, embeds=[embed])
        except Exception:
            logger.warning("Failed to post dispute #%d notification to mod-log", dispute_id)


def handle_request(
    memory: Any,
    method: str,
    target: str,
    *,
    if_none_match: str = "",
    body: bytes = b"",
    client_ip: str = "",
    submitter: SubmissionManager | None = None,
    disputer: DisputeManager | None = None,
    provenance: Any = None,
) -> bytes:
    """Pure synchronous router for unit testing and asyncio socket dispatch."""
    m = method.upper()
    send = functools.partial(_http_response, head=m == "HEAD", if_none_match=if_none_match)
    as_json = functools.partial(send, content_type="application/json; charset=utf-8")
    as_html = functools.partial(send, content_type="text/html; charset=utf-8")

    try:
        parsed = urlsplit(target)
    except ValueError:  # For example an unbalanced `[` in the authority part.
        return as_json(400, "Bad Request", b'{"error":"Malformed request target"}')
    path = parsed.path or "/"
    query = parse_qs(parsed.query)

    if m == "POST":
        if path not in ("/api/submit", "/api/refresh", "/api/dispute"):
            return as_json(405, "Method Not Allowed", b'{"error":"Method not allowed"}', extra_headers={"Allow": "GET, HEAD"})
        if len(body) > _SUBMIT_MAX_BODY_BYTES:
            return as_json(413, "Payload Too Large", b'{"error":"Request body too large"}')
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except Exception:
            return as_json(400, "Bad Request", b'{"error":"Invalid JSON body"}')
        if not isinstance(payload, dict):
            return as_json(400, "Bad Request", b'{"error":"Expected JSON object"}')
        if path == "/api/dispute":
            active_disputer = disputer if disputer is not None else DisputeManager(memory, submitter=submitter)
            status, reason, data, extra = active_disputer.submit_dispute(payload, client_ip)
            return as_json(status, reason, json.dumps(data, separators=(",", ":")).encode("utf-8"), extra_headers=extra or None)
        if submitter is None:
            return as_json(503, "Service Unavailable", b'{"error":"Web submissions are not enabled on this server"}')
        if path == "/api/refresh":
            target_repo = payload.get("repo_key") if isinstance(payload.get("repo_key"), str) else payload.get("repo")
            if not isinstance(target_repo, str) or not target_repo.strip():
                return as_json(400, "Bad Request", b'{"error":"Missing string field: repo_key"}')
            status, reason, data, extra = submitter.refresh(target_repo, client_ip)
            return as_json(status, reason, json.dumps(data, separators=(",", ":")).encode("utf-8"), extra_headers=extra or None)
        if not isinstance(payload.get("repo"), str):
            return as_json(400, "Bad Request", b'{"error":"Missing string field: repo"}')
        status, reason, data, extra = submitter.submit(payload["repo"], client_ip)
        return as_json(status, reason, json.dumps(data, separators=(",", ":")).encode("utf-8"), extra_headers=extra or None)

    if m not in ("GET", "HEAD"):
        return as_json(405, "Method Not Allowed", b'{"error":"Method not allowed"}', extra_headers={"Allow": "GET, HEAD"})

    if path == "/healthz":
        return as_json(200, "OK", b'{"ok":true}')

    if path == "/api/submit/status":
        job_id = (query.get("id") or [""])[0].strip()
        if not job_id:
            return as_json(400, "Bad Request", b'{"error":"Missing id parameter"}')
        if submitter is None:
            return as_json(404, "Not Found", b'{"error":"Job not found"}')
        status_obj = submitter.get_status(job_id)
        if status_obj is None:
            return as_json(404, "Not Found", b'{"error":"Job not found"}')
        return as_json(200, "OK", json.dumps(status_obj, separators=(",", ":")).encode("utf-8"))

    if path == "/api/queue":
        if submitter is None:
            queue_obj: dict[str, Any] = {
                "server_time": int(time.time()),
                "max_concurrent": _SUBMIT_MAX_CONCURRENT,
                "stage_total": _QUEUE_STAGE_TOTAL,
                "worker_active_count": 0,
                "external_active_count": 0,
                "active_count": 0,
                "queued_count": 0,
                "running": [],
                "queued": [],
                "recent": [],
            }
        else:
            queue_obj = submitter.queue_snapshot()
        return as_json(
            200,
            "OK",
            json.dumps(queue_obj, separators=(",", ":")).encode("utf-8"),
            extra_headers={"Access-Control-Allow-Origin": "*"},
        )

    if path == "/api/builds":
        payload = build_dashboard_payload(memory, include_findings=False, provenance=provenance)
        return as_json(
            200,
            "OK",
            json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            cache_control=_REVALIDATE,
            extra_headers={"Access-Control-Allow-Origin": "*"},
        )

    if path == "/api/builds/detail":
        raw_key = (query.get("key") or [""])[0]
        key = unquote(raw_key).strip()
        if not key:
            return as_json(400, "Bad Request", b'{"error":"Missing key parameter"}')
        detail = build_detail_payload(memory, key, provenance=provenance)
        if detail is None:
            return as_json(404, "Not Found", b'{"error":"Build not found"}')
        return as_json(
            200,
            "OK",
            json.dumps(detail, separators=(",", ":")).encode("utf-8"),
            cache_control=_REVALIDATE,
            extra_headers={"Access-Control-Allow-Origin": "*"},
        )

    if path == "/api/builds/overlap":
        raw_repo = unquote((query.get("repo") or [""])[0]).strip()
        raw_peer = unquote((query.get("peer") or [""])[0]).strip()
        if not raw_repo or not raw_peer:
            return as_json(400, "Bad Request", b'{"error":"Missing repo or peer parameter"}')
        if provenance is None:
            return as_json(200, "OK", json.dumps({"target_repo_id": raw_repo, "peer_repo_id": raw_peer, "exact_count": 0, "files": []}).encode("utf-8"))
        from .provenance.constants import canonical_repo_id
        entry = memory.get_ledger_entry(memory._norm_repo_key(raw_repo))
        if entry is not None:
            target_cid = canonical_repo_id(entry.host or "", entry.display_repo or entry.repo_key, url=entry.url or "")
        else:
            target_cid = canonical_repo_id("", raw_repo)
        data = provenance.load_pairwise_shared_files(target_cid, raw_peer, limit=25)
        return as_json(
            200,
            "OK",
            json.dumps(data, separators=(",", ":")).encode("utf-8"),
            cache_control=_REVALIDATE,
            extra_headers={"Access-Control-Allow-Origin": "*"},
        )

    if path == "/api/lineage":
        payload = build_lineage_api_payload(memory, provenance=provenance)
        return as_json(
            200,
            "OK",
            json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            cache_control=_REVALIDATE,
            extra_headers={"Access-Control-Allow-Origin": "*"},
        )

    # Programs get JSON errors under `/api/`; everything else is a person in a browser.
    if path.startswith("/api/"):
        return as_json(404, "Not Found", b'{"error":"Not found"}')

    if path in ("/", "/index.html"):
        return as_html(200, "OK", _render_index_page().encode("utf-8"), cache_control=_REVALIDATE, csp=_INDEX_CSP)

    if path in ("/lineage", "/lineage/"):
        return as_html(200, "OK", _render_lineage_page().encode("utf-8"), cache_control=_REVALIDATE, csp=_LINEAGE_CSP)

    if path in ("/compare", "/compare/"):
        return as_html(200, "OK", _render_compare_page().encode("utf-8"), cache_control=_REVALIDATE, csp=_COMPARE_CSP)

    if path.startswith("/report/"):
        raw_key = unquote(path[len("/report/"):]).strip().strip("/")
        detail = build_detail_payload(memory, raw_key, provenance=provenance) if raw_key else None
        if detail is not None:
            # The ledger's own key, so every spelling of the URL shares one canonical address.
            page = _render_report_page(detail["repo_key"], detail)
            return as_html(200, "OK", page.encode("utf-8"), cache_control=_REVALIDATE, csp=_REPORT_CSP)

    return as_html(404, "Not Found", _render_not_found_page(path).encode("utf-8"), csp=_NOT_FOUND_CSP)


def _request_header(raw: bytes, name: str) -> str:
    """Return one request header value, or an empty string."""
    for line in raw.split(b"\r\n")[1:]:
        key, _, value = line.decode("latin-1").partition(":")
        if key.strip().lower() == name:
            return value.strip()
    return ""


async def start_web_dashboard(
    memory: Any,
    *,
    host: str = "0.0.0.0",
    port: int | None = None,
    validator: Any = None,
    deepseek: Any = None,
    fluxer: Any = None,
    mod_log_channel_id: str = "",
    provenance: Any = None,
    submitter: SubmissionManager | None = None,
) -> asyncio.AbstractServer:
    """Start the non-blocking HTTP dashboard server on `host:port`."""
    resolved_port = port if port is not None else int(os.environ.get("PORT", "8080"))
    if submitter is None and validator is not None:
        submitter = SubmissionManager(memory, validator, deepseek)
    disputer = DisputeManager(
        memory,
        submitter=submitter,
        fluxer=fluxer,
        mod_log_channel_id=mod_log_channel_id,
        deepseek=deepseek,
    )

    async def _client_cb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        except Exception:
            try:
                raw = await asyncio.wait_for(reader.read(_MAX_REQUEST_BYTES), timeout=1.0)
            except Exception:
                raw = b""
        try:
            if not raw:
                return
            first_line = raw.split(b"\r\n", 1)[0].decode("latin-1", errors="replace").strip()
            parts = first_line.split(" ")
            if len(parts) < 2:
                resp = _http_response(400, "Bad Request", b"Bad Request", content_type="text/plain; charset=utf-8")
            else:
                body = b""
                too_large = False
                if parts[0].upper() == "POST":
                    cl_raw = _request_header(raw, "content-length")
                    try:
                        cl = int(cl_raw) if cl_raw else 0
                    except ValueError:
                        cl = -1
                    if cl < 0 or cl > _SUBMIT_MAX_BODY_BYTES:
                        too_large = True
                    elif cl > 0:
                        try:
                            body = await asyncio.wait_for(reader.readexactly(cl), timeout=5.0)
                        except Exception:
                            body = b""
                if too_large:
                    resp = _http_response(
                        413,
                        "Payload Too Large",
                        b'{"error":"Request body too large"}',
                        content_type="application/json; charset=utf-8",
                    )
                else:
                    xff = _request_header(raw, "x-forwarded-for")
                    cf_ip = _request_header(raw, "cf-connecting-ip")
                    peer = writer.get_extra_info("peername")
                    peer_ip = str(peer[0]) if isinstance(peer, (tuple, list)) and peer else "127.0.0.1"
                    client_ip = extract_client_ip(peer_ip, x_forwarded_for=xff, cf_connecting_ip=cf_ip)
                    try:
                        resp = handle_request(
                            memory,
                            parts[0],
                            parts[1],
                            if_none_match=_request_header(raw, "if-none-match"),
                            body=body,
                            client_ip=client_ip,
                            submitter=submitter,
                            disputer=disputer,
                            provenance=provenance,
                        )
                    except Exception:
                        # Answer instead of dropping the connection, which a proxy reports as a 502.
                        logger.exception("Web dashboard request failed")
                        resp = _http_response(
                            500, "Internal Server Error", b"Internal Server Error", content_type="text/plain; charset=utf-8"
                        )
            writer.write(resp)
            await writer.drain()
        except Exception:
            logger.exception("Web dashboard response failed")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(_client_cb, host=host, port=resolved_port, limit=_MAX_REQUEST_BYTES)
    logger.info("Axion Validator Web Dashboard listening on http://%s:%d", host, resolved_port)
    return server


def _csp_for(page: str) -> str:
    """Build a page's CSP, allowing its own inline scripts by hash rather than `'unsafe-inline'`.

    An injected `<script>` or `onclick=` therefore never runs, even if an escape were missed.
    INVARIANT: executable `<script>` blocks hold no `__PLACEHOLDER__`, or the hash would not match.
    """
    hashes = [
        "'sha256-" + base64.b64encode(hashlib.sha256(code.encode("utf-8")).digest()).decode("ascii") + "'"
        for code in re.findall(r"<script>(.*?)</script>", page, re.S)
    ]
    # Cloudflare injects its Web Analytics beacon into HTML at the edge; it reports to /cdn-cgi/rum.
    scripts = " ".join([*hashes, "https://static.cloudflareinsights.com"])
    return (
        f"{_CSP_BASE}; script-src {scripts}; connect-src 'self' https://cloudflareinsights.com; "
        "style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src data:"
    )


# Head elements shared by every page: the cube favicon and the brand fonts.
_HEAD_SHARED = """<meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="dark light" />
  <meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0b0d12" />
  <meta name="theme-color" media="(prefers-color-scheme: light)" content="#f3f5f8" />
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48'%3E%3Cpath fill='%23f59e0b' d='M24 1L44 12L24 23L4 12Z'/%3E%3Cpath fill='%23b8c1d1' d='M4 17L24 28L24 47L4 36Z'/%3E%3Cpath fill='%235b6579' d='M24 28L44 17L44 36L24 47Z'/%3E%3C/svg%3E" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Barlow+Condensed:wght@700;800&amp;family=Inter:wght@400..700&amp;family=JetBrains+Mono:wght@400..700&amp;display=swap" />"""

_MARK_SVG = """<svg class="ax-mark" viewBox="0 0 48 48" aria-hidden="true">
            <path fill="#f59e0b" d="M 24 1 L 44 12 L 24 23 L 4 12 Z" />
            <path fill="var(--mark-left)" d="M 4 17 L 24 28 L 24 47 L 4 36 Z" />
            <path fill="var(--mark-right)" d="M 24 28 L 44 17 L 44 36 L 24 47 Z" />
          </svg>"""

# Shared theme toggle button (44x44px Fitts's Law hit target) with stacked sun/moon SVGs for
# scale + blur icon crossfade (Video 1 #3) and radial View Transitions ink wipe (Video 2 #1).
_THEME_BTN = """<button class="btn theme-btn" id="themeBtn" type="button" aria-label="Switch to light theme" aria-pressed="false" title="Toggle dark / light theme">
          <svg class="ic-sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.5v2.4M12 19.1v2.4M4.9 4.9l1.7 1.7M17.4 17.4l1.7 1.7M2.5 12h2.4M19.1 12h2.4M4.9 19.1l1.7-1.7M17.4 6.6l1.7-1.7"/></svg>
          <svg class="ic-moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20.4 14.5A8.5 8.5 0 0 1 9.5 3.6a8.8 8.8 0 1 0 10.9 10.9Z"/></svg>
        </button>"""

_CSS_SHARED = """/* Axion Pit Wall (dark) & Daylight (light) canonical brand tokens from Axion/brand/tokens.css.
       INVARIANT: --brand-x is scarlet and ONLY used on the X in the AXION wordmark. */
    :root {
      color-scheme: dark;
      --ground: #0b0d12;
      --panel: #14171f;
      --surface-soft: #10141c;
      --well: #0e1219;
      --control: #171d29;
      --hover: #1a202d;
      --rule: #262c3a;
      --rule-soft: rgba(91, 101, 121, 0.28);
      --rule-strong: #5b6579;
      --ink: #f6f8fa;
      --muted: #b8c1d1;
      --signal: #f59e0b;
      --brand-x: #ff2400;
      --mark-left: #b8c1d1;
      --mark-right: #5b6579;
      --pass: #4ade80;
      --warn: #f59e0b;
      --fail: #fb7185;
      --novel: #60a5fa;
      --scrim: rgba(6, 8, 12, 0.56);
      --display: "Barlow Condensed", "Arial Narrow", sans-serif;
      --sans: Inter, system-ui, -apple-system, sans-serif;
      --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    @media (prefers-color-scheme: light) {
      :root:not([data-theme="dark"]) {
        color-scheme: light;
        --ground: #f3f5f8;
        --panel: #ffffff;
        --surface-soft: #f7f9fc;
        --well: #eceff4;
        --control: #ffffff;
        --hover: #f0f3f8;
        --rule: #d5dae3;
        --rule-soft: rgba(122, 133, 153, 0.28);
        --rule-strong: #7a8599;
        --ink: #0b0d12;
        --muted: #4a5466;
        --signal: #b45309;
        --brand-x: #e0201b;
        --mark-left: #4a5466;
        --mark-right: #0b0d12;
        --pass: #15803d;
        --warn: #b45309;
        --fail: #be123c;
        --novel: #1d4ed8;
        --scrim: rgba(11, 13, 18, 0.34);
      }
    }
    :root[data-theme="light"] {
      color-scheme: light;
      --ground: #f3f5f8;
      --panel: #ffffff;
      --surface-soft: #f7f9fc;
      --well: #eceff4;
      --control: #ffffff;
      --hover: #f0f3f8;
      --rule: #d5dae3;
      --rule-soft: rgba(122, 133, 153, 0.28);
      --rule-strong: #7a8599;
      --ink: #0b0d12;
      --muted: #4a5466;
      --signal: #b45309;
      --brand-x: #e0201b;
      --mark-left: #4a5466;
      --mark-right: #0b0d12;
      --pass: #15803d;
      --warn: #b45309;
      --fail: #be123c;
      --novel: #1d4ed8;
      --scrim: rgba(11, 13, 18, 0.34);
    }
    :root[data-theme="dark"] {
      color-scheme: dark;
      --ground: #0b0d12;
      --panel: #14171f;
      --surface-soft: #10141c;
      --well: #0e1219;
      --control: #171d29;
      --hover: #1a202d;
      --rule: #262c3a;
      --rule-soft: rgba(91, 101, 121, 0.28);
      --rule-strong: #5b6579;
      --ink: #f6f8fa;
      --muted: #b8c1d1;
      --signal: #f59e0b;
      --brand-x: #ff2400;
      --mark-left: #b8c1d1;
      --mark-right: #5b6579;
      --pass: #4ade80;
      --warn: #f59e0b;
      --fail: #fb7185;
      --novel: #60a5fa;
      --scrim: rgba(6, 8, 12, 0.56);
    }

    /* Disable default View Transitions crossfade so JS circular clip-path wipe controls the ink reveal. */
    ::view-transition-old(root),
    ::view-transition-new(root) { animation: none; mix-blend-mode: normal; }
    ::view-transition-old(root) { z-index: 1; }
    ::view-transition-new(root) { z-index: 2; }

    * { box-sizing: border-box; }
    [hidden] { display: none !important; }
    html { -webkit-text-size-adjust: 100%; }
    body {
      margin: 0; min-height: 100vh; background: var(--ground); color: var(--ink);
      font: 400 0.9375rem/1.5 var(--sans);
    }
    button, input, select { font: inherit; color: inherit; }
    button { cursor: pointer; }
    :focus-visible { outline: 2px solid var(--signal); outline-offset: 2px; }
    main:focus, table:focus { outline: none; } /* Skip-link targets; a page-sized ring says nothing. */
    .num, code, pre { font-family: var(--mono); font-variant-numeric: tabular-nums; }
    .muted { color: var(--muted); }
    .sr {
      position: absolute; width: 1px; height: 1px; overflow: hidden;
      clip-path: inset(50%); white-space: nowrap;
    }
    .skip {
      position: absolute; left: 16px; top: -100px; z-index: 10; padding: 10px 16px; border-radius: 6px;
      background: var(--panel); color: var(--ink); border: 1px solid var(--signal); font-weight: 600;
    }
    .skip:focus { top: 12px; }
    .ax-mark { width: 40px; height: 40px; flex-shrink: 0; display: block; }
    .ax-x { color: var(--brand-x); }

    /* Colour hooks: --c paints marks and --ci paints text. All pairs meet WCAG AA on every surface used. */
    .t-PASS { --c: var(--pass); --ci: var(--pass); }
    .t-WARN { --c: var(--warn); --ci: var(--warn); }
    .t-FAIL { --c: var(--fail); --ci: var(--fail); }
    .t-NOVEL { --c: var(--novel); --ci: var(--ink); }
    .t-OTHER { --c: var(--rule-strong); --ci: var(--muted); }

    /* Tonal status dot (replaces redundant bordered badges inside matrices & table rows). */
    .dot-ind {
      display: inline-block; width: 8px; height: 8px; border-radius: 50%; flex: none;
      background: var(--c, var(--rule-strong)); vertical-align: middle;
    }
    .dot-ind.hollow { background: transparent; border: 1.5px solid var(--rule-strong); }
    .dot-ind.half { background: linear-gradient(90deg, var(--c) 50%, transparent 50%); border: 1.5px solid var(--c); }

    .btn {
      display: inline-flex; align-items: center; justify-content: center; gap: 7px; min-height: 44px; padding: 0 14px;
      background: var(--control); border: 1px solid var(--rule-strong); border-radius: 6px;
      color: var(--ink); font-size: 0.875rem; font-weight: 600; text-decoration: none; white-space: nowrap;
    }
    .btn:hover { border-color: var(--signal); background: var(--hover); }
    .btn:disabled { color: var(--muted); opacity: 0.72; cursor: progress; }
    .btn-primary {
      background: var(--signal); color: #0b0d12; border-color: var(--signal);
    }
    .btn-primary:hover { filter: brightness(1.06); background: var(--signal); color: #0b0d12; }
    .btn-ghost {
      background: transparent; border-color: var(--rule-soft); color: var(--muted);
    }
    .btn-ghost:hover { color: var(--ink); border-color: var(--rule-strong); background: var(--panel); }

    /* Theme toggle icon morph: stacked SVGs crossfade with scale + blur (Video 1 #3). */
    .theme-btn { position: relative; width: 44px; height: 44px; padding: 0; border-color: var(--rule-soft); }
    .theme-btn svg {
      position: absolute; width: 18px; height: 18px; fill: none; stroke: currentColor;
      stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round;
    }
    .theme-btn .ic-sun { opacity: 1; transform: scale(1); filter: blur(0px); }
    .theme-btn .ic-moon { opacity: 0; transform: scale(0.7); filter: blur(3px); }
    :root[data-theme="light"] .theme-btn .ic-sun { opacity: 0; transform: scale(0.7); filter: blur(3px); }
    :root[data-theme="light"] .theme-btn .ic-moon { opacity: 1; transform: scale(1); filter: blur(0px); }
    @media (prefers-color-scheme: light) {
      :root:not([data-theme="dark"]) .theme-btn .ic-sun { opacity: 0; transform: scale(0.7); filter: blur(3px); }
      :root:not([data-theme="dark"]) .theme-btn .ic-moon { opacity: 1; transform: scale(1); filter: blur(0px); }
    }

    /* An opaque panel behind the badge keeps its text at AA on hovered rows and inside wells. */
    .badge {
      display: inline-flex; align-items: center; gap: 6px; padding: 2px 8px 2px 6px; border-radius: 4px;
      background: var(--surface-soft); color: var(--ci); font-family: var(--sans);
      font-size: 0.79rem; font-weight: 650; line-height: 1.5; white-space: nowrap;
    }
    .badge svg { width: 12px; height: 12px; flex: none; fill: none; stroke: currentColor; stroke-width: 2.2; stroke-linecap: round; stroke-linejoin: round; }

    /* Shared expandable drawers using grid-template-rows (0fr -> 1fr) + masked wipe. */
    .drawer {
      display: grid; grid-template-rows: 0fr; opacity: 0;
      margin-top: 0; pointer-events: none;
    }
    .drawer > .drawer-inner { overflow: hidden; min-height: 0; clip-path: inset(0 0 100% 0); }
    .drawer[data-open="true"] {
      grid-template-rows: 1fr; opacity: 1; margin-top: 14px; pointer-events: auto;
    }
    .drawer[data-open="true"] > .drawer-inner { clip-path: inset(0 0 0 0); }

    /* Number odometer (Video 2 #2): one-shot vertical reel on initial page load only. */
    .odo { display: inline-flex; align-items: baseline; line-height: 1.15; font-variant-numeric: tabular-nums; }
    .odo-col {
      display: inline-block; height: 1.15em; overflow: hidden; vertical-align: bottom;
    }
    .odo-strip {
      display: flex; flex-direction: column; line-height: 1.15em;
      transform: translateY(0%);
    }
    .odo-strip > i { display: block; height: 1.15em; font-style: normal; }
    .odo.settled .odo-strip { transform: translateY(calc(var(--d, 0) * -10%)); }
    .odo-lit { display: inline-block; line-height: 1.15; }

    /* SVG checkmark draw + confirm pulse (Video 1 #1, Video 2 #8). */
    .chk-svg { width: 16px; height: 16px; flex: none; fill: none; stroke: currentColor; stroke-width: 2.2; stroke-linecap: round; stroke-linejoin: round; }
    .chk-svg circle { stroke-dasharray: 56; stroke-dashoffset: 56; }
    .chk-svg path { stroke-dasharray: 20; stroke-dashoffset: 20; }
    .is-ok .chk-svg circle, .is-ok .chk-svg path { stroke-dashoffset: 0; }
    @keyframes confirmPulse {
      0% { transform: scale(1); box-shadow: 0 0 0 0 color-mix(in srgb, var(--pass) 45%, transparent); }
      45% { transform: scale(1.04); box-shadow: 0 0 0 6px color-mix(in srgb, var(--pass) 0%, transparent); }
      100% { transform: scale(1); box-shadow: 0 0 0 0 transparent; }
    }
    @keyframes meterReveal {
      from { clip-path: inset(0 100% 0 0); }
      to { clip-path: inset(0 0 0 0); }
    }

    /* Toast stack (Video 2 #6, #10): compact overlapping deck that fans out on hover/focus. */
    .toast-stack {
      position: fixed; right: 20px; bottom: 20px; z-index: 60; width: min(340px, calc(100vw - 32px));
      display: flex; flex-direction: column-reverse; gap: 0; pointer-events: none;
    }
    .toast-slot {
      display: grid; grid-template-rows: 1fr; pointer-events: auto;
      transform: translateY(calc(var(--i, 0) * -44px)) scale(calc(1 - var(--i, 0) * 0.045));
      transform-origin: bottom center;
      opacity: calc(1 - var(--i, 0) * 0.16);
      z-index: calc(10 - var(--i, 0));
      position: relative;
      margin-top: -54px;
    }
    .toast-slot:first-child { margin-top: 0; }
    .toast-stack:hover .toast-slot,
    .toast-stack:focus-within .toast-slot {
      transform: translateY(0) scale(1); opacity: 1; margin-top: 8px;
    }
    .toast-stack:hover .toast-slot:first-child,
    .toast-stack:focus-within .toast-slot:first-child { margin-top: 0; }
    .toast-slot.closing { grid-template-rows: 0fr; opacity: 0; margin-top: 0 !important; pointer-events: none; }
    .toast-inner { overflow: hidden; min-height: 0; }
    .toast-card {
      display: flex; align-items: flex-start; gap: 10px; padding: 12px 14px;
      background: var(--panel); border: 1px solid var(--rule); border-left: 3px solid var(--c, var(--signal));
      border-radius: 6px; box-shadow: 0 10px 26px rgba(0, 0, 0, 0.28); font-size: 0.84rem;
    }
    .toast-body { flex: 1; min-width: 0; }
    .toast-title { font-weight: 650; color: var(--ink); line-height: 1.3; }
    .toast-detail { color: var(--muted); font-size: 0.78rem; margin-top: 2px; line-height: 1.35; overflow-wrap: anywhere; }
    .toast-detail a { color: var(--signal); }
    .toast-x {
      background: none; border: 0; padding: 2px 4px; color: var(--muted); font-size: 1rem; line-height: 1;
      border-radius: 4px;
    }
    .toast-x:hover { color: var(--ink); background: var(--hover); }

    /* Motion is opt-in, so a reduced-motion preference needs no overrides. */
    @keyframes foldOpen { from { opacity: 0; clip-path: inset(0 0 100% 0); } to { opacity: 1; clip-path: inset(0 0 0 0); } }
    @media (prefers-reduced-motion: no-preference) {
      .btn, a, tbody tr { transition: background-color 0.12s, border-color 0.12s, color 0.12s; }
      .theme-btn svg { transition: opacity 0.22s ease, transform 0.22s ease, filter 0.22s ease; }
      .drawer { transition: grid-template-rows 0.28s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.2s ease, margin-top 0.28s cubic-bezier(0.22, 1, 0.36, 1); }
      .drawer > .drawer-inner { transition: clip-path 0.28s cubic-bezier(0.22, 1, 0.36, 1); }
      .odo-strip { transition: transform 0.42s cubic-bezier(0.16, 1, 0.3, 1); }
      .chk-svg circle { transition: stroke-dashoffset 0.26s cubic-bezier(0.22, 1, 0.36, 1); }
      .chk-svg path { transition: stroke-dashoffset 0.22s 0.14s cubic-bezier(0.22, 1, 0.36, 1); }
      .pulse-ok { animation: confirmPulse 0.38s ease; }
      .reveal-meter { animation: meterReveal 0.48s cubic-bezier(0.22, 1, 0.36, 1) both; }
      .toast-slot { transition: transform 0.26s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.22s ease, margin-top 0.26s cubic-bezier(0.22, 1, 0.36, 1), grid-template-rows 0.22s ease; }
      details[open] > .cat-list { animation: foldOpen 0.22s cubic-bezier(0.22, 1, 0.36, 1); }
      .cat-group summary::after { transition: transform 0.16s ease, color 0.16s ease; }
    }"""

_JS_SHARED = r"""// INVARIANT: repository names, notes and findings are untrusted. Every dynamic value that
    // reaches innerHTML goes through esc(), and every external href goes through safeUrl() as well.
    // INVARIANT (node-pure-shared): this block executes under bare `node -e` in tests/test_web_dashboard.py;
    // keep all DOM/window/localStorage calls strictly inside functions invoked after page boot.
    const $ = (id) => document.getElementById(id);
    const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
    // Escaping alone does not stop a javascript: link, so only absolute http(s) URLs become links.
    const safeUrl = (u) => {
      try {
        const p = new URL(String(u ?? ""));
        return p.protocol === "http:" || p.protocol === "https:" ? p.href : "";
      } catch { return ""; }
    };
    // `inner` must already be escaped HTML. Without a safe URL the text stays, unlinked.
    const extLink = (url, inner, cls = "") => {
      const href = safeUrl(url);
      return href
        ? `<a class="${cls}" href="${esc(href)}" target="_blank" rel="noopener nofollow">${inner}<span class="sr"> (opens in a new tab)</span></a>`
        : `<span class="${cls}">${inner}</span>`;
    };

    const VERDICTS = ["PASS", "WARN", "FAIL"];
    const STATES = {
      active: "Active", dmca_removed: "DMCA removed", relocated: "Relocated",
      archived: "Archived", private: "Private", unreachable: "Unreachable"
    };
    const has = (v) => v !== null && v !== undefined;
    const pct = (v) => Math.max(0, Math.min(100, Number(v) || 0));
    const plural = (n, word) => n + " " + word + (n === 1 ? "" : "s");
    const stateName = (s) => STATES[s] || s || "Unknown";
    const tone = (v) => "t-" + (VERDICTS.includes(v) ? v : "OTHER");
    const fidTone = (v) => !has(v) ? "t-OTHER" : v >= 85 ? "t-PASS" : v >= 60 ? "t-WARN" : "t-FAIL";
    const riskTone = (v) => !has(v) ? "t-OTHER" : v === 0 ? "t-PASS" : v < 35 ? "t-WARN" : "t-FAIL";
    const fmtDate = (ts) => ts ? new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 16) : "";
    const debounce = (fn, ms) => { let t; return () => { clearTimeout(t); t = setTimeout(fn, ms); }; };

    // Each verdict has its own shape, so it never depends on colour alone.
    const ICONS = { PASS: "M2 6.5 5 9.5 10 3", WARN: "M6 2v5M6 10v.01", FAIL: "M3 3l6 6M9 3l-6 6", OTHER: "M3 6h6" };
    const badge = (v) => `<span class="badge ${tone(v)}"><svg viewBox="0 0 12 12" aria-hidden="true"><path d="${ICONS[v] || ICONS.OTHER}"/></svg>${esc(!v || v === "UNVALIDATED" ? "None" : v)}</span>`;
    const chkSvg = () => '<svg class="chk-svg" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8.2"/><path d="M6.4 10.3l2.5 2.5 4.9-5.2"/></svg>';

    // Pure reduced-motion check safe to call from browser boot paths.
    const reducedMotion = () => typeof window !== "undefined" && window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    // One-shot vertical digit odometer HTML (Video 2 #2). High-frequency updates pass animate=false for 0ms latency.
    const odometerHtml = (value, { suffix = "", animate = true } = {}) => {
      const full = String(value ?? "") + suffix;
      if (!animate || reducedMotion()) return esc(full);
      const reels = Array.from(full).map((ch) => {
        if (ch >= "0" && ch <= "9") {
          const strip = "0123456789".split("").map((d) => `<i>${d}</i>`).join("");
          return `<span class="odo-col" style="--d:${ch}"><span class="odo-strip">${strip}</span></span>`;
        }
        return `<span class="odo-lit">${esc(ch)}</span>`;
      }).join("");
      return `<span class="odo" aria-label="${esc(full)}"><span aria-hidden="true">${reels}</span></span>`;
    };
    const runOdometers = (root) => {
      if (!root || reducedMotion()) return;
      const items = root.querySelectorAll(".odo:not(.settled)");
      if (!items.length) return;
      requestAnimationFrame(() => requestAnimationFrame(() => items.forEach((el) => el.classList.add("settled"))));
    };

    // Theme toggle with View Transitions radial ink wipe (Video 2 #1) and graceful instant fallback.
    const THEME_KEY = "axion-theme";
    function currentTheme() {
      const stored = document.documentElement.dataset.theme;
      if (stored === "light" || stored === "dark") return stored;
      return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    }
    function applyTheme(next) {
      document.documentElement.dataset.theme = next;
      const btn = $("themeBtn");
      if (btn) {
        const to = next === "dark" ? "light" : "dark";
        btn.setAttribute("aria-label", `Switch to ${to} theme`);
        btn.setAttribute("aria-pressed", String(next === "light"));
      }
    }
    function mountThemeToggle() {
      try {
        const saved = localStorage.getItem(THEME_KEY);
        if (saved === "light" || saved === "dark") applyTheme(saved);
        else applyTheme(currentTheme());
      } catch { applyTheme(currentTheme()); }
      const btn = $("themeBtn");
      if (!btn) return;
      btn.addEventListener("click", () => {
        const next = currentTheme() === "dark" ? "light" : "dark";
        try { localStorage.setItem(THEME_KEY, next); } catch { /* Private mode: keep in-memory only. */ }
        if (!document.startViewTransition || reducedMotion()) {
          applyTheme(next);
          return;
        }
        const rect = btn.getBoundingClientRect();
        const x = rect.left + rect.width / 2;
        const y = rect.top + rect.height / 2;
        const maxR = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
        const vt = document.startViewTransition(() => applyTheme(next));
        vt.ready.then(() => {
          document.documentElement.animate(
            { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${maxR}px at ${x}px ${y}px)`] },
            { duration: 420, easing: "cubic-bezier(0.22, 1, 0.36, 1)", pseudoElement: "::view-transition-new(root)" }
          );
        }).catch(() => {});
      });
    }

    // Collapsible toast stack (Video 2 #6, #10): max 3 cards, expands on hover/focus, collapses on dismiss.
    function ensureToastStack() {
      let host = $("toastStack");
      if (!host) {
        host = document.createElement("div");
        host.id = "toastStack";
        host.className = "toast-stack";
        host.setAttribute("role", "region");
        host.setAttribute("aria-label", "Notifications");
        host.setAttribute("aria-live", "polite");
        document.body.appendChild(host);
      }
      return host;
    }
    function syncToastIndexes(host) {
      const slots = Array.from(host.querySelectorAll(".toast-slot:not(.closing)"));
      slots.slice().reverse().forEach((el, idx) => el.style.setProperty("--i", String(idx)));
    }
    function dismissToast(slot) {
      if (!slot || slot.classList.contains("closing")) return;
      slot.classList.add("closing");
      const host = slot.parentElement;
      if (host) syncToastIndexes(host);
      setTimeout(() => { slot.remove(); if (host) syncToastIndexes(host); }, reducedMotion() ? 0 : 230);
    }
    function showToast(title, detail = "", toastTone = "OTHER", { href = "", linkLabel = "", ttl = 4500 } = {}) {
      const host = ensureToastStack();
      const live = Array.from(host.querySelectorAll(".toast-slot:not(.closing)"));
      while (live.length >= 3) dismissToast(live.shift());
      const safeHref = href ? (href.startsWith("/") ? href : safeUrl(href)) : "";
      const linkHtml = safeHref ? ` <a href="${esc(safeHref)}">${esc(linkLabel || "Open →")}</a>` : "";
      const slot = document.createElement("div");
      slot.className = "toast-slot";
      slot.innerHTML = `<div class="toast-inner"><div class="toast-card ${tone(toastTone)}">
        <span class="dot-ind" style="margin-top:5px" aria-hidden="true"></span>
        <div class="toast-body"><div class="toast-title">${esc(title)}</div>${detail || linkHtml ? `<div class="toast-detail">${esc(detail)}${linkHtml}</div>` : ""}</div>
        <button class="toast-x" type="button" aria-label="Dismiss notification">×</button>
      </div></div>`;
      slot.querySelector(".toast-x").addEventListener("click", () => dismissToast(slot));
      host.appendChild(slot);
      syncToastIndexes(host);
      if (ttl > 0) setTimeout(() => dismissToast(slot), ttl);
      return slot;
    }

    // Pulse confirmation helper for buttons after async actions succeed (Video 1 #1).
    function pulseButtonOk(btn, label) {
      if (!btn) return;
      btn.classList.remove("pulse-ok", "is-ok");
      void btn.offsetWidth;
      btn.innerHTML = `${chkSvg()}<span>${esc(label)}</span>`;
      btn.classList.add("is-ok", "pulse-ok");
    }"""


def _compose(page: str) -> str:
    """Insert the shared head, styles, mark, theme toggle and script helpers into a page at import time."""
    return (
        page.replace("<!--HEAD_SHARED-->", _HEAD_SHARED)
        .replace("/*CSS_SHARED*/", _CSS_SHARED)
        .replace("<!--MARK_SVG-->", _MARK_SVG)
        .replace("<!--THEME_BTN-->", _THEME_BTN)
        .replace("/*JS_SHARED*/", _JS_SHARED)
    )


_INDEX_HTML = _compose(r"""<!doctype html>
<html lang="en">
<head>
  <!--HEAD_SHARED-->
  <title>AXION Validator — Validated Builds</title>
  <meta name="description" content="Public ledger of every repository checked by the Axion Validator: verdict, hardware fidelity, DMCA risk and novel code." />
  <link rel="canonical" href="__PAGE_URL__" />
  <meta property="og:type" content="website" />
  <meta property="og:site_name" content="AXION Validator" />
  <meta property="og:title" content="AXION Validator — Validated Builds" />
  <meta property="og:description" content="Public ledger of every repository checked by the Axion Validator: verdict, hardware fidelity, DMCA risk and novel code." />
  <meta property="og:url" content="__PAGE_URL__" />
  <meta name="twitter:card" content="summary" />
  <style>
    /*CSS_SHARED*/

    a { color: var(--signal); text-decoration-thickness: 1px; text-underline-offset: 3px; }
    h1, h2, p, dl, dd { margin: 0; padding: 0; }
    .key { width: 8px; height: 8px; border-radius: 50%; background: var(--c); flex: none; }

    .wrap { max-width: 1400px; margin: 0 auto; padding: 26px 24px 56px; }

    /* Masthead: crisp single-line subtitle keeps the first build row visible above the fold. */
    header { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 16px 28px; }
    .brand-lockup { display: flex; align-items: center; gap: 12px; }
    h1 {
      font-family: var(--display); font-size: clamp(1.9rem, 1.45rem + 1.8vw, 2.55rem);
      line-height: 0.98; font-weight: 800; letter-spacing: 0.2em; text-transform: uppercase;
      display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap;
    }
    .ax-sub-tag {
      font-family: var(--sans); font-size: 0.36em; font-weight: 700; letter-spacing: 0.1em;
      color: var(--signal); padding: 2px 7px; border-radius: 4px; background: var(--panel);
    }
    .sub { margin-top: 6px; color: var(--muted); font-size: 0.9rem; max-width: 68ch; }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    #updatedAt { font-size: 0.78rem; color: var(--muted); margin-right: 4px; }
    #updatedAt.bad { color: var(--fail); }

    /* Stage the focus (Video 1 #6): gently dim ledger chrome while Validate drawer is open.
       Keep #queuePanel at full opacity so users can watch their submission enter the queue. */
    body.focus-submit .band,
    body.focus-submit .controls,
    body.focus-submit #count,
    body.focus-submit #builds { opacity: 0.42; }
    @media (prefers-reduced-motion: no-preference) {
      .band, .controls, #count, #builds { transition: opacity 0.22s ease; }
    }

    /* Expandable Guide & Submit drawers (Video 1 #2, #5): tonal surface, zero nested borders. */
    .drawer-card {
      background: var(--panel); border: 1px solid var(--rule-soft); border-radius: 8px; padding: 16px 18px;
    }
    .drawer-card.submit-card { border-top: 2px solid var(--signal); }
    .guide-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
      gap: 18px; font-size: 0.84rem; line-height: 1.55; color: var(--muted);
    }
    .guide-grid h2 {
      font-family: var(--sans); font-size: 0.92rem; font-weight: 700; color: var(--ink); margin-bottom: 6px;
    }
    .guide-grid strong { color: var(--ink); }
    .guide-grid code { font-size: 0.82em; color: var(--ink); background: var(--well); padding: 1px 5px; border-radius: 3px; }
    .drawer-head {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 14px; margin-bottom: 10px;
    }
    .drawer-head h2 { font-family: var(--sans); font-size: 0.98rem; font-weight: 700; color: var(--ink); }
    .submit-hint { font-size: 0.8rem; color: var(--muted); }
    .drawer-close {
      background: none; border: 0; color: var(--muted); font-size: 0.82rem; font-weight: 600;
      padding: 6px 10px; border-radius: 4px;
    }
    .drawer-close:hover { color: var(--ink); background: var(--hover); }
    .submit-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .submit-row input {
      flex: 1 1 320px; height: 44px; background: var(--well); border: 1px solid var(--rule-strong);
      border-radius: 6px; padding: 0 12px; font-family: var(--mono); font-size: 0.85rem;
    }
    .submit-row input::placeholder { color: var(--muted); opacity: 1; font-family: var(--sans); }
    .submit-row input:hover { border-color: var(--signal); }
    .submit-btn { padding: 0 20px; }
    .submit-status { margin-top: 8px; font-size: 0.82rem; color: var(--muted); min-height: 1.2em; }
    .submit-status.ok { color: var(--pass); }
    .submit-status.bad { color: var(--fail); }

    /* Readout band: tonal strip without heavy double-rule chrome. */
    .band {
      margin-top: 14px; background: var(--panel); border-radius: 8px;
      border: 1px solid var(--rule-soft); overflow: hidden;
    }
    .stats { display: grid; grid-template-columns: 1.3fr repeat(6, 1fr); }
    .stat { padding: 13px 16px 14px; border-left: 1px solid var(--rule-soft); }
    .stat:first-child { border-left: 0; }
    .stat dt { display: flex; align-items: center; gap: 7px; color: var(--muted); font-size: 0.8rem; font-weight: 500; white-space: nowrap; }
    .stat dd { font-size: 1.65rem; line-height: 1.15; font-weight: 650; font-variant-numeric: tabular-nums; letter-spacing: -0.02em; margin-top: 3px; }
    .stat dd small { font-size: 0.78rem; font-weight: 400; color: var(--muted); letter-spacing: 0; }

    /* Live Validator Queue telemetry strip: sits directly beneath Validate drawer for immediate feedback.
       Flat divided rows inside one tonal panel; amber reserved strictly for the live beacon, active pips, and sector fill. */
    .queue-panel {
      margin-top: 14px; background: var(--panel); border: 1px solid var(--rule-soft);
      border-radius: 8px; overflow: hidden;
    }
    .queue-bar {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 6px 14px; padding: 3px 8px 3px 14px; min-height: 50px;
    }
    .queue-bar-main {
      display: flex; flex-wrap: wrap; align-items: center; gap: 6px 12px; min-width: 0; flex: 1 1 280px;
    }
    .queue-head-cluster {
      display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; min-width: 0;
    }
    .queue-beacon {
      width: 8px; height: 8px; border-radius: 50%; flex: none; background: var(--pass);
    }
    .queue-panel[data-active="true"] .queue-beacon { background: var(--signal); }
    .queue-panel[data-error="true"] .queue-beacon { background: var(--fail); }
    .queue-title {
      font-family: var(--display); font-size: 0.94rem; font-weight: 800; letter-spacing: 0.12em;
      text-transform: uppercase; color: var(--ink); white-space: nowrap;
    }
    .queue-slots {
      display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 4px;
      background: var(--well); border: 1px solid var(--rule-soft); font-size: 0.74rem; color: var(--muted);
      white-space: nowrap;
    }
    .q-pip {
      width: 7px; height: 7px; border-radius: 2px; flex: none;
      background: transparent; border: 1.5px solid var(--rule-strong);
    }
    .q-pip.busy { background: var(--signal); border-color: var(--signal); }
    .queue-summary { font-size: 0.81rem; color: var(--muted); min-width: 0; overflow-wrap: anywhere; }
    .queue-summary strong { color: var(--ink); font-weight: 600; }
    .queue-bar-actions { display: flex; align-items: center; gap: 6px; flex: none; }
    .queue-toggle {
      display: inline-flex; align-items: center; gap: 6px; min-height: 44px; padding: 0 12px;
      background: transparent; border: 1px solid transparent; border-radius: 6px;
      color: var(--muted); font-size: 0.8rem; font-weight: 600;
    }
    .queue-toggle:hover { color: var(--ink); border-color: var(--rule-soft); background: var(--hover); }
    .queue-toggle svg {
      width: 12px; height: 12px; fill: none; stroke: currentColor; stroke-width: 2.2;
      stroke-linecap: round; stroke-linejoin: round;
    }
    .queue-panel[data-expanded="true"] .queue-toggle svg { transform: rotate(180deg); }
    .queue-body-wrap {
      display: grid; grid-template-rows: 0fr; opacity: 0; visibility: hidden; pointer-events: none;
    }
    .queue-body-wrap > .queue-body-inner { overflow: hidden; min-height: 0; }
    .queue-panel[data-expanded="true"] .queue-body-wrap {
      grid-template-rows: 1fr; opacity: 1; visibility: visible; pointer-events: auto;
    }
    .queue-body {
      border-top: 1px solid var(--rule-soft); padding: 4px 14px 10px; display: grid; gap: 8px;
    }
    .q-group { display: grid; }
    .q-group-head {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      padding: 8px 0 4px; font-size: 0.72rem; font-weight: 700; letter-spacing: 0.08em;
      text-transform: uppercase; color: var(--muted); border-bottom: 1px solid var(--rule-soft);
    }
    .q-list { display: grid; }
    .q-row {
      padding: 9px 0; border-bottom: 1px solid var(--rule-soft); display: grid; gap: 6px;
    }
    .q-row:last-child { border-bottom: 0; }
    .q-row-top {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 4px 12px;
    }
    .q-row-id { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; min-width: 0; }
    .q-repo {
      font-weight: 650; font-size: 0.87rem; color: var(--ink); overflow-wrap: anywhere;
      text-decoration-color: var(--rule-strong);
    }
    a.q-repo {
      display: inline-flex; align-items: center; gap: 5px; min-height: 32px;
    }
    a.q-repo:hover { color: var(--signal); text-decoration-color: currentColor; }
    .q-pos {
      display: inline-flex; align-items: center; justify-content: center; min-width: 24px;
      padding: 1px 6px; border-radius: 4px; background: var(--well); border: 1px solid var(--rule-soft);
      font-size: 0.72rem; font-weight: 700; color: var(--ink);
    }
    .q-src {
      font-family: var(--mono); font-size: 0.69rem; color: var(--muted);
      background: var(--well); padding: 1px 6px; border-radius: 4px; white-space: nowrap;
    }
    .q-metrics {
      display: inline-flex; align-items: center; gap: 10px; font-size: 0.78rem; color: var(--muted);
      white-space: nowrap;
    }
    .q-step { color: var(--ink); font-weight: 650; }
    .q-stage { font-size: 0.79rem; color: var(--muted); }
    .q-err { color: var(--fail); font-size: 0.78rem; overflow-wrap: anywhere; }
    /* 8-sector motorsport split track: truthful stage checkpoints with crisp contrast in both themes. */
    .q-sectors {
      display: grid; grid-template-columns: repeat(8, 1fr); gap: 4px;
    }
    .q-seg {
      display: block; height: 6px; border-radius: 2px;
      background: var(--rule); box-shadow: inset 0 0 0 1px var(--rule-strong);
    }
    .q-seg.is-done, .q-seg.is-cur { background: var(--signal); box-shadow: none; }
    .q-more-wrap { padding-top: 6px; }
    .q-more-btn {
      min-height: 44px; padding: 0 12px; font-size: 0.79rem;
    }
    .q-idle, .q-stale {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 8px 14px; padding: 8px 0 4px; font-size: 0.82rem; color: var(--muted);
    }
    .q-stale {
      border-bottom: 1px solid var(--rule-soft); padding-bottom: 8px; color: var(--fail);
    }
    .q-idle-lead { color: var(--ink); font-weight: 650; }
    @keyframes queuePulse {
      0%, 100% { box-shadow: 0 0 0 0 color-mix(in srgb, var(--signal) 55%, transparent); }
      60% { box-shadow: 0 0 0 6px color-mix(in srgb, var(--signal) 0%, transparent); }
    }
    @keyframes sectorPulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.45; }
    }
    @media (prefers-reduced-motion: no-preference) {
      .queue-panel[data-active="true"] .queue-beacon { animation: queuePulse 1.9s ease-out infinite; }
      .queue-toggle svg { transition: transform 0.2s cubic-bezier(0.22, 1, 0.36, 1); }
      .queue-body-wrap { transition: grid-template-rows 0.24s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.2s ease, visibility 0.24s; }
      .q-seg { transition: background-color 0.28s ease; }
      .q-seg.is-cur { animation: sectorPulse 1.4s ease-in-out infinite; }
      .queue-panel[data-error="true"] .q-seg.is-cur { animation: none; opacity: 0.55; }
    }

    /* Hick's Law controls (Video 1 #9): Search + Verdict + Filters toggle + Sort on one clean line. */
    .controls { margin: 18px 0 10px; }
    .controls-main { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .search, select {
      height: 44px; background: var(--panel); border: 1px solid var(--rule-soft); border-radius: 6px; padding: 0 12px;
    }
    .search { flex: 1 1 280px; min-width: 0; }
    .search::placeholder { color: var(--muted); opacity: 1; }
    .search:hover, select:hover { border-color: var(--rule-strong); }
    select { font-size: 0.875rem; }
    .pills {
      display: flex; border: 1px solid var(--rule-soft); border-radius: 6px; background: var(--panel); overflow: hidden;
    }
    .pill {
      display: inline-flex; align-items: center; gap: 7px; height: 42px; padding: 0 13px; border: 0;
      border-left: 1px solid var(--rule-soft); background: none; font-size: 0.875rem; font-weight: 550;
    }
    .pill:first-child { border-left: 0; }
    .pill:hover { background: var(--hover); }
    .pill[aria-pressed="true"] { background: var(--ink); color: var(--panel); }
    .filter-cnt {
      display: inline-flex; align-items: center; justify-content: center; min-width: 20px; height: 20px; padding: 0 6px;
      border-radius: 99px; background: var(--signal); color: #0b0d12; font-size: 0.72rem; font-weight: 700;
    }
    .filter-tray-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px;
      background: var(--panel); border: 1px solid var(--rule-soft); border-radius: 8px; padding: 12px 14px;
    }
    .filter-field { display: grid; gap: 4px; }
    .filter-field label { font-size: 0.76rem; font-weight: 600; color: var(--muted); }
    .filter-field select { width: 100%; height: 40px; background: var(--well); border-color: var(--rule-soft); }
    .count { font-size: 0.8rem; color: var(--muted); margin-bottom: 8px; }

    /* Ledger: softer dividers & zero pill soup. */
    table { width: 100%; border-collapse: collapse; background: var(--panel); border-radius: 8px; overflow: hidden; border: 1px solid var(--rule-soft); }
    th {
      position: sticky; top: 0; z-index: 2; background: var(--panel); text-align: left; vertical-align: top;
      padding: 11px 12px; font-size: 0.8rem; font-weight: 600; color: var(--muted); white-space: nowrap;
      box-shadow: inset 0 -1px var(--rule);
    }
    th small { display: block; font-size: 0.72rem; font-weight: 400; color: var(--muted); opacity: 0.85; }
    .sort { border: 0; background: none; padding: 0; font-weight: 600; color: var(--ink); text-align: left; }
    .sort:hover { text-decoration: underline; text-underline-offset: 3px; }
    th[aria-sort] .sort::after { content: " ↓"; color: var(--signal); }
    th[aria-sort="ascending"] .sort::after { content: " ↑"; }
    td { padding: 11px 12px; border-bottom: 1px solid var(--rule-soft); vertical-align: middle; }
    tbody tr:last-child td { border-bottom: 0; }
    tbody tr[data-key] { cursor: pointer; }
    tbody tr[data-key]:hover, tbody tr.lit { background: var(--hover); }
    td.c-repo { width: 32%; }
    td.c-lic { min-width: 104px; }

    .repo { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 8px; }
    .repo-name { font-weight: 650; color: var(--ink); text-decoration-color: var(--rule-strong); overflow-wrap: anywhere; }
    .repo-name:hover, tr[data-key]:hover .repo-name { color: var(--signal); text-decoration-color: currentColor; }
    .repo-name span { font-weight: 400; color: var(--muted); }
    .host-link { font-size: 0.76rem; color: var(--muted); text-decoration: none; white-space: nowrap; }
    .host-link:hover { color: var(--signal); text-decoration: underline; }

    /* Fan-out mirror deck (Video 2 #5): compact stacked chips spread apart on hover. */
    .mirror-fan { display: inline-flex; align-items: center; }
    .mirror-chip {
      font-size: 0.7rem; font-weight: 550; color: var(--muted); background: var(--surface-soft);
      border: 1px solid var(--rule-soft); border-radius: 99px; padding: 1px 7px; text-decoration: none;
      margin-left: -10px; white-space: nowrap;
    }
    .mirror-chip:first-child { margin-left: 0; }
    .mirror-fan:hover .mirror-chip,
    .mirror-fan:focus-within .mirror-chip { margin-left: 4px; color: var(--ink); border-color: var(--rule-strong); }
    .mirror-fan:hover .mirror-chip:first-child,
    .mirror-fan:focus-within .mirror-chip:first-child { margin-left: 0; }
    @media (prefers-reduced-motion: no-preference) {
      .mirror-chip { transition: margin-left 0.2s cubic-bezier(0.22, 1, 0.36, 1), color 0.15s, border-color 0.15s; }
    }

    .meta { font-size: 0.8rem; color: var(--muted); margin-top: 2px; overflow-wrap: anywhere; }
    .meta .num { font-size: 0.74rem; }
    .meta b { font-weight: 600; }
    .compat-line {
      display: flex; flex-wrap: wrap; align-items: center; gap: 4px 10px; margin-top: 4px;
      font-size: 0.76rem; color: var(--muted);
    }
    .compat-it { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }
    .reason-line { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 3px; font-size: 0.73rem; }
    .r-plain { display: inline-flex; align-items: center; gap: 4px; color: var(--ci, var(--muted)); font-weight: 550; }
    .bad { color: var(--fail); }
    .iffy { color: var(--warn); }
    .reloc { display: block; font-size: 0.78rem; margin-top: 3px; color: var(--warn); overflow-wrap: anywhere; }

    /* Meters. Fidelity and novel code fill from zero because more is better.
       DMCA risk is a needle on the same scale, so a low value never looks like an empty score. */
    .meter { display: grid; grid-template-columns: 3.4em minmax(56px, 1fr); align-items: center; gap: 10px; min-width: 126px; }
    .meter > .num { text-align: right; font-size: 0.86rem; font-weight: 550; }
    .meter > .na { text-align: left; font-size: 0.8rem; color: var(--muted); grid-column: 1 / -1; padding-left: 1.2em; }
    .bar { display: block; position: relative; height: 7px; border-radius: 99px; background: var(--well); }
    .bar > i { position: absolute; inset: 0 auto 0 0; width: var(--v); background: var(--c); border-radius: 99px; }
    .bar.needle { height: 2px; border-radius: 0; background: linear-gradient(90deg, var(--c) var(--v), var(--well) var(--v)); }
    .bar.needle > i { inset: -6px auto auto clamp(0px, calc(var(--v) - 2px), calc(100% - 4px)); width: 4px; height: 14px; border-radius: 1px; }
    .state { font-size: 0.85rem; white-space: nowrap; }
    .lic { font-size: 0.8rem; overflow-wrap: anywhere; }
    .when { font-size: 0.84rem; white-space: nowrap; }
    .when small { display: block; font-size: 0.73rem; color: var(--muted); }
    td.empty { padding: 48px 20px; text-align: center; color: var(--muted); }
    td.empty .btn { margin-top: 12px; }
    footer { margin-top: 20px; display: grid; gap: 4px; color: var(--muted); font-size: 0.8rem; max-width: 90ch; }

    /* Below this width eight columns no longer fit, so each row becomes a card with its
       three meters side by side. The header row goes away entirely: its sort buttons would
       otherwise stay in the tab order unseen, and the Sort menu does the same job. */
    @media (max-width: 1080px) {
      .stats { grid-template-columns: repeat(4, 1fr); }
      .stat { border-left: 0; padding-bottom: 10px; }
      table, tbody { display: block; }
      thead { display: none; }
      tbody tr { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px 20px; padding: 16px 18px; border-bottom: 1px solid var(--rule-soft); }
      td, td.c-repo { display: block; padding: 0; border: 0; width: auto; min-width: 0; }
      .c-repo { order: 1; grid-column: 1 / -1; }
      .c-verdict { order: 3; }
      .c-state { order: 4; align-self: center; }
      .c-when { order: 5; align-self: center; }
      .c-fid { order: 6; } .c-risk { order: 7; } .c-novel { order: 8; }
      .c-lic { order: 9; grid-column: 1 / -1; }
      .c-lic::before { content: "License "; color: var(--muted); }
      .c-fid::before, .c-risk::before, .c-novel::before { content: attr(data-label); display: block; font-size: 0.8rem; color: var(--muted); }
      .meter { grid-template-columns: 1fr; gap: 6px; min-width: 0; }
      .meter > .num, .meter > .na { text-align: left; padding: 0; }
      .meter > .num { font-size: 1rem; }
      .bar.needle { margin: 3px 0; }
      td.empty { grid-column: 1 / -1; padding: 32px 0; }
    }
    @media (max-width: 600px) {
      .wrap { padding: 20px 16px 40px; }
      #updatedAt { flex-basis: 100%; }
      .stats { grid-template-columns: repeat(3, 1fr); }
      .stat { padding: 10px 12px 8px; }
      .stat:first-child { grid-column: 1 / -1; }
      .stat dd { font-size: 1.45rem; }
      .search, .pills { flex: 1 1 100%; }
      .search, select { font-size: 1rem; } /* 16px stops iOS zooming the page on focus. */
      .pill { flex: 1; justify-content: center; padding: 0 6px; }
      #sortBy { flex: 1 1 160px; }
      tbody tr { padding: 14px; column-gap: 14px; }
      .when { white-space: normal; }
      .when small { display: none; }
      .queue-bar {
        display: grid; grid-template-columns: 1fr auto; align-items: center;
        gap: 2px 8px; padding: 4px 8px 8px 12px;
      }
      .queue-bar-main { display: contents; }
      .queue-head-cluster { grid-column: 1; grid-row: 1; min-width: 0; gap: 8px; }
      .queue-bar-actions { grid-column: 2; grid-row: 1; }
      .queue-summary { grid-column: 1 / -1; grid-row: 2; }
      .queue-body { padding: 4px 12px 10px; }
      a.q-repo { min-height: 44px; }
      .q-idle, .q-stale { flex-direction: column; align-items: stretch; }
      .q-idle .btn, .q-stale .btn { width: 100%; }
    }
  </style>
</head>
<body>
  <a class="skip" href="#builds">Skip to builds</a>
  <div class="wrap">
    <header>
      <div>
        <div class="brand-lockup">
          <!--MARK_SVG-->
          <h1 aria-label="AXION Validator"><span>A<span class="ax-x">X</span>ION</span><span class="ax-sub-tag">VALIDATOR</span></h1>
        </div>
        <p class="sub">Open-rubric DMCA risk, launch fidelity, and clean-room lineage for every audited build — including Axion.</p>
      </div>
      <div class="actions">
        <span id="updatedAt" role="status">Loading…</span>
        <button class="btn btn-primary" id="toggleSubmitBtn" type="button" aria-expanded="false" aria-controls="submitDrawer">Validate repo</button>
        <button class="btn btn-ghost" id="toggleGuideBtn" type="button" aria-expanded="false" aria-controls="guideDrawer">Scoring guide</button>
        <button class="btn" id="refreshBtn" type="button">Refresh</button>
        <nav class="actions" aria-label="Navigation">
          <a class="btn" href="/compare">Compare</a>
          <a class="btn" href="/lineage">Genealogy</a>
          <a class="btn btn-ghost" href="/api/builds">JSON API</a>
        </nav>
        <!--THEME_BTN-->
      </div>
    </header>

    <noscript><p class="count">This ledger needs JavaScript. The same data is available from the <a href="/api/builds">JSON API</a>.</p></noscript>

    <main>
      <section class="drawer" id="submitDrawer" data-open="false" aria-label="Submit a repository to validate">
        <div class="drawer-inner">
          <div class="drawer-card submit-card">
            <div class="drawer-head">
              <div>
                <h2>Submit a Repository to Validate</h2>
                <span class="submit-hint">Public GitHub, Codefloe, Codeberg, GitLab, Forgejo, or Radicle repos</span>
              </div>
              <button class="drawer-close" id="closeSubmitBtn" type="button">Close (Esc)</button>
            </div>
            <div class="submit-row">
              <input id="submitRepo" type="text" aria-label="Repository URL or owner/repo" placeholder="https://github.com/owner/repo, radicle.network/nodes/..., rad:..., codeberg.org/..." autocomplete="off" spellcheck="false" />
              <button class="btn btn-primary submit-btn" id="submitBtn" type="button">Validate</button>
            </div>
            <p id="submitStatus" class="submit-status" role="status" aria-live="polite"></p>
          </div>
        </div>
      </section>

      <section class="drawer" id="guideDrawer" data-open="false" aria-label="Scoring guide">
        <div class="drawer-inner">
          <div class="drawer-card">
            <div class="drawer-head">
              <h2>How to read these scores</h2>
              <button class="drawer-close" id="closeGuideBtn" type="button">Close (Esc)</button>
            </div>
            <div class="guide-grid">
              <div>
                <h2>Why DMCA Risk = 100 happens</h2>
                <p><strong>100/100 (FAIL)</strong> is reserved for triggers proven to result in real DMCA takedowns in the 28 public Nov–Dec 2026 Take-Two notices in <code>github/dmca</code>: stating the commercial game's name (even a single comment line), citing the leaked build version (<code>1.0.2.1</code>), or crediting/linking previously DMCA-removed upstreams (<code>VIctory</code>, <code>victory-fork</code>, <code>Leonida</code>, <code>larpcity/larp</code>, <code>vodka</code>). Everything else is capped at <strong>≤95</strong> and marked <strong>WARN</strong> rather than FAIL.</p>
              </div>
              <div>
                <h2>Hardware fidelity (0–100)</h2>
                <p>Measures the visual quality a <strong>new user gets on first launch</strong>, quoting exact source lines. <strong>100</strong> means native console-equivalent defaults (e.g., 0.67 render scale = 1440p→4K, native textures, RT intact). Deductions flag silent render-scale cuts, dropped mip levels, or forced frame-gen so benchmarks stay apples-to-apples.</p>
              </div>
              <div>
                <h2>Novel code % &amp; clean-room hygiene</h2>
                <p><strong>Novel Code %</strong> compares source files line-by-line against public reference repositories for attribution transparency. <strong>Decode tables</strong> (e.g. <code>bcpack-tables.bin</code>) are marked <strong>WARN (+15)</strong> rather than FAIL to encourage user-supplied local installation instead of tracking Microsoft files in Git.</p>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section class="queue-panel" id="queuePanel" data-active="false" data-expanded="false" data-error="false" aria-label="Validator queue">
        <div class="queue-bar">
          <div class="queue-bar-main">
            <div class="queue-head-cluster">
              <span class="queue-beacon" aria-hidden="true"></span>
              <span class="queue-title">Validator Queue</span>
              <span class="queue-slots num" id="queueSlots" role="img" aria-label="0 of 2 workers active">
                <span class="q-pip" aria-hidden="true"></span><span class="q-pip" aria-hidden="true"></span>
                <span>0/2</span>
              </span>
            </div>
            <span class="queue-summary" id="queueSummary">Checking live queue…</span>
          </div>
          <div class="queue-bar-actions">
            <button class="queue-toggle" id="queueToggleBtn" type="button" aria-expanded="false" aria-controls="queueBodyWrap">
              <span id="queueToggleLabel">Details</span>
              <svg viewBox="0 0 12 12" aria-hidden="true"><path d="M2.5 4.5 6 8l3.5-3.5"/></svg>
            </button>
          </div>
        </div>
        <span class="sr" id="queueAnnounce" role="status" aria-live="polite"></span>
        <div class="queue-body-wrap" id="queueBodyWrap" inert>
          <div class="queue-body-inner">
            <div class="queue-body" id="queueBody"></div>
          </div>
        </div>
      </section>

      <section class="band" aria-label="Overview">
        <dl class="stats" id="stats"></dl>
      </section>

      <section class="controls" aria-label="Filter and sort">
        <div class="controls-main">
          <input id="search" class="search" type="search" aria-label="Search builds" placeholder="Search repo, host, license or commit (press /)" autocomplete="off" spellcheck="false" />
          <div class="pills" id="verdictPills" role="group" aria-label="Verdict">
            <button class="pill" type="button" data-verdict="ALL" aria-pressed="true">All</button>
            <button class="pill t-PASS" type="button" data-verdict="PASS" aria-pressed="false"><span class="key"></span>PASS</button>
            <button class="pill t-WARN" type="button" data-verdict="WARN" aria-pressed="false"><span class="key"></span>WARN</button>
            <button class="pill t-FAIL" type="button" data-verdict="FAIL" aria-pressed="false"><span class="key"></span>FAIL</button>
          </div>
          <button class="btn" id="filterToggleBtn" type="button" aria-expanded="false" aria-controls="filterTray">Filters<span class="filter-cnt" id="filterBadge" hidden>0</span></button>
          <select id="sortBy" aria-label="Sort builds">
            <option value="validated">Sort: newest validated</option>
            <option value="validated_asc">Sort: oldest validated</option>
            <option value="fidelity">Sort: highest fidelity</option>
            <option value="fidelity_asc">Sort: lowest fidelity</option>
            <option value="dmca">Sort: lowest DMCA risk</option>
            <option value="dmca_desc">Sort: highest DMCA risk</option>
            <option value="novel">Sort: most novel code</option>
            <option value="novel_asc">Sort: least novel code</option>
          </select>
          <button class="btn btn-ghost" id="resetFiltersBtn" type="button" hidden>Reset</button>
        </div>
        <div class="drawer" id="filterTray" data-open="false">
          <div class="drawer-inner">
            <div class="filter-tray-grid">
              <div class="filter-field">
                <label for="statusFilter">Lifecycle state</label>
                <select id="statusFilter" aria-label="Lifecycle state">
                  <option value="ALL">All states</option>
                  <option value="active">Active</option>
                  <option value="dmca_removed">DMCA removed</option>
                  <option value="relocated">Relocated</option>
                  <option value="archived">Archived</option>
                  <option value="private">Private</option>
                  <option value="unreachable">Unreachable</option>
                </select>
              </div>
              <div class="filter-field">
                <label for="typeFilter">Repository type</label>
                <select id="typeFilter" aria-label="Repository type">
                  <option value="ALL">All types</option>
                  <option value="emulator">Emulators</option>
                  <option value="mod">Mods / Plugins</option>
                  <option value="core_root">Core Roots</option>
                </select>
              </div>
              <div class="filter-field">
                <label for="osFilter">Platform compatibility</label>
                <select id="osFilter" aria-label="Platform compatibility">
                  <option value="ALL">All platforms</option>
                  <option value="windows">Windows (Native)</option>
                  <option value="linux_native">Linux (Native)</option>
                  <option value="linux_any">Linux (Native or Proton launcher)</option>
                  <option value="macos">macOS (Metal)</option>
                </select>
              </div>
              <div class="filter-field">
                <label for="gpuFilter">Backend &amp; GPU target</label>
                <select id="gpuFilter" aria-label="Backend and GPU target">
                  <option value="ALL">All backends &amp; GPUs</option>
                  <optgroup label="Graphics Backend">
                    <option value="vulkan">Vulkan (SPIR-V)</option>
                    <option value="d3d12">D3D12 (DXIL)</option>
                    <option value="metal">Metal (Apple Silicon)</option>
                    <option value="amd_drm">AMD Direct DRM</option>
                  </optgroup>
                  <optgroup label="GPU Vendor">
                    <option value="nvidia">NVIDIA (code-evidenced)</option>
                    <option value="amd">AMD (code-evidenced)</option>
                    <option value="intel">Intel Arc (explicit code)</option>
                  </optgroup>
                  <optgroup label="Shader Pipeline">
                    <option value="wave32">Wave32 shader pipeline</option>
                    <option value="wave64">Wave64 / RDNA pipeline</option>
                  </optgroup>
                </select>
              </div>
            </div>
          </div>
        </div>
      </section>

      <p class="count" id="count" role="status"></p>
      <table id="builds" tabindex="-1" role="table" aria-label="Validated builds">
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">Verdict</th>
            <th role="columnheader" scope="col">Repository</th>
            <th role="columnheader" scope="col" data-sort="fidelity"><button class="sort" type="button">Fidelity</button><small>higher is better</small></th>
            <th role="columnheader" scope="col" data-sort="dmca"><button class="sort" type="button">DMCA risk</button><small>lower is better</small></th>
            <th role="columnheader" scope="col" data-sort="novel"><button class="sort" type="button">Novel code</button><small>share of lines</small></th>
            <th role="columnheader" scope="col">License</th>
            <th role="columnheader" scope="col">State</th>
            <th role="columnheader" scope="col" data-sort="validated"><button class="sort" type="button">Validated</button><small>UTC</small></th>
          </tr>
        </thead>
        <tbody id="rows" role="rowgroup"><tr role="row"><td role="cell" colspan="8" class="empty">Loading validated builds…</td></tr></tbody>
      </table>
    </main>

    <footer>
      <p>Hardware fidelity runs from 0 to 100. DMCA risk runs from 0 (clean-room) to 100 (violation). Novel code is the line-verified share that is original to the repository.</p>
      <p>Open a build for its findings, codebase overlap and relocation lineage.</p>
    </footer>
  </div>

  <script>
    /*JS_SHARED*/

    let allEntries = [];
    let activeVerdict = "ALL";
    // One-shot animation gates (Video 1 #7: Frequency of Use — repeat filtering/refreshing stays 0ms instant).
    let hasAnimatedStats = false;
    let hasAnimatedMeters = false;

    const stateTone = (s) => s === "dmca_removed" ? "bad" : s === "relocated" ? "iffy" : s === "active" ? "" : "muted";
    const ago = (ts) => {
      const m = Math.max(0, Math.floor((Date.now() / 1000 - ts) / 60));
      return m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 1440 ? Math.floor(m / 60) + " h ago" : plural(Math.floor(m / 1440), "day") + " ago";
    };
    // Mirrors _report_path() on the server.
    const reportPath = (key) => "/report/" + String(key || "").split("/").map(encodeURIComponent).join("/");

    const bar = (val, cls, needle, reveal) =>
      `<span class="bar ${cls}${needle ? " needle" : ""}${reveal ? " reveal-meter" : ""}" style="--v:${pct(val)}%"><i></i></span>`;
    const meter = (val, cls, opts = {}) => has(val)
      ? `<div class="meter"><span class="num">${esc(val)}${opts.suffix || ""}</span>${bar(val, cls, opts.needle, opts.reveal)}</div>`
      : `<div class="meter"><span class="na" title="${esc(opts.why || "")}">N/A</span></div>`;
    const whyUnscored = (e) => e.is_mod ? "Mods are not scored for fidelity" : (e.fidelity_unverified || "No score recorded");

    const repoLink = (e) => {
      const name = String(e.display_repo || e.repo_key || "");
      const cut = name.lastIndexOf("/") + 1;
      return `<a class="repo-name" href="${esc(reportPath(e.repo_key))}"><span>${esc(name.slice(0, cut))}</span>${esc(name.slice(cut))}</a>`;
    };

    function renderStats(s) {
      const animate = !hasAnimatedStats;
      hasAnimatedStats = true;
      const removed = (s.by_status && s.by_status.dmca_removed) || 0;
      const key = (v) => `<span class="key ${tone(v)}"></span>`;
      const num = (v) => odometerHtml(v, { animate });
      const cells = [
        ["Validated builds", num(s.total ?? 0) + (s.other ? ` <small>${esc(s.other)} without a verdict</small>` : "")],
        [key("PASS") + "PASS", num(s.pass ?? 0)],
        [key("WARN") + "WARN", num(s.warn ?? 0)],
        [key("FAIL") + "FAIL", num(s.fail ?? 0)],
        ["Clean-room", num(s.clean_room ?? 0) + " <small>risk 0</small>"],
        ["Average fidelity", has(s.avg_fidelity) ? num(s.avg_fidelity) : "N/A"],
        ["DMCA removed", removed ? `<span class="bad">${num(removed)}</span>` : num(0)]
      ];
      $("stats").innerHTML = cells.map(([label, val]) => `<div class="stat"><dt>${label}</dt><dd>${val}</dd></div>`).join("");
      if (animate) runOdometers($("stats"));
    }

    // Every sortable column supports both directions; unscored (null) values always stay at the bottom.
    const SORTS = {
      fidelity: (a, b) => (b.fidelity ?? -1) - (a.fidelity ?? -1),
      fidelity_asc: (a, b) => (a.fidelity ?? 999) - (b.fidelity ?? 999),
      dmca: (a, b) => (a.dmca_risk ?? 999) - (b.dmca_risk ?? 999),
      dmca_desc: (a, b) => (b.dmca_risk ?? -1) - (a.dmca_risk ?? -1),
      novel: (a, b) => (b.novel_pct ?? -1) - (a.novel_pct ?? -1),
      novel_asc: (a, b) => (a.novel_pct ?? 999) - (b.novel_pct ?? 999),
      validated: (a, b) => (b.last_validated_at || b.updated_at || 0) - (a.last_validated_at || a.updated_at || 0),
      validated_asc: (a, b) => (a.last_validated_at || a.updated_at || 1e15) - (b.last_validated_at || b.updated_at || 1e15)
    };
    const SORT_META = {
      fidelity: ["fidelity", "descending", "fidelity_asc"],
      fidelity_asc: ["fidelity", "ascending", "fidelity"],
      dmca: ["dmca", "ascending", "dmca_desc"],
      dmca_desc: ["dmca", "descending", "dmca"],
      novel: ["novel", "descending", "novel_asc"],
      novel_asc: ["novel", "ascending", "novel"],
      validated: ["validated", "descending", "validated_asc"],
      validated_asc: ["validated", "ascending", "validated"]
    };

    function rowHtml(e, reveal) {
      const mirrorKeys = new Set((e.mirrors || []).map((m) => m.repo_key));
      const reloc = (e.relocations_out || []).map((r) => `<span class="reloc">Moved to ${esc(r.to_repo_key)} (${esc(r.reason)})</span>`)
        .concat((e.relocations_in || []).filter((r) => !mirrorKeys.has(r.from_repo_key)).map((r) => `<span class="reloc">Moved from ${esc(r.from_repo_key)} (${esc(r.reason)})</span>`)).join("");
      const mirrors = e.mirrors || [];
      const mirrorFan = mirrors.length
        ? `<span class="mirror-fan" aria-label="${esc(plural(mirrors.length, "mirror"))}">${mirrors.map((m) => extLink(m.url, esc(m.host || m.display_repo), "mirror-chip")).join("")}</span>`
        : "";
      const issues = [
        e.fail_count ? `<b class="bad">${esc(e.fail_count)} fail</b>` : "",
        e.warn_count ? `<b class="iffy">${esc(e.warn_count)} warn</b>` : ""
      ].filter(Boolean).join(", ");
      const when = e.last_validated_at
        ? `${esc(fmtDate(e.last_validated_at))}<small>${esc(ago(e.last_validated_at))}</small>` : '<span class="muted">Never</span>';

      // Clean inline compatibility indicators backed strictly by code evidence (Video 3 #1).
      const compatParts = [];
      const c = e.compatibility || null;
      const sp = (c && c.shader_pipeline) || {};
      if (c && c.os) {
        if (c.os.windows === "native") compatParts.push('<span class="compat-it"><span class="dot-ind t-PASS"></span>Win</span>');
        if (c.os.linux === "native") compatParts.push('<span class="compat-it"><span class="dot-ind t-PASS"></span>Linux Native</span>');
        else if (c.os.linux === "wrapper") compatParts.push('<span class="compat-it"><span class="dot-ind half t-WARN"></span>Proton launcher</span>');
        if (c.os.macos === "native") compatParts.push('<span class="compat-it"><span class="dot-ind t-PASS"></span>macOS Metal</span>');
      }
      if (sp.wave32) compatParts.push('<span class="compat-it"><span class="dot-ind t-NOVEL"></span>Wave32</span>');
      if (sp.wave64_only) compatParts.push('<span class="compat-it iffy"><span class="dot-ind t-WARN"></span>Wave64-only (AMD)</span>');
      else if (sp.wave64) compatParts.push('<span class="compat-it"><span class="dot-ind t-NOVEL"></span>Wave64</span>');
      if (sp.intel_explicit) compatParts.push('<span class="compat-it"><span class="dot-ind t-PASS"></span>Intel Arc</span>');
      if (sp.amd_spv_ext_only) compatParts.push('<span class="compat-it iffy"><span class="dot-ind t-WARN"></span>AMD-only SPIR-V</span>');
      if (c && c.gpus && (c.gpus.nvidia === "targeted" || c.gpus.nvidia === "supported") && c.gpus.amd === "none" && c.gpus.intel === "none") {
        compatParts.push('<span class="compat-it iffy"><span class="dot-ind t-WARN"></span>NVIDIA-only</span>');
      }
      const compatHtml = compatParts.length ? `<div class="compat-line">${compatParts.join("")}</div>` : "";

      // Cap visible reason labels to 2 high-signal items for fast visual scanning.
      const reasons = (e.reason_tags || []).slice(0, 2);
      const reasonHtml = reasons.length
        ? `<div class="reason-line">${reasons.map((t) => `<span class="r-plain t-${esc(t.tone)}"><span class="dot-ind"></span>${esc(t.label)}</span>`).join("")}</div>`
        : "";

      return `
        <tr role="row" data-key="${esc(e.repo_key)}">
          <td role="cell" class="c-verdict">${badge(e.verdict)}</td>
          <td role="cell" class="c-repo">
            <div class="repo">${repoLink(e)}${extLink(e.url, esc(e.host || "source") + (safeUrl(e.url) ? '<span aria-hidden="true"> ↗</span>' : ""), "host-link")}${mirrorFan}</div>
            <div class="meta"><span class="num">${esc(e.branch || "default")} @ ${esc((e.head_sha || "").slice(0, 10) || "no commit")}</span> · ${esc(plural(e.validation_count || 0, "run"))}${issues ? " · " + issues : ""}</div>
            ${compatHtml}${reasonHtml}${reloc}
          </td>
          <td role="cell" class="c-fid" data-label="Fidelity">${meter(e.fidelity, fidTone(e.fidelity), { why: whyUnscored(e), reveal })}</td>
          <td role="cell" class="c-risk" data-label="DMCA risk">${meter(e.dmca_risk, riskTone(e.dmca_risk), { needle: true, reveal })}</td>
          <td role="cell" class="c-novel" data-label="Novel code">${meter(e.novel_pct, "t-NOVEL", { suffix: "%", reveal })}</td>
          <td role="cell" class="c-lic lic${!e.license || e.license === "NONE" ? " muted" : ""}">${esc(!e.license || e.license === "NONE" ? "None" : e.license)}</td>
          <td role="cell" class="c-state state ${stateTone(e.status)}">${esc(stateName(e.status))}</td>
          <td role="cell" class="c-when when">${when}</td>
        </tr>`;
    }

    function syncFilterChrome() {
      const secondary = ["statusFilter", "typeFilter", "osFilter", "gpuFilter"].filter((id) => $(id).value !== "ALL").length;
      const badgeEl = $("filterBadge");
      badgeEl.hidden = secondary === 0;
      badgeEl.textContent = String(secondary);
      const anyActive = secondary > 0 || activeVerdict !== "ALL" || Boolean($("search").value.trim());
      $("resetFiltersBtn").hidden = !anyActive;
    }

    function setDrawer(drawerId, btnId, open) {
      const drawer = $(drawerId);
      const btn = btnId ? $(btnId) : null;
      if (!drawer) return;
      drawer.dataset.open = String(open);
      if (btn) btn.setAttribute("aria-expanded", String(open));
      if (drawerId === "submitDrawer") {
        document.body.classList.toggle("focus-submit", open);
        if (open) {
          setDrawer("guideDrawer", "toggleGuideBtn", false);
          setTimeout(() => $("submitRepo")?.focus(), 40);
        }
      } else if (drawerId === "guideDrawer" && open) {
        setDrawer("submitDrawer", "toggleSubmitBtn", false);
      }
    }

    // Filters live in the address bar, so Back from a report, a reload and a shared link all keep them.
    function readFilters() {
      const p = new URLSearchParams(location.search);
      const pick = (id, name, fallback) => {
        const known = Array.from($(id).options).some((o) => o.value === p.get(name));
        $(id).value = known ? p.get(name) : fallback;
      };
      $("search").value = p.get("q") || "";
      pick("statusFilter", "state", "ALL");
      pick("typeFilter", "type", "ALL");
      pick("osFilter", "os", "ALL");
      pick("gpuFilter", "gpu", "ALL");
      pick("sortBy", "sort", "validated");
      setVerdict(VERDICTS.includes(p.get("verdict")) ? p.get("verdict") : "ALL");
      // Auto-expand the secondary tray when a shared link filters on a secondary field.
      const hasSec = ["statusFilter", "typeFilter", "osFilter", "gpuFilter"].some((id) => $(id).value !== "ALL");
      if (hasSec) setDrawer("filterTray", "filterToggleBtn", true);
      syncFilterChrome();
    }
    function writeFilters() {
      const p = new URLSearchParams();
      if ($("search").value.trim()) p.set("q", $("search").value.trim());
      if (activeVerdict !== "ALL") p.set("verdict", activeVerdict);
      if ($("statusFilter").value !== "ALL") p.set("state", $("statusFilter").value);
      if ($("typeFilter").value !== "ALL") p.set("type", $("typeFilter").value);
      if ($("osFilter").value !== "ALL") p.set("os", $("osFilter").value);
      if ($("gpuFilter").value !== "ALL") p.set("gpu", $("gpuFilter").value);
      if ($("sortBy").value !== "validated") p.set("sort", $("sortBy").value);
      history.replaceState(null, "", location.pathname + (String(p) ? "?" + p : ""));
    }
    const update = () => { writeFilters(); syncFilterChrome(); render(); };

    function render() {
      const q = $("search").value.trim().toLowerCase();
      const state = $("statusFilter").value;
      const repoType = $("typeFilter").value;
      const osFilter = $("osFilter").value;
      const gpuFilter = $("gpuFilter").value;
      const sortBy = $("sortBy").value;
      const list = allEntries.filter((e) => {
        if (activeVerdict !== "ALL" && e.verdict !== activeVerdict) return false;
        if (state !== "ALL" && e.status !== state) return false;
        if (repoType === "emulator" && e.is_mod === true) return false;
        if (repoType === "mod" && e.is_mod !== true) return false;
        if (repoType === "core_root" && !(e.lineage && e.lineage.is_core_root === true)) return false;
        if (osFilter !== "ALL") {
          const os = (e.compatibility && e.compatibility.os) || {};
          if (osFilter === "windows" && os.windows !== "native") return false;
          if (osFilter === "linux_native" && os.linux !== "native") return false;
          if (osFilter === "linux_any" && os.linux !== "native" && os.linux !== "wrapper") return false;
          if (osFilter === "macos" && os.macos !== "native") return false;
        }
        if (gpuFilter !== "ALL") {
          const comp = e.compatibility || {};
          const apis = comp.apis || [];
          const sp = comp.shader_pipeline || {};
          const gpus = comp.gpus || {};
          if (gpuFilter === "vulkan" && !apis.includes("Vulkan")) return false;
          else if (gpuFilter === "d3d12" && !apis.includes("D3D12")) return false;
          else if (gpuFilter === "metal" && !apis.includes("Metal")) return false;
          else if (gpuFilter === "amd_drm" && !apis.includes("AMD Direct DRM")) return false;
          else if (gpuFilter === "wave32" && !sp.wave32) return false;
          else if (gpuFilter === "wave64" && !sp.wave64) return false;
          else if (["nvidia", "amd", "intel", "apple"].includes(gpuFilter)) {
            const st = gpus[gpuFilter];
            if (st !== "targeted" && st !== "supported" && st !== "partial") return false;
          }
        }
        return !q || [e.repo_key, e.display_repo, e.host, e.license, e.branch, e.head_sha, e.notes].join(" ").toLowerCase().includes(q);
      }).sort(SORTS[sortBy]);

      const reveal = !hasAnimatedMeters && list.length > 0;
      if (reveal) hasAnimatedMeters = true;

      const activeSortMeta = SORT_META[sortBy] || SORT_META.validated;
      document.querySelectorAll("th[data-sort]").forEach((th) => {
        if (th.dataset.sort === activeSortMeta[0]) th.setAttribute("aria-sort", activeSortMeta[1]);
        else th.removeAttribute("aria-sort");
      });
      $("count").textContent = list.length === allEntries.length
        ? plural(list.length, "build") : `${list.length} of ${plural(allEntries.length, "build")}`;
      $("rows").innerHTML = list.map((e) => rowHtml(e, reveal)).join("") || (allEntries.length
        ? '<tr role="row"><td role="cell" colspan="8" class="empty">No builds match these filters.<br><button class="btn" id="clearBtn" type="button">Clear filters</button></td></tr>'
        : '<tr role="row"><td role="cell" colspan="8" class="empty">No builds yet. Run !validate on a repository to add the first one.</td></tr>');
    }

    function clearAllFilters() {
      $("search").value = "";
      $("statusFilter").value = "ALL";
      $("typeFilter").value = "ALL";
      $("osFilter").value = "ALL";
      $("gpuFilter").value = "ALL";
      setVerdict("ALL");
      update();
    }

    function setVerdict(v) {
      activeVerdict = v;
      $("verdictPills").querySelectorAll(".pill").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.verdict === v)));
    }

    async function loadBuilds() {
      const btn = $("refreshBtn");
      const status = $("updatedAt");
      btn.disabled = true;
      $("builds").setAttribute("aria-busy", "true");
      try {
        const res = await fetch("/api/builds");
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        allEntries = data.entries || [];
        renderStats(data.stats || {});
        render();
        status.className = "";
        status.textContent = "Updated " + (data.generated_at || "").replace("T", " ").slice(0, 16) + " UTC";
      } catch (err) {
        // A failed refresh keeps the last good ledger on screen.
        status.className = "bad";
        status.textContent = "Could not load builds (" + err.message + "). Try Refresh.";
        showToast("Refresh failed", err.message || "Could not load builds", "FAIL");
        if (!allEntries.length) $("rows").innerHTML = '<tr role="row"><td role="cell" colspan="8" class="empty">Builds could not be loaded.</td></tr>';
      } finally {
        btn.disabled = false;
        $("builds").removeAttribute("aria-busy");
      }
    }

    $("search").addEventListener("input", debounce(update, 100));
    $("statusFilter").addEventListener("change", update);
    $("typeFilter").addEventListener("change", update);
    $("osFilter").addEventListener("change", update);
    $("gpuFilter").addEventListener("change", update);
    $("sortBy").addEventListener("change", update);
    $("refreshBtn").addEventListener("click", loadBuilds);
    $("resetFiltersBtn").addEventListener("click", () => { clearAllFilters(); $("search").focus(); });
    $("toggleSubmitBtn").addEventListener("click", () => setDrawer("submitDrawer", "toggleSubmitBtn", $("submitDrawer").dataset.open !== "true"));
    $("closeSubmitBtn").addEventListener("click", () => setDrawer("submitDrawer", "toggleSubmitBtn", false));
    $("toggleGuideBtn").addEventListener("click", () => setDrawer("guideDrawer", "toggleGuideBtn", $("guideDrawer").dataset.open !== "true"));
    $("closeGuideBtn").addEventListener("click", () => setDrawer("guideDrawer", "toggleGuideBtn", false));
    $("filterToggleBtn").addEventListener("click", () => setDrawer("filterTray", "filterToggleBtn", $("filterTray").dataset.open !== "true"));

    // Clicking the dimmed ledger while Validate is open restores focus cleanly.
    document.addEventListener("click", (ev) => {
      if (document.body.classList.contains("focus-submit") && ev.target.closest(".band, .controls, #builds")) {
        setDrawer("submitDrawer", "toggleSubmitBtn", false);
      }
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        if ($("submitDrawer").dataset.open === "true") setDrawer("submitDrawer", "toggleSubmitBtn", false);
        else if ($("guideDrawer").dataset.open === "true") setDrawer("guideDrawer", "toggleGuideBtn", false);
        else if ($("filterTray").dataset.open === "true") setDrawer("filterTray", "filterToggleBtn", false);
      } else if (ev.key === "/" && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        const tag = (ev.target.tagName || "").toLowerCase();
        if (tag !== "input" && tag !== "textarea" && tag !== "select") {
          ev.preventDefault();
          $("search").focus();
        }
      }
    });

    $("verdictPills").addEventListener("click", (ev) => {
      const pill = ev.target.closest(".pill");
      if (pill) { setVerdict(pill.dataset.verdict); update(); }
    });
    document.querySelector("thead").addEventListener("click", (ev) => {
      const th = ev.target.closest(".sort") && ev.target.closest("th");
      if (!th) return;
      const col = th.dataset.sort;
      const cur = SORT_META[$("sortBy").value] || SORT_META.validated;
      $("sortBy").value = cur[0] === col ? cur[2] : col;
      update();
    });

    // The repository name is a real link and serves the keyboard. The rest of the row is a larger
    // pointer target for it, so it has to honour the same new-tab gestures as a link.
    const rowAt = (ev) => ev.target.closest("a, button") ? null : ev.target.closest("tr[data-key]");
    const openTab = (path) => window.open(path, "_blank", "noopener");
    $("rows").addEventListener("click", (ev) => {
      if (ev.target.id === "clearBtn") { clearAllFilters(); $("search").focus(); return; }
      const tr = rowAt(ev);
      if (!tr || String(getSelection())) return; // Dragging to select a commit must not navigate.
      const path = reportPath(tr.dataset.key);
      if (ev.ctrlKey || ev.metaKey || ev.shiftKey) openTab(path);
      else location.assign(path);
    });
    // Middle click: stop autoscroll on press, then open the tab on release.
    $("rows").addEventListener("mousedown", (ev) => { if (ev.button === 1 && rowAt(ev)) ev.preventDefault(); });
    $("rows").addEventListener("auxclick", (ev) => {
      const tr = ev.button === 1 && rowAt(ev);
      if (tr) openTab(reportPath(tr.dataset.key));
    });

    // Links posted before reports had their own page used /#build=<key>.
    if (location.hash.startsWith("#build=")) {
      try { location.replace(reportPath(decodeURIComponent(location.hash.slice(7)))); } catch { /* Malformed escape: show the ledger. */ }
    }

    // Public repository submission box (POST /api/submit + GET /api/submit/status)
    let submitPollTimer = null;
    let submitInFlight = false;
    function setSubmitStatus(html, cls = "") {
      const el = $("submitStatus");
      el.className = "submit-status" + (cls ? " " + cls : "");
      el.innerHTML = html;
    }
    function resetSubmitBtn() {
      const btn = $("submitBtn");
      btn.disabled = false;
      btn.classList.remove("is-ok", "pulse-ok");
      btn.textContent = "Validate";
    }
    async function pollSubmitJob(jobId) {
      try {
        const res = await fetch("/api/submit/status?id=" + encodeURIComponent(jobId), { cache: "no-store" });
        const data = await res.json();
        if (!res.ok) {
          setSubmitStatus(esc(data.error || ("Status check failed (HTTP " + res.status + ")")), "bad");
          showToast("Validation failed", data.error || ("HTTP " + res.status), "FAIL");
          submitInFlight = false;
          resetSubmitBtn();
          return;
        }
        if (data.status === "queued") {
          const pos = data.queue_position ? ` (#${data.queue_position} in queue)` : "";
          $("submitBtn").textContent = "Queued";
          setSubmitStatus(`<code>${esc(data.display_repo || data.repo)}</code> has been queued${pos} — track live progress in the Validator Queue below.`, "ok");
          submitPollTimer = setTimeout(() => pollSubmitJob(jobId), 2500);
        } else if (data.status === "running") {
          const stageTxt = data.stage ? esc(data.stage) : "deep scan &amp; line-verified overlap";
          const stIdx = Number(data.stage_index || 0);
          const stTot = Number(data.stage_total || 8);
          const stepTxt = stIdx > 0 ? ` (step ${stIdx}/${stTot})` : "";
          $("submitBtn").textContent = "Auditing…";
          setSubmitStatus(`Auditing <code>${esc(data.display_repo || data.repo)}</code> — ${stageTxt}${stepTxt}…`);
          submitPollTimer = setTimeout(() => pollSubmitJob(jobId), 2500);
        } else if (data.status === "done") {
          submitInFlight = false;
          const url = data.report_url || reportPath(data.repo_key || "");
          pulseButtonOk($("submitBtn"), "Validated");
          setSubmitStatus(`Validation complete (${esc(data.verdict || "DONE")}): <a href="${esc(url)}">Open full report →</a>`, "ok");
          showToast(`Validation complete (${data.verdict || "DONE"})`, data.display_repo || data.repo || data.repo_key || "", data.verdict === "PASS" ? "PASS" : data.verdict === "FAIL" ? "FAIL" : "WARN", { href: url, linkLabel: "Open report →", ttl: 8000 });
          setTimeout(resetSubmitBtn, 2400);
          if (visitorSubmittedPrivateId === jobId) {
            visitorSubmittedPrivateId = "";
            visitorSubmittedJobId = "";
            if (queueAutoOpened && !queueUserToggled) setQueueExpanded(false);
            queueAutoOpened = false;
          }
          reloadBuildsOnce();
          loadQueue();
        } else {
          submitInFlight = false;
          resetSubmitBtn();
          setSubmitStatus(esc(data.error || "Validation failed."), "bad");
          showToast("Validation failed", data.error || "Unknown error", "FAIL");
          if (visitorSubmittedPrivateId === jobId) {
            visitorSubmittedPrivateId = "";
            visitorSubmittedJobId = "";
            queueAutoOpened = false;
          }
          loadQueue();
        }
      } catch (err) {
        submitInFlight = false;
        resetSubmitBtn();
        setSubmitStatus("Could not check validation status (" + esc(err.message) + ").", "bad");
        showToast("Status check failed", err.message, "FAIL");
      }
    }
    async function submitRepo() {
      if (submitInFlight) return;
      const input = $("submitRepo");
      const btn = $("submitBtn");
      const repo = (input.value || "").trim();
      if (!repo) {
        setSubmitStatus("Enter a repository URL or owner/repo first.", "bad");
        input.focus();
        return;
      }
      submitInFlight = true;
      btn.disabled = true;
      if (submitPollTimer) { clearTimeout(submitPollTimer); submitPollTimer = null; }
      setSubmitStatus(`Submitting <code>${esc(repo)}</code>…`);
      try {
        const res = await fetch("/api/submit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ repo })
        });
        const data = await res.json();
        if (!res.ok) {
          submitInFlight = false;
          resetSubmitBtn();
          setSubmitStatus(esc(data.error || ("Submission failed (HTTP " + res.status + ")")), "bad");
          showToast("Submission rejected", data.error || ("HTTP " + res.status), "WARN");
          return;
        }
        const pos = data.queue_position ? ` (#${data.queue_position} in queue)` : "";
        btn.textContent = "Queued";
        setSubmitStatus(`<code>${esc(data.display_repo || data.repo)}</code> has been queued${pos} — live progress is in the Validator Queue below.`, "ok");
        showToast("Queued for audit", data.display_repo || data.repo || repo, "OTHER", { ttl: 3200 });
        visitorSubmittedPrivateId = data.id || "";
        visitorSubmittedJobId = data.queue_id || "";
        if (!queueUserToggled && $("queuePanel")?.dataset.expanded !== "true") {
          queueAutoOpened = true;
          setQueueExpanded(true);
        }
        loadQueue();
        pollSubmitJob(data.id);
      } catch (err) {
        submitInFlight = false;
        resetSubmitBtn();
        setSubmitStatus("Submission failed (" + esc(err.message) + ").", "bad");
        showToast("Submission failed", err.message, "FAIL");
      }
    }
    $("submitBtn").addEventListener("click", submitRepo);
    $("submitRepo").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); submitRepo(); }
    });

    // Live Validator Queue monitor (GET /api/queue): in-place DOM reconciliation (preserves keyboard
    // focus and CSS sector transitions), out-of-order response guard, and quiet transition-only a11y status.
    const QUEUE_SOURCES = {
      web: "web", refresh: "refresh", "auto-refresh": "auto", dispute: "dispute", chat: "chat !v"
    };
    const QUEUE_RECENT_PREVIEW = 3;
    const QUEUE_GROUP_ORDER = ["running", "queued", "recent"];
    const QUEUE_FETCH_TIMEOUT_MS = 12000;
    let queuePollTimer = null;
    let queueTickTimer = null;
    let queueUserToggled = false;
    let queueAutoOpened = false;
    let visitorSubmittedPrivateId = "";
    let visitorSubmittedJobId = "";
    let queueShowAllRecent = false;
    let queueLastActiveIds = new Set();
    let queueLastKnownState = new Map(); // id -> { status, display_repo }
    let queueClockOffsetMs = 0;
    let queueLastUpdatedAt = 0;
    let queueLastData = null;
    let queueWasActive = false;
    let queueHadError = false;
    let queueFetchSeq = 0;
    let queueAbort = null;
    let queueLastReloadMs = 0;

    function reloadBuildsOnce() {
      const now = Date.now();
      if (now - queueLastReloadMs < 1500) return;
      queueLastReloadMs = now;
      loadBuilds();
    }
    function fmtDuration(secs) {
      const s = Math.max(0, Math.floor(Number(secs) || 0));
      const m = Math.floor(s / 60);
      const r = s % 60;
      return m > 0 ? `${m}m ${String(r).padStart(2, "0")}s` : `${r}s`;
    }
    function fmtClock(tsMs) {
      if (!tsMs) return "";
      const d = new Date(tsMs);
      return [d.getHours(), d.getMinutes(), d.getSeconds()].map((n) => String(n).padStart(2, "0")).join(":");
    }
    function announceQueue(msg) {
      const el = $("queueAnnounce");
      if (!el || !msg) return;
      if (el.textContent !== msg) el.textContent = msg;
    }
    function setQueueExpanded(open) {
      const panel = $("queuePanel");
      const btn = $("queueToggleBtn");
      const lbl = $("queueToggleLabel");
      const wrap = $("queueBodyWrap");
      if (!panel || !btn) return;
      const isOpen = Boolean(open);
      if (!isOpen && wrap && wrap.contains(document.activeElement)) {
        btn.focus();
      }
      panel.dataset.expanded = String(isOpen);
      btn.setAttribute("aria-expanded", String(isOpen));
      if (lbl) lbl.textContent = isOpen ? "Hide" : "Details";
      if (wrap) wrap.inert = !isOpen;
    }
    function safeReportHref(url, repoKey) {
      const raw = String(url || "");
      if (raw.startsWith("/report/")) return raw;
      return repoKey ? reportPath(repoKey) : "";
    }
    function queueSourceTag(src) {
      return QUEUE_SOURCES[src] || src || "web";
    }
    function stopQueueTicker() {
      if (queueTickTimer) {
        clearInterval(queueTickTimer);
        queueTickTimer = null;
      }
    }

    function ensureQueueGroup(bodyEl, name, headingText) {
      let group = bodyEl.querySelector(`:scope > [data-q-group="${name}"]`);
      if (!group) {
        group = document.createElement("div");
        group.className = "q-group";
        group.dataset.qGroup = name;
        group.innerHTML = `<div class="q-group-head"><span class="q-group-title"></span></div><div class="q-list"></div>`;
        // Insert new groups in canonical order (running -> queued -> recent) without moving existing groups.
        const myIdx = QUEUE_GROUP_ORDER.indexOf(name);
        let beforeNode = null;
        for (let i = myIdx + 1; i < QUEUE_GROUP_ORDER.length; i++) {
          const nextG = bodyEl.querySelector(`:scope > [data-q-group="${QUEUE_GROUP_ORDER[i]}"]`);
          if (nextG) { beforeNode = nextG; break; }
        }
        bodyEl.insertBefore(group, beforeNode);
      }
      const titleEl = group.querySelector(".q-group-title");
      if (titleEl && titleEl.textContent !== headingText) titleEl.textContent = headingText;
      return group;
    }

    function reconcileList(listEl, items, createRow, updateRow) {
      const existing = new Map();
      Array.from(listEl.children).forEach((el) => {
        if (el.dataset && el.dataset.jobId) existing.set(el.dataset.jobId, el);
        else el.remove();
      });
      const keepIds = new Set(items.map((item) => String(item.id || "")));
      existing.forEach((el, id) => {
        if (!keepIds.has(id)) {
          el.remove();
          existing.delete(id);
        }
      });
      items.forEach((item, idx) => {
        const id = String(item.id || "");
        let row = existing.get(id);
        if (!row) {
          row = createRow(item, idx);
          row.dataset.jobId = id;
        }
        updateRow(row, item, idx);
        const curAtIdx = listEl.children[idx];
        if (curAtIdx !== row) listEl.insertBefore(row, curAtIdx || null);
      });
    }

    function createRunningRow(j) {
      const total = Math.max(1, Number(j.stage_total) || 8);
      const segs = Array.from({ length: total }, () => '<span class="q-seg"></span>').join("");
      const row = document.createElement("div");
      row.className = "q-row";
      row.innerHTML = `
        <div class="q-row-top">
          <div class="q-row-id">
            <span class="q-repo">${esc(j.display_repo)}</span>
            <span class="q-src">${esc(queueSourceTag(j.source))}</span>
          </div>
          <div class="q-metrics num">
            <span class="q-step"></span>
            <span data-q-timer="elapsed"></span>
          </div>
        </div>
        <div class="q-stage"></div>
        <div class="q-sectors" role="progressbar" aria-valuemin="0" aria-valuemax="${total}">${segs}</div>`;
      return row;
    }
    function updateRunningRow(row, j) {
      const total = Math.max(1, Number(j.stage_total) || 8);
      const idx = Math.max(1, Math.min(total, Number(j.stage_index) || 1));
      const stage = j.stage || "Scanning repository";
      const startEpoch = Number(j.started_at || j.created_at || 0);
      const elapsed = has(j.elapsed_seconds) ? j.elapsed_seconds : 0;

      const repoEl = row.querySelector(".q-repo");
      if (repoEl && repoEl.textContent !== j.display_repo) repoEl.textContent = j.display_repo;
      const stepEl = row.querySelector(".q-step");
      const stepLabel = `Step ${idx}/${total}`;
      if (stepEl && stepEl.textContent !== stepLabel) stepEl.textContent = stepLabel;
      const stageEl = row.querySelector(".q-stage");
      if (stageEl && stageEl.textContent !== stage) stageEl.textContent = stage;
      const timerEl = row.querySelector("[data-q-timer]");
      if (timerEl) {
        timerEl.dataset.since = String(startEpoch);
        const dur = fmtDuration(elapsed);
        if (timerEl.textContent !== dur) timerEl.textContent = dur;
      }
      const bar = row.querySelector(".q-sectors");
      if (bar) {
        bar.setAttribute("aria-label", `Validation progress for ${j.display_repo}`);
        bar.setAttribute("aria-valuenow", String(idx));
        bar.setAttribute("aria-valuetext", `Step ${idx} of ${total}: ${stage}`);
        const segEls = bar.children;
        for (let i = 0; i < segEls.length; i++) {
          const stepNum = i + 1;
          segEls[i].classList.toggle("is-done", stepNum < idx);
          segEls[i].classList.toggle("is-cur", stepNum === idx);
        }
      }
    }

    function createQueuedRow(j) {
      const row = document.createElement("div");
      row.className = "q-row";
      row.innerHTML = `
        <div class="q-row-top">
          <div class="q-row-id">
            <span class="q-pos num"></span>
            <span class="q-repo">${esc(j.display_repo)}</span>
            <span class="q-src">${esc(queueSourceTag(j.source))}</span>
          </div>
          <div class="q-metrics num"><span data-q-timer="wait"></span></div>
        </div>`;
      return row;
    }
    function updateQueuedRow(row, j, idx) {
      const pos = j.queue_position || (idx + 1);
      const posEl = row.querySelector(".q-pos");
      const posTxt = `#${pos}`;
      if (posEl && posEl.textContent !== posTxt) posEl.textContent = posTxt;
      const timerEl = row.querySelector("[data-q-timer]");
      if (timerEl) {
        timerEl.dataset.since = String(Number(j.created_at || 0));
        const waitTxt = fmtDuration(has(j.wait_seconds) ? j.wait_seconds : 0);
        if (timerEl.textContent !== waitTxt) timerEl.textContent = waitTxt;
      }
    }

    function createRecentRow(j) {
      const href = j.status === "done" ? safeReportHref(j.report_url, j.repo_key) : "";
      const repoEl = href
        ? `<a class="q-repo" href="${esc(href)}">${esc(j.display_repo)}<span aria-hidden="true"> →</span></a>`
        : `<span class="q-repo">${esc(j.display_repo)}</span>`;
      const statusEl = j.status === "error"
        ? `<span class="badge t-FAIL">ERROR</span>`
        : badge(j.verdict || "OTHER");
      const errRow = j.status === "error" && j.error
        ? `<div class="q-err">${esc(j.error)}</div>`
        : "";
      const row = document.createElement("div");
      row.className = "q-row";
      row.innerHTML = `
        <div class="q-row-top">
          <div class="q-row-id">
            ${statusEl}
            ${repoEl}
            <span class="q-src">${esc(queueSourceTag(j.source))}</span>
          </div>
          <div class="q-metrics num"><span class="q-age"></span></div>
        </div>
        ${errRow}`;
      return row;
    }
    function updateRecentRow(row, j) {
      const dur = has(j.duration_seconds) ? `${fmtDuration(j.duration_seconds)} · ` : "";
      const finAgo = ago(j.finished_at || j.created_at);
      const ageEl = row.querySelector(".q-age");
      const txt = dur + finAgo;
      if (ageEl && ageEl.textContent !== txt) ageEl.textContent = txt;
    }

    function renderQueueBody(data) {
      const bodyEl = $("queueBody");
      if (!bodyEl) return;
      const running = Array.isArray(data.running) ? data.running : [];
      const queued = Array.isArray(data.queued) ? data.queued : [];
      const recent = Array.isArray(data.recent) ? data.recent : [];

      // Clear any stale/error banner once live data succeeds, preserving focus if Retry was focused.
      const staleEl = bodyEl.querySelector(':scope > [data-q-group="stale"]');
      if (staleEl) {
        if (staleEl.contains(document.activeElement)) $("queueToggleBtn")?.focus();
        staleEl.remove();
      }

      const wantEmpty = running.length === 0 && queued.length === 0 && recent.length === 0;
      if (wantEmpty) {
        ["running", "queued", "recent"].forEach((g) => bodyEl.querySelector(`:scope > [data-q-group="${g}"]`)?.remove());
        if (!bodyEl.querySelector(':scope > [data-q-group="empty"]')) {
          const empty = document.createElement("div");
          empty.className = "q-idle";
          empty.dataset.qGroup = "empty";
          empty.innerHTML = `
            <div><span class="q-idle-lead">No scans in flight.</span> Submissions from the site and chat (<code>!v</code>) appear here live.</div>
            <button class="btn" id="queueSubmitCta" type="button">Validate repo</button>`;
          bodyEl.appendChild(empty);
        }
        return;
      }

      bodyEl.querySelector(':scope > [data-q-group="empty"]')?.remove();

      if (running.length > 0) {
        const g = ensureQueueGroup(bodyEl, "running", `Active (${running.length})`);
        reconcileList(g.querySelector(".q-list"), running, createRunningRow, updateRunningRow);
      } else {
        bodyEl.querySelector(':scope > [data-q-group="running"]')?.remove();
      }

      if (queued.length > 0) {
        const g = ensureQueueGroup(bodyEl, "queued", `Queued (${queued.length})`);
        reconcileList(g.querySelector(".q-list"), queued, createQueuedRow, updateQueuedRow);
      } else {
        bodyEl.querySelector(':scope > [data-q-group="queued"]')?.remove();
      }

      if (recent.length > 0) {
        const g = ensureQueueGroup(bodyEl, "recent", `Recent (${recent.length})`);
        const shown = queueShowAllRecent ? recent : recent.slice(0, QUEUE_RECENT_PREVIEW);
        reconcileList(g.querySelector(".q-list"), shown, createRecentRow, updateRecentRow);
        let moreWrap = g.querySelector(".q-more-wrap");
        if (recent.length > QUEUE_RECENT_PREVIEW) {
          if (!moreWrap) {
            moreWrap = document.createElement("div");
            moreWrap.className = "q-more-wrap";
            moreWrap.innerHTML = `<button class="btn btn-ghost q-more-btn" id="queueShowAllBtn" type="button"></button>`;
            g.appendChild(moreWrap);
          }
          const btn = moreWrap.querySelector("#queueShowAllBtn");
          const label = queueShowAllRecent ? "Show fewer" : `Show all (${recent.length})`;
          if (btn && btn.textContent !== label) btn.textContent = label;
        } else if (moreWrap) {
          moreWrap.remove();
        }
      } else {
        bodyEl.querySelector(':scope > [data-q-group="recent"]')?.remove();
      }
    }

    function renderQueue(data) {
      const panel = $("queuePanel");
      const slotsEl = $("queueSlots");
      const summaryEl = $("queueSummary");
      if (!panel || !slotsEl || !summaryEl) return false;

      const maxC = Math.max(1, Number(data.max_concurrent) || 2);
      const running = Array.isArray(data.running) ? data.running : [];
      const queued = Array.isArray(data.queued) ? data.queued : [];
      const recent = Array.isArray(data.recent) ? data.recent : [];
      const workerActive = has(data.worker_active_count)
        ? Math.min(maxC, Math.max(0, Number(data.worker_active_count)))
        : Math.min(maxC, running.filter((j) => j.uses_worker_slot !== false).length);
      const extActive = has(data.external_active_count)
        ? Math.max(0, Number(data.external_active_count))
        : Math.max(0, running.length - workerActive);
      const active = running.length > 0 || queued.length > 0;
      if (data.server_time) {
        queueClockOffsetMs = (Number(data.server_time) * 1000) - Date.now();
      }
      queueLastUpdatedAt = Date.now();
      queueLastData = data;
      queueWasActive = active;

      panel.dataset.active = String(active);
      panel.dataset.error = "false";

      // Worker slot indicator pips: strictly semaphore-backed slots so the badge stays compact at 320-360px.
      const pips = Array.from({ length: maxC }, (_, i) =>
        `<span class="q-pip${i < workerActive ? " busy" : ""}" aria-hidden="true"></span>`
      ).join("");
      slotsEl.innerHTML = `${pips}<span>${workerActive}/${maxC}</span>`;
      const slotAria = `${workerActive} of ${maxC} workers active` + (extActive > 0 ? `, plus ${plural(extActive, "chat scan")}` : "");
      slotsEl.setAttribute("aria-label", slotAria);

      // Summary bar copy (visual only — polite announcements happen strictly on state transitions).
      const chatSuffix = extActive > 0 ? ` · ${extActive} chat` : "";
      if (running.length > 0) {
        const lead = running[0];
        const extra = running.length > 1 ? ` + ${running.length - 1} more` : "";
        const qPart = queued.length > 0 ? ` · ${queued.length} queued` : "";
        const total = Math.max(1, Number(lead.stage_total) || 8);
        const idx = Math.max(1, Math.min(total, Number(lead.stage_index) || 1));
        const stageText = lead.stage ? ` — ${esc(lead.stage)}` : "";
        summaryEl.innerHTML = `Scanning <strong>${esc(lead.display_repo)}</strong>${extra}${stageText} <span class="num">(${idx}/${total})</span>${esc(qPart + chatSuffix)}`;
      } else if (queued.length > 0) {
        summaryEl.innerHTML = `<strong>${esc(plural(queued.length, "scan"))}</strong> queued${esc(chatSuffix)}`;
      } else if (recent.length > 0) {
        const latest = recent[0];
        summaryEl.innerHTML = `Idle · Last: <strong>${esc(latest.display_repo)}</strong> (${esc(latest.status === "error" ? "Error" : (latest.verdict || "Done"))}, ${esc(ago(latest.finished_at || latest.created_at))})`;
      } else {
        summaryEl.textContent = `Idle · ${plural(maxC, "worker")} ready`;
      }

      // Reconcile expanded body DOM in place (no focus loss, smooth CSS transitions).
      renderQueueBody(data);

      // Quiet transition announcements for screen readers (only on start, finish, fail, or recovery).
      const announcements = [];
      if (queueHadError) {
        queueHadError = false;
        announcements.push("Validator queue connection restored.");
      }
      const nextState = new Map();
      [...running, ...queued, ...recent].forEach((j) => {
        const id = String(j.id || "");
        nextState.set(id, { status: j.status, display_repo: j.display_repo });
        const prev = queueLastKnownState.get(id);
        if (!prev && j.status === "running" && queueLastKnownState.size > 0) {
          announcements.push(`Scan started for ${j.display_repo}.`);
        } else if (prev && prev.status !== j.status) {
          if (j.status === "done") announcements.push(`Scan finished for ${j.display_repo}: ${j.verdict || "complete"}.`);
          else if (j.status === "error") announcements.push(`Scan failed for ${j.display_repo}.`);
        }
      });
      queueLastKnownState = nextState;
      if (announcements.length) announceQueue(announcements[announcements.length - 1]);

      // Collapse automatically when this visitor's submitted job finishes (unless user toggled manually).
      if (visitorSubmittedJobId) {
        const stillInFlight = running.some((j) => j.id === visitorSubmittedJobId) || queued.some((j) => j.id === visitorSubmittedJobId);
        if (!stillInFlight) {
          visitorSubmittedJobId = "";
          visitorSubmittedPrivateId = "";
          if (queueAutoOpened && !queueUserToggled) setQueueExpanded(false);
          queueAutoOpened = false;
        }
      }

      // Detect active -> finished transitions so the main ledger table refreshes once.
      const currentActiveIds = new Set([...running.map((j) => j.id), ...queued.map((j) => j.id)]);
      const completedFromActive = Array.from(queueLastActiveIds).some((id) => !currentActiveIds.has(id));
      queueLastActiveIds = currentActiveIds;
      if (completedFromActive) reloadBuildsOnce();

      // Tick elapsed/wait timers client-side every 1s only while active jobs exist.
      if (active && !queueTickTimer) {
        queueTickTimer = setInterval(tickQueueTimers, 1000);
      } else if (!active) {
        stopQueueTicker();
      }
      return active;
    }

    function renderQueueError() {
      const panel = $("queuePanel");
      const summaryEl = $("queueSummary");
      const bodyEl = $("queueBody");
      stopQueueTicker();
      if (panel) {
        panel.dataset.active = "false";
        panel.dataset.error = "true";
      }
      const stamp = queueLastUpdatedAt ? ` · Last updated ${fmtClock(queueLastUpdatedAt)}` : "";
      if (summaryEl) summaryEl.textContent = `Queue telemetry unavailable${stamp}`;
      if (!queueHadError) {
        queueHadError = true;
        announceQueue("Validator queue telemetry is temporarily unavailable.");
      }
      if (!bodyEl) return;
      let staleEl = bodyEl.querySelector(':scope > [data-q-group="stale"]');
      const msg = queueLastData
        ? `Showing last known queue state${stamp}.`
        : "Could not reach the validator queue right now.";
      if (!staleEl) {
        staleEl = document.createElement("div");
        staleEl.className = "q-stale";
        staleEl.dataset.qGroup = "stale";
        staleEl.innerHTML = `<span class="q-stale-msg"></span><button class="btn" id="queueRetryBtn" type="button">Retry</button>`;
        bodyEl.prepend(staleEl);
      }
      const msgEl = staleEl.querySelector(".q-stale-msg");
      if (msgEl && msgEl.textContent !== msg) msgEl.textContent = msg;
    }

    function tickQueueTimers() {
      const nowSecs = Math.floor((Date.now() + queueClockOffsetMs) / 1000);
      document.querySelectorAll("[data-q-timer]").forEach((el) => {
        const since = Number(el.dataset.since || 0);
        if (since > 0) el.textContent = fmtDuration(Math.max(0, nowSecs - since));
      });
    }

    function scheduleQueuePoll(delayMs) {
      if (queuePollTimer) { clearTimeout(queuePollTimer); queuePollTimer = null; }
      if (typeof document !== "undefined" && document.hidden) return;
      queuePollTimer = setTimeout(loadQueue, delayMs);
    }

    async function loadQueue() {
      if (queuePollTimer) { clearTimeout(queuePollTimer); queuePollTimer = null; }
      const seq = ++queueFetchSeq;
      if (queueAbort) {
        try { queueAbort.abort(); } catch { /* ignore */ }
      }
      const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
      queueAbort = ctrl;
      let timedOut = false;
      let timeoutId = null;
      if (ctrl) {
        timeoutId = setTimeout(() => { timedOut = true; try { ctrl.abort(); } catch { /* ignore */ } }, QUEUE_FETCH_TIMEOUT_MS);
      }
      let nextDelay = 20000;
      try {
        const opts = { cache: "no-store" };
        if (ctrl) opts.signal = ctrl.signal;
        const res = await fetch("/api/queue", opts);
        if (seq !== queueFetchSeq) return;
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        if (seq !== queueFetchSeq) return;
        const active = Boolean(renderQueue(data));
        nextDelay = active ? 3500 : 20000;
      } catch (err) {
        if (err && err.name === "AbortError" && !timedOut) return;
        if (seq !== queueFetchSeq) return;
        renderQueueError();
        nextDelay = queueWasActive ? 6000 : 20000;
      } finally {
        if (timeoutId) clearTimeout(timeoutId);
        if (seq === queueFetchSeq) {
          if (queueAbort === ctrl) queueAbort = null;
          scheduleQueuePoll(nextDelay);
        }
      }
    }

    $("queueToggleBtn").addEventListener("click", () => {
      const panel = $("queuePanel");
      const next = panel.dataset.expanded !== "true";
      queueUserToggled = true;
      setQueueExpanded(next);
    });
    $("queueBody").addEventListener("click", (ev) => {
      if (ev.target.closest("#queueSubmitCta")) {
        setDrawer("submitDrawer", "toggleSubmitBtn", true);
      } else if (ev.target.closest("#queueShowAllBtn")) {
        queueShowAllRecent = !queueShowAllRecent;
        if (queueLastData) renderQueueBody(queueLastData);
      } else if (ev.target.closest("#queueRetryBtn")) {
        loadQueue();
      }
    });
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) loadQueue();
      else {
        if (queuePollTimer) { clearTimeout(queuePollTimer); queuePollTimer = null; }
        stopQueueTicker();
      }
    });

    mountThemeToggle();
    readFilters();
    loadBuilds();
    loadQueue();
  </script>
</body>
</html>
""")


_REPORT_HTML = _compose(r"""<!doctype html>
<html lang="en">
<head>
  <!--HEAD_SHARED-->
  <title>__PAGE_TITLE__</title>
  <meta name="description" content="__PAGE_DESC__" />
  <link rel="canonical" href="__PAGE_URL__" />
  <meta property="og:type" content="article" />
  <meta property="og:site_name" content="AXION Validator" />
  <meta property="og:title" content="__PAGE_TITLE__" />
  <meta property="og:description" content="__PAGE_DESC__" />
  <meta property="og:url" content="__PAGE_URL__" />
  <meta name="twitter:card" content="summary" />
  <style>
    /*CSS_SHARED*/

    a { color: var(--novel); text-decoration-thickness: 1px; text-underline-offset: 3px; }
    h1, h2 { font-family: var(--display); font-weight: 800; }
    ul, ol { margin: 0; padding-left: 20px; }
    .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 24px 56px; }

    .topbar {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px;
      padding-bottom: 18px; border-bottom: 1px solid var(--rule); margin-bottom: 24px;
    }
    .brand-mini { display: inline-flex; align-items: center; gap: 10px; min-height: 44px; color: var(--ink); text-decoration: none; }
    .brand-mini .ax-mark { width: 28px; height: 28px; }
    .brand-mini .word { font-family: var(--display); font-size: 1.35rem; font-weight: 800; letter-spacing: 0.22em; }

    .hero { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 16px 24px; margin-bottom: 24px; }
    .hero > div:first-child { flex: 1 1 320px; min-width: 0; }
    .hero h1 { margin: 0; font-size: clamp(1.9rem, 1.4rem + 1.8vw, 2.6rem); letter-spacing: 0.03em; line-height: 1.05; overflow-wrap: anywhere; }
    .hero h1 a { color: var(--ink); text-decoration-color: var(--rule-strong); }
    .hero h1 a:hover { color: var(--signal); }
    .hero-meta { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 12px; }
    .hero-actions { display: flex; flex-wrap: wrap; gap: 8px; }
    .chip {
      font: 550 0.76rem/1.4 var(--sans); padding: 2px 8px; border-radius: 4px; overflow-wrap: anywhere;
      background: var(--surface-soft); color: var(--muted);
    }
    code.chip { font-family: var(--mono); }

    .scores { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 20px; }
    .score-card {
      background: var(--panel); border: 1px solid var(--rule-soft); border-radius: 8px; padding: 18px 20px;
    }
    .score-card h2 { margin: 0; font: 600 0.84rem/1.4 var(--sans); color: var(--muted); }
    .score-card .val { margin: 6px 0 10px; font-family: var(--display); font-size: 2.3rem; font-weight: 800; line-height: 1.1; color: var(--c); }
    .score-card .val.na { color: var(--muted); }
    .score-card .note { margin: 10px 0 0; font-size: 0.8125rem; color: var(--muted); }
    .track { position: relative; height: 7px; background: var(--well); border-radius: 99px; }
    .track i { display: block; height: 100%; width: var(--v); background: var(--c); border-radius: 99px; }
    /* Risk is a needle, not a fill: a low value must not look like an empty score. */
    .track.needle i { position: absolute; top: -4px; left: clamp(0px, calc(var(--v) - 2px), calc(100% - 4px)); width: 4px; height: 15px; border-radius: 1px; box-shadow: 0 0 0 2px var(--panel); }

    .takeaway {
      background: var(--panel); border: 1px solid var(--rule-soft); border-left: 3px solid var(--signal);
      border-radius: 8px; padding: 18px 22px; margin-bottom: 20px;
    }
    .takeaway h2 { margin: 0 0 10px; font-family: var(--sans); font-size: 1rem; font-weight: 700; }
    .takeaway ul { color: var(--muted); max-width: 90ch; }
    .takeaway li { margin-bottom: 6px; }
    .takeaway strong { color: var(--ink); }

    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 0 16px; }
    .panel {
      min-width: 0; background: var(--panel); border: 1px solid var(--rule-soft); border-radius: 8px;
      padding: 20px 22px; margin-bottom: 20px;
    }
    .panel h2 {
      margin: 0 0 14px; font-family: var(--sans); font-size: 1.02rem; font-weight: 700; letter-spacing: 0.01em;
      display: flex; justify-content: space-between; align-items: baseline; gap: 12px;
      padding-bottom: 10px; border-bottom: 1px solid var(--rule-soft);
    }
    .panel h2 .cnt { font-family: var(--mono); font-size: 0.82rem; font-weight: 600; color: var(--muted); }
    .panel > p { margin: 0; }
    .facts { display: grid; grid-template-columns: 130px 1fr; gap: 9px 14px; margin: 0; font-size: 0.88rem; }
    .facts dt { color: var(--muted); }
    .facts dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
    .lineage { margin-bottom: 12px; color: var(--muted); overflow-wrap: anywhere; }

    /* Clean 4-row Platform & Hardware Compatibility matrix (replaces border-stuffed pill cards). */
    .compat-grid { display: grid; gap: 0; }
    .compat-row {
      display: grid; grid-template-columns: 170px 1fr; gap: 10px 18px; align-items: baseline;
      padding: 12px 0; border-bottom: 1px solid var(--rule-soft);
    }
    .compat-row:first-child { padding-top: 2px; }
    .compat-row:last-child { border-bottom: 0; padding-bottom: 0; }
    .compat-label { font-size: 0.84rem; font-weight: 600; color: var(--muted); }
    .compat-vals { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 16px; min-width: 0; font-size: 0.88rem; color: var(--ink); }
    .compat-entry { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
    .compat-entry small { color: var(--muted); font-size: 0.8rem; }
    .compat-entry.off { color: var(--muted); }
    .compat-apis { display: inline-flex; flex-wrap: wrap; gap: 6px; margin-left: 4px; }
    .compat-sub { width: 100%; font-size: 0.82rem; color: var(--muted); line-height: 1.5; margin-top: 3px; }
    .compat-ev { width: 100%; font-family: var(--mono); font-size: 0.75rem; color: var(--muted); overflow-wrap: anywhere; margin-top: 2px; }
    @media (max-width: 640px) {
      .compat-row { grid-template-columns: 1fr; gap: 4px; }
    }

    /* Formatted Markdown prose */
    .md { max-width: 80ch; color: var(--muted); line-height: 1.6; overflow-wrap: anywhere; }
    .md > :first-child { margin-top: 0; }
    .md > :last-child { margin-bottom: 0; }
    .md h3, .md h4 { margin: 18px 0 8px; font-family: var(--display); letter-spacing: 0.05em; color: var(--ink); }
    .md h3 { font-size: 1.15rem; text-transform: uppercase; }
    .md h4 { font-size: 1.05rem; }
    .md p { margin: 0 0 10px; white-space: pre-line; } /* Chat-style text: a single newline is a line break. */
    .md strong { color: var(--ink); }
    .md ul, .md ol { margin: 6px 0 12px; }
    .md li { margin-bottom: 8px; white-space: pre-line; }
    .md li > :is(p, pre):last-child { margin-bottom: 0; }
    .md blockquote { margin: 0 0 12px; padding-left: 14px; border-left: 2px solid var(--rule-strong); }
    .md hr { border: 0; border-top: 1px solid var(--rule); margin: 16px 0; }
    .md code, .item-detail code {
      background: var(--well); border: 1px solid var(--rule); padding: 1px 5px; border-radius: 3px;
      font-size: 0.84em; color: var(--ink);
    }
    .md pre code { background: none; border: 0; padding: 0; font-size: inherit; }

    .over-row { display: flex; justify-content: space-between; align-items: center; gap: 14px; padding: 10px 0; border-bottom: 1px solid var(--rule); }
    .over-row:last-child { border-bottom: 0; }
    .over-row b { color: var(--novel); }
    .comp-box {
      display: grid; grid-template-columns: 164px minmax(200px, 260px) minmax(0, 1fr); gap: 24px; align-items: start;
      padding: 18px 20px; margin-bottom: 14px; background: var(--surface-soft); border-radius: 6px;
      overflow: hidden;
    }
    .comp-lineage, .comp-meta { min-width: 0; width: 100%; }
    .donut-col { display: flex; flex-direction: column; align-items: center; gap: 10px; }
    .donut-wrap { position: relative; width: 148px; height: 148px; }
    .donut-wrap svg { display: block; width: 148px; height: 148px; transform: rotate(-90deg); overflow: visible; }
    @keyframes donutEnter { from { opacity: 0; transform: rotate(-108deg) scale(0.92); } to { opacity: 1; transform: rotate(-90deg) scale(1); } }
    @media (prefers-reduced-motion: no-preference) {
      .donut-wrap svg { animation: donutEnter 0.5s cubic-bezier(0.22, 1, 0.36, 1) both; }
    }
    .donut-seg { cursor: pointer; transition: stroke-width 0.14s ease, opacity 0.14s ease; }
    .donut-wrap.hovering .donut-seg { opacity: 0.35; }
    .donut-wrap.hovering .donut-seg.active { opacity: 1; stroke-width: 22; }
    .donut-tip {
      width: 100%; min-height: 44px; padding: 7px 9px; border-radius: 6px;
      background: var(--well);
      font-size: 0.74rem; line-height: 1.4; color: var(--muted); text-align: center;
    }
    .donut-tip strong { display: block; color: var(--ink); font-size: 0.78rem; }
    .dna-list li { min-width: 0; padding: 4px 6px; margin: 0; border-radius: 4px; cursor: pointer; transition: background 0.12s ease; box-sizing: border-box; }
    .dna-list li.active, .dna-list li:hover { background: var(--hover); }
    .rel-head { font-size: 0.8rem; font-weight: 600; color: var(--muted); margin: 14px 0 6px; }
    .rel-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 9px 0; border-bottom: 1px solid var(--rule-soft); }
    .rel-row:last-child { border-bottom: 0; }
    .rel-name { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 7px; font-weight: 600; font-size: 0.88rem; }
    .rel-name a { color: var(--ink); text-decoration: none; }
    .rel-name a:hover { color: var(--novel); text-decoration: underline; }
    .rel-pct { font-family: var(--mono); font-weight: 700; color: var(--novel); white-space: nowrap; }
    .donut-center {
      position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center;
      text-align: center; pointer-events: none; padding: 0 18px;
    }
    .donut-center strong { font-family: var(--mono); font-size: 1.2rem; line-height: 1.1; color: var(--ink); }
    .donut-center span { font-size: 0.66rem; color: var(--muted); margin-top: 3px; max-width: 92px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .comp-meta { min-width: 0; }
    .comp-kicker {
      font-size: 0.78rem; font-weight: 650; color: var(--muted); margin: 0 0 8px;
    }
    /* Vertical top-down ancestry ladder: Core Root -> Branch -> ... -> Current Build */
    .pedigree { list-style: none; margin: 0 0 16px; padding: 0; min-width: 0; }
    .ped-step { position: relative; padding: 0 0 12px 22px; min-width: 0; overflow-wrap: anywhere; word-break: break-word; }
    .ped-step:last-child { padding-bottom: 0; }
    .ped-step::before {
      content: ""; position: absolute; left: 5px; top: 14px; bottom: 0;
      width: 2px; background: var(--rule-strong);
    }
    .ped-step:last-child::before { display: none; }
    .ped-dot {
      position: absolute; left: 0; top: 4px; width: 12px; height: 12px; border-radius: 50%;
      background: var(--ground); border: 2px solid var(--rule-strong);
    }
    .ped-step.cur .ped-dot { background: var(--signal); border-color: var(--signal); box-shadow: 0 0 0 3px color-mix(in srgb, var(--signal) 25%, transparent); }
    .ped-name { font-size: 0.86rem; font-weight: 600; color: var(--ink); overflow-wrap: anywhere; word-break: break-word; }
    .ped-step.cur .ped-name { font-weight: 700; }
    .ped-sub { font-family: var(--mono); font-size: 0.74rem; color: var(--muted); margin-left: 6px; overflow-wrap: anywhere; word-break: break-word; }
    .dna-list { list-style: none; padding: 0; margin: 0; display: grid; gap: 9px; font-size: 0.82rem; min-width: 0; width: 100%; }
    .dna-row-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 4px; min-width: 0; }
    .dna-row-top .num { flex: 0 0 auto; white-space: nowrap; }
    .comp-lbl { display: inline-flex; align-items: center; gap: 7px; flex: 1 1 auto; min-width: 0; overflow: hidden; color: var(--ink); font-weight: 600; }
    .comp-lbl > span:nth-child(2), .comp-lbl > a.comp-link { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; color: inherit; text-decoration: none; }
    .comp-lbl > a.comp-link:hover { color: var(--novel); text-decoration: underline; }
    .comp-dot { width: 10px; height: 10px; border-radius: 2px; flex: 0 0 auto; }
    .comp-role {
      font-size: 0.7rem; font-weight: 500; padding: 1px 6px; border-radius: 3px; white-space: nowrap;
      background: var(--ground); border: 1px solid var(--rule); color: var(--muted);
    }
    .comp-role.horiz { border-color: var(--signal); color: var(--ink); }
    .dna-track { height: 7px; width: 100%; border-radius: 99px; background: var(--ground); border: 1px solid var(--rule); overflow: hidden; }
    .dna-fill { display: block; height: 100%; border-radius: 99px; }
    .forensic-btn {
      font-family: var(--mono); font-size: 0.68rem; font-weight: 600; padding: 1px 7px; border-radius: 3px;
      background: var(--well); border: 1px solid var(--rule); color: var(--muted); cursor: pointer;
      white-space: nowrap; flex: 0 0 auto; transition: border-color 0.12s ease, color 0.12s ease;
    }
    .forensic-btn:hover, .forensic-btn.open { border-color: var(--novel); color: var(--ink); }
    .forensic-panel {
      margin-top: 12px; padding: 14px 16px; border-radius: 6px; background: var(--ground);
      border: 1px solid var(--rule-strong); font-size: 0.8rem; color: var(--muted);
    }
    .forensic-panel[hidden] { display: none; }
    .forensic-head {
      display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
      margin-bottom: 10px; color: var(--ink); font-weight: 600;
    }
    .forensic-head-meta { display: inline-flex; align-items: center; gap: 10px; font-size: 0.74rem; color: var(--muted); font-weight: 500; }
    .forensic-table-wrap { overflow-x: auto; max-height: 360px; overflow-y: auto; }
    .forensic-table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 0.74rem; }
    .forensic-table th {
      text-align: left; font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.05em;
      color: var(--muted); padding: 6px 10px 6px 0; border-bottom: 1px solid var(--rule); white-space: nowrap;
    }
    .forensic-table td {
      padding: 6px 10px 6px 0; border-bottom: 1px solid var(--rule-soft); color: var(--ink); vertical-align: top;
    }
    .forensic-table tr:last-child td { border-bottom: 0; }
    .forensic-table td.num, .forensic-table th.num { text-align: right; white-space: nowrap; }
    .forensic-table td.path-cell { word-break: break-word; min-width: 180px; }
    .forensic-table td.muted-cell { color: var(--muted); white-space: nowrap; }
    @media (max-width: 820px) { .comp-box { grid-template-columns: 1fr; justify-items: stretch; } .donut-col { align-items: center; } }
    .comp-note { font-size: 0.76rem; color: var(--muted); margin: 10px 0 0; }
    @media (max-width: 560px) { .comp-box { grid-template-columns: 1fr; justify-items: center; } .comp-meta { width: 100%; } }
    .item-card {
      background: var(--surface-soft); padding: 12px 14px; margin-bottom: 10px; border-radius: 6px;
    }
    .item-card:last-child { margin-bottom: 0; }
    .item-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-weight: 600; font-size: 0.88rem; }
    .item-loc { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); margin-top: 4px; overflow-wrap: anywhere; }
    .item-detail { margin-top: 6px; font-size: 0.88rem; color: var(--muted); white-space: pre-line; overflow-wrap: anywhere; }
    .quote-box {
      margin: 8px 0 12px; padding: 10px 12px; background: var(--well);
      border-radius: 6px; font-size: 0.78rem; line-height: 1.55; color: var(--ink); white-space: pre-wrap; overflow-wrap: anywhere;
    }
    .item-card .quote-box { margin-bottom: 0; }
    .cost { color: var(--fail); font-family: var(--mono); font-size: 0.78rem; }

    .filter { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 14px; margin-bottom: 14px; }
    .filter input {
      flex: 0 1 340px; min-width: 0; min-height: 44px; padding: 0 12px; border-radius: 6px;
      border: 1px solid var(--rule-soft); background: var(--well); font-size: 0.875rem;
    }
    .filter input:hover { border-color: var(--rule-strong); }
    .filter input::placeholder { color: var(--muted); opacity: 1; }
    .filter p { margin: 0; font-size: 0.8125rem; color: var(--muted); }

    /* Report dispute drawer: tonal card matching index drawers, strict plain-text fields. */
    .dispute-card {
      background: var(--panel); border: 1px solid var(--rule-soft); border-top: 2px solid var(--signal);
      border-radius: 8px; padding: 16px 20px; margin-bottom: 20px;
    }
    .dispute-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
    .dispute-head h2 { margin: 0; font-family: var(--sans); font-size: 0.98rem; font-weight: 700; }
    .dispute-note { margin: 0 0 12px; font-size: 0.82rem; color: var(--muted); }
    .dispute-grid { display: grid; grid-template-columns: minmax(190px, 240px) 1fr; gap: 10px 14px; margin-bottom: 10px; }
    .dispute-field { display: grid; gap: 4px; }
    .dispute-field label { font-size: 0.78rem; font-weight: 600; color: var(--muted); }
    .dispute-field select, .dispute-field input, .dispute-field textarea {
      width: 100%; background: var(--well); border: 1px solid var(--rule-strong); border-radius: 6px;
      padding: 8px 11px; color: var(--ink); font: inherit; font-size: 0.86rem;
    }
    .dispute-field select, .dispute-field input { height: 42px; }
    .dispute-field input { font-family: var(--mono); font-size: 0.82rem; }
    .dispute-field textarea { min-height: 84px; resize: vertical; line-height: 1.45; }
    .dispute-field select:hover, .dispute-field input:hover, .dispute-field textarea:hover { border-color: var(--signal); }
    .dispute-hp { position: absolute; left: -9999px; width: 1px; height: 1px; opacity: 0; pointer-events: none; }
    .dispute-foot { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-top: 10px; }
    .dispute-cnt { font-family: var(--mono); font-size: 0.76rem; color: var(--muted); }
    .dispute-status { margin-top: 8px; font-size: 0.82rem; color: var(--muted); min-height: 1.2em; }
    .dispute-status.ok { color: var(--pass); }
    .dispute-status.bad { color: var(--fail); }
    @media (max-width: 640px) { .dispute-grid { grid-template-columns: 1fr; } }
    .cat-group { border-radius: 6px; background: var(--well); margin-bottom: 10px; }
    .cat-group summary {
      padding: 12px 16px; cursor: pointer; font-weight: 600; font-size: 0.9rem;
      display: flex; align-items: center; justify-content: space-between; gap: 12px; list-style: none;
    }
    .cat-group summary::-webkit-details-marker { display: none; }
    .cat-group summary::after { content: "▸"; color: var(--muted); font-size: 0.85rem; }
    .cat-group[open] summary::after { transform: rotate(90deg); color: var(--signal); }
    .cat-group summary .cat-meta { font-weight: 400; font-size: 0.8rem; color: var(--muted); margin-right: auto; margin-left: 10px; }
    .cat-group summary:hover { background: var(--hover); border-radius: 6px; }
    .cat-list { padding: 4px 12px 12px; }
    .more { width: 100%; margin-top: 10px; }
    .site-foot { padding-top: 18px; border-top: 1px solid var(--rule); font-size: 0.8125rem; color: var(--muted); }
    .site-foot p { margin: 0; max-width: 90ch; }

    @media (max-width: 780px) {
      .grid-2 { grid-template-columns: 1fr; }
      .wrap { padding: 20px 16px 40px; }
    }
    @media (max-width: 600px) {
      .scores { grid-template-columns: 1fr; gap: 10px; }
      .score-card { padding: 14px 16px; }
      .panel, .takeaway { padding: 16px; }
      .facts { grid-template-columns: 100px 1fr; }
      .filter input { flex-basis: 100%; font-size: 1rem; } /* 16px stops iOS zooming the page on focus. */
    }
  </style>
</head>
<body>
  <a class="skip" href="#app">Skip to report</a>
  <div class="wrap">
    <header>
      <nav class="topbar" aria-label="Site">
        <div class="hero-actions">
          <a class="btn" href="/">← All Validated Builds</a>
          <a class="btn" href="/compare">Compare</a>
          <a class="btn" href="/lineage">Genealogy</a>
        </div>
        <div class="hero-actions">
          <a class="brand-mini" href="/" aria-label="AXION Validator home">
            <!--MARK_SVG-->
            <span class="word">A<span class="ax-x">X</span>ION</span>
          </a>
          <!--THEME_BTN-->
        </div>
      </nav>
    </header>
    <main id="app" tabindex="-1">
      <noscript><h1>__PAGE_TITLE__</h1><p>__PAGE_DESC__</p><p>The full report needs JavaScript.</p></noscript>
    </main>
    <footer class="site-foot">
      <p>Automated, open-rubric check. A FAIL is a legal-exposure warning, not a judgment of engineering skill.</p>
    </footer>
  </div>

  <script id="reportData" type="application/json">__REPORT_JSON__</script>
  <script>
    /*JS_SHARED*/

    // Inline formatting. Works on raw text and escapes each literal run, so markup only ever comes
    // from here. `prose: false` is for machine-written text, where `**/*.dll` is a path, not bold.
    // No regex lookbehind: Safari before 16.4 rejects it as a syntax error and the page stays blank.
    function inlineMd(text, { prose = true, links = true } = {}) {
      const src = String(text ?? "");
      const token = /\\([\\`*_\[\]#>-])|(`+)([^`]|[^`][^]{0,2000}?[^`])\2(?!`)|\[([^\]\n]+)\]\(<?([^\s()<>]*(?:\([^\s()]*\)[^\s()<>]*)*)>?(?:\s+"[^"\n]*")?\)|(https?:\/\/[^\s<>"'`*]+)|(\*\*|__)(?=\S)([^]{0,2000}?[^\s\\])\7(?!\*)|([*_])(?=[^\s*_])([^]{0,2000}?[^\s\\])\9/g;
      let out = "", at = 0, m;
      while ((m = token.exec(src))) {
        const [all, escaped, , code, label, target, bare, , strong, , em] = m;
        const before = src.charAt(m.index - 1);
        const after = src.slice(m.index + all.length, m.index + all.length + 2);
        const literal = () => { token.lastIndex = m.index + 1; };
        const plainMd = escaped !== undefined || label !== undefined || strong !== undefined || em !== undefined;
        if (!prose && plainMd) { literal(); continue; }
        // Underscores and stars inside names (snake_case, __init__.py, 2*3*4) are not emphasis.
        if ((strong !== undefined || em !== undefined) && (/\w/.test(before) || /^(\w|[./(]\w|\(\))/.test(after))
          && (all[0] === "_" || em !== undefined)) { literal(); continue; }
        let html, end = m.index + all.length;
        if (escaped !== undefined) html = esc(escaped);
        else if (code !== undefined) html = `<code>${esc(/^ .*\S.* $/.test(code) ? code.slice(1, -1) : code)}</code>`;
        else if (label !== undefined) {
          const inner = inlineMd(label, { prose, links: false });
          html = links && safeUrl(target) ? extLink(target, inner) : inner;
        } else if (bare !== undefined) {
          // Sentence punctuation after a URL is not part of it.
          const url = bare.replace(/[.,;:!?)\]]+$/, "");
          end = m.index + url.length;
          html = links ? extLink(url, esc(url)) : esc(url);
        } else if (strong !== undefined) html = `<strong>${inlineMd(strong, { prose, links })}</strong>`;
        else html = `<em>${inlineMd(em, { prose, links })}</em>`;
        out += esc(src.slice(at, m.index)) + html;
        at = token.lastIndex = end;
      }
      return out + esc(src.slice(at));
    }

    // Block formatting: fences, headings, rules, quotes, nested lists and paragraphs.
    const ITEM = /^(\s*)([-*+](?=\s)|•|\d{1,9}[.)](?=\s))\s*(.*)$/;
    const FENCE = /^\s*(`{3,}|~{3,})[^`]*$/;
    const HEADING = /^\s{0,3}(#{1,6})\s+(.*?)[\s#]*$/;
    const HR = /^\s*([-*_])(?:\s*\1){2,}\s*$/;
    const QUOTE = /^\s*>\s?/;
    const startsBlock = (l) => [ITEM, FENCE, HEADING, HR, QUOTE].some((re) => re.test(l));
    const indentOf = (l) => l.length - l.trimStart().length;

    function mdBlocks(lines, depth = 0) {
      const out = [];
      const nested = depth < 6; // Bounds the recursion on hostile input such as ">>>>>>>>".
      let i = 0;
      while (i < lines.length) {
        const line = lines[i];
        let m;
        if (!line.trim()) { i++; continue; }
        if ((m = FENCE.exec(line))) {
          const mark = m[1], pad = indentOf(line), code = [];
          const closes = (l) => { const t = l.trim(); return t.length >= mark.length && t === mark[0].repeat(t.length); };
          for (i++; i < lines.length && !closes(lines[i]); i++) code.push(lines[i].slice(Math.min(pad, indentOf(lines[i]))));
          i++;
          out.push(`<pre class="quote-box"><code>${esc(code.join("\n"))}</code></pre>`);
        } else if ((m = HEADING.exec(line))) {
          const tag = m[1].length < 3 ? "h3" : "h4"; // The panel title above is the h2.
          out.push(`<${tag}>${inlineMd(m[2])}</${tag}>`);
          i++;
        } else if (HR.test(line)) {
          out.push("<hr>");
          i++;
        } else if (nested && QUOTE.test(line)) {
          const inner = [];
          for (; i < lines.length && QUOTE.test(lines[i]); i++) inner.push(lines[i].replace(QUOTE, ""));
          out.push(`<blockquote>${mdBlocks(inner, depth + 1)}</blockquote>`);
        } else if (nested && (m = ITEM.exec(line))) {
          const base = m[1].length, ordered = /\d/.test(m[2]), items = [];
          const sibling = (l) => { const x = ITEM.exec(l); return x && x[1].length <= base + 1 && /\d/.test(x[2]) === ordered && !HR.test(l) ? x : null; };
          while (i < lines.length) {
            const cur = lines[i], x = sibling(cur);
            if (x) items.push([x[3]]);
            else if (!cur.trim()) {
              // A blank line ends the list unless another item or an indented continuation follows.
              const next = lines.slice(i + 1).find((l) => l.trim());
              if (next === undefined || !(sibling(next) || indentOf(next) > base + 1)) break;
              items[items.length - 1].push("");
            } else if (indentOf(cur) > base + 1) items[items.length - 1].push(cur.slice(Math.min(indentOf(cur), base + 2)));
            else if (lines[i - 1].trim() && !startsBlock(cur)) items[items.length - 1].push(cur.trim());
            else break;
            i++;
          }
          const start = parseInt(m[2], 10);
          const open = ordered ? (start === 1 ? "<ol>" : `<ol start="${start}">`) : "<ul>";
          // A lone paragraph needs no <p> of its own inside the item.
          const body = items.map((it) => mdBlocks(it, depth + 1).replace(/^<p>([^]*?)<\/p>/, "$1"));
          out.push(`${open}${body.map((b) => `<li>${b}</li>`).join("")}${ordered ? "</ol>" : "</ul>"}`);
        } else {
          const para = [line.trim()];
          for (i++; i < lines.length && lines[i].trim() && !startsBlock(lines[i]); i++) para.push(lines[i].trim());
          out.push(`<p>${inlineMd(para.join("\n"))}</p>`);
        }
      }
      return out.join("");
    }
    const mdToHtml = (raw) => `<div class="md">${mdBlocks(String(raw ?? "").replace(/\r\n?/g, "\n").replace(/\t/g, "    ").split("\n"))}</div>`;

    const CATEGORIES = {
      dmca: "DMCA & Legal Exposure", parity: "Hardware Fidelity & Parity",
      framegen: "Frame-Gen & Upscaling", license: "License Hygiene", security: "Security & Trust"
    };
    const PAGE_SIZE = 50; // Findings added to the page at a time; some builds have several hundred.

    // `lead` and `body` are escaped here, so callers pass plain text.
    function takeaways(d, findings) {
      const points = [];
      const add = (lead, body) => points.push(`<li><strong>${esc(lead)}:</strong> ${esc(body)}</li>`);
      const count = (test) => findings.filter(test).length;
      const named = count((f) => f.max_risk);
      const files = count((f) => f.category === "dmca" && f.severity === "FAIL" && !f.max_risk);
      const tables = count((f) => f.category === "dmca" && f.severity === "WARN" && String(f.detail ?? "").toLowerCase().includes("bcpack"));
      const licences = count((f) => f.category === "license");
      if (has(d.fidelity) && d.fidelity >= 95) add(`Native visual fidelity (${d.fidelity}/100)`, "First-launch defaults stay faithful to console-level rendering.");
      else if (has(d.fidelity)) add(`Reduced default fidelity (${d.fidelity}/100)`, "First-launch settings lower visual quality — see Launch Default Settings or Findings below for quoted source lines.");
      if (named) add("DMCA takedown exposure (100)", `${plural(named, "reference")} to the commercial title found in repo metadata or source. Publishers automate GitHub takedown sweeps on title names (as seen in Take-Two's re3/reVC takedowns). Scrubbing title references from tracked files clears this trigger.`);
      if (files) add(`Tracked proprietary files (${files})`, "Shipping copyrighted binaries, archives, or keys is the most common DMCA takedown trigger (e.g. Lockpick_RCM, Yuzu). Requiring users to supply files locally eliminates this risk.");
      if (tables) add("Decode tables notice (WARN)", "Tracked BCPack tables carry Microsoft copyright risk. Switching to a user-supplied local install clears this warning.");
      if (d.dmca_risk === 0) add("Zero DMCA risk (0/100)", "Clean-room — no commercial title references or proprietary binaries detected.");
      if (licences) add(`License check (${licences})`, "Standard SPDX license file or dependency check raised a notice.");
      return points.join("");
    }

    const scoreCard = (label, val, cls, unit, note, needle) => `
      <div class="score-card ${cls}">
        <h2>${esc(label)}</h2>
        <p class="val${has(val) ? "" : " na"}">${has(val) ? odometerHtml(val, { suffix: unit }) : "N/A"}</p>
        ${has(val) ? `<div class="track${needle ? " needle" : ""} reveal-meter" style="--v:${pct(val)}%" aria-hidden="true"><i></i></div>` : ""}
        <p class="note">${esc(note)}</p>
      </div>`;
    const panel = (title, body, count) => body
      ? `<section class="panel"><h2>${esc(title)}${has(count) ? ` <span class="cnt">${esc(count)}</span>` : ""}</h2>${body}</section>` : "";

    function reportHtml(d, findings) {
      const facts = [
        ["Ledger key", d.repo_key, 1],
        ["Host", d.host, 1],
        ["Branch", d.branch || "default", 1],
        ["Commit", d.head_sha || "Not recorded", 1],
        ["License", !d.license || d.license === "NONE" ? "None detected" : d.license, 1],
        ["Validated", d.last_validated_at ? `${fmtDate(d.last_validated_at)} UTC (${plural(d.validation_count || 0, "run")})` : "Never"],
        ["Files", has(d.files_scanned) ? `${d.files_scanned} scanned · ${d.source_files} source` : "Not recorded", 1],
        ["Release builds", (d.release_provenance && d.release_provenance.label) || ""],
        ["Resolved source", d.resolved_source || "", 1],
        ["Mirrors", (d.mirrors || []).length ? d.mirrors.map((m) => m.repo_key).join(", ") : "", 1],
        ["Name scan", d.name_scan_complete === false ? "Partial (some files unreadable)" : ""]
      ].filter((f) => f[1]);
      const move = (word, key, r) => `<li>${word} <code>${esc(key)}</code> (${esc(r.reason)}${r.created_at ? ", " + esc(fmtDate(r.created_at).slice(0, 10)) : ""})</li>`;
      const lineage = (d.relocations_in || []).map((r) => move("Moved from", r.from_repo_key, r))
        .concat((d.relocations_out || []).map((r) => move("Moved to", r.to_repo_key, r))).join("");
      const relatives = (d.closest_relatives || []).map((r) => `
        <div class="rel-row">
          <div>
            <div class="rel-name">${badge(r.verdict)} <a href="${esc("/report/" + String(r.repo_key || "").split("/").map(encodeURIComponent).join("/"))}">${esc(r.display_repo)}</a></div>
            <div class="item-loc">${esc(r.relationship)}</div>
          </div>
          <b class="rel-pct">${esc(r.similarity_pct)}%</b>
        </div>`).join("");
      const lin = d.lineage || null;
      const compSlices = (lin && Array.isArray(lin.composition)) ? lin.composition : [];
      const renderDonut = (slices) => {
        if (!slices.length) return "";
        const R = 56, C = 2 * Math.PI * R;
        let offset = 0;
        const arcs = slices.map((s, idx) => {
          const frac = Math.max(0, Math.min(100, Number(s.pct) || 0)) / 100;
          const len = frac * C;
          const seg = `<circle class="donut-seg" data-idx="${idx}" aria-label="${esc(s.label)} ${esc(s.pct)}%" cx="72" cy="72" r="${R}" fill="none" stroke="${esc(s.color || "#64748b")}" stroke-width="18" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}"></circle>`;
          offset += len;
          return seg;
        }).join("");
        const top = slices.slice().sort((a, b) => (Number(b.pct) || 0) - (Number(a.pct) || 0))[0];
        const centerVal = `${Number(top.pct).toFixed(1).replace(/\.0$/, "")}%`;
        const centerSub = top.role === "original" ? "original" : top.label;
        const pathSlugs = new Set((lin.path || []).map((n) => String(n.slug || n.id || "").toLowerCase()).filter(Boolean));
        const roleBadge = (s) => {
          const r = s.role;
          const lblL = String(s.label || "").toLowerCase();
          const idL = String(s.id || "").toLowerCase();
          if (r === "primary" || (r === "co_origin" && (pathSlugs.has(lblL) || pathSlugs.has(idL)))) {
            return '<span class="comp-role">Inherited</span>';
          }
          if (r === "co_origin") return '<span class="comp-role">Shared</span>';
          if (r === "horizontal") return '<span class="comp-role horiz">Ported in</span>';
          if (r === "horizontal_minor" || r === "minor") return '<span class="comp-role">Minor</span>';
          return '<span class="comp-role">Original</span>';
        };
        const sliceReportHref = (s) => {
          const sid = String(s.id || "");
          if (!sid || sid === "original" || sid === "minor_shared" || sid === "backbone_self") return "";
          if (sid.startsWith("rad:") || sid.includes("/")) {
            return "/report/" + sid.split("/").map(encodeURIComponent).join("/");
          }
          return "";
        };
        const dnaRows = slices.map((s, idx) => {
          const href = sliceReportHref(s);
          const lblHtml = href
            ? `<a class="comp-link" href="${esc(href)}">${esc(s.label)}</a>`
            : `<span>${esc(s.label)}</span>`;
          const inspectBtn = href
            ? `<button type="button" class="forensic-btn" data-forensic-idx="${idx}" aria-label="Inspect shared files with ${esc(s.label)}">Files</button>`
            : "";
          return `
          <li data-idx="${idx}" tabindex="0">
            <div class="dna-row-top">
              <span class="comp-lbl"><span class="comp-dot" style="background:${esc(s.color || "#64748b")}"></span>${lblHtml} ${roleBadge(s)}</span>
              <span style="display:inline-flex;align-items:center;gap:8px;flex:0 0 auto">${inspectBtn}<b class="num">${esc(s.pct)}%</b></span>
            </div>
            <div class="dna-track" aria-hidden="true"><span class="dna-fill" style="width:${pct(s.pct)}%;background:${esc(s.color || "#64748b")}"></span></div>
          </li>`;
        }).join("");
        const famColor = lin.primary_family_color || "#3b82f6";
        const isSelfNode = Boolean(lin.is_core_root || lin.is_backbone_self);
        const pathArr = lin.path || [];
        const pedSteps = pathArr.map((n, i) => {
          const isCurSelf = Boolean(isSelfNode && i === pathArr.length - 1);
          return `
          <li class="ped-step${isCurSelf ? " cur" : ""}">
            <span class="ped-dot"${isCurSelf ? "" : ` style="border-color:${esc(n.color || famColor)}"`}></span>
            <span class="ped-name">${esc(n.label)}</span>
            ${n.slug ? `<span class="ped-sub">${esc(n.slug)}${isCurSelf ? " · current build" : ""}</span>` : (i === 0 && n.id === "independent" ? '<span class="ped-sub">No upstream fork detected</span>' : "")}
          </li>`;
        });
        const shortName = String(d.display_repo || d.repo_key || "");
        if (!isSelfNode) {
          pedSteps.push(`
            <li class="ped-step cur">
              <span class="ped-dot"></span>
              <span class="ped-name">${esc(shortName)}</span>
              <span class="ped-sub">${has(lin.parent_pct) ? `${esc(lin.parent_pct)}% match · current build` : "current build"}</span>
            </li>`);
        }
        return `
          <div class="comp-box" id="ancestryCard">
            <div class="donut-col">
              <div class="donut-wrap" id="donutWrap" role="img" aria-label="Codebase ancestry: ${esc(slices.map((s) => `${s.label} ${s.pct}%`).join(", "))}">
                <svg viewBox="0 0 144 144" aria-hidden="true">
                  <circle cx="72" cy="72" r="${R}" fill="none" stroke="var(--rule)" stroke-width="18"></circle>
                  ${arcs}
                </svg>
                <div class="donut-center"><strong id="donutVal">${esc(centerVal)}</strong><span id="donutSub">${esc(centerSub)}</span></div>
              </div>
              <div class="donut-tip" id="donutTip" aria-live="polite">Hover a slice for shared file details</div>
            </div>
            <div class="comp-lineage">
              <p class="comp-kicker">Direct Lineage</p>
              <ol class="pedigree" aria-label="Ancestry ladder">${pedSteps.join("")}</ol>
            </div>
            <div class="comp-meta">
              <p class="comp-kicker">Codebase Composition (100%)</p>
              <ul class="dna-list" id="dnaList">${dnaRows}</ul>
              ${!lin.exact_breakdown ? '<p class="comp-note">Estimated from cached anchor overlaps (normalized to 100%).</p>' : ""}
            </div>
          </div>
          <div class="forensic-panel" id="forensicPanel" hidden aria-live="polite"></div>`;
      };
      const compHtml = renderDonut(compSlices);
      const settings = (d.default_settings || []).map((s) => `
        <div class="item-card">
          <div class="item-top">
            ${badge(s.points > 0 ? "WARN" : (s.unsettled ? "OTHER" : "PASS"))}
            <span>${esc(s.name)}</span>
            <code class="chip">${esc(s.shown)}</code>
            ${s.points > 0 ? `<span class="cost">−${esc(s.points)} fidelity</span>` : ""}
            ${s.unsettled ? '<span class="chip">Unsettled</span>' : (!s.judged ? '<span class="chip">Unscored</span>' : "")}
          </div>
          ${s.location ? `<div class="item-loc">${esc(s.location)}</div>` : ""}
          ${s.effect || s.why ? `<div class="item-detail">${[s.effect, s.why].filter(Boolean).map((t) => inlineMd(t, { prose: false })).join(" — ")}</div>` : ""}
          ${(s.quotes || []).length ? `<pre class="quote-box">${esc(s.quotes.join("\n"))}</pre>` : ""}
        </div>`).join("");
      const caps = (d.security_capabilities || []).map((c) => `
        <div class="item-card">
          <div class="item-top">${badge("WARN")}<span>${esc(c.name)}</span></div>
          <div class="item-detail">${inlineMd(c.detail, { prose: false })}</div>
        </div>`).join("");
      const compatHtml = (() => {
        const comp = d.compatibility || null;
        const prov = d.release_provenance || null;
        const hasComp = comp && ((comp.apis && comp.apis.length) || (comp.os && (comp.os.windows !== "none" || comp.os.linux !== "none" || comp.os.macos !== "none")));
        if (!hasComp && !(prov && prov.label)) return "";
        const rows = [];
        const dotItem = (st, name, sub = "") => {
          const isGood = st === "native" || st === "supported" || st === "targeted";
          const isMid = st === "wrapper" || st === "partial";
          const cls = isGood ? "t-PASS" : (isMid ? "t-WARN" : "t-OTHER");
          const dotCls = isGood ? "" : (isMid ? " half" : " hollow");
          const off = !isGood && !isMid;
          return `<span class="compat-entry ${cls}${off ? " off" : ""}"><span class="dot-ind${dotCls}" aria-hidden="true"></span><span>${esc(name)}${sub ? ` <small>${esc(sub)}</small>` : ""}</span></span>`;
        };
        const vendorSub = (st) => st === "targeted" || st === "supported"
          ? "Targeted"
          : st === "partial"
            ? "Partial"
            : st === "unverified"
              ? "Unverified in code"
              : "Unsupported";
        if (comp && comp.os) {
          rows.push(`
            <div class="compat-row">
              <div class="compat-label">Operating Systems</div>
              <div class="compat-vals">
                ${dotItem(comp.os.windows, "Windows", comp.os.windows === "native" ? "Native x64" : comp.os.windows === "wrapper" ? "Wrapper" : "Unsupported")}
                ${dotItem(comp.os.linux, "Linux", comp.os.linux === "native" ? "Native ELF" : comp.os.linux === "wrapper" ? "Proton launcher" : "Unsupported")}
                ${dotItem(comp.os.macos, "macOS", comp.os.macos === "native" ? "Native Metal" : comp.os.macos === "wrapper" ? "Wrapper" : "Unsupported")}
              </div>
            </div>`);
        }
        if (comp && ((comp.apis && comp.apis.length) || comp.shader_pipeline)) {
          const sp = comp.shader_pipeline || {};
          const apiChips = (comp.apis || []).map((a) => `<span class="chip">${esc(a)}</span>`).join("");
          const pipeChips = [
            sp.wave32 ? '<span class="compat-entry t-PASS"><span class="dot-ind" aria-hidden="true"></span><span>Wave32 lowering</span></span>' : "",
            sp.wave64_only
              ? '<span class="compat-entry t-WARN"><span class="dot-ind half" aria-hidden="true"></span><span>Wave64-only (no Wave32 lowering)</span></span>'
              : (sp.wave64 ? '<span class="compat-entry t-PASS"><span class="dot-ind" aria-hidden="true"></span><span>Wave64 / RDNA</span></span>' : ""),
            sp.intel_explicit ? '<span class="compat-entry t-PASS"><span class="dot-ind" aria-hidden="true"></span><span>Intel Arc explicit</span></span>' : "",
            sp.nvidia_lock ? '<span class="compat-entry t-WARN"><span class="dot-ind half" aria-hidden="true"></span><span>NVIDIA-locked gate</span></span>' : "",
            sp.amd_spv_ext_only ? '<span class="compat-entry t-WARN"><span class="dot-ind half" aria-hidden="true"></span><span>AMD-only SPIR-V</span></span>' : "",
          ].filter(Boolean).join("");
          rows.push(`
            <div class="compat-row">
              <div class="compat-label">Graphics &amp; Shader Pipeline</div>
              <div class="compat-vals">
                ${apiChips ? `<span class="compat-apis">${apiChips}</span>` : ""}
                ${pipeChips || '<span class="muted">No explicit wave-size lowering detected</span>'}
              </div>
            </div>`);
        }
        if (comp && comp.gpus) {
          rows.push(`
            <div class="compat-row">
              <div class="compat-label">GPU Vendor Evidence</div>
              <div class="compat-vals">
                ${dotItem(comp.gpus.nvidia, "NVIDIA", vendorSub(comp.gpus.nvidia))}
                ${dotItem(comp.gpus.amd, "AMD", vendorSub(comp.gpus.amd))}
                ${dotItem(comp.gpus.intel, "Intel", vendorSub(comp.gpus.intel))}
                ${dotItem(comp.gpus.apple, "Apple Silicon", vendorSub(comp.gpus.apple))}
              </div>
            </div>`);
        }
        if (comp && ((comp.upscalers && comp.upscalers.length) || comp.min_vram_gb)) {
          const upChips = (comp.upscalers || []).map((u) => `<span class="chip">${esc(u)}</span>`).join("");
          const vramText = comp.min_vram_gb
            ? `<span class="compat-entry"><code class="chip">${esc(comp.min_vram_gb)} GB+ VRAM${comp.series_s_mode ? " (Series S 8 GB mode)" : ""}</code></span>`
            : "";
          rows.push(`
            <div class="compat-row">
              <div class="compat-label">Upscalers &amp; VRAM</div>
              <div class="compat-vals">
                ${vramText}${upChips || '<span class="muted">No SDK upscalers detected</span>'}
              </div>
            </div>`);
        }
        if (prov && prov.label) {
          const provSt = prov.kind === "ci_release" ? "targeted" : (prov.kind === "manual_releases" ? "partial" : "none");
          rows.push(`
            <div class="compat-row">
              <div class="compat-label">Release Provenance</div>
              <div class="compat-vals">
                ${dotItem(provSt, prov.label)}
                ${prov.detail ? `<div class="compat-sub">${inlineMd(prov.detail, { prose: false })}</div>` : ""}
                ${(prov.evidence || []).length ? `<div class="compat-ev">${esc(prov.evidence.join(" · "))}</div>` : ""}
              </div>
            </div>`);
        }
        if (comp && ((comp.notes && comp.notes.length) || (comp.evidence && comp.evidence.length))) {
          rows.push(`
            <div class="compat-row">
              <div class="compat-label">Notes &amp; Evidence</div>
              <div class="compat-vals">
                ${(comp.notes || []).length ? `<div class="compat-sub">${comp.notes.map((n) => inlineMd("• " + n, { prose: false })).join("\n")}</div>` : ""}
                ${(comp.evidence || []).length ? `<div class="compat-ev">Evidence: ${esc(comp.evidence.join(" · "))}</div>` : ""}
              </div>
            </div>`);
        }
        return `<div class="compat-grid">${rows.join("")}</div>`;
      })();
      const points = takeaways(d, findings);
      const jsonUrl = "/api/builds/detail?key=" + encodeURIComponent(d.repo_key || "");
      return `
        <div class="hero">
          <div>
            <h1>${extLink(d.url, esc(d.display_repo || d.repo_key))}</h1>
            <div class="hero-meta">
              ${badge(d.verdict)}
              <span class="chip">State: ${esc(stateName(d.status))}</span>
              ${d.host ? `<span class="chip">${esc(d.host)}</span>` : ""}
              ${d.is_mod ? '<span class="chip">Mod</span>' : ""}
            </div>
          </div>
          <div class="hero-actions">
            ${d.status !== "dmca_removed" ? (() => {
              const lastVal = Number(d.last_validated_at || 0);
              const rem = lastVal > 0 ? Math.max(0, 43200 - (Math.floor(Date.now() / 1000) - lastVal)) : 0;
              if (rem > 0) {
                const h = Math.floor(rem / 3600);
                const m = Math.max(1, Math.ceil((rem % 3600) / 60));
                const lbl = h > 0 ? `${h}h ${m}m` : `${m}m`;
                return `<button class="btn" id="refreshBtn" type="button" disabled title="Per-repo 12h refresh cooldown active">Refresh in ${esc(lbl)}</button>`;
              }
              return '<button class="btn" id="refreshBtn" type="button">Request refresh</button>';
            })() : ""}
            <button class="btn" id="disputeBtn" type="button" aria-expanded="false" aria-controls="disputeDrawer">Dispute</button>
            <a class="btn" href="/compare?a=${encodeURIComponent(d.repo_key || "")}">Compare</a>
            <button class="btn" id="copyBtn" type="button">Copy link</button>
            <a class="btn" href="${esc(jsonUrl)}">Full JSON</a>
            <span class="sr" id="copyStatus" role="status"></span>
          </div>
        </div>

        <section class="drawer" id="disputeDrawer" data-open="false" aria-hidden="true">
          <div class="drawer-inner">
            <form class="dispute-card" id="disputeForm" novalidate>
              <div class="dispute-head">
                <h2>Report an issue with this audit</h2>
                <button class="btn btn-ghost" id="disputeCloseBtn" type="button">Close</button>
              </div>
              <p class="dispute-note">Disputes are logged for maintainer review. Eligible categories also trigger a blind code-only re-check (comments are never sent to any scoring model).</p>
              <div class="dispute-grid">
                <div class="dispute-field">
                  <label for="disputeCat">Category</label>
                  <select id="disputeCat" name="category">
                    <option value="platform_compat">GPU / Platform targets</option>
                    <option value="fidelity">Hardware fidelity score</option>
                    <option value="dmca_license">DMCA / License finding</option>
                    <option value="lineage">Ancestry / Novel code %</option>
                    <option value="merge_duplicate">Duplicate / Merge repo</option>
                    <option value="other">Other</option>
                  </select>
                </div>
                <div class="dispute-field">
                  <label for="disputeLoc">File / line reference (optional)</label>
                  <input id="disputeLoc" name="location" type="text" maxlength="180" autocomplete="off" spellcheck="false" placeholder="e.g. src/gpu/nvidia.rs:42" />
                </div>
              </div>
              <div class="dispute-field">
                <label for="disputeComment">What looks wrong? (10–500 chars)</label>
                <textarea id="disputeComment" name="comment" maxlength="500" placeholder="Example: Release v3.2.0 includes an experimental NVIDIA build and Wave32 lowering in src/dxil/lower/nvidia."></textarea>
              </div>
              <div class="dispute-hp" aria-hidden="true">
                <label for="disputeWebsite">Website</label>
                <input id="disputeWebsite" name="website" type="text" tabindex="-1" autocomplete="off" />
              </div>
              <div class="dispute-foot">
                <span class="dispute-cnt" id="disputeCount">0 / 500</span>
                <button class="btn btn-primary" id="disputeSubmitBtn" type="submit">Submit dispute</button>
              </div>
              <p class="dispute-status" id="disputeStatus" role="status"></p>
            </form>
          </div>
        </section>

        <section class="scores" aria-label="Scores">
          ${scoreCard("Hardware Fidelity", d.fidelity, fidTone(d.fidelity), "/100",
            has(d.fidelity) ? "Higher is closer to native console defaults" : d.is_mod ? "Mods are not scored for fidelity" : d.fidelity_unverified || "No score recorded")}
          ${scoreCard("DMCA Risk", d.dmca_risk, riskTone(d.dmca_risk), "/100",
            !has(d.dmca_risk) ? "No score recorded" : d.dmca_risk === 0 ? "Clean-room (0 risk)" : "Lower is safer — 100 = proven DMCA takedown trigger · ≤95 = warning", true)}
          ${scoreCard("Novel Code", d.novel_pct, "t-NOVEL", "%",
            has(d.novel_pct) ? "Line-verified against public reference anchors" : "No score recorded")}
        </section>

        ${points ? `<section class="takeaway" style="border-left-color:${d.verdict === "FAIL" ? "var(--fail)" : (d.verdict === "WARN" ? "var(--warn)" : ((d.verdict === "PASS" || d.dmca_risk === 0) ? "var(--pass)" : "var(--rule-strong)"))}"><h2>Plain-English Takeaway</h2><ul>${points}</ul></section>` : ""}

        ${panel("Overlap & Lineage", compHtml || '<p class="muted">No provenance breakdown recorded yet.</p>')}

        <div class="grid-2">
          ${panel("Build Metadata", `<dl class="facts">${facts.map(([k, v, mono]) => `<dt>${esc(k)}</dt><dd${mono ? ' class="num"' : ""}>${esc(v)}</dd>`).join("")}</dl>`)}
          ${panel("Closest Relatives & History", (lineage ? `<ul class="lineage">${lineage}</ul>` : "")
            + (relatives || '<p class="muted">No close relatives detected in the ledger.</p>'))}
        </div>

        ${d.deep_summary ? panel("Deep Analysis Summary", mdToHtml(d.deep_summary)) : ""}
        ${d.notes ? panel("Ledger Notes", mdToHtml(d.notes)) : ""}
        ${d.remediation ? panel("Remediation", mdToHtml(d.remediation)) : ""}
        ${panel("Platform & Hardware Compatibility", compatHtml)}
        ${panel("Launch Default Settings", settings, (d.default_settings || []).length)}
        ${panel("Security Capabilities", caps, (d.security_capabilities || []).length)}
        ${panel("Full Findings", `
          ${findings.length > 8 ? `<div class="filter">
            <input id="fSearch" type="search" aria-label="Filter findings" placeholder="Filter by file path, rule or detail" autocomplete="off" spellcheck="false" />
            <p id="fCount" role="status"></p></div>` : ""}
          <div id="findingsMount"></div>`, findings.length)}`;
    }

    const findingCard = (f) => `
      <div class="item-card" tabindex="-1">
        <div class="item-top">
          ${badge(f.severity)}
          <span>${esc(f.category)}</span>
          ${f.points ? `<span class="cost">−${esc(f.points)} fidelity</span>` : ""}
          ${f.max_risk ? '<span class="cost">DMCA trigger (100)</span>' : (f.risk_points ? `<span class="cost">+${esc(f.risk_points)} DMCA risk</span>` : "")}
        </div>
        ${f.location ? `<div class="item-loc">${esc(f.location)}</div>` : ""}
        ${f.detail ? `<div class="item-detail">${inlineMd(f.detail, { prose: false })}</div>` : ""}
      </div>`;

    function mountFindings(all) {
      const mount = $("findingsMount");
      const search = $("fSearch");
      let groups = [];

      // Cards enter the page only when their group is open, one page at a time.
      function fill(box) {
        const { list } = groups[box.dataset.group];
        const holder = box.querySelector(".cat-list");
        const from = holder.querySelectorAll(".item-card").length;
        holder.querySelector(".more")?.remove();
        holder.insertAdjacentHTML("beforeend", list.slice(from, from + PAGE_SIZE).map(findingCard).join(""));
        const left = list.length - from - PAGE_SIZE;
        if (left > 0) holder.insertAdjacentHTML("beforeend", `<button class="btn more" type="button">Show ${Math.min(left, PAGE_SIZE)} more (${left} left)</button>`);
        return holder.querySelectorAll(".item-card")[from];
      }

      function draw() {
        const term = search ? search.value.trim().toLowerCase() : "";
        const shown = term
          ? all.filter((f) => [f.category, f.severity, f.location, f.detail].join(" ").toLowerCase().includes(term)) : all;
        const byLabel = new Map();
        for (const f of shown) {
          const label = Object.hasOwn(CATEGORIES, f.category) ? CATEGORIES[f.category] : f.category || "General";
          if (!byLabel.has(label)) byLabel.set(label, []);
          byLabel.get(label).push(f);
        }
        groups = Array.from(byLabel, ([label, list]) => ({ label, list }));
        if (search) $("fCount").textContent = term ? `${shown.length} of ${plural(all.length, "finding")}` : "";
        mount.innerHTML = groups.map(({ label, list }, n) => {
          const tally = (sev) => list.filter((f) => f.severity === sev).length;
          const parts = [plural(list.length, "item"), tally("FAIL") && plural(tally("FAIL"), "fail"), tally("WARN") && plural(tally("WARN"), "warn")];
          return `<details class="cat-group" data-group="${n}"${term || list.length <= 20 ? " open" : ""}>
            <summary><span>${esc(label)}</span><span class="cat-meta num">${esc(parts.filter(Boolean).join(" · "))}</span></summary><div class="cat-list"></div></details>`;
        }).join("") || `<p class="muted">${all.length ? "No findings match your filter." : "No findings recorded for this build."}</p>`;
        mount.querySelectorAll("details[open]").forEach(fill);
      }

      // "toggle" does not bubble, so it is caught on the way down.
      mount.addEventListener("toggle", (ev) => {
        if (ev.target.open && !ev.target.querySelector(".item-card")) fill(ev.target);
      }, true);
      mount.addEventListener("click", (ev) => {
        // The pressed button is gone afterwards, so keyboard focus moves to the first new card.
        if (ev.target.closest(".more")) fill(ev.target.closest("details"))?.focus();
      });
      search?.addEventListener("input", debounce(draw, 120));
      draw();
    }

    async function copyLink() {
      const btn = $("copyBtn");
      const url = location.origin + location.pathname;
      // The clipboard is missing on plain http and may be refused; say so instead of doing nothing.
      try {
        await navigator.clipboard.writeText(url);
        pulseButtonOk(btn, "Copied");
        $("copyStatus").textContent = "Copied";
        showToast("Report link copied", url, "PASS", { ttl: 2600 });
      } catch {
        btn.textContent = "Copy failed";
        $("copyStatus").textContent = "Copy failed";
        showToast("Copy failed", "Select the URL from the address bar instead.", "WARN", { ttl: 3200 });
      }
      setTimeout(() => { btn.classList.remove("is-ok", "pulse-ok"); btn.textContent = "Copy link"; $("copyStatus").textContent = ""; }, 1800);
    }

    function mountDonutHover(d) {
      const card = $("ancestryCard");
      const wrap = $("donutWrap");
      const valEl = $("donutVal");
      const subEl = $("donutSub");
      const tipEl = $("donutTip");
      const slices = (d.lineage && Array.isArray(d.lineage.composition)) ? d.lineage.composition : [];
      if (!card || !wrap || !slices.length) return;
      const defVal = valEl.textContent;
      const defSub = subEl.textContent;
      const segs = Array.from(wrap.querySelectorAll(".donut-seg"));
      const rows = Array.from(card.querySelectorAll("#dnaList li"));
      const activate = (idx) => {
        const s = slices[idx];
        if (!s) return;
        wrap.classList.add("hovering");
        segs.forEach((el, i) => el.classList.toggle("active", i === idx));
        rows.forEach((el, i) => el.classList.toggle("active", i === idx));
        valEl.textContent = `${Number(s.pct).toFixed(1).replace(/\.0$/, "")}%`;
        subEl.textContent = s.role === "original" ? "original" : s.label;
        if (s.role === "original") {
          tipEl.innerHTML = `<strong>Original code (${esc(s.pct)}%)</strong>` + (has(d.source_files) ? `Across ${esc(d.source_files)} audited source files` : "Unique to this build");
        } else {
          const files = has(s.shared_files) && has(s.total_files) ? `${esc(s.shared_files)}/${esc(s.total_files)} files` : "";
          const raw = has(s.raw_pct) ? `${esc(s.raw_pct)}% total overlap` : "";
          const detail = [s.repo ? esc(s.repo) : "", files, raw].filter(Boolean).join(" · ");
          tipEl.innerHTML = `<strong>${esc(s.label)} (${esc(s.pct)}%)</strong>${detail || (s.role === "horizontal" ? "Cross-family port" : "Inherited layer")}`;
        }
      };
      const reset = () => {
        wrap.classList.remove("hovering");
        segs.forEach((el) => el.classList.remove("active"));
        rows.forEach((el) => el.classList.remove("active"));
        valEl.textContent = defVal;
        subEl.textContent = defSub;
        tipEl.textContent = "Hover a slice for shared file details";
      };
      [...segs, ...rows].forEach((el) => {
        const idx = Number(el.dataset.idx);
        el.addEventListener("mouseenter", () => activate(idx));
        el.addEventListener("focus", () => activate(idx));
        el.addEventListener("mouseleave", reset);
        el.addEventListener("blur", reset);
      });
      // Forensic evidence panel: clicking `Files` (or anywhere on a peer row outside the repo link)
      // opens a full-width horizontal table below the composition box from `/api/builds/overlap`.
      const overlapCache = new Map();
      const forensicPanel = $("forensicPanel");
      let activeForensicId = "";
      const closeForensic = () => {
        activeForensicId = "";
        if (forensicPanel) { forensicPanel.hidden = true; forensicPanel.innerHTML = ""; }
        card.querySelectorAll(".forensic-btn.open").forEach((b) => b.classList.remove("open"));
      };
      const openForensic = async (s, btnEl) => {
        if (!forensicPanel || !s || !s.id) return;
        if (activeForensicId === s.id) { closeForensic(); return; }
        closeForensic();
        activeForensicId = s.id;
        if (btnEl) btnEl.classList.add("open");
        forensicPanel.hidden = false;
        forensicPanel.innerHTML = `<div class="forensic-head"><span>Forensic shared files with ${esc(s.label)}</span><button type="button" class="forensic-btn" id="forensicClose">Close</button></div><div>Loading shared file evidence…</div>`;
        const closeBtn0 = $("forensicClose");
        if (closeBtn0) closeBtn0.addEventListener("click", closeForensic);
        try {
          let data = overlapCache.get(s.id);
          if (!data) {
            const url = `/api/builds/overlap?repo=${encodeURIComponent(d.repo_key || "")}&peer=${encodeURIComponent(s.id)}`;
            const resp = await fetch(url, { cache: "no-store" });
            data = await resp.json();
            overlapCache.set(s.id, data);
          }
          if (activeForensicId !== s.id) return;
          const files = Array.isArray(data.files) ? data.files : [];
          if (!files.length) {
            forensicPanel.innerHTML = `<div class="forensic-head"><span>Forensic shared files with ${esc(s.label)}</span><button type="button" class="forensic-btn" id="forensicClose">Close</button></div><div>Matched via archived v1 line fingerprints or k-gram spans (no active blob-index pair on default head).</div>`;
          } else {
            const trs = files.map((f) => {
              const tag = f.match_type === "blob_exact" ? "Exact SHA" : `K-gram ${esc(f.matched_pct)}%`;
              return `<tr>
                <td class="path-cell">${esc(f.target_path)}</td>
                <td class="path-cell">${esc(f.peer_path)}</td>
                <td class="muted-cell">${tag}</td>
                <td class="num">${esc(f.matched_tokens)}</td>
                <td class="muted-cell"><code>${esc(f.blob_sha)}</code></td>
              </tr>`;
            }).join("");
            forensicPanel.innerHTML = `
              <div class="forensic-head">
                <span>Forensic shared files · ${esc(s.label)} (${esc(s.pct)}%)</span>
                <span class="forensic-head-meta"><span>Showing top ${esc(files.length)} file(s) · ${esc(data.exact_count || 0)} exact SHA match(es)</span><button type="button" class="forensic-btn" id="forensicClose">Close</button></span>
              </div>
              <div class="forensic-table-wrap">
                <table class="forensic-table">
                  <thead><tr><th>This Build File</th><th>Peer File (${esc(s.label)})</th><th>Match</th><th class="num">Tokens</th><th>Git Blob</th></tr></thead>
                  <tbody>${trs}</tbody>
                </table>
              </div>`;
          }
          const closeBtn = $("forensicClose");
          if (closeBtn) closeBtn.addEventListener("click", closeForensic);
        } catch (_err) {
          if (activeForensicId === s.id) {
            forensicPanel.innerHTML = `<div class="forensic-head"><span>Forensic shared files with ${esc(s.label)}</span><button type="button" class="forensic-btn" id="forensicClose">Close</button></div><div>Could not load shared file evidence.</div>`;
            const closeBtn = $("forensicClose");
            if (closeBtn) closeBtn.addEventListener("click", closeForensic);
          }
        }
      };
      rows.forEach((row) => {
        const idx = Number(row.dataset.idx);
        const s = slices[idx];
        if (!s || !s.id || s.id === "original" || s.id === "minor_shared" || s.id === "backbone_self") return;
        const btn = row.querySelector(".forensic-btn");
        row.title = "Click Files or row to inspect shared files · click repo name to open report";
        row.addEventListener("click", (ev) => {
          if (ev.target && ev.target.closest && ev.target.closest("a.comp-link")) return;
          openForensic(s, btn);
        });
      });
    }

    try {
      const d = JSON.parse($("reportData").textContent);
      const rank = (f) => f.severity === "FAIL" ? 0 : f.severity === "WARN" ? 1 : 2;
      const findings = (d.findings || []).slice().sort((a, b) => rank(a) - rank(b));
      $("app").innerHTML = reportHtml(d, findings);
      mountThemeToggle();
      runOdometers($("app"));
      mountDonutHover(d);
      mountFindings(findings);
      $("copyBtn").addEventListener("click", copyLink);
      const disputeBtn = $("disputeBtn");
      const disputeDrawer = $("disputeDrawer");
      const disputeForm = $("disputeForm");
      if (disputeBtn && disputeDrawer && disputeForm) {
        const disputeClose = $("disputeCloseBtn");
        const disputeComment = $("disputeComment");
        const disputeCount = $("disputeCount");
        const disputeStatus = $("disputeStatus");
        const disputeSubmitBtn = $("disputeSubmitBtn");
        let disputeInFlight = false;
        const setDisputeOpen = (open) => {
          disputeDrawer.dataset.open = open ? "true" : "false";
          disputeDrawer.setAttribute("aria-hidden", open ? "false" : "true");
          disputeBtn.setAttribute("aria-expanded", open ? "true" : "false");
          if (open) setTimeout(() => $("disputeCat")?.focus(), 40);
        };
        const setDisputeMsg = (msg, cls = "") => {
          disputeStatus.className = "dispute-status" + (cls ? " " + cls : "");
          disputeStatus.textContent = msg;
        };
        const pollDisputeRecheck = async (jobId) => {
          try {
            const res = await fetch("/api/submit/status?id=" + encodeURIComponent(jobId), { cache: "no-store" });
            const st = await res.json();
            if (!res.ok) return;
            if (st.status === "queued" || st.status === "running") {
              setTimeout(() => pollDisputeRecheck(jobId), 3000);
            } else if (st.status === "done") {
              showToast("Blind re-check finished", "Reloading updated audit report…", "PASS", { ttl: 2400 });
              setTimeout(() => location.reload(), 650);
            }
          } catch { /* Non-fatal: dispute is already persisted. */ }
        };
        disputeBtn.addEventListener("click", () => setDisputeOpen(disputeDrawer.dataset.open !== "true"));
        disputeClose?.addEventListener("click", () => setDisputeOpen(false));
        disputeComment.addEventListener("input", () => {
          disputeCount.textContent = `${disputeComment.value.length} / 500`;
        });
        disputeForm.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          if (disputeInFlight) return;
          const comment = (disputeComment.value || "").trim();
          const locationVal = ($("disputeLoc").value || "").trim();
          const category = $("disputeCat").value;
          const website = $("disputeWebsite").value || "";
          if (comment.length < 10) {
            setDisputeMsg("Please include at least 10 characters explaining what looks wrong.", "bad");
            disputeComment.focus();
            return;
          }
          if (locationVal && !/^[A-Za-z0-9_./:-]{1,180}$/.test(locationVal)) {
            setDisputeMsg("Location must be a plain file path or file:line reference (no spaces).", "bad");
            $("disputeLoc").focus();
            return;
          }
          disputeInFlight = true;
          disputeSubmitBtn.disabled = true;
          disputeSubmitBtn.textContent = "Submitting…";
          setDisputeMsg("Submitting dispute…");
          try {
            const res = await fetch("/api/dispute", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                repo_key: d.repo_key,
                category,
                location: locationVal,
                comment,
                website,
              }),
            });
            const data = await res.json();
            if (!res.ok) {
              disputeInFlight = false;
              disputeSubmitBtn.disabled = false;
              disputeSubmitBtn.textContent = "Submit dispute";
              setDisputeMsg(data.error || ("Dispute rejected (HTTP " + res.status + ")"), "bad");
              showToast("Dispute rejected", data.error || ("HTTP " + res.status), "WARN");
              return;
            }
            pulseButtonOk(disputeSubmitBtn, "Submitted");
            setDisputeMsg(data.message || "Dispute logged for maintainer review.", "ok");
            showToast("Dispute logged", data.message || "", "PASS", { ttl: 5000 });
            if (data.recheck_triggered && data.recheck_job_id && !String(data.recheck_job_id).startsWith("merge-")) {
              pollDisputeRecheck(data.recheck_job_id);
            }
          } catch (err) {
            disputeInFlight = false;
            disputeSubmitBtn.disabled = false;
            disputeSubmitBtn.textContent = "Submit dispute";
            setDisputeMsg("Could not submit dispute (" + err.message + ").", "bad");
            showToast("Dispute failed", err.message, "FAIL");
          }
        });
      }
      const refreshBtn = $("refreshBtn");
      if (refreshBtn && !refreshBtn.disabled) {
        let refreshInFlight = false;
        const fmtRem = (s) => {
          const h = Math.floor(s / 3600);
          const m = Math.max(1, Math.ceil((s % 3600) / 60));
          return h > 0 ? `${h}h ${m}m` : `${m}m`;
        };
        const pollRefresh = async (jobId) => {
          try {
            const res = await fetch("/api/submit/status?id=" + encodeURIComponent(jobId), { cache: "no-store" });
            const st = await res.json();
            if (!res.ok) {
              refreshInFlight = false;
              refreshBtn.textContent = "Refresh failed";
              refreshBtn.disabled = false;
              showToast("Refresh failed", st.error || ("HTTP " + res.status), "FAIL");
              return;
            }
            if (st.status === "queued") {
              refreshBtn.textContent = st.queue_position ? `Queued (#${st.queue_position})` : "Queued";
              setTimeout(() => pollRefresh(jobId), 2500);
            } else if (st.status === "running") {
              refreshBtn.textContent = "Refreshing…";
              setTimeout(() => pollRefresh(jobId), 2500);
            } else if (st.status === "done") {
              pulseButtonOk(refreshBtn, "Updated");
              showToast("Report refreshed", "Reloading latest audit results…", "PASS", { ttl: 2000 });
              setTimeout(() => location.reload(), 450);
            } else {
              refreshInFlight = false;
              refreshBtn.textContent = st.error ? "Refresh failed" : "Request refresh";
              refreshBtn.title = st.error || "";
              refreshBtn.disabled = false;
              showToast("Refresh failed", st.error || "Unknown error", "FAIL");
            }
          } catch (err) {
            refreshInFlight = false;
            refreshBtn.textContent = "Request refresh";
            refreshBtn.disabled = false;
            showToast("Refresh failed", err.message, "FAIL");
          }
        };
        refreshBtn.addEventListener("click", async () => {
          if (refreshInFlight || refreshBtn.disabled) return;
          refreshInFlight = true;
          refreshBtn.disabled = true;
          refreshBtn.textContent = "Refreshing…";
          try {
            const res = await fetch("/api/refresh", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ repo_key: d.repo_key }),
            });
            const data = await res.json();
            if (res.status === 429 && data.retry_after_seconds) {
              const rem = fmtRem(Number(data.retry_after_seconds));
              refreshBtn.textContent = "Refresh in " + rem;
              refreshBtn.title = "Per-repo 12h refresh cooldown active";
              showToast("Cooldown active", `Next refresh available in ${rem}.`, "WARN");
              return;
            }
            if (!res.ok || !data.id) {
              refreshInFlight = false;
              refreshBtn.textContent = "Request refresh";
              refreshBtn.title = data.error || ("HTTP " + res.status);
              refreshBtn.disabled = false;
              showToast("Refresh unavailable", data.error || ("HTTP " + res.status), "WARN");
              return;
            }
            showToast("Refresh queued", "Re-auditing repository in the background…", "OTHER", { ttl: 3200 });
            pollRefresh(data.id);
          } catch (err) {
            refreshInFlight = false;
            refreshBtn.textContent = "Request refresh";
            refreshBtn.disabled = false;
            showToast("Refresh failed", err.message, "FAIL");
          }
        });
      }
    } catch (err) {
      console.error(err);
      $("app").innerHTML = '<div role="alert"><h1>This report could not be displayed</h1><p>Reload the page, or go back to all validated builds.</p></div>';
    }
  </script>
</body>
</html>
""")


_LINEAGE_HTML = _compose(r"""<!doctype html>
<html lang="en">
<head>
  <!--HEAD_SHARED-->
  <title>AXION Validator — Codebase Genealogy &amp; Horizontal Ports</title>
  <meta name="description" content="Interactive genealogy tree showing Core upstream lineages, derivatives, and horizontal cross-family code ports across all validated builds." />
  <link rel="canonical" href="__PAGE_URL__" />
  <meta property="og:title" content="AXION Validator — Codebase Genealogy" />
  <meta property="og:description" content="Family tree of validated builds grouped by Core upstream root, with horizontal port attribution." />
  <meta property="og:type" content="website" />
  <meta property="og:url" content="__PAGE_URL__" />
  <style>
    /*CSS_SHARED*/

    .wrap { max-width: 1240px; margin: 0 auto; padding: 32px 24px 64px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 16px 24px; padding-bottom: 20px; border-bottom: 1px solid var(--rule); }
    .brand { display: flex; align-items: center; gap: 14px; }
    h1 { margin: 0; font-size: clamp(1.75rem, 1.4rem + 1.5vw, 2.4rem); letter-spacing: 0.04em; }
    .sub { margin: 6px 0 0; max-width: 72ch; color: var(--muted); font-size: 0.92rem; }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }

    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 20px 0; }
    .kpi { background: var(--panel); border: 1px solid var(--rule-soft); border-radius: 8px; padding: 14px 16px; }
    .kpi dt { font-size: 0.8rem; font-weight: 550; color: var(--muted); }
    .kpi dd { margin: 4px 0 0; font: 700 1.65rem/1.1 var(--mono); color: var(--ink); }

    .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 20px; }
    .search {
      flex: 1 1 240px; min-height: 44px; padding: 0 12px; border-radius: 6px;
      border: 1px solid var(--rule-soft); background: var(--panel); color: var(--ink); font-size: 0.875rem;
    }
    .search:hover { border-color: var(--rule-strong); }
    .pills { display: flex; flex-wrap: wrap; gap: 6px; }
    .pill {
      display: inline-flex; align-items: center; gap: 6px; min-height: 36px; padding: 0 11px; border-radius: 6px;
      border: 1px solid var(--rule-soft); background: var(--panel); color: var(--ink); font-size: 0.8rem; cursor: pointer;
    }
    .pill[aria-pressed="true"] { border-color: var(--signal); background: var(--hover); font-weight: 700; }
    .dot { width: 9px; height: 9px; border-radius: 2px; flex: 0 0 auto; }

    .fam-card {
      background: var(--panel); border: 1px solid var(--rule-soft); border-left: 3px solid var(--rule-strong);
      margin-bottom: 16px; border-radius: 8px; overflow: hidden;
    }
    .fam-head {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 8px 16px;
      padding: 15px 20px; border-bottom: 1px solid var(--rule-soft); background: var(--surface-soft);
    }
    .fam-head h2 { margin: 0; font-family: var(--sans); font-size: 1.05rem; font-weight: 700; display: flex; align-items: center; gap: 10px; }
    .fam-desc { margin: 3px 0 0; font-size: 0.83rem; color: var(--muted); }
    .fam-cnt { font-family: var(--mono); font-size: 0.8rem; color: var(--muted); }

    .tree { list-style: none; margin: 0; padding: 14px 20px 18px; }
    .tree ul { list-style: none; margin: 8px 0 0 18px; padding: 0 0 0 16px; border-left: 1px dashed var(--rule-soft); }
    .branch { margin-bottom: 10px; }
    .branch:last-child { margin-bottom: 0; }
    .branch-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; font-size: 0.88rem; }
    .branch-lbl { font-weight: 700; color: var(--ink); }
    .branch-slug { font-family: var(--mono); font-size: 0.76rem; color: var(--muted); }

    .leaf {
      display: grid; grid-template-columns: minmax(200px, 1.2fr) minmax(130px, 0.8fr) auto; gap: 10px 14px;
      align-items: center; padding: 9px 12px; margin-bottom: 6px; background: var(--surface-soft);
      border-radius: 6px;
    }
    .leaf:last-child { margin-bottom: 0; }
    .leaf:hover { background: var(--hover); }
    .leaf.hi { box-shadow: 0 0 0 2px var(--signal); }
    .leaf-main { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; min-width: 0; }
    .leaf-name { font-family: var(--mono); font-size: 0.84rem; font-weight: 600; color: var(--ink); text-decoration: none; overflow-wrap: anywhere; }
    .leaf-name:hover { color: var(--novel); text-decoration: underline; }
    .leaf-pct { font-family: var(--mono); font-size: 0.76rem; color: var(--muted); }
    .stack-bar { display: flex; height: 8px; width: 100%; border-radius: 99px; overflow: hidden; background: var(--well); }
    .stack-seg { height: 100%; min-width: 2px; }
    /* Fan-out horizontal-port chips (Video 2 #5): compact deck spreads on hover. */
    .ports { display: flex; flex-wrap: wrap; gap: 0; justify-content: flex-end; }
    .port-pill {
      display: inline-flex; align-items: center; gap: 4px; padding: 2px 7px; border-radius: 99px;
      border: 1px solid var(--rule-soft); background: var(--panel); font-family: var(--mono); font-size: 0.71rem; color: var(--ink);
      margin-left: -8px;
    }
    .port-pill:first-child { margin-left: 0; }
    .leaf:hover .port-pill, .ports:focus-within .port-pill { margin-left: 5px; border-color: var(--rule-strong); }
    .leaf:hover .port-pill:first-child, .ports:focus-within .port-pill:first-child { margin-left: 0; }
    @media (prefers-reduced-motion: no-preference) {
      .leaf { transition: background-color 0.14s ease; }
      .port-pill { transition: margin-left 0.2s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.15s ease; }
    }
    .empty { padding: 24px; text-align: center; color: var(--muted); }
    footer { margin-top: 28px; padding-top: 16px; border-top: 1px solid var(--rule); font-size: 0.8125rem; color: var(--muted); }
    @media (max-width: 760px) {
      .leaf { grid-template-columns: 1fr; }
      .ports { justify-content: flex-start; }
      .wrap { padding: 20px 16px 40px; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="brand">
          <!--MARK_SVG-->
          <h1>Codebase Genealogy</h1>
        </div>
        <p class="sub">Empirically verified family tree of Core upstream roots, derivative branches, and horizontal cross-family code ports across every validated build.</p>
      </div>
      <div class="actions">
        <a class="btn" href="/">← All Validated Builds</a>
        <a class="btn" href="/compare">Compare</a>
        <a class="btn btn-ghost" href="/api/lineage">JSON API</a>
        <!--THEME_BTN-->
      </div>
    </header>

    <main>
      <dl class="kpis" id="kpis"></dl>
      <section class="controls" aria-label="Filter genealogy">
        <input id="q" class="search" type="search" aria-label="Search repositories" placeholder="Search repository or family…" autocomplete="off" spellcheck="false" />
        <div class="pills" id="famPills" role="group" aria-label="Core family filter"></div>
      </section>
      <div id="treeMount"><p class="empty">Loading genealogy tree…</p></div>
    </main>

    <footer>
      <p>Each build attaches under its highest-overlap Core family and deepest matching branch. Stacked bars show exclusive 100% composition (vertical inheritance, horizontal ports from other Core families, and original code).</p>
    </footer>
  </div>

  <script>
    /*JS_SHARED*/

    const reportPath = (key) => "/report/" + String(key || "").split("/").map(encodeURIComponent).join("/");
    let payload = null;
    let activeFam = "ALL";
    let onlyHybrids = false;
    let hasAnimatedKpis = false;

    const matchLeaf = (b, term) => {
      if (onlyHybrids && !(b.horizontal_ports || []).length) return false;
      if (!term) return true;
      return String(b.display_repo || b.repo_key || "").toLowerCase().includes(term);
    };

    const renderLeaf = (b, hiKey) => {
      const slices = b.composition || [];
      const barTitle = slices.map((s) => `${s.label}: ${s.pct}%`).join(" · ");
      const bar = slices.length
        ? `<div class="stack-bar" title="${esc(barTitle)}" aria-label="${esc(barTitle)}">${slices.map((s) => `<span class="stack-seg" style="width:${pct(s.pct)}%;background:${esc(s.color || "#64748b")}"></span>`).join("")}</div>`
        : '<span class="leaf-pct">No composition data</span>';
      const ports = (b.horizontal_ports || []).map((p) =>
        `<span class="port-pill" title="Horizontal port from ${esc(p.label)}"><span class="dot" style="background:${esc(p.color)}"></span>+${esc(p.label)} ${esc(p.pct)}%</span>`
      ).join("");
      const isHi = hiKey && String(b.repo_key || "").toLowerCase() === hiKey;
      return `
        <li class="leaf${isHi ? " hi" : ""}" data-key="${esc(b.repo_key)}">
          <div class="leaf-main">
            ${badge(b.verdict)}
            <a class="leaf-name" href="${esc(reportPath(b.repo_key))}">${esc(b.display_repo)}</a>
            ${b.is_core_root ? '<span class="chip">Core Root</span>' : ""}
            ${b.status === "dmca_removed" ? '<span class="chip">DMCA</span>' : ""}
            ${has(b.parent_pct) ? `<span class="leaf-pct">${esc(b.parent_pct)}% match</span>` : ""}
          </div>
          <div>${bar}</div>
          <div class="ports">${ports || (has(b.novel_pct) ? `<span class="leaf-pct">${esc(b.novel_pct)}% novel</span>` : "")}</div>
        </li>`;
    };

    const renderBranch = (node, term, hiKey) => {
      const direct = (node.builds || []).filter((b) => matchLeaf(b, term));
      const kids = (node.children || []).map((c) => renderBranch(c, term, hiKey)).filter(Boolean);
      if (!direct.length && !kids.length) return "";
      return `
        <li class="branch">
          <div class="branch-head">
            <span class="branch-lbl">${esc(node.label)}</span>
            ${node.slug ? `<span class="branch-slug">${esc(node.slug)}</span>` : ""}
          </div>
          ${direct.length ? `<ul>${direct.map((b) => renderLeaf(b, hiKey)).join("")}</ul>` : ""}
          ${kids.length ? `<ul>${kids.join("")}</ul>` : ""}
        </li>`;
    };

    function render() {
      if (!payload) return;
      const term = ($("q").value || "").trim().toLowerCase();
      const hiKey = decodeURIComponent((location.hash || "").replace(/^#/, "")).toLowerCase();
      const cards = (payload.families || [])
        .filter((f) => activeFam === "ALL" || f.id === activeFam)
        .map((f) => {
          const rootsHtml = (f.roots || []).map((r) => renderBranch(r, term, hiKey)).filter(Boolean).join("");
          if (!rootsHtml) return "";
          return `
            <section class="fam-card" style="border-left-color:${esc(f.color)}">
              <div class="fam-head">
                <div>
                  <h2><span class="dot" style="background:${esc(f.color)}"></span>${esc(f.label)}</h2>
                  <p class="fam-desc">${esc(f.description)}</p>
                </div>
                <span class="fam-cnt">${plural(f.total_builds, "build")}</span>
              </div>
              <ul class="tree">${rootsHtml}</ul>
            </section>`;
        })
        .filter(Boolean)
        .join("");
      $("treeMount").innerHTML = cards || '<p class="empty">No builds match the current filter.</p>';
      if (hiKey) {
        const hit = $("treeMount").querySelector(".leaf.hi");
        if (hit) hit.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    }

    function renderChrome() {
      const animate = !hasAnimatedKpis;
      hasAnimatedKpis = true;
      const s = payload.stats || {};
      const activeFams = (payload.families || []).filter((f) => f.id !== "independent" && f.id !== "partial" && f.total_builds > 0).length;
      $("kpis").innerHTML = [
        ["Builds mapped", s.total_builds || 0],
        ["Independent / Clean-Room", s.independent || 0],
        ["Horizontal-port hybrids", s.hybrid || 0],
        ["Active Core families", activeFams]
      ].map(([k, v]) => `<div class="kpi"><dt>${esc(k)}</dt><dd>${odometerHtml(v, { animate })}</dd></div>`).join("");
      if (animate) runOdometers($("kpis"));

      const pills = [`<button class="pill" type="button" data-fam="ALL" aria-pressed="${activeFam === "ALL"}">All families</button>`]
        .concat((payload.families || []).filter((f) => f.total_builds > 0).map((f) =>
          `<button class="pill" type="button" data-fam="${esc(f.id)}" aria-pressed="${activeFam === f.id}"><span class="dot" style="background:${esc(f.color)}"></span>${esc(f.label)} (${esc(f.total_builds)})</button>`
        ))
        .concat([`<button class="pill" type="button" data-hybrid="1" aria-pressed="${onlyHybrids}">Horizontal ports only</button>`]);
      $("famPills").innerHTML = pills.join("");
    }

    $("famPills").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      if (btn.dataset.hybrid) {
        onlyHybrids = !onlyHybrids;
      } else if (btn.dataset.fam) {
        activeFam = btn.dataset.fam;
      }
      renderChrome();
      render();
    });
    $("q").addEventListener("input", render);

    mountThemeToggle();
    fetch("/api/lineage", { cache: "no-cache" })
      .then((r) => r.ok ? r.json() : Promise.reject(new Error("HTTP " + r.status)))
      .then((d) => { payload = d; renderChrome(); render(); })
      .catch((err) => {
        console.error(err);
        $("treeMount").innerHTML = '<p class="empty" role="alert">Could not load genealogy data. Reload to try again.</p>';
      });
  </script>
</body>
</html>
""")


_NOT_FOUND_HTML = _compose(r"""<!doctype html>
<html lang="en">
<head>
  <!--HEAD_SHARED-->
  <title>AXION Validator — __HEADING__</title>
  <meta name="robots" content="noindex" />
  <style>
    /*CSS_SHARED*/

    main { max-width: 640px; margin: 0 auto; padding: 18vh 24px 56px; }
    h1 { margin: 24px 0 8px; font: 800 clamp(2rem, 1.5rem + 2vw, 2.75rem)/1.05 var(--display); letter-spacing: 0.03em; }
    p { margin: 0 0 14px; color: var(--muted); }
    .subject { font-family: var(--mono); font-size: 0.875rem; color: var(--ink); overflow-wrap: anywhere; }
    .btn { margin-top: 10px; }
  </style>
</head>
<body>
  <main>
    <!--MARK_SVG-->
    <h1>__HEADING__</h1>
    <p class="subject">__SUBJECT__</p>
    <p>__MESSAGE__</p>
    <a class="btn" href="/">← All Validated Builds</a>
  </main>
</body>
</html>
""")


_COMPARE_HTML = _compose(r"""<!doctype html>
<html lang="en">
<head>
  <!--HEAD_SHARED-->
  <title>AXION Validator — Compare Two Projects</title>
  <meta name="description" content="Side-by-side diff of two validated builds: fidelity scores, launch settings, platform and GPU compatibility, lineage, security, and DMCA risk." />
  <link rel="canonical" href="__PAGE_URL__" />
  <meta property="og:title" content="AXION Validator — Compare Two Projects" />
  <meta property="og:description" content="Side-by-side diff of hardware fidelity, launch defaults, compatibility, lineage, and security across any two audited builds." />
  <meta property="og:type" content="website" />
  <meta property="og:url" content="__PAGE_URL__" />
  <style>
    /*CSS_SHARED*/

    .wrap { max-width: 1240px; margin: 0 auto; padding: 32px 24px 64px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 16px 24px; padding-bottom: 20px; border-bottom: 1px solid var(--rule); }
    .brand { display: flex; align-items: center; gap: 14px; }
    h1 { margin: 0; font-size: clamp(1.75rem, 1.4rem + 1.5vw, 2.3rem); letter-spacing: 0.04em; }
    .sub { margin: 6px 0 0; max-width: 72ch; color: var(--muted); font-size: 0.92rem; }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }

    .picker {
      display: grid; grid-template-columns: 1fr auto 1fr; gap: 12px; align-items: end;
      margin: 22px 0 14px; padding: 16px; border-radius: 10px;
      background: var(--panel); border: 1px solid var(--rule-soft);
    }
    .pick-col { position: relative; }
    .pick-col label { display: block; font-size: 0.78rem; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 6px; }
    .combo-wrap { position: relative; display: flex; align-items: center; }
    .pick-col input[type="search"] {
      width: 100%; min-height: 42px; padding: 0 34px 0 12px; border-radius: 6px;
      border: 1px solid var(--rule-soft); background: var(--surface); color: var(--ink); font-size: 0.9rem;
    }
    .pick-col input[type="search"]:hover, .pick-col input[type="search"]:focus { border-color: var(--rule-strong); outline: none; }
    .combo-clear {
      position: absolute; right: 6px; width: 24px; height: 24px; border: 0; border-radius: 4px;
      background: transparent; color: var(--muted); cursor: pointer; font-size: 1rem; line-height: 1; display: none;
    }
    .combo-clear:hover { color: var(--ink); background: var(--hover); }
    .combo-clear.show { display: inline-flex; align-items: center; justify-content: center; }
    .combo-list {
      position: absolute; left: 0; right: 0; top: calc(100% + 4px); z-index: 40;
      max-height: 310px; overflow-y: auto; margin: 0; padding: 4px; list-style: none;
      background: var(--panel); border: 1px solid var(--rule-strong); border-radius: 8px;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.32); display: none;
    }
    .combo-list.open { display: block; }
    .combo-opt {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      padding: 8px 10px; border-radius: 6px; cursor: pointer; font-size: 0.86rem;
    }
    .combo-opt:hover, .combo-opt.is-active { background: var(--hover); }
    .combo-opt .co-name { font-weight: 600; color: var(--ink); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .combo-opt .co-meta { display: inline-flex; align-items: center; gap: 6px; flex: 0 0 auto; font-family: var(--mono); font-size: 0.75rem; color: var(--muted); }
    .combo-empty { padding: 12px 10px; font-size: 0.83rem; color: var(--muted); text-align: center; }
    .picker-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 20px; }
    .toggle { display: inline-flex; align-items: center; gap: 8px; font-size: 0.85rem; color: var(--muted); cursor: pointer; user-select: none; }

    .section { background: var(--panel); border: 1px solid var(--rule-soft); border-radius: 10px; margin-bottom: 18px; overflow: hidden; }
    .sec-head {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 8px;
      padding: 13px 18px; border-bottom: 1px solid var(--rule-soft); background: var(--surface-soft);
    }
    .sec-head h2 { margin: 0; font-family: var(--sans); font-size: 0.98rem; font-weight: 700; }
    .sec-sub { font-size: 0.8rem; color: var(--muted); }

    .cmp-table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    .cmp-table th, .cmp-table td { padding: 10px 16px; text-align: left; border-bottom: 1px solid var(--rule-soft); vertical-align: top; }
    .cmp-table tr:last-child td { border-bottom: 0; }
    .cmp-table th { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; background: var(--surface-soft); }
    .cmp-table .k { width: 210px; color: var(--muted); font-weight: 600; }
    .cmp-table .d { width: 110px; font-family: var(--mono); font-size: 0.8rem; text-align: center; white-space: nowrap; }
    .cmp-table tr.is-diff { background: color-mix(in srgb, var(--signal) 7%, transparent); }
    .cmp-table tr.is-same.hide-same { display: none; }

    .repo-hd { display: flex; flex-direction: column; gap: 3px; }
    .repo-hd a { font-weight: 700; font-size: 0.95rem; color: var(--ink); text-decoration: none; }
    .repo-hd a:hover { text-decoration: underline; }
    .repo-hd small { font-family: var(--mono); font-size: 0.75rem; color: var(--muted); font-weight: 400; text-transform: none; letter-spacing: 0; }

    .delta-pos { color: var(--pass); font-weight: 700; }
    .delta-neg { color: var(--fail); font-weight: 700; }
    .delta-neu { color: var(--muted); }
    .chip {
      display: inline-flex; align-items: center; gap: 5px; padding: 2px 8px; border-radius: 999px;
      font-size: 0.76rem; font-weight: 600; border: 1px solid var(--rule-soft); background: var(--surface); margin: 2px 4px 2px 0;
    }
    .chip.ok { border-color: color-mix(in srgb, var(--pass) 55%, transparent); color: var(--pass); }
    .chip.warn { border-color: color-mix(in srgb, var(--warn) 55%, transparent); color: var(--warn); }
    .chip.bad { border-color: color-mix(in srgb, var(--fail) 55%, transparent); color: var(--fail); }
    .chip.mut { color: var(--muted); }
    .num { font-family: var(--mono); }
    .muted { color: var(--muted); }

    .comp-bar { display: flex; height: 10px; border-radius: 999px; overflow: hidden; background: var(--surface); border: 1px solid var(--rule-soft); margin: 4px 0 6px; }
    .cap-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; padding: 16px; }
    .cap-box { background: var(--surface); border: 1px solid var(--rule-soft); border-radius: 8px; padding: 12px 14px; }
    .cap-box h3 { margin: 0 0 8px; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
    .empty { padding: 36px 20px; text-align: center; color: var(--muted); }

    @media (max-width: 820px) {
      .picker { grid-template-columns: 1fr; }
      .cap-grid { grid-template-columns: 1fr; }
      .cmp-table .k { width: 130px; }
      .cmp-table .d { width: 76px; }
      .wrap { padding: 20px 14px 44px; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="brand">
          <!--MARK_SVG-->
          <h1>Compare Projects</h1>
        </div>
        <p class="sub">Side-by-side diff of hardware fidelity, 16 GB launch defaults, platform &amp; GPU support, lineage, security, and DMCA risk.</p>
      </div>
      <div class="actions">
        <a class="btn" href="/">← All Validated Builds</a>
        <a class="btn" href="/lineage">Genealogy</a>
        <!--THEME_BTN-->
      </div>
    </header>

    <main>
      <section class="picker" aria-label="Choose two projects to compare">
        <div class="pick-col">
          <label for="selA">Project A</label>
          <div class="combo-wrap">
            <input id="selA" type="search" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="listA" placeholder="Type to search builds (e.g. PengVIn, coroq, Revive)…" autocomplete="off" spellcheck="false" />
            <button type="button" class="combo-clear" id="clearA" aria-label="Clear Project A">×</button>
          </div>
          <ul id="listA" class="combo-list" role="listbox"></ul>
        </div>
        <button class="btn" id="swapBtn" type="button" title="Swap Project A and Project B">⇄ Swap</button>
        <div class="pick-col">
          <label for="selB">Project B</label>
          <div class="combo-wrap">
            <input id="selB" type="search" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="listB" placeholder="Type to search builds (e.g. vodka, Axion, kelvaroq)…" autocomplete="off" spellcheck="false" />
            <button type="button" class="combo-clear" id="clearB" aria-label="Clear Project B">×</button>
          </div>
          <ul id="listB" class="combo-list" role="listbox"></ul>
        </div>
      </section>

      <div class="picker-bar">
        <label class="toggle"><input type="checkbox" id="onlyDiff" /> Highlight &amp; show differences only</label>
        <div class="actions">
          <button class="btn" id="copyLinkBtn" type="button">Copy comparison link</button>
          <span id="copyMsg" class="muted" style="font-size:0.82rem" role="status"></span>
        </div>
      </div>

      <div id="mount"><p class="empty">Select two projects above to compare them side by side.</p></div>
    </main>
  </div>

  <script>
    /*JS_SHARED*/

    const reportPath = (key) => "/report/" + String(key || "").split("/").map(encodeURIComponent).join("/");
    const selA = $("selA"), selB = $("selB"), listA = $("listA"), listB = $("listB"), clearA = $("clearA"), clearB = $("clearB"), mount = $("mount"), onlyDiff = $("onlyDiff");
    let builds = [];
    let selectedA = "", selectedB = "";
    const detailCache = new Map();

    const SETTING_LABELS = {
      render_scale: "Render scale",
      mip_skip: "Texture levels",
      mip_bias: "Texture sharpness bias",
      texture_scale: "Texture size",
      texture_max_size: "Texture size limit",
      texture_budget_mb: "Texture memory budget",
      detail_distance: "Detail distance",
      effect_scale: "Shadows and effects",
      ui_scale: "Interface size",
      ray_tracing: "Ray tracing",
      frame_generation: "Frame generation",
      dynamic_mip_thinning: "Dynamic mip thinning",
      console_profile: "Console profile",
      secondary_mip_bias: "Upscaler texture sharpness",
      anisotropy_override: "Anisotropic filtering",
      mip_streaming_throttle: "Mip streaming throttle",
      rt_completeness: "Ray tracing completeness",
      shader_replacements: "Shader / asset replacements",
    };

    const toneChip = (val, map) => {
      const s = String(val ?? "—");
      const cls = (map && map[s.toLowerCase()]) || "mut";
      return `<span class="chip ${cls}">${esc(s)}</span>`;
    };
    const gpuChip = (v) => toneChip(v || "unverified", { targeted: "ok", supported: "ok", partial: "warn", unverified: "mut", none: "bad" });
    const osChip = (v) => toneChip(v || "none", { native: "ok", wrapper: "warn", none: "mut" });
    const verdictChip = (v) => toneChip(v || "—", { pass: "ok", warn: "warn", fail: "bad" });

    const fmtDelta = (a, b, higherIsBetter = true, suffix = "") => {
      if (a == null || b == null || Number.isNaN(Number(a)) || Number.isNaN(Number(b))) return '<span class="delta-neu">—</span>';
      const diff = Math.round((Number(a) - Number(b)) * 10) / 10;
      if (diff === 0) return '<span class="delta-neu">0</span>';
      const sign = diff > 0 ? "+" : "";
      const good = higherIsBetter ? diff > 0 : diff < 0;
      return `<span class="${good ? "delta-pos" : "delta-neg"}">${sign}${diff}${suffix}</span>`;
    };

    const row = (label, htmlA, htmlB, diffKeyA, diffKeyB, deltaHtml = "") => {
      const same = String(diffKeyA ?? "") === String(diffKeyB ?? "");
      const cls = same ? (onlyDiff.checked ? "is-same hide-same" : "is-same") : "is-diff";
      return `<tr class="${cls}"><td class="k">${esc(label)}</td><td>${htmlA}</td><td class="d">${deltaHtml || (same ? '<span class="delta-neu">=</span>' : '<span class="chip warn">diff</span>')}</td><td>${htmlB}</td></tr>`;
    };

    const compBar = (d) => {
      const parts = (d.lineage && d.lineage.composition) || d.family_breakdown || [];
      if (!parts.length) return '<span class="muted">No breakdown</span>';
      const bar = parts.map((p) => `<span style="width:${Math.max(0, Number(p.pct || 0))}%;background:${esc(p.color || "#64748b")}" title="${esc(p.label)}: ${esc(p.pct)}%"></span>`).join("");
      const leg = parts.map((p) => `<span class="chip"><span style="width:8px;height:8px;border-radius:2px;background:${esc(p.color || "#64748b")}"></span>${esc(p.label)} ${esc(p.pct)}%</span>`).join("");
      return `<div class="comp-bar">${bar}</div><div>${leg}</div>`;
    };

    async function getDetail(key) {
      if (detailCache.has(key)) return detailCache.get(key);
      const res = await fetch("/api/builds/detail?key=" + encodeURIComponent(key), { cache: "no-store" });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const d = await res.json();
      detailCache.set(key, d);
      return d;
    }

    function syncUrl(a, b) {
      const u = new URL(location.href);
      if (a) u.searchParams.set("a", a); else u.searchParams.delete("a");
      if (b) u.searchParams.set("b", b); else u.searchParams.delete("b");
      history.replaceState(null, "", u.pathname + u.search);
    }

    function colHead(d) {
      const name = d.display_repo || d.repo_key;
      const sha = d.head_sha ? String(d.head_sha).slice(0, 10) : "—";
      return `<div class="repo-hd"><a href="${esc(reportPath(d.repo_key))}">${esc(name)}</a><small>${esc(d.host || "")} · ${esc(sha)}${d.status === "dmca_removed" ? " · archived" : ""}</small></div>`;
    }

    function renderComparison(a, b) {
      const repA = a.report || a, repB = b.report || b;
      const ca = a.compatibility || {}, cb = b.compatibility || {};
      const osa = ca.os || {}, osb = cb.os || {};
      const ga = ca.gpus || {}, gb = cb.gpus || {};
      const spa = ca.shader_pipeline || {}, spb = cb.shader_pipeline || {};

      const scoreRows = [
        row("Verdict", verdictChip(a.verdict), verdictChip(b.verdict), a.verdict, b.verdict),
        row("Hardware Fidelity", a.fidelity != null ? `<strong class="num">${a.fidelity}/100</strong>` : `<span class="muted">${esc(a.fidelity_unverified || "Unverified")}</span>`,
            b.fidelity != null ? `<strong class="num">${b.fidelity}/100</strong>` : `<span class="muted">${esc(b.fidelity_unverified || "Unverified")}</span>`,
            a.fidelity, b.fidelity, fmtDelta(a.fidelity, b.fidelity, true)),
        row("DMCA Risk", a.dmca_risk != null ? `<strong class="num">${a.dmca_risk}/100</strong>` : "—",
            b.dmca_risk != null ? `<strong class="num">${b.dmca_risk}/100</strong>` : "—",
            a.dmca_risk, b.dmca_risk, fmtDelta(a.dmca_risk, b.dmca_risk, false)),
        row("Novel Code", a.novel_pct != null ? `<strong class="num">${a.novel_pct}%</strong>` : "—",
            b.novel_pct != null ? `<strong class="num">${b.novel_pct}%</strong>` : "—",
            a.novel_pct, b.novel_pct, fmtDelta(a.novel_pct, b.novel_pct, true, "%")),
        row("License", `<span class="num">${esc(a.license || "NONE")}</span>`, `<span class="num">${esc(b.license || "NONE")}</span>`, a.license, b.license),
        row("Source Files", `<span class="num">${esc(a.source_files ?? "—")}</span>`, `<span class="num">${esc(b.source_files ?? "—")}</span>`, a.source_files, b.source_files, fmtDelta(a.source_files, b.source_files, true)),
        row("Findings (FAIL / WARN)", `<span class="num">${esc(a.fail_count ?? 0)} / ${esc(a.warn_count ?? 0)}</span>`, `<span class="num">${esc(b.fail_count ?? 0)} / ${esc(b.warn_count ?? 0)}</span>`,
            `${a.fail_count}/${a.warn_count}`, `${b.fail_count}/${b.warn_count}`),
      ].join("");

      const fmtList = (arr) => (arr && arr.length) ? arr.map((x) => `<span class="chip">${esc(x)}</span>`).join("") : '<span class="muted">None</span>';
      const fmtPipe = (sp) => {
        const tags = [];
        if (sp.wave32) tags.push("Wave32");
        if (sp.wave64_only) tags.push("Wave64-only"); else if (sp.wave64) tags.push("Wave64");
        if (sp.intel_explicit) tags.push("Intel Arc");
        if (sp.nvidia_lock) tags.push("NVIDIA-locked");
        if (sp.amd_spv_ext_only) tags.push("AMD-only SPIR-V");
        return fmtList(tags);
      };
      const pipeKey = (sp) => [sp.wave32, sp.wave64, sp.wave64_only, sp.intel_explicit, sp.nvidia_lock, sp.amd_spv_ext_only].join(",");

      const compatRows = [
        row("Windows", osChip(osa.windows), osChip(osb.windows), osa.windows, osb.windows),
        row("Linux", osChip(osa.linux), osChip(osb.linux), osa.linux, osb.linux),
        row("macOS", osChip(osa.macos), osChip(osb.macos), osa.macos, osb.macos),
        row("NVIDIA GPU", gpuChip(ga.nvidia), gpuChip(gb.nvidia), ga.nvidia, gb.nvidia),
        row("AMD GPU", gpuChip(ga.amd), gpuChip(gb.amd), ga.amd, gb.amd),
        row("Intel GPU", gpuChip(ga.intel), gpuChip(gb.intel), ga.intel, gb.intel),
        row("Apple Silicon", gpuChip(ga.apple), gpuChip(gb.apple), ga.apple, gb.apple),
        row("Graphics APIs", fmtList(ca.apis), fmtList(cb.apis), (ca.apis || []).join(","), (cb.apis || []).join(",")),
        row("Shader Pipeline", fmtPipe(spa), fmtPipe(spb), pipeKey(spa), pipeKey(spb)),
        row("Upscalers & FG", fmtList(ca.upscalers), fmtList(cb.upscalers), (ca.upscalers || []).join(","), (cb.upscalers || []).join(",")),
        row("Min VRAM Target", ca.min_vram_gb ? `<span class="num">${ca.min_vram_gb} GB</span>` : "—",
            cb.min_vram_gb ? `<span class="num">${cb.min_vram_gb} GB</span>` : "—", ca.min_vram_gb, cb.min_vram_gb, fmtDelta(ca.min_vram_gb, cb.min_vram_gb, false, " GB")),
        row("Series S Profile", ca.series_s_mode ? '<span class="chip warn">Yes</span>' : '<span class="chip mut">No</span>',
            cb.series_s_mode ? '<span class="chip warn">Yes</span>' : '<span class="chip mut">No</span>', !!ca.series_s_mode, !!cb.series_s_mode),
      ].join("");

      const mapSettings = (rep) => {
        const m = new Map();
        for (const s of (rep.default_settings || [])) {
          let key = s.kind;
          if (m.has(key)) {
            let n = 2;
            while (m.has(`${s.kind}#${n}`)) n += 1;
            key = `${s.kind}#${n}`;
          }
          m.set(key, s);
        }
        return m;
      };
      const setA = mapSettings(repA), setB = mapSettings(repB);
      const allKinds = Array.from(new Set([...setA.keys(), ...setB.keys()]));
      const fmtSetting = (s) => {
        if (!s) return '<span class="muted">Not detected</span>';
        const pts = Number(s.points || 0);
        const badge = pts > 0 ? `<span class="chip ${pts >= 15 ? "bad" : "warn"}">-${pts}</span>` : '<span class="chip ok">0</span>';
        return `${badge} <code>${esc(s.shown || s.value || "—")}</code><div class="muted" style="font-size:0.78rem;margin-top:3px">${esc(s.effect || "")}</div>`;
      };
      const labelSetting = (k) => {
        const [base, idx] = String(k).split("#");
        const lbl = SETTING_LABELS[base] || base;
        return idx ? `${lbl} (${idx})` : lbl;
      };
      const settingsRows = allKinds.length
        ? allKinds.map((k) => {
            const sa = setA.get(k), sb = setB.get(k);
            const pa = sa ? Number(sa.points || 0) : 0, pb = sb ? Number(sb.points || 0) : 0;
            const ka = sa ? `${sa.shown}|${pa}` : "none", kb = sb ? `${sb.shown}|${pb}` : "none";
            return row(labelSetting(k), fmtSetting(sa), fmtSetting(sb), ka, kb, fmtDelta(-pa, -pb, true));
          }).join("")
        : `<tr><td colspan="4" class="empty">No 16 GB launch quality settings recorded for either project.</td></tr>`;

      const linPath = (d) => {
        const p = (d.lineage && d.lineage.path) || [];
        return p.length ? p.map((n) => esc(n.label)).join(" → ") : '<span class="muted">Independent / original</span>';
      };
      const compKey = (d) => ((d.lineage && d.lineage.composition) || d.family_breakdown || []).map((p) => `${p.id}:${p.pct}`).join(",");
      const lineageRows = [
        row("Primary Family", esc((a.lineage && a.lineage.primary_family_label) || "Original"),
            esc((b.lineage && b.lineage.primary_family_label) || "Original"),
            (a.lineage && a.lineage.primary_family) || "", (b.lineage && b.lineage.primary_family) || ""),
        row("Ancestry Path", linPath(a), linPath(b), linPath(a), linPath(b)),
        row("Code Composition", compBar(a), compBar(b), compKey(a), compKey(b)),
        row("Release Provenance", esc((a.release_provenance && a.release_provenance.label) || "—"),
            esc((b.release_provenance && b.release_provenance.label) || "—"),
            (a.release_provenance && a.release_provenance.kind) || "", (b.release_provenance && b.release_provenance.kind) || ""),
      ].join("");

      const capsOf = (d) => new Set((d.security_capabilities || (d.report && d.report.security_capabilities) || []).map((c) => Array.isArray(c) ? c[0] : (c.name || String(c))));
      const capsA = capsOf(a), capsB = capsOf(b);
      const onlyA = [...capsA].filter((x) => !capsB.has(x));
      const both = [...capsA].filter((x) => capsB.has(x));
      const onlyB = [...capsB].filter((x) => !capsA.has(x));

      const tblHead = `<thead><tr><th class="k">Metric</th><th>${colHead(a)}</th><th class="d">Diff (A−B)</th><th>${colHead(b)}</th></tr></thead>`;

      mount.innerHTML = `
        <section class="section">
          <div class="sec-head"><h2>Scorecard Diff</h2><span class="sec-sub">Delta column shows A minus B</span></div>
          <table class="cmp-table">${tblHead}<tbody>${scoreRows}</tbody></table>
        </section>
        <section class="section">
          <div class="sec-head"><h2>Platform &amp; Hardware Compatibility</h2><span class="sec-sub">Code-verified OS, GPU, API, shader pipeline, and upscaler support</span></div>
          <table class="cmp-table">${tblHead}<tbody>${compatRows}</tbody></table>
        </section>
        <section class="section">
          <div class="sec-head"><h2>Default Launch Settings (16 GB Fidelity Rubric)</h2><span class="sec-sub">${allKinds.length} evaluated setting(s)</span></div>
          <table class="cmp-table">${tblHead}<tbody>${settingsRows}</tbody></table>
        </section>
        <section class="section">
          <div class="sec-head"><h2>Lineage &amp; Release Provenance</h2><span class="sec-sub">Verified overlap composition &amp; release channel</span></div>
          <table class="cmp-table">${tblHead}<tbody>${lineageRows}</tbody></table>
        </section>
        <section class="section">
          <div class="sec-head"><h2>Security Capabilities Diff</h2><span class="sec-sub">Static code capabilities observed in each repository</span></div>
          <div class="cap-grid">
            <div class="cap-box"><h3>Only in ${esc(a.display_repo || "A")}</h3>${onlyA.length ? onlyA.map((x) => `<span class="chip warn">${esc(x)}</span>`).join("") : '<span class="muted">None</span>'}</div>
            <div class="cap-box"><h3>Shared by Both</h3>${both.length ? both.map((x) => `<span class="chip">${esc(x)}</span>`).join("") : '<span class="muted">None</span>'}</div>
            <div class="cap-box"><h3>Only in ${esc(b.display_repo || "B")}</h3>${onlyB.length ? onlyB.map((x) => `<span class="chip warn">${esc(x)}</span>`).join("") : '<span class="muted">None</span>'}</div>
          </div>
        </section>
      `;
    }

    function labelFor(b) {
      return b ? (b.display_repo || b.repo_key) : "";
    }

    function createCombo(input, listEl, clearBtn, getKey, setKey) {
      let matches = [];
      let activeIdx = -1;

      const close = () => {
        listEl.classList.remove("open");
        input.setAttribute("aria-expanded", "false");
        activeIdx = -1;
      };

      const pick = (b) => {
        setKey(b ? b.repo_key : "");
        input.value = labelFor(b);
        clearBtn.classList.toggle("show", !!b);
        close();
        runCompare();
      };

      const renderList = (query) => {
        const q = String(query || "").trim().toLowerCase();
        const terms = q ? q.split(/\s+/).filter(Boolean) : [];
        matches = builds.filter((b) => {
          if (!terms.length) return true;
          const hay = `${b.display_repo || ""} ${b.repo_key || ""} ${b.host || ""} ${b.verdict || ""}`.toLowerCase();
          return terms.every((t) => hay.includes(t));
        }).slice(0, 40);

        if (!matches.length) {
          listEl.innerHTML = '<li class="combo-empty">No matching projects</li>';
        } else {
          listEl.innerHTML = matches.map((b, i) => {
            const fid = b.fidelity != null ? `fid ${b.fidelity}` : "unverified";
            const arch = b.status === "dmca_removed" ? " · archived" : "";
            const vCls = b.verdict === "PASS" ? "ok" : (b.verdict === "FAIL" ? "bad" : "warn");
            return `<li class="combo-opt${i === activeIdx ? " is-active" : ""}" role="option" data-idx="${i}">
              <span class="co-name">${esc(labelFor(b))}</span>
              <span class="co-meta"><span class="chip ${vCls}" style="margin:0">${esc(b.verdict || "?")}</span><span>${esc(fid)}${esc(arch)}</span></span>
            </li>`;
          }).join("");
        }
        listEl.classList.add("open");
        input.setAttribute("aria-expanded", "true");
      };

      const setActive = (idx) => {
        if (!matches.length) { activeIdx = -1; return; }
        activeIdx = (idx + matches.length) % matches.length;
        listEl.querySelectorAll(".combo-opt").forEach((el, i) => {
          el.classList.toggle("is-active", i === activeIdx);
          if (i === activeIdx) el.scrollIntoView({ block: "nearest" });
        });
      };

      input.addEventListener("focus", () => {
        renderList(getKey() && input.value === labelFor(builds.find((b) => b.repo_key === getKey())) ? "" : input.value);
      });
      input.addEventListener("input", () => {
        clearBtn.classList.toggle("show", !!input.value);
        const exact = builds.find((b) => labelFor(b).toLowerCase() === input.value.trim().toLowerCase() || b.repo_key.toLowerCase() === input.value.trim().toLowerCase());
        if (!input.value.trim()) { setKey(""); runCompare(); }
        else if (exact) { setKey(exact.repo_key); }
        activeIdx = 0;
        renderList(input.value);
      });
      input.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowDown") {
          ev.preventDefault();
          if (!listEl.classList.contains("open")) renderList(input.value);
          setActive(activeIdx + 1);
        } else if (ev.key === "ArrowUp") {
          ev.preventDefault();
          if (!listEl.classList.contains("open")) renderList(input.value);
          setActive(activeIdx - 1);
        } else if (ev.key === "Enter") {
          if (listEl.classList.contains("open") && matches.length) {
            ev.preventDefault();
            pick(matches[activeIdx >= 0 ? activeIdx : 0]);
          }
        } else if (ev.key === "Escape") {
          close();
        }
      });
      listEl.addEventListener("mousedown", (ev) => {
        const opt = ev.target.closest(".combo-opt");
        if (!opt) return;
        ev.preventDefault();
        const b = matches[Number(opt.dataset.idx)];
        if (b) pick(b);
      });
      input.addEventListener("blur", () => {
        setTimeout(() => {
          close();
          const cur = builds.find((b) => b.repo_key === getKey());
          if (cur) input.value = labelFor(cur);
          clearBtn.classList.toggle("show", !!input.value);
        }, 120);
      });
      clearBtn.addEventListener("click", () => {
        pick(null);
        input.focus();
      });

      return {
        setByKey(key) {
          const b = builds.find((x) => x.repo_key === key) || null;
          setKey(b ? b.repo_key : "");
          input.value = labelFor(b);
          clearBtn.classList.toggle("show", !!b);
        },
      };
    }

    const comboA = createCombo(selA, listA, clearA, () => selectedA, (k) => { selectedA = k; });
    const comboB = createCombo(selB, listB, clearB, () => selectedB, (k) => { selectedB = k; });

    async function runCompare() {
      const aKey = selectedA, bKey = selectedB;
      syncUrl(aKey, bKey);
      if (!aKey || !bKey) {
        mount.innerHTML = '<p class="empty">Select two projects above to compare them side by side.</p>';
        return;
      }
      if (aKey === bKey) {
        mount.innerHTML = '<p class="empty">Pick two different projects to compare.</p>';
        return;
      }
      mount.innerHTML = '<p class="empty">Loading project details…</p>';
      try {
        const [a, b] = await Promise.all([getDetail(aKey), getDetail(bKey)]);
        renderComparison(a, b);
      } catch (err) {
        mount.innerHTML = `<p class="empty">Could not load comparison (${esc(err.message)}).</p>`;
      }
    }

    async function init() {
      const res = await fetch("/api/builds", { cache: "no-cache" });
      const data = await res.json();
      builds = (Array.isArray(data) ? data : (data.entries || data.builds || [])).slice().sort((x, y) => String(x.display_repo || x.repo_key).localeCompare(String(y.display_repo || y.repo_key)));
      const params = new URLSearchParams(location.search);
      const qa = params.get("a") || "", qb = params.get("b") || "";
      if (qa) comboA.setByKey(qa);
      if (qb) comboB.setByKey(qb);
      if (selectedA && selectedB) runCompare();
    }

    onlyDiff.addEventListener("change", () => {
      document.querySelectorAll(".cmp-table tr.is-same").forEach((tr) => tr.classList.toggle("hide-same", onlyDiff.checked));
    });
    $("swapBtn").addEventListener("click", () => {
      const prevA = selectedA, prevB = selectedB;
      comboA.setByKey(prevB);
      comboB.setByKey(prevA);
      runCompare();
    });
    $("copyLinkBtn").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(location.href);
        $("copyMsg").textContent = "Copied!";
        setTimeout(() => { $("copyMsg").textContent = ""; }, 2000);
      } catch { $("copyMsg").textContent = location.href; }
    });
    init();
  </script>
</body>
</html>
""")


_INDEX_CSP = _csp_for(_INDEX_HTML)
_REPORT_CSP = _csp_for(_REPORT_HTML)
_LINEAGE_CSP = _csp_for(_LINEAGE_HTML)
_COMPARE_CSP = _csp_for(_COMPARE_HTML)
_NOT_FOUND_CSP = _csp_for(_NOT_FOUND_HTML)
