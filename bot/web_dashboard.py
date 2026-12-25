"""Read-only HTTP dashboard & JSON API for Axion Fluxer Bot validated builds.

Serves directly from the bot's existing asyncio event loop and SQLite `MemoryStore`
(`/data/axion-memory.db`) with zero external dependencies beyond Python's stdlib.

INVARIANT: Strictly read-only (`GET` / `HEAD`). Only exposes public `repo_ledger`,
`repo_relocations`, and sanitized `validation_cache` report summaries — never
conversation turns, memories, contributor links, or credentials.
"""

from __future__ import annotations

import asyncio
import html as _html
import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from .repo_ledger import canonical_key_from_parts
from .repo_validator import _validation_report_from_dict

logger = logging.getLogger("axion.web_dashboard")

# Maximum HTTP request header size accepted (16 KiB) to prevent abuse.
_MAX_REQUEST_BYTES = 16384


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


def _load_latest_reports_by_key(memory: Any) -> dict[str, dict[str, Any]]:
    """Build a map of canonical `repo_key -> sanitized report details` from `validation_cache`.

    `iter_validation_cache_rows()` returns rows newest-first (`ORDER BY stored_at DESC`),
    so the first valid non-error report per canonical `repo_key` is the latest report.
    """
    out: dict[str, dict[str, Any]] = {}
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
        if norm_key in out:
            continue

        findings = [
            {
                "category": f.category,
                "severity": f.severity,
                "location": f.location,
                "detail": f.detail,
                "max_risk": bool(f.max_risk),
                "points": f.points,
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
            "default_settings": default_settings_list,
            "security_capabilities": security_caps,
            "remediation": report.remediation,
            "deep_summary": report.deep_summary,
            "stored_at": int(stored_at),
            "cached_branch": branch or report.default_branch,
            "cached_head_sha": head_sha,
        }
    return out


def build_dashboard_payload(memory: Any, *, include_findings: bool = False) -> dict[str, Any]:
    """Assemble the complete JSON snapshot of all validated builds from `MemoryStore`."""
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

    cached_by_key = _load_latest_reports_by_key(memory)

    items: list[dict[str, Any]] = []
    verdict_counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "OTHER": 0}
    status_counts: dict[str, int] = {}
    fidelity_vals: list[int] = []
    clean_room_count = 0

    for e in entries:
        v = (e.last_verdict or "").upper()
        if v in ("PASS", "WARN", "FAIL"):
            verdict_counts[v] += 1
        else:
            verdict_counts["OTHER"] += 1

        status_counts[e.status] = status_counts.get(e.status, 0) + 1
        if e.last_fidelity is not None:
            fidelity_vals.append(e.last_fidelity)
        if e.last_dmca_risk == 0:
            clean_room_count += 1

        cached = cached_by_key.get(e.repo_key)
        item: dict[str, Any] = {
            "repo_key": e.repo_key,
            "display_repo": e.display_repo,
            "host": e.host,
            "url": e.url,
            "status": e.status,
            "verdict": v or "UNVALIDATED",
            "fidelity": e.last_fidelity,
            "dmca_risk": e.last_dmca_risk,
            "novel_pct": round(e.last_novel_pct, 1) if e.last_novel_pct is not None else None,
            "license": e.last_license or "NONE",
            "branch": e.last_branch,
            "head_sha": e.last_head_sha,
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
        if cached:
            item["source_files"] = cached["source_files"]
            item["files_scanned"] = cached["files_scanned"]
            item["is_mod"] = cached["is_mod"]
            item["fidelity_unverified"] = cached["fidelity_unverified"]
            item["findings_count"] = cached["findings_count"]
            item["fail_count"] = cached["fail_count"]
            item["warn_count"] = cached["warn_count"]
            item["reason_tags"] = cached["reason_tags"]
            item["overlap_matches"] = cached["overlap_matches"]
            if include_findings:
                item["findings"] = cached["findings"]
                item["deep_summary"] = cached["deep_summary"]
                item["default_settings"] = cached["default_settings"]
                item["settings_attempted"] = cached["settings_attempted"]
                item["security_capabilities"] = cached["security_capabilities"]
                item["remediation"] = cached["remediation"]
                item["name_scan_complete"] = cached["name_scan_complete"]
                item["dev_mode"] = cached["dev_mode"]
        items.append(item)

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


def build_detail_payload(memory: Any, repo_key: str) -> dict[str, Any] | None:
    """Return full detail + cached findings for one `repo_key`, or `None` if not found."""
    norm_key = memory._norm_repo_key(repo_key)
    entry = memory.get_ledger_entry(norm_key)
    if entry is None:
        return None
    full = build_dashboard_payload(memory, include_findings=True)
    for item in full["entries"]:
        if item["repo_key"] == entry.repo_key:
            return item
    return None


def _http_response(
    status: int,
    reason: str,
    body: bytes,
    *,
    content_type: str,
    extra_headers: dict[str, str] | None = None,
) -> bytes:
    headers = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Cache-Control: no-store",
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: DENY",
        "Referrer-Policy: no-referrer",
        "Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            headers.append(f"{k}: {v}")
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body


def build_report_url(base_url: str, repo_key: str) -> str:
    """Build the canonical direct URL to a single build's full audit report page."""
    base = (base_url or "").strip().rstrip("/")
    key = (repo_key or "").strip().strip("/")
    if not base or not key:
        return ""
    # Preserve `/` separators inside canonical repo keys like `github.com/owner/repo`.
    encoded = "/".join(quote(part, safe="") for part in key.split("/"))
    return f"{base}/report/{encoded}"


def _render_report_page(repo_key: str, detail: dict[str, Any] | None) -> str:
    """Render the dashboard HTML pre-targeted to one build's full report with OG preview metadata."""
    page = _INDEX_HTML
    if detail:
        display = str(detail.get("display_repo") or repo_key)
        verdict = str(detail.get("verdict") or "UNVALIDATED")
        fid = detail.get("fidelity")
        dmca = detail.get("dmca_risk")
        novel = detail.get("novel_pct")
        findings_n = detail.get("findings_count", len(detail.get("findings") or []))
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
        initial_key = str(detail.get("repo_key") or repo_key)
    else:
        title = f"AXION Validator — {repo_key}"
        desc = "Public validation audit report from the Axion Fluxer Bot."
        initial_key = repo_key

    meta_block = (
        f'  <title>{_html.escape(title)}</title>\n'
        f'  <meta name="description" content="{_html.escape(desc)}" />\n'
        f'  <meta property="og:title" content="{_html.escape(title)}" />\n'
        f'  <meta property="og:description" content="{_html.escape(desc)}" />\n'
        f'  <meta name="axion-initial-build" content="{_html.escape(initial_key)}" />'
    )
    return page.replace(
        '  <title>AXION Validator — Validated Builds</title>\n'
        '  <meta name="description" content="Public ledger of every repository checked by the Axion Validator: verdict, hardware fidelity, DMCA risk and novel code." />',
        meta_block,
        1,
    )


def handle_request(memory: Any, method: str, target: str) -> bytes:
    """Pure synchronous router for unit testing and asyncio socket dispatch."""
    m = method.upper()
    if m not in ("GET", "HEAD"):
        return _http_response(
            405,
            "Method Not Allowed",
            b'{"error":"Method not allowed"}',
            content_type="application/json; charset=utf-8",
            extra_headers={"Allow": "GET, HEAD"},
        )

    parsed = urlsplit(target)
    path = parsed.path or "/"
    query = parse_qs(parsed.query)

    if path == "/healthz":
        body = b'{"ok":true}'
        return _http_response(200, "OK", b"" if m == "HEAD" else body, content_type="application/json; charset=utf-8")

    if path == "/api/builds":
        payload = build_dashboard_payload(memory, include_findings=False)
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return _http_response(
            200,
            "OK",
            b"" if m == "HEAD" else body,
            content_type="application/json; charset=utf-8",
            extra_headers={"Access-Control-Allow-Origin": "*"},
        )

    if path == "/api/builds/detail":
        raw_key = (query.get("key") or [""])[0]
        key = unquote(raw_key).strip()
        if not key:
            return _http_response(
                400, "Bad Request", b'{"error":"Missing key parameter"}', content_type="application/json; charset=utf-8"
            )
        detail = build_detail_payload(memory, key)
        if detail is None:
            return _http_response(
                404, "Not Found", b'{"error":"Build not found"}', content_type="application/json; charset=utf-8"
            )
        body = json.dumps(detail, separators=(",", ":")).encode("utf-8")
        return _http_response(
            200,
            "OK",
            b"" if m == "HEAD" else body,
            content_type="application/json; charset=utf-8",
            extra_headers={"Access-Control-Allow-Origin": "*"},
        )

    if path.startswith("/report/"):
        raw_key = unquote(path[len("/report/"):]).strip().strip("/")
        if not raw_key:
            return _http_response(404, "Not Found", b'{"error":"Build not found"}', content_type="application/json; charset=utf-8")
        detail = build_detail_payload(memory, raw_key)
        if detail is None:
            return _http_response(404, "Not Found", b'{"error":"Build not found"}', content_type="application/json; charset=utf-8")
        body = _render_report_page(raw_key, detail).encode("utf-8")
        return _http_response(200, "OK", b"" if m == "HEAD" else body, content_type="text/html; charset=utf-8")

    if path in ("/", "/index.html"):
        body = _INDEX_HTML.encode("utf-8")
        return _http_response(200, "OK", b"" if m == "HEAD" else body, content_type="text/html; charset=utf-8")

    return _http_response(404, "Not Found", b'{"error":"Not found"}', content_type="application/json; charset=utf-8")


async def start_web_dashboard(
    memory: Any,
    *,
    host: str = "0.0.0.0",
    port: int | None = None,
) -> asyncio.AbstractServer:
    """Start the non-blocking HTTP dashboard server on `host:port`."""
    resolved_port = port if port is not None else int(os.environ.get("PORT", "8080"))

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
                resp = handle_request(memory, parts[0], parts[1])
            writer.write(resp)
            await writer.drain()
        except Exception:
            logger.exception("Web dashboard request failed")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(_client_cb, host=host, port=resolved_port, limit=_MAX_REQUEST_BYTES)
    logger.info("Axion Validator Web Dashboard listening on http://%s:%d", host, resolved_port)
    return server


# Must stay free of backslashes: this is a normal string, so Python would rewrite them.
_INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <title>AXION Validator — Validated Builds</title>
  <meta name="description" content="Public ledger of every repository checked by the Axion Validator: verdict, hardware fidelity, DMCA risk and novel code." />
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48'%3E%3Cpath fill='%23f59e0b' d='M24 1L44 12L24 23L4 12Z'/%3E%3Cpath fill='%23b8c1d1' d='M4 17L24 28L24 47L4 36Z'/%3E%3Cpath fill='%235b6579' d='M24 28L44 17L44 36L24 47Z'/%3E%3C/svg%3E" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Barlow+Condensed:wght@700;800&amp;family=Inter:wght@400;500;600;700&amp;family=JetBrains+Mono:wght@400;600;700&amp;display=swap" />
  <style>
    /* Axion Pit Wall (dark) & Daylight (light) canonical brand tokens from Axion/brand/tokens.css.
       INVARIANT: --brand-x is scarlet and ONLY used on the X in the AXION wordmark. */
    :root {
      color-scheme: dark;
      --ground: #0b0d12;
      --sheet: #14171f;
      --sheet-hover: #171d29;
      --rule: #262c3a;
      --rule-strong: #5b6579;
      --track: #0b0d12;
      --ink: #f6f8fa;
      --muted: #b8c1d1;
      --accent: #f59e0b;
      --brand-x: #ff2400;
      --mark-left: #b8c1d1;
      --mark-right: #5b6579;
      --pass: #4ade80;  --pass-ink: #4ade80;
      --warn: #f59e0b;  --warn-ink: #f59e0b;
      --fail: #fb7185;  --fail-ink: #fb7185;
      --novel: #60a5fa;
      --none: #5b6579;
      --scrim: rgba(11, 13, 18, 0.72);
      --display: "Barlow Condensed", "Arial Narrow", sans-serif;
      --sans: Inter, system-ui, -apple-system, sans-serif;
      --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    @media (prefers-color-scheme: light) {
      :root {
        color-scheme: light;
        --ground: #f3f5f8;
        --sheet: #ffffff;
        --sheet-hover: #eceff4;
        --rule: #d5dae3;
        --rule-strong: #7a8599;
        --track: #eceff4;
        --ink: #0b0d12;
        --muted: #4a5466;
        --accent: #b45309;
        --brand-x: #e0201b;
        --mark-left: #4a5466;
        --mark-right: #0b0d12;
        --pass: #15803d;  --pass-ink: #15803d;
        --warn: #f59e0b;  --warn-ink: #b45309;
        --fail: #be123c;  --fail-ink: #be123c;
        --novel: #1d4ed8;
        --none: #7a8599;
        --scrim: rgba(11, 13, 18, 0.40);
      }
    }

    * { box-sizing: border-box; }
    html { -webkit-text-size-adjust: 100%; }
    /* The page behind an open report must not scroll with it. */
    html:has(dialog[open]) { overflow: hidden; }
    body {
      margin: 0; min-height: 100vh; background: var(--ground); color: var(--ink);
      font: 400 0.9375rem/1.5 var(--sans);
    }
    a { color: var(--accent); text-decoration-thickness: 1px; text-underline-offset: 3px; }
    button, input, select { font: inherit; color: inherit; }
    button { cursor: pointer; }
    :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    h1, h2, h3, p, dl, dd, ul { margin: 0; padding: 0; }
    .num { font-family: var(--mono); font-variant-numeric: tabular-nums; }
    .muted { color: var(--muted); }
    .sr {
      position: absolute; width: 1px; height: 1px; overflow: hidden;
      clip-path: inset(50%); white-space: nowrap;
    }
    /* Colour hooks: one class sets both the mark colour and its readable text colour. */
    .t-PASS { --c: var(--pass); --ci: var(--pass-ink); }
    .t-WARN { --c: var(--warn); --ci: var(--warn-ink); }
    .t-FAIL { --c: var(--fail); --ci: var(--fail-ink); }
    .t-NOVEL { --c: var(--novel); --ci: var(--ink); }
    .t-OTHER { --c: var(--none); --ci: var(--muted); }

    .wrap { max-width: 1400px; margin: 0 auto; padding: 32px 24px 56px; }

    /* Masthead */
    header { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 20px 32px; }
    .brand-lockup { display: flex; align-items: center; gap: 14px; }
    .ax-mark { width: 42px; height: 42px; flex-shrink: 0; display: block; }
    h1 {
      font-family: var(--display); font-size: clamp(2rem, 1.5rem + 2vw, 2.75rem);
      line-height: 0.98; font-weight: 800; letter-spacing: 0.22em; text-transform: uppercase;
      display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap;
    }
    .ax-x { color: var(--brand-x); }
    .ax-sub-tag {
      font-family: var(--display); font-size: 0.52em; font-weight: 700; letter-spacing: 0.14em;
      color: var(--accent); border: 1px solid var(--rule-strong); padding: 3px 8px; border-radius: 4px;
    }
    .sub { margin-top: 8px; color: var(--muted); max-width: 62ch; }
    .sub code { font-family: var(--mono); font-size: 0.9em; color: var(--ink); }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    #updatedAt { font-size: 0.8125rem; color: var(--muted); margin-right: 8px; }
    #updatedAt.bad { color: var(--fail-ink); }
    .btn {
      display: inline-flex; align-items: center; min-height: 40px; padding: 0 14px;
      background: var(--sheet); border: 1px solid var(--rule); border-radius: 4px;
      color: var(--ink); font-size: 0.875rem; font-weight: 550; text-decoration: none; white-space: nowrap;
    }
    .btn:hover { border-color: var(--rule-strong); }
    .btn:disabled { color: var(--muted); cursor: progress; }

    .guide {
      margin-top: 20px; background: var(--sheet); border: 1px solid var(--rule); border-radius: 4px;
    }
    .guide summary {
      padding: 12px 16px; cursor: pointer; font-size: 0.875rem; font-weight: 600;
      display: flex; align-items: center; justify-content: space-between; gap: 12px; list-style: none;
    }
    .guide summary::-webkit-details-marker { display: none; }
    .guide summary .g-hint { font-size: 0.8125rem; font-weight: 500; color: var(--accent); }
    .guide[open] summary { border-bottom: 1px solid var(--rule); }
    .guide-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
      gap: 16px; padding: 16px; font-size: 0.84rem; line-height: 1.5; color: var(--muted);
    }
    .guide-grid h3 {
      font-family: var(--display); font-size: 1rem; letter-spacing: 0.06em; text-transform: uppercase;
      color: var(--ink); margin-bottom: 6px;
    }
    .guide-grid strong { color: var(--ink); }
    .r-tags { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 5px; }
    .r-tag {
      font-size: 0.72rem; font-weight: 500; padding: 1px 7px; border-radius: 3px;
      border: 1px solid var(--rule); background: var(--ground); color: var(--muted);
    }
    .r-tag.t-FAIL { border-color: color-mix(in srgb, var(--fail) 45%, var(--rule)); color: var(--fail-ink); }
    .r-tag.t-WARN { border-color: color-mix(in srgb, var(--warn) 45%, var(--rule)); color: var(--warn-ink); }
    .takeaway {
      margin-top: 18px; padding: 14px 16px; background: var(--ground);
      border: 1px solid var(--rule); border-left: 3px solid var(--accent); border-radius: 4px;
      font-size: 0.875rem; line-height: 1.55;
    }
    .takeaway h3 {
      font-family: var(--display); font-size: 0.95rem; letter-spacing: 0.08em; text-transform: uppercase;
      color: var(--ink); margin-bottom: 6px;
    }
    .takeaway ul { margin: 6px 0 0 18px; padding: 0; color: var(--muted); }
    .takeaway li { margin-bottom: 4px; }
    .cat-group { margin-top: 12px; border: 1px solid var(--rule); border-radius: 4px; background: var(--ground); }
    .cat-group summary {
      padding: 10px 14px; cursor: pointer; font-size: 0.84rem; font-weight: 600;
      display: flex; justify-content: space-between; align-items: center; gap: 10px;
    }
    .cat-group .cat-list { padding: 0 14px 12px; }

    /* Readout band */
    .band { margin-top: 28px; background: var(--sheet); border-top: 2px solid var(--rule-strong); border-bottom: 1px solid var(--rule); }
    .stats { display: grid; grid-template-columns: 1.3fr repeat(6, 1fr); }
    .stat { padding: 14px 18px 16px; border-left: 1px solid var(--rule); }
    .stat:first-child { border-left: 0; }
    .stat dt { display: flex; align-items: center; gap: 7px; color: var(--muted); font-size: 0.8125rem; white-space: nowrap; }
    .key { width: 9px; height: 9px; border-radius: 2px; background: var(--c); }
    .stat dd { font-size: 1.75rem; line-height: 1.15; font-weight: 600; font-variant-numeric: tabular-nums; letter-spacing: -0.02em; margin-top: 2px; }
    .stat dd small { font-size: 0.8125rem; font-weight: 400; color: var(--muted); letter-spacing: 0; }

    /* Fidelity profile: one bar per listed build, same order as the ledger below. */
    .profile { border-top: 1px solid var(--rule); padding: 12px 18px 14px; }
    .profile-head { display: flex; justify-content: space-between; gap: 4px 20px; flex-wrap: wrap; font-size: 0.8125rem; min-height: 1.5em; }
    .readout { color: var(--muted); overflow-wrap: anywhere; }
    .plot { display: grid; grid-template-columns: auto 1fr; gap: 0 10px; margin-top: 10px; }
    .axis { display: flex; flex-direction: column; justify-content: space-between; height: 76px; margin: -6px 0; text-align: right; font: 400 0.6875rem/12px var(--mono); color: var(--muted); }
    .bars {
      display: flex; align-items: flex-end; gap: 2px; height: 64px; overflow-x: auto; overflow-y: hidden;
      background: linear-gradient(var(--rule), var(--rule)) 0 0 / 100% 1px no-repeat,
                  linear-gradient(var(--rule), var(--rule)) 0 50% / 100% 1px no-repeat,
                  linear-gradient(var(--rule-strong), var(--rule-strong)) 0 100% / 100% 1px no-repeat;
    }
    /* The full-height column is the hit target; the visible bar is its ::after. */
    .bars > i { flex: 1 1 0; min-width: 4px; height: 100%; display: flex; align-items: flex-end; justify-content: center; cursor: pointer; }
    .bars > i::after { content: ""; width: 100%; max-width: 24px; height: var(--h); background: var(--c); border-radius: 3px 3px 0 0; }
    .bars > i.none::after { height: 5px; background: repeating-linear-gradient(90deg, var(--none) 0 2px, transparent 2px 4px); border-radius: 0; }
    .bars:hover > i:not(:hover)::after { opacity: 0.4; }

    /* Controls */
    .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin: 24px 0 12px; }
    .search, select { height: 40px; background: var(--sheet); border: 1px solid var(--rule); border-radius: 4px; padding: 0 12px; }
    .search { flex: 1 1 280px; min-width: 0; }
    .search::placeholder { color: var(--muted); opacity: 1; }
    .search:hover, select:hover { border-color: var(--rule-strong); }
    select { font-size: 0.875rem; }
    .pills { display: flex; border: 1px solid var(--rule); border-radius: 4px; background: var(--sheet); }
    .pill { display: inline-flex; align-items: center; gap: 7px; height: 38px; padding: 0 13px; border: 0; border-left: 1px solid var(--rule); background: none; font-size: 0.875rem; font-weight: 550; }
    .pill:first-child { border-left: 0; border-radius: 3px 0 0 3px; }
    .pill:last-child { border-radius: 0 3px 3px 0; }
    .pill:hover { background: var(--sheet-hover); }
    .pill[aria-pressed="true"] { background: var(--ink); color: var(--sheet); }
    .count { font-size: 0.8125rem; color: var(--muted); margin-bottom: 8px; }

    /* Ledger */
    table { width: 100%; border-collapse: collapse; background: var(--sheet); border-top: 2px solid var(--rule-strong); }
    th {
      position: sticky; top: 0; z-index: 2; background: var(--sheet); text-align: left; vertical-align: top;
      padding: 10px 12px; font-size: 0.8125rem; font-weight: 600; white-space: nowrap;
      box-shadow: inset 0 -1px var(--rule);
    }
    th small { display: block; font-size: 0.75rem; font-weight: 400; color: var(--muted); }
    .sort { border: 0; background: none; padding: 0; font-weight: 600; text-align: left; }
    .sort:hover { text-decoration: underline; text-underline-offset: 3px; }
    th[aria-sort] .sort::after { content: " ↓"; color: var(--accent); }
    th[aria-sort="ascending"] .sort::after { content: " ↑"; }
    td { padding: 11px 12px; border-bottom: 1px solid var(--rule); vertical-align: middle; }
    tbody tr[data-key] { cursor: pointer; }
    tbody tr[data-key]:hover, tbody tr.lit { background: var(--sheet-hover); }
    td.c-repo { width: 30%; }
    td.c-lic { min-width: 112px; }

    .badge {
      display: inline-flex; align-items: center; gap: 6px; padding: 2px 8px 2px 6px; border-radius: 3px;
      background: color-mix(in srgb, var(--c) 15%, transparent); color: var(--ci);
      font-size: 0.8125rem; font-weight: 650; line-height: 1.5; white-space: nowrap;
    }
    .badge svg { width: 12px; height: 12px; flex: none; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
    .repo { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 8px; }
    .repo-name { font-weight: 650; color: var(--ink); text-decoration-color: transparent; overflow-wrap: anywhere; }
    a.repo-name:hover { color: var(--accent); text-decoration-color: currentColor; }
    .repo-name span { font-weight: 400; color: var(--muted); }
    .host { font-size: 0.75rem; line-height: 1.5; color: var(--muted); border: 1px solid var(--rule); border-radius: 3px; padding: 0 5px; white-space: nowrap; }
    .meta { font-size: 0.8125rem; color: var(--muted); margin-top: 1px; overflow-wrap: anywhere; }
    .meta .num { font-size: 0.75rem; }
    .meta b { font-weight: 600; }
    .bad { color: var(--fail-ink); }
    .iffy { color: var(--warn-ink); }
    .reloc { display: block; font-size: 0.8125rem; margin-top: 3px; color: var(--warn-ink); overflow-wrap: anywhere; }

    /* Meters. Fidelity and novel code fill from zero because more is better.
       DMCA risk is a needle on the same scale, so a low value never looks like an empty score. */
    .meter { display: grid; grid-template-columns: 3.4em minmax(56px, 1fr); align-items: center; gap: 10px; min-width: 126px; }
    .meter > .num { text-align: right; font-size: 0.875rem; font-weight: 500; }
    .meter > .na { text-align: left; font-size: 0.8125rem; color: var(--muted); grid-column: 1 / -1; padding-left: 1.2em; }
    .bar { display: block; position: relative; height: 8px; border-radius: 2px; background: var(--track); }
    .bar > i { position: absolute; inset: 0 auto 0 0; width: var(--v); background: var(--c); border-radius: 2px; }
    .bar.needle { height: 2px; border-radius: 0; background: linear-gradient(90deg, var(--c) var(--v), var(--track) var(--v)); }
    .bar.needle > i { inset: -6px auto auto clamp(0px, calc(var(--v) - 2px), calc(100% - 4px)); width: 4px; height: 14px; border-radius: 1px; }
    .state { font-size: 0.875rem; white-space: nowrap; }
    .lic { font-size: 0.8125rem; overflow-wrap: anywhere; }
    .when { font-size: 0.875rem; white-space: nowrap; }
    .when small { display: block; font-size: 0.75rem; color: var(--muted); }
    .open { display: grid; place-items: center; width: 32px; height: 32px; border: 1px solid transparent; border-radius: 4px; background: none; color: var(--muted); font-size: 1.125rem; line-height: 1; }
    tr:hover .open { border-color: var(--rule-strong); color: var(--ink); }
    td.empty { padding: 48px 20px; text-align: center; color: var(--muted); }
    td.empty .btn { margin-top: 12px; }
    footer { margin-top: 20px; display: grid; gap: 4px; color: var(--muted); font-size: 0.8125rem; max-width: 90ch; }

    /* Report drawer. A native modal dialog supplies Esc, the focus trap and focus return. */
    dialog {
      position: fixed; inset: 0 0 0 auto; width: min(680px, 100vw); height: 100dvh; max-width: none; max-height: none;
      margin: 0; padding: 0; border: 0; border-left: 1px solid var(--rule); background: var(--sheet); color: var(--ink);
      overflow-y: auto; overscroll-behavior: contain;
    }
    dialog::backdrop { background: var(--scrim); }
    dialog[open] { animation: slide 0.2s cubic-bezier(0.2, 0.7, 0.2, 1); }
    @keyframes slide { from { transform: translateX(48px); } }
    .d-head { position: sticky; top: 0; z-index: 1; display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; padding: 20px 24px 16px; background: var(--sheet); border-bottom: 1px solid var(--rule); }
    .d-head h2 { font-size: 1.375rem; line-height: 1.2; font-weight: 650; font-stretch: 108%; letter-spacing: -0.015em; margin-bottom: 8px; overflow-wrap: anywhere; }
    .d-head h2 a { color: inherit; }
    .d-tags { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 12px; }
    .d-body { padding: 0 24px 40px; }
    .d-scores { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; padding: 20px 0; }
    .d-score p { font-size: 0.8125rem; color: var(--muted); }
    .d-score strong { display: block; font-size: 1.75rem; line-height: 1.3; font-weight: 600; font-variant-numeric: tabular-nums; letter-spacing: -0.02em; margin-bottom: 8px; }
    /* Gives the 2px needle track the same 8px footprint as the bars beside it. */
    .d-score .bar.needle { border-block: 3px solid transparent; height: 8px; background-clip: padding-box; }
    .d-score .bar.needle > i { top: -6px; }
    .d-score small { display: block; margin-top: 8px; font-size: 0.8125rem; color: var(--muted); }
    .facts { display: grid; grid-template-columns: 9rem 1fr; gap: 6px 16px; padding: 16px 0; border-top: 1px solid var(--rule); font-size: 0.875rem; }
    .facts dt { color: var(--muted); }
    .facts dd { overflow-wrap: anywhere; }
    .facts .num { font-size: 0.8125rem; }
    .sec { border-top: 1px solid var(--rule); padding: 18px 0; }
    .sec h3 { font-size: 1rem; font-weight: 650; margin-bottom: 10px; }
    .sec h3 span { font-weight: 400; color: var(--muted); font-size: 0.875rem; margin-left: 6px; }
    .prose { white-space: pre-wrap; overflow-wrap: anywhere; max-width: 68ch; }
    .line { list-style: none; display: grid; gap: 10px; }
    .line li { display: grid; grid-template-columns: 7.5rem 1fr; gap: 0 12px; font-size: 0.875rem; }
    .line .num { font-size: 0.8125rem; overflow-wrap: anywhere; }
    .line small { grid-column: 2; font-size: 0.8125rem; color: var(--muted); overflow-wrap: anywhere; }
    .over { display: grid; grid-template-columns: 1fr 150px; gap: 2px 16px; align-items: center; padding: 8px 0; font-size: 0.875rem; }
    .over small { display: block; color: var(--muted); font-size: 0.8125rem; overflow-wrap: anywhere; }
    .finding { display: grid; grid-template-columns: 76px 1fr; gap: 0 12px; padding: 12px 0; border-top: 1px solid var(--rule); }
    h3 + .finding { border-top: 0; padding-top: 0; }
    .f-top { display: flex; flex-wrap: wrap; gap: 2px 12px; font-weight: 600; }
    .f-cost { font-weight: 500; font-size: 0.875rem; color: var(--fail-ink); }
    .f-loc { font: 400 0.8125rem/1.5 var(--mono); color: var(--muted); overflow-wrap: anywhere; }
    .f-detail { margin-top: 4px; font-size: 0.875rem; white-space: pre-wrap; overflow-wrap: anywhere; }

    /* Below this width eight columns no longer fit, so each row becomes a card with its
       three meters side by side. Explicit ARIA roles in the markup keep it a table. */
    @media (max-width: 1080px) {
      .stats { grid-template-columns: repeat(4, 1fr); }
      .stat { border-left: 0; padding-bottom: 8px; }
      table, tbody { display: block; }
      thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
      tbody tr { display: grid; grid-template-columns: repeat(3, 1fr) 32px; gap: 10px 20px; padding: 16px 18px; border-bottom: 1px solid var(--rule); }
      td, td.c-repo { display: block; padding: 0; border: 0; width: auto; min-width: 0; }
      .c-repo { order: 1; grid-column: 1 / 4; }
      .c-open { order: 2; }
      .c-verdict { order: 3; }
      .c-state { order: 4; align-self: center; }
      .c-when { order: 5; grid-column: 3 / 5; align-self: center; }
      .c-fid { order: 6; } .c-risk { order: 7; } .c-novel { order: 8; grid-column: 3 / 5; }
      .c-lic { order: 9; grid-column: 1 / -1; }
      .c-lic::before { content: "License "; color: var(--muted); }
      .c-fid::before, .c-risk::before, .c-novel::before { content: attr(data-label); display: block; font-size: 0.8125rem; color: var(--muted); }
      .meter { grid-template-columns: 1fr; gap: 6px; min-width: 0; }
      .meter > .num, .meter > .na { text-align: left; padding: 0; }
      .meter > .num { font-size: 1rem; }
      .bar.needle { margin: 3px 0; }
      td.empty { grid-column: 1 / -1; padding: 32px 0; }
    }
    @media (max-width: 600px) {
      .wrap { padding: 24px 16px 40px; }
      #updatedAt { flex-basis: 100%; }
      .stats { grid-template-columns: repeat(3, 1fr); }
      .stat { padding: 10px 14px 6px; }
      .stat:first-child { grid-column: 1 / -1; }
      .stat dd { font-size: 1.5rem; }
      .profile { padding-inline: 14px; }
      .search, .pills { flex: 1 1 100%; }
      .search, select { font-size: 1rem; } /* 16px stops iOS zooming the page on focus. */
      .pill { flex: 1; justify-content: center; padding: 0 6px; }
      select { flex: 1 1 110px; min-width: 0; padding: 0 8px; }
      #sortBy { flex-basis: 172px; }
      tbody tr { padding: 14px; column-gap: 14px; }
      .when small { display: none; }
      .d-head { padding: 16px; } .d-body { padding: 0 16px 32px; }
      .d-scores { gap: 14px; }
      .facts { grid-template-columns: 6.5rem 1fr; }
      .line li { grid-template-columns: 1fr; } .line small { grid-column: 1; }
      .over { grid-template-columns: 1fr; }
      .finding { grid-template-columns: 1fr; gap: 6px; }
    }
    @media (prefers-reduced-motion: reduce) { dialog[open] { animation: none; } }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="brand-lockup">
          <svg class="ax-mark" viewBox="0 0 48 48" aria-hidden="true">
            <path fill="#f59e0b" d="M 24 1 L 44 12 L 24 23 L 4 12 Z" />
            <path fill="var(--mark-left)" d="M 4 17 L 24 28 L 24 47 L 4 36 Z" />
            <path fill="var(--mark-right)" d="M 24 28 L 44 17 L 44 36 L 24 47 Z" />
          </svg>
          <h1><span>A<span class="ax-x">X</span>ION</span><span class="ax-sub-tag">VALIDATOR</span></h1>
        </div>
        <p class="sub">Automated, open-rubric risk &amp; fidelity checks for every repository run through <code>!validate</code> — including Axion itself. Flags highlight DMCA takedown exposure and lowered visual defaults to protect contributors and inform users.</p>
      </div>
      <div class="actions">
        <span id="updatedAt" role="status">Loading…</span>
        <button class="btn" id="refreshBtn" type="button">Refresh</button>
        <a class="btn" href="/api/builds" target="_blank" rel="noopener">JSON API</a>
      </div>
    </header>

    <details class="guide">
      <summary>
        <span>Why we flag things &amp; past DMCA precedent — how to read these scores</span>
        <span class="g-hint">Expand guide</span>
      </summary>
      <div class="guide-grid">
        <div>
          <h3>Why DMCA Risk = 100 Happens</h3>
          <p>A <strong>FAIL</strong> is a legal-exposure warning, not a judgment of engineering skill. Publishers run automated GitHub sweeps for trademarked game names in repo titles, READMEs, and source files — the same pattern behind <strong>Take-Two's takedowns of re3 / reVC (2021)</strong> and multiple console recomp/mod repos. Shipping proprietary binaries, SDK files, or decryption keys was also the core trigger behind <strong>Nintendo's takedowns of Lockpick_RCM (2023), Yuzu (2024), and Citra</strong>.</p>
        </div>
        <div>
          <h3>Hardware Fidelity (0–100)</h3>
          <p>Measures the visual quality a <strong>new user gets on first launch</strong>, quoting exact source lines. <strong>100</strong> means native console-equivalent defaults (e.g., 0.67 render scale = 1440p→4K, native textures, RT intact). Deductions flag silent render-scale cuts, dropped mip levels, or forced frame-gen so benchmark claims stay apples-to-apples.</p>
        </div>
        <div>
          <h3>Novel Code % &amp; Clean-Room Hygiene</h3>
          <p><strong>Novel Code %</strong> compares source files line-by-line against public reference repositories for attribution transparency. <strong>Decode tables</strong> (e.g. <code>bcpack-tables.bin</code>) are marked <strong>WARN (+15)</strong> rather than FAIL to encourage user-supplied local installation instead of tracking Microsoft files in Git.</p>
        </div>
      </div>
    </details>

    <main>
      <section class="band" aria-label="Overview">
        <dl class="stats" id="stats"></dl>
        <!-- Pointer shortcut only: the ledger below carries the same data for keyboard and screen readers. -->
        <div class="profile" aria-hidden="true">
          <div class="profile-head"><span>Fidelity of each listed build</span><span class="readout" id="readout"></span></div>
          <div class="plot">
            <div class="axis"><span>100</span><span>50</span><span>0</span></div>
            <div class="bars" id="bars"></div>
          </div>
        </div>
      </section>

      <section class="controls" aria-label="Filter and sort">
        <input id="search" class="search" type="search" aria-label="Search builds" placeholder="Search repo, host, license, commit or notes" autocomplete="off" spellcheck="false" />
        <div class="pills" id="verdictPills" role="group" aria-label="Verdict">
          <button class="pill" type="button" data-verdict="ALL" aria-pressed="true">All</button>
          <button class="pill t-PASS" type="button" data-verdict="PASS" aria-pressed="false"><span class="key"></span>PASS</button>
          <button class="pill t-WARN" type="button" data-verdict="WARN" aria-pressed="false"><span class="key"></span>WARN</button>
          <button class="pill t-FAIL" type="button" data-verdict="FAIL" aria-pressed="false"><span class="key"></span>FAIL</button>
        </div>
        <select id="statusFilter" aria-label="Lifecycle state">
          <option value="ALL">All states</option>
          <option value="active">Active</option>
          <option value="dmca_removed">DMCA removed</option>
          <option value="relocated">Relocated</option>
          <option value="archived">Archived</option>
          <option value="private">Private</option>
          <option value="unreachable">Unreachable</option>
        </select>
        <select id="sortBy" aria-label="Sort builds">
          <option value="validated">Sort: last validated</option>
          <option value="fidelity">Sort: highest fidelity</option>
          <option value="dmca">Sort: lowest DMCA risk</option>
          <option value="novel">Sort: most novel code</option>
        </select>
      </section>

      <p class="count" id="count" role="status"></p>
      <table role="table" aria-label="Validated builds">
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
            <th role="columnheader" scope="col"><span class="sr">Report</span></th>
          </tr>
        </thead>
        <tbody id="rows" role="rowgroup"><tr><td colspan="9" class="empty">Loading validated builds…</td></tr></tbody>
      </table>
    </main>

    <footer>
      <p>Hardware fidelity runs from 0 to 100. DMCA risk runs from 0 (clean-room) to 100 (violation). Novel code is the line-verified share that is original to the repository.</p>
      <p>Select a row for its findings, codebase overlap and relocation lineage.</p>
    </footer>
  </div>

  <dialog id="drawer" aria-labelledby="drawerTitle"><div id="drawerContent"></div></dialog>

  <script>
    // This page lives in a normal (non-raw) Python string, so it must contain no backslashes.
    // INVARIANT: repository names, notes and findings are untrusted. Every dynamic value that
    // reaches innerHTML goes through esc(), and every href goes through safeUrl() as well.
    const $ = (id) => document.getElementById(id);
    let allEntries = [];
    let activeVerdict = "ALL";
    let detailRequest = 0; // Drops a slow response when another report was opened meanwhile.

    const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
    // Escaping alone does not stop a javascript: link, so only http(s) URLs become links.
    const safeUrl = (u) => /^https?:[/][/]/i.test(u || "") ? u : "";

    const VERDICTS = ["PASS", "WARN", "FAIL"];
    const STATES = {
      active: "Active", dmca_removed: "DMCA removed", relocated: "Relocated",
      archived: "Archived", private: "Private", unreachable: "Unreachable"
    };
    const has = (v) => v !== null && v !== undefined;
    const tone = (v) => "t-" + (VERDICTS.includes(v) ? v : "OTHER");
    const fidTone = (v) => !has(v) ? "t-OTHER" : v >= 85 ? "t-PASS" : v >= 60 ? "t-WARN" : "t-FAIL";
    const riskTone = (v) => !has(v) ? "t-OTHER" : v === 0 ? "t-PASS" : v < 35 ? "t-WARN" : "t-FAIL";
    const stateName = (s) => STATES[s] || s || "Unknown";
    const stateTone = (s) => s === "dmca_removed" ? "bad" : s === "relocated" ? "iffy" : s === "active" ? "" : "muted";
    const plural = (n, word) => n + " " + word + (n === 1 ? "" : "s");

    const fmtDate = (ts) => ts ? new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 16) : "";
    const ago = (ts) => {
      const m = Math.max(0, Math.floor((Date.now() / 1000 - ts) / 60));
      return m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 1440 ? Math.floor(m / 60) + " h ago" : plural(Math.floor(m / 1440), "day") + " ago";
    };

    // Each verdict has its own shape, so it never depends on colour alone.
    const ICONS = { PASS: "M2 6.5 5 9.5 10 3", WARN: "M6 2v5M6 10v.01", FAIL: "M3 3l6 6M9 3l-6 6", OTHER: "M3 6h6" };
    const badge = (v) => `<span class="badge ${tone(v)}"><svg viewBox="0 0 12 12" aria-hidden="true"><path d="${ICONS[v] || ICONS.OTHER}"/></svg>${esc(v === "UNVALIDATED" ? "None" : v)}</span>`;

    const bar = (val, cls, needle) => {
      const pct = Math.max(0, Math.min(100, Number(val) || 0));
      return `<span class="bar ${cls}${needle ? " needle" : ""}" style="--v:${pct}%"><i></i></span>`;
    };
    const meter = (val, cls, opts = {}) => has(val)
      ? `<div class="meter"><span class="num">${esc(val)}${opts.suffix || ""}</span>${bar(val, cls, opts.needle)}</div>`
      : `<div class="meter"><span class="na" title="${esc(opts.why || "")}">N/A</span></div>`;
    const whyUnscored = (e) => e.is_mod ? "Mods are not scored for fidelity" : (e.fidelity_unverified || "No score recorded");

    const repoName = (e, cls) => {
      const name = String(e.display_repo || e.repo_key || "");
      const cut = name.lastIndexOf("/") + 1;
      const inner = `<span>${esc(name.slice(0, cut))}</span>${esc(name.slice(cut))}`;
      const url = safeUrl(e.url);
      return url ? `<a class="${cls}" href="${esc(url)}" target="_blank" rel="noopener">${inner}</a>` : `<span class="${cls}">${inner}</span>`;
    };

    function renderStats(s) {
      const removed = (s.by_status && s.by_status.dmca_removed) || 0;
      const key = (v) => `<span class="key ${tone(v)}"></span>`;
      const cells = [
        ["Validated builds", esc(s.total ?? 0) + (s.other ? ` <small>${esc(s.other)} without a verdict</small>` : "")],
        [key("PASS") + "PASS", esc(s.pass ?? 0)],
        [key("WARN") + "WARN", esc(s.warn ?? 0)],
        [key("FAIL") + "FAIL", esc(s.fail ?? 0)],
        ["Clean-room", esc(s.clean_room ?? 0) + " <small>risk 0</small>"],
        ["Average fidelity", has(s.avg_fidelity) ? esc(s.avg_fidelity) : "N/A"],
        ["DMCA removed", removed ? `<span class="bad">${esc(removed)}</span>` : "0"]
      ];
      $("stats").innerHTML = cells.map(([label, val]) => `<div class="stat"><dt>${label}</dt><dd>${val}</dd></div>`).join("");
    }

    const SORTS = {
      fidelity: (a, b) => (b.fidelity ?? -1) - (a.fidelity ?? -1),
      dmca: (a, b) => (a.dmca_risk ?? 999) - (b.dmca_risk ?? 999),
      novel: (a, b) => (b.novel_pct ?? -1) - (a.novel_pct ?? -1),
      validated: (a, b) => (b.last_validated_at || b.updated_at || 0) - (a.last_validated_at || a.updated_at || 0)
    };

    function rowHtml(e) {
      const reloc = (e.relocations_out || []).map((r) => `<span class="reloc">Moved to ${esc(r.to_repo_key)} (${esc(r.reason)})</span>`)
        .concat((e.relocations_in || []).map((r) => `<span class="reloc">Moved from ${esc(r.from_repo_key)} (${esc(r.reason)})</span>`)).join("");
      const issues = [
        e.fail_count ? `<b class="bad">${esc(e.fail_count)} fail</b>` : "",
        e.warn_count ? `<b class="iffy">${esc(e.warn_count)} warn</b>` : ""
      ].filter(Boolean).join(", ");
      const when = e.last_validated_at
        ? `${esc(fmtDate(e.last_validated_at))}<small>${esc(ago(e.last_validated_at))}</small>` : '<span class="muted">Never</span>';
      const tagsHtml = (e.reason_tags || []).length
        ? `<div class="r-tags">${e.reason_tags.map((t) => `<span class="r-tag t-${esc(t.tone)}">${esc(t.label)}</span>`).join("")}</div>`
        : "";
      return `
        <tr role="row" data-key="${esc(e.repo_key)}">
          <td role="cell" class="c-verdict">${badge(e.verdict)}</td>
          <td role="cell" class="c-repo">
            <div class="repo">${repoName(e, "repo-name")}<span class="host">${esc(e.host)}</span></div>
            <div class="meta"><span class="num">${esc(e.branch || "default")} @ ${esc((e.head_sha || "").slice(0, 10) || "no commit")}</span> · ${esc(plural(e.validation_count || 0, "run"))}${issues ? " · " + issues : ""}</div>
            ${tagsHtml}${reloc}
          </td>
          <td role="cell" class="c-fid" data-label="Fidelity">${meter(e.fidelity, fidTone(e.fidelity), { why: whyUnscored(e) })}</td>
          <td role="cell" class="c-risk" data-label="DMCA risk">${meter(e.dmca_risk, riskTone(e.dmca_risk), { needle: true })}</td>
          <td role="cell" class="c-novel" data-label="Novel code">${meter(e.novel_pct, "t-NOVEL", { suffix: "%" })}</td>
          <td role="cell" class="c-lic lic${!e.license || e.license === "NONE" ? " muted" : ""}">${esc(!e.license || e.license === "NONE" ? "None" : e.license)}</td>
          <td role="cell" class="c-state state ${stateTone(e.status)}">${esc(stateName(e.status))}</td>
          <td role="cell" class="c-when when">${when}</td>
          <td role="cell" class="c-open"><button class="open" type="button" aria-haspopup="dialog" aria-label="Open report for ${esc(e.display_repo)}">›</button></td>
        </tr>`;
    }

    function render() {
      const q = $("search").value.trim().toLowerCase();
      const state = $("statusFilter").value;
      const sortBy = $("sortBy").value;
      const list = allEntries.filter((e) => {
        if (activeVerdict !== "ALL" && e.verdict !== activeVerdict) return false;
        if (state !== "ALL" && e.status !== state) return false;
        return !q || [e.repo_key, e.display_repo, e.host, e.license, e.branch, e.head_sha, e.notes].join(" ").toLowerCase().includes(q);
      }).sort(SORTS[sortBy]);

      document.querySelectorAll("th[data-sort]").forEach((th) => {
        if (th.dataset.sort === sortBy) th.setAttribute("aria-sort", sortBy === "dmca" ? "ascending" : "descending");
        else th.removeAttribute("aria-sort");
      });
      $("count").textContent = list.length === allEntries.length
        ? plural(list.length, "build") : `${list.length} of ${plural(allEntries.length, "build")}`;
      $("readout").textContent = "";
      $("bars").innerHTML = list.map((e) =>
        `<i class="${tone(e.verdict)}${has(e.fidelity) ? "" : " none"}" style="--h:${Math.max(3, Math.min(100, Number(e.fidelity) || 0))}%" data-key="${esc(e.repo_key)}"></i>`).join("");
      $("rows").innerHTML = list.map(rowHtml).join("") || (allEntries.length
        ? '<tr><td colspan="9" class="empty">No builds match these filters.<br><button class="btn" id="clearBtn" type="button">Clear filters</button></td></tr>'
        : '<tr><td colspan="9" class="empty">No builds yet. Run !validate on a repository to add the first one.</td></tr>');
    }

    function setVerdict(v) {
      activeVerdict = v;
      $("verdictPills").querySelectorAll(".pill").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.verdict === v)));
    }

    const drawerHead = (title, tags, actions = "") => `
      <div class="d-head"><div><h2 id="drawerTitle">${title}</h2><div class="d-tags">${tags}</div></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end">${actions}<button class="btn" type="button" data-close>Close</button></div></div>`;

    function detailHtml(d) {
      const rank = (f) => { const i = ["FAIL", "WARN"].indexOf(f.severity); return i < 0 ? 2 : i; };
      const findings = (d.findings || []).slice().sort((a, b) => rank(a) - rank(b));
      const total = has(d.findings_count) ? d.findings_count : findings.length;
      const score = (label, val, cls, opts) => `
        <div class="d-score"><p>${label}</p><strong>${has(val) ? esc(val) + (opts.suffix || "") : "N/A"}</strong>
        ${has(val) ? bar(val, cls, opts.needle) : ""}<small>${esc(opts.note)}</small></div>`;
      const facts = [
        ["Ledger key", d.repo_key, 1], ["Host", d.host], ["Branch", d.branch || "default", 1], ["Commit", d.head_sha || "Not recorded", 1],
        ["License", !d.license || d.license === "NONE" ? "None" : d.license],
        ["Validated", d.last_validated_at ? `${fmtDate(d.last_validated_at)} UTC, ${plural(d.validation_count || 0, "run")}` : "Never"],
        ["Files", has(d.files_scanned) ? `${d.files_scanned} scanned, ${d.source_files} source` : ""],
        ["Name scan", d.name_scan_complete === false ? "Partial (some files unreadable)" : ""]
      ].filter((f) => f[1]);
      const edge = (label, key, r) => `<li><span class="muted">${label}</span><span class="num">${esc(key)}</span><small>${esc(r.reason)}${r.created_at ? ", " + esc(fmtDate(r.created_at).slice(0, 10)) : ""}</small></li>`;
      const lineage = (d.relocations_in || []).map((r) => edge("Moved from", r.from_repo_key, r))
        .concat((d.relocations_out || []).map((r) => edge("Moved to", r.to_repo_key, r))).join("");
      const overlap = (d.overlap_matches || []).map((o) => `
        <div class="over"><div><strong>${esc(o.anchor)}</strong><small>${esc(o.repo)}, ${esc(o.shared_files)} of ${esc(o.total_files)} files shared</small></div>${meter(o.shared_pct, "t-NOVEL", { suffix: "%" })}</div>`).join("");
      const settings = (d.default_settings || []).map((s) => `
        <div class="finding"><div>${badge(s.points > 0 ? "WARN" : (s.unsettled ? "OTHER" : "PASS"))}</div><div>
          <div class="f-top"><span>${esc(s.name)}</span>
            <span class="num">${esc(s.shown)}</span>
            ${s.points > 0 ? `<span class="f-cost">−${esc(s.points)} fidelity</span>` : ""}
            ${s.unsettled ? '<span class="muted">Unsettled</span>' : (!s.judged ? '<span class="muted">Unscored</span>' : "")}</div>
          ${s.location ? `<div class="f-loc">${esc(s.location)}</div>` : ""}
          ${s.effect ? `<div class="f-detail">${esc(s.effect)}${s.why ? " — " + esc(s.why) : ""}</div>` : ""}
          ${(s.quotes || []).length ? `<pre class="f-loc" style="margin:6px 0 0;white-space:pre-wrap;overflow-x:auto">${esc(s.quotes.join(String.fromCharCode(10)))}</pre>` : ""}
        </div></div>`).join("");
      const caps = (d.security_capabilities || []).map((c) => `
        <div class="finding"><div>${badge("WARN")}</div><div>
          <div class="f-top"><span>${esc(c.name)}</span></div>
          <div class="f-detail">${esc(c.detail)}</div>
        </div></div>`).join("");
      const jsonUrl = "/api/builds/detail?key=" + encodeURIComponent(d.repo_key);
      const actions = `<button class="btn" type="button" data-copy-link="${esc(d.repo_key)}">Copy link</button><a class="btn" href="${esc(jsonUrl)}" target="_blank" rel="noopener">Full JSON</a>`;

      const takeawayPoints = [];
      if (has(d.fidelity) && d.fidelity >= 95) {
        takeawayPoints.push(`Strong native visual fidelity (${d.fidelity}/100) — launch defaults stay faithful to console-level rendering.`);
      } else if (has(d.fidelity)) {
        takeawayPoints.push(`Hardware fidelity scored ${d.fidelity}/100 because first-launch defaults reduce visual settings (see Launch Default Settings or Findings below for quoted lines).`);
      }
      const maxRiskCount = findings.filter((f) => f.max_risk).length;
      const propBinCount = findings.filter((f) => f.category === "dmca" && f.severity === "FAIL" && !f.max_risk).length;
      const bcpackCount = findings.filter((f) => f.category === "dmca" && f.severity === "WARN" && String(f.detail || "").toLowerCase().includes("bcpack")).length;
      const licCount = findings.filter((f) => f.category === "license").length;
      if (maxRiskCount > 0) {
        takeawayPoints.push(`DMCA exposure (100): ${plural(maxRiskCount, "reference")} to the commercial title found in repo metadata or source. Publishers automate takedown sweeps on title names (as seen in Take-Two's re3/reVC takedowns). Scrubbing title references from tracked files removes this trigger.`);
      }
      if (propBinCount > 0) {
        takeawayPoints.push(`Tracked proprietary files (${propBinCount}): shipping copyrighted binaries, archives, or keys is the most common DMCA takedown trigger (e.g. Lockpick_RCM, Yuzu). Requiring users to supply files locally eliminates this risk.`);
      }
      if (bcpackCount > 0) {
        takeawayPoints.push(`Decode tables warning: tracked BCPack tables carry Microsoft copyright risk (WARN-only). Switching to a local user-supplied install clears this.`);
      }
      if (d.dmca_risk === 0) {
        takeawayPoints.push("Clean-room DMCA check (0/100): zero commercial title references or proprietary binaries detected.");
      }
      if (licCount > 0) {
        takeawayPoints.push(`License note (${licCount}): standard SPDX license header/file check flagged a warning or conflict.`);
      }

      const catLabels = {
        dmca: "DMCA & Legal Exposure",
        parity: "Hardware Fidelity & Parity",
        framegen: "Frame-Gen & Upscaling",
        license: "License Hygiene",
      };
      const grouped = new Map();
      for (const f of findings) {
        const k = catLabels[f.category] || (f.category ? f.category.toUpperCase() : "General");
        if (!grouped.has(k)) grouped.set(k, []);
        grouped.get(k).push(f);
      }
      const findingRow = (f) => `
        <div class="finding"><div>${badge(f.severity)}</div><div>
          <div class="f-top"><span>${esc(f.category)}</span>
            ${f.points ? `<span class="f-cost">−${esc(f.points)} fidelity</span>` : ""}
            ${f.max_risk ? '<span class="f-cost">DMCA trigger (100)</span>' : ""}</div>
          ${f.location ? `<div class="f-loc">${esc(f.location)}</div>` : ""}
          ${f.detail ? `<div class="f-detail">${esc(f.detail)}</div>` : ""}
        </div></div>`;
      const findingsHtml = grouped.size
        ? Array.from(grouped.entries()).map(([label, list]) => {
            const fails = list.filter((x) => x.severity === "FAIL").length;
            const warns = list.filter((x) => x.severity === "WARN").length;
            const summaryTxt = [fails ? plural(fails, "fail") : "", warns ? plural(warns, "warn") : ""].filter(Boolean).join(", ");
            const openAttr = list.length <= 12 ? " open" : "";
            return `<details class="cat-group"${openAttr}><summary><span>${esc(label)}</span><span class="muted num">${esc(plural(list.length, "item"))}${summaryTxt ? " · " + esc(summaryTxt) : ""}</span></summary><div class="cat-list">${list.map(findingRow).join("")}</div></details>`;
          }).join("")
        : '<p class="muted">No detailed findings are stored for this build.</p>';

      return drawerHead(repoName(d, ""), `${badge(d.verdict)}<span class="state ${stateTone(d.status)}">${esc(stateName(d.status))}</span>`, actions) + `
        <div class="d-body">
          <div class="d-scores">
            ${score("Fidelity", d.fidelity, fidTone(d.fidelity), { note: has(d.fidelity) ? "out of 100, higher is better" : whyUnscored(d) })}
            ${score("DMCA risk", d.dmca_risk, riskTone(d.dmca_risk), { needle: true, note: d.dmca_risk === 0 ? "clean-room" : "out of 100, lower is better" })}
            ${score("Novel code", d.novel_pct, "t-NOVEL", { suffix: "%", note: "line-verified" })}
          </div>
          ${takeawayPoints.length ? `<div class="takeaway"><h3>Plain-English Takeaway</h3><ul>${takeawayPoints.map((p) => `<li>${esc(p)}</li>`).join("")}</ul></div>` : ""}
          <dl class="facts">${facts.map(([k, v, mono]) => `<dt>${k}</dt><dd${mono ? ' class="num"' : ""}>${esc(v)}</dd>`).join("")}</dl>
          ${d.deep_summary ? `<section class="sec"><h3>Deep analysis summary</h3><p class="prose" style="white-space:pre-wrap">${esc(d.deep_summary)}</p></section>` : ""}
          ${d.notes ? `<section class="sec"><h3>Notes</h3><p class="prose">${esc(d.notes)}</p></section>` : ""}
          ${d.remediation ? `<section class="sec"><h3>Remediation</h3><p class="prose" style="white-space:pre-wrap">${esc(d.remediation)}</p></section>` : ""}
          ${lineage ? `<section class="sec"><h3>Relocation lineage</h3><ul class="line">${lineage}</ul></section>` : ""}
          ${settings ? `<section class="sec"><h3>Launch default settings<span>${esc(d.default_settings.length)}</span></h3>${settings}</section>` : ""}
          ${caps ? `<section class="sec"><h3>Security capabilities<span>${esc(d.security_capabilities.length)}</span></h3>${caps}</section>` : ""}
          ${overlap ? `<section class="sec"><h3>Codebase overlap<span>${esc(d.overlap_matches.length)}</span></h3>${overlap}</section>` : ""}
          <section class="sec"><h3>Full findings<span>${esc(total)}</span></h3>${findingsHtml}</section>
        </div>`;
    }

    const reportPath = (key) => "/report/" + String(key || "").split("/").map(encodeURIComponent).join("/");

    async function openDetail(key) {
      const ticket = ++detailRequest;
      const entry = allEntries.find((e) => e.repo_key === key);
      const title = esc(entry ? entry.display_repo : key);
      const show = (html) => { $("drawerContent").innerHTML = html; };
      history.replaceState(null, "", reportPath(key));
      show(drawerHead(title, '<span class="muted">Loading full report…</span>'));
      if (!$("drawer").open) $("drawer").showModal();
      $("drawer").scrollTop = 0;
      try {
        const res = await fetch("/api/builds/detail?key=" + encodeURIComponent(key));
        if (!res.ok) throw new Error("HTTP " + res.status);
        const d = await res.json();
        if (ticket !== detailRequest) return;
        show(detailHtml(d));
      } catch (err) {
        if (ticket !== detailRequest) return;
        show(drawerHead(title, `<span class="bad">Could not load this report (${esc(err.message)}). Close it and try again.</span>`));
      }
      // Replacing the content removed the focused button; put focus back inside the dialog.
      const close = $("drawerContent").querySelector("[data-close]");
      if ($("drawer").open && close) close.focus({ preventScroll: true });
    }

    async function loadBuilds() {
      const btn = $("refreshBtn");
      const status = $("updatedAt");
      btn.disabled = true;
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
        if (!allEntries.length) $("rows").innerHTML = '<tr><td colspan="9" class="empty">Builds could not be loaded.</td></tr>';
      } finally {
        btn.disabled = false;
      }
    }

    $("search").addEventListener("input", render);
    $("statusFilter").addEventListener("change", render);
    $("sortBy").addEventListener("change", render);
    $("refreshBtn").addEventListener("click", loadBuilds);
    $("verdictPills").addEventListener("click", (ev) => {
      const pill = ev.target.closest(".pill");
      if (pill) { setVerdict(pill.dataset.verdict); render(); }
    });
    document.querySelector("thead").addEventListener("click", (ev) => {
      const th = ev.target.closest(".sort") && ev.target.closest("th");
      if (th) { $("sortBy").value = th.dataset.sort; render(); }
    });
    $("rows").addEventListener("click", (ev) => {
      if (ev.target.id === "clearBtn") {
        $("search").value = ""; $("statusFilter").value = "ALL"; setVerdict("ALL"); render(); $("search").focus();
        return;
      }
      // Repository links go to the host; dragging to select a commit must not open the report.
      if (ev.target.closest("a") || String(getSelection())) return;
      const tr = ev.target.closest("tr[data-key]");
      if (tr) openDetail(tr.dataset.key);
    });
    $("bars").addEventListener("click", (ev) => {
      const b = ev.target.closest("[data-key]");
      if (b) openDetail(b.dataset.key);
    });
    const light = (key) => {
      document.querySelectorAll("tr.lit").forEach((tr) => tr.classList.remove("lit"));
      const e = key && allEntries.find((x) => x.repo_key === key);
      $("readout").textContent = e ? `${e.display_repo}: ${e.verdict}, fidelity ${e.fidelity ?? "N/A"}, DMCA risk ${e.dmca_risk ?? "N/A"}` : "";
      if (e) $("rows").querySelector(`tr[data-key="${CSS.escape(key)}"]`)?.classList.add("lit");
    };
    $("bars").addEventListener("mouseover", (ev) => light(ev.target.closest("[data-key]")?.dataset.key));
    $("bars").addEventListener("mouseleave", () => light(null));
    // The dialog's content fills it, so a click that lands on the dialog itself is the backdrop,
    // except below short content, where the pointer is still inside its box.
    $("drawer").addEventListener("click", (ev) => {
      const copyBtn = ev.target.closest("[data-copy-link]");
      if (copyBtn) {
        const url = location.origin + reportPath(copyBtn.dataset.copyLink);
        navigator.clipboard?.writeText(url).then(() => { copyBtn.textContent = "Copied"; setTimeout(() => { copyBtn.textContent = "Copy link"; }, 1400); });
        return;
      }
      const outside = ev.target === ev.currentTarget && ev.clientX < ev.currentTarget.getBoundingClientRect().left;
      if (outside || ev.target.closest("[data-close]")) ev.currentTarget.close();
    });
    $("drawer").addEventListener("close", () => {
      detailRequest++;
      if (location.pathname.startsWith("/report/") || location.hash.startsWith("#build=")) history.replaceState(null, "", "/");
    });

    loadBuilds().then(() => {
      const initialMeta = document.querySelector('meta[name="axion-initial-build"]')?.getAttribute("content") || "";
      if (initialMeta) {
        openDetail(initialMeta);
      } else if (location.pathname.startsWith("/report/")) {
        const key = decodeURIComponent(location.pathname.slice(8)).split("/").filter(Boolean).join("/");
        if (key) openDetail(key);
      } else if (location.hash.startsWith("#build=")) {
        const key = decodeURIComponent(location.hash.slice(7));
        if (key) openDetail(key);
      }
    });
  </script>
</body>
</html>
"""
