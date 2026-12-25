"""Read-only HTTP dashboard & JSON API for Axion Fluxer Bot validated builds.

Serves directly from the bot's existing asyncio event loop and SQLite `MemoryStore`
(`/data/axion-memory.db`) with zero external dependencies beyond Python's stdlib.

INVARIANT: Strictly read-only (`GET` / `HEAD`). Only exposes public `repo_ledger`,
`repo_relocations`, and sanitized `validation_cache` report summaries — never
conversation turns, memories, contributor links, or credentials.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .repo_ledger import canonical_key_from_parts
from .repo_validator import _validation_report_from_dict

logger = logging.getLogger("axion.web_dashboard")

# Maximum HTTP request header size accepted (16 KiB) to prevent abuse.
_MAX_REQUEST_BYTES = 16384


def _iso_utc(ts: int) -> str:
    if not ts:
        return ""
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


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
            for f in report.findings[:100]
        ]
        overlap = [
            {
                "anchor": str(m[0]),
                "repo": str(m[1]),
                "shared_files": int(m[2]),
                "total_files": int(m[3]),
                "shared_pct": round(float(m[4]), 1),
            }
            for m in (report.overlap_matches or [])[:10]
            if len(m) >= 5
        ]
        out[norm_key] = {
            "files_scanned": report.files_scanned,
            "source_files": report.source_files,
            "tree_entries": report.tree_entries,
            "is_mod": report.is_mod,
            "dev_mode": report.dev_mode,
            "fidelity_unverified": report.fidelity_unverified,
            "name_scan_complete": report.name_scan_complete,
            "findings_count": len(report.findings),
            "fail_count": sum(1 for f in report.findings if f.severity == "FAIL"),
            "warn_count": sum(1 for f in report.findings if f.severity == "WARN"),
            "findings": findings,
            "overlap_matches": overlap,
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
            item["overlap_matches"] = cached["overlap_matches"]
            if include_findings:
                item["findings"] = cached["findings"]
                item["deep_summary"] = cached["deep_summary"]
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


_INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Axion Validator — Validated Builds</title>
  <style>
    :root {
      --bg: #0b0d12;
      --panel: #131720;
      --panel-hover: #1a202d;
      --border: #242c3d;
      --ink: #eef2f8;
      --muted: #8b96ab;
      --amber: #f59e0b;
      --green: #22c55e;
      --red: #ef4444;
      --blue: #38bdf8;
      --purple: #a78bfa;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: radial-gradient(circle at 15% 0%, #151c2c 0%, var(--bg) 55%);
      color: var(--ink);
      font-family: var(--sans);
      min-height: 100vh;
    }
    a { color: var(--blue); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1280px; margin: 0 auto; padding: 28px 20px 64px; }
    header {
      display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between;
      gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 22px;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .dot {
      width: 12px; height: 12px; border-radius: 50%; background: var(--amber);
      box-shadow: 0 0 14px rgba(245, 158, 11, 0.7);
    }
    h1 { margin: 0; font-size: 1.55rem; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
    .hdr-actions { display: flex; align-items: center; gap: 10px; font-size: 0.85rem; }
    .btn {
      background: var(--panel); color: var(--ink); border: 1px solid var(--border);
      padding: 8px 14px; border-radius: 999px; cursor: pointer; font-size: 0.85rem;
      font-weight: 500; transition: background 0.15s, border-color 0.15s;
    }
    .btn:hover { background: var(--panel-hover); border-color: var(--amber); }
    .stats {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px; margin-bottom: 22px;
    }
    .stat {
      background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
      padding: 14px 16px;
    }
    .stat-label { color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; }
    .stat-val { font-size: 1.55rem; font-weight: 700; margin-top: 4px; font-family: var(--mono); }
    .c-green { color: var(--green); }
    .c-amber { color: var(--amber); }
    .c-red { color: var(--red); }
    .c-blue { color: var(--blue); }
    .controls {
      display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
      margin-bottom: 16px;
    }
    .search {
      flex: 1 1 260px; background: var(--panel); border: 1px solid var(--border);
      color: var(--ink); padding: 10px 14px; border-radius: 10px; font-size: 0.9rem;
      outline: none;
    }
    .search:focus { border-color: var(--amber); }
    select {
      background: var(--panel); border: 1px solid var(--border); color: var(--ink);
      padding: 10px 12px; border-radius: 10px; font-size: 0.85rem; outline: none;
    }
    .pills { display: flex; flex-wrap: wrap; gap: 6px; }
    .pill {
      background: var(--panel); border: 1px solid var(--border); color: var(--muted);
      padding: 6px 12px; border-radius: 999px; font-size: 0.8rem; cursor: pointer;
    }
    .pill.active { background: rgba(245, 158, 11, 0.16); border-color: var(--amber); color: var(--ink); }
    .table-wrap {
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
      overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; min-width: 860px; }
    th {
      text-align: left; font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.06em;
      color: var(--muted); padding: 12px 14px; border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    td {
      padding: 12px 14px; border-bottom: 1px solid rgba(36, 44, 61, 0.65);
      vertical-align: middle; font-size: 0.88rem;
    }
    tbody tr { cursor: pointer; transition: background 0.12s; }
    tbody tr:hover { background: var(--panel-hover); }
    tbody tr:last-child td { border-bottom: none; }
    .repo-name { font-weight: 600; color: var(--ink); display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .repo-meta { color: var(--muted); font-size: 0.76rem; font-family: var(--mono); margin-top: 3px; }
    .reloc-note { color: var(--amber); font-size: 0.75rem; margin-top: 4px; font-family: var(--mono); }
    .badge {
      display: inline-block; padding: 3px 9px; border-radius: 999px;
      font-size: 0.72rem; font-weight: 700; font-family: var(--mono); letter-spacing: 0.04em;
    }
    .b-PASS { background: rgba(34, 197, 94, 0.15); color: var(--green); border: 1px solid rgba(34, 197, 94, 0.4); }
    .b-WARN { background: rgba(245, 158, 11, 0.15); color: var(--amber); border: 1px solid rgba(245, 158, 11, 0.4); }
    .b-FAIL { background: rgba(239, 68, 68, 0.15); color: var(--red); border: 1px solid rgba(239, 68, 68, 0.4); }
    .b-OTHER { background: rgba(139, 150, 171, 0.15); color: var(--muted); border: 1px solid var(--border); }
    .st-active { color: var(--green); }
    .st-dmca_removed { color: var(--red); }
    .st-relocated { color: var(--amber); }
    .st-archived, .st-private, .st-unreachable { color: var(--muted); }
    .meter { display: flex; align-items: center; gap: 8px; font-family: var(--mono); font-size: 0.82rem; }
    .bar { width: 58px; height: 6px; border-radius: 999px; background: #1e2636; overflow: hidden; flex-shrink: 0; }
    .bar > i { display: block; height: 100%; border-radius: 999px; }
    .host-tag {
      font-family: var(--mono); font-size: 0.7rem; padding: 2px 6px; border-radius: 6px;
      background: #1d2433; color: var(--muted); border: 1px solid var(--border);
    }
    .empty { padding: 40px 20px; text-align: center; color: var(--muted); }
    .drawer-backdrop {
      position: fixed; inset: 0; background: rgba(5, 7, 11, 0.72); display: none;
      justify-content: flex-end; z-index: 50;
    }
    .drawer-backdrop.open { display: flex; }
    .drawer {
      width: min(620px, 100vw); height: 100%; background: #0f131b;
      border-left: 1px solid var(--border); padding: 22px; overflow-y: auto;
    }
    .drawer-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 16px; }
    .section { margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--border); }
    .section h3 { margin: 0 0 10px; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
    .finding {
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
      padding: 10px 12px; margin-bottom: 8px; font-size: 0.84rem;
    }
    .finding-title { font-weight: 600; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .finding-detail { color: var(--muted); margin-top: 4px; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }
    footer {
      margin-top: 26px; color: var(--muted); font-size: 0.8rem;
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="brand"><span class="dot"></span><h1>Axion Validator — Validated Builds</h1></div>
        <div class="sub">Live public ledger of every repository audited by the Axion Fluxer Bot (<code>!validate</code>).</div>
      </div>
      <div class="hdr-actions">
        <span id="updatedAt" class="sub">Loading…</span>
        <button class="btn" id="refreshBtn" type="button">Refresh</button>
        <a class="btn" href="/api/builds" target="_blank" rel="noopener">JSON API</a>
      </div>
    </header>

    <section class="stats" id="stats"></section>

    <section class="controls">
      <input id="search" class="search" type="search" placeholder="Search repo, host, license, commit SHA, or notes…" />
      <div class="pills" id="verdictPills">
        <button class="pill active" data-verdict="ALL">All Verdicts</button>
        <button class="pill" data-verdict="PASS">PASS</button>
        <button class="pill" data-verdict="WARN">WARN</button>
        <button class="pill" data-verdict="FAIL">FAIL</button>
      </div>
      <select id="statusFilter" aria-label="Lifecycle filter">
        <option value="ALL">All States</option>
        <option value="active">Active</option>
        <option value="dmca_removed">DMCA Removed</option>
        <option value="relocated">Relocated</option>
        <option value="archived">Archived</option>
        <option value="private">Private</option>
        <option value="unreachable">Unreachable</option>
      </select>
      <select id="sortBy" aria-label="Sort builds">
        <option value="validated">Sort: Last Validated</option>
        <option value="fidelity">Sort: Highest Fidelity</option>
        <option value="dmca">Sort: Lowest DMCA Risk</option>
        <option value="novel">Sort: Highest Novel Code %</option>
      </select>
    </section>

    <section class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Repository</th>
            <th>State</th>
            <th>Verdict</th>
            <th>Fidelity</th>
            <th>DMCA Risk</th>
            <th>Novel Code</th>
            <th>License</th>
            <th>Validated</th>
          </tr>
        </thead>
        <tbody id="rows">
          <tr><td colspan="8" class="empty">Loading validated builds…</td></tr>
        </tbody>
      </table>
    </section>

    <footer>
      <span>Scoring: Hardware Fidelity (0–100) · DMCA Risk (0 = clean-room, 100 = violation) · Line-Verified Novel Code %</span>
      <span>Click any row for full findings &amp; relocation lineage</span>
    </footer>
  </div>

  <div class="drawer-backdrop" id="drawerBackdrop">
    <aside class="drawer" id="drawerContent"></aside>
  </div>

  <script>
    let allEntries = [];
    let activeVerdict = "ALL";

    const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));

    const fmtDate = (ts) => {
      if (!ts) return "—";
      const d = new Date(ts * 1000);
      return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
    };

    const meter = (val, max, color, suffix = "") => {
      if (val === null || val === undefined) return '<span style="color:var(--muted)">N/A</span>';
      const pct = Math.max(0, Math.min(100, (val / max) * 100));
      return `<div class="meter"><span class="bar"><i style="width:${pct}%;background:${color}"></i></span><span>${esc(val)}${suffix}</span></div>`;
    };

    function renderStats(stats) {
      const el = document.getElementById("stats");
      const dmcaRemoved = (stats.by_status && stats.by_status.dmca_removed) || 0;
      const cards = [
        ["Validated Builds", stats.total, ""],
        ["PASS", stats.pass, "c-green"],
        ["WARN", stats.warn, "c-amber"],
        ["FAIL", stats.fail, "c-red"],
        ["Clean-Room (0 DMCA)", stats.clean_room, "c-blue"],
        ["Avg Fidelity", stats.avg_fidelity !== null ? stats.avg_fidelity : "N/A", ""],
        ["DMCA Removed", dmcaRemoved, dmcaRemoved ? "c-red" : ""],
      ];
      el.innerHTML = cards.map(([label, val, cls]) =>
        `<div class="stat"><div class="stat-label">${esc(label)}</div><div class="stat-val ${cls}">${esc(val)}</div></div>`
      ).join("");
    }

    function renderRows() {
      const q = document.getElementById("search").value.trim().toLowerCase();
      const statusF = document.getElementById("statusFilter").value;
      const sortBy = document.getElementById("sortBy").value;

      let list = allEntries.filter((e) => {
        if (activeVerdict !== "ALL" && e.verdict !== activeVerdict) return false;
        if (statusF !== "ALL" && e.status !== statusF) return false;
        if (q) {
          const hay = [e.repo_key, e.display_repo, e.host, e.license, e.branch, e.head_sha, e.notes].join(" ").toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      list.sort((a, b) => {
        if (sortBy === "fidelity") return (b.fidelity ?? -1) - (a.fidelity ?? -1);
        if (sortBy === "dmca") return (a.dmca_risk ?? 999) - (b.dmca_risk ?? 999);
        if (sortBy === "novel") return (b.novel_pct ?? -1) - (a.novel_pct ?? -1);
        return (b.last_validated_at || b.updated_at || 0) - (a.last_validated_at || a.updated_at || 0);
      });

      const tbody = document.getElementById("rows");
      if (!list.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="empty">No matching validated builds found.</td></tr>';
        return;
      }

      tbody.innerHTML = list.map((e) => {
        const bCls = ["PASS", "WARN", "FAIL"].includes(e.verdict) ? `b-${e.verdict}` : "b-OTHER";
        const fidColor = e.fidelity >= 85 ? "var(--green)" : (e.fidelity >= 60 ? "var(--amber)" : "var(--red)");
        const dmcaColor = e.dmca_risk === 0 ? "var(--green)" : (e.dmca_risk < 35 ? "var(--amber)" : "var(--red)");
        const reloc = (e.relocations_out || []).map((r) => `↳ relocated → ${r.to_repo_key} (${r.reason})`).join("<br>");
        const sha = e.head_sha ? e.head_sha.slice(0, 10) : "—";
        const link = e.url
          ? `<a href="${esc(e.url)}" target="_blank" rel="noopener" onclick="event.stopPropagation()">${esc(e.display_repo)}</a>`
          : esc(e.display_repo);
        return `
          <tr data-key="${esc(e.repo_key)}">
            <td>
              <div class="repo-name">${link}<span class="host-tag">${esc(e.host)}</span></div>
              <div class="repo-meta">${esc(e.branch || "default")} @ ${esc(sha)} · ${esc(e.validation_count)} run(s)</div>
              ${reloc ? `<div class="reloc-note">${reloc}</div>` : ""}
            </td>
            <td><span class="st-${esc(e.status)}">${esc(e.status)}</span></td>
            <td><span class="badge ${bCls}">${esc(e.verdict)}</span></td>
            <td>${meter(e.fidelity, 100, fidColor)}</td>
            <td>${meter(e.dmca_risk, 100, dmcaColor)}</td>
            <td>${meter(e.novel_pct, 100, "var(--blue)", "%")}</td>
            <td style="font-family:var(--mono);font-size:0.8rem">${esc(e.license)}</td>
            <td style="font-family:var(--mono);font-size:0.78rem;color:var(--muted)">${esc(fmtDate(e.last_validated_at))}</td>
          </tr>
        `;
      }).join("");

      tbody.querySelectorAll("tr[data-key]").forEach((tr) => {
        tr.addEventListener("click", () => openDetail(tr.getAttribute("data-key")));
      });
    }

    async function openDetail(repoKey) {
      const backdrop = document.getElementById("drawerBackdrop");
      const content = document.getElementById("drawerContent");
      backdrop.classList.add("open");
      content.innerHTML = '<div class="empty">Loading full validation report…</div>';
      try {
        const res = await fetch("/api/builds/detail?key=" + encodeURIComponent(repoKey));
        if (!res.ok) throw new Error("HTTP " + res.status);
        const d = await res.json();
        const bCls = ["PASS", "WARN", "FAIL"].includes(d.verdict) ? `b-${d.verdict}` : "b-OTHER";
        const findings = (d.findings || []).map((f) => `
          <div class="finding">
            <div class="finding-title">
              <span class="badge b-${["PASS","WARN","FAIL"].includes(f.severity) ? f.severity : "OTHER"}">${esc(f.severity)}</span>
              <span>${esc(f.category)}</span>
              ${f.points ? `<span style="color:var(--red);font-family:var(--mono)">-${esc(f.points)}</span>` : ""}
              ${f.max_risk ? `<span style="color:var(--red);font-family:var(--mono)">DMCA 100</span>` : ""}
            </div>
            ${f.location ? `<div class="repo-meta">${esc(f.location)}</div>` : ""}
            ${f.detail ? `<div class="finding-detail">${esc(f.detail)}</div>` : ""}
          </div>
        `).join("") || '<div class="sub">No detailed findings stored for this entry.</div>';

        const overlap = (d.overlap_matches || []).map((o) =>
          `<div class="finding"><strong>${esc(o.anchor)}</strong> (${esc(o.repo)}): <code>${esc(o.shared_pct)}%</code> (${esc(o.shared_files)}/${esc(o.total_files)} files)</div>`
        ).join("");

        const relOut = (d.relocations_out || []).map((r) => `<li>→ <code>${esc(r.to_repo_key)}</code> (${esc(r.reason)})</li>`).join("");
        const relIn = (d.relocations_in || []).map((r) => `<li>← <code>${esc(r.from_repo_key)}</code> (${esc(r.reason)})</li>`).join("");

        content.innerHTML = `
          <div class="drawer-head">
            <div>
              <h2 style="margin:0 0 6px;font-size:1.2rem">${d.url ? `<a href="${esc(d.url)}" target="_blank" rel="noopener">${esc(d.display_repo)}</a>` : esc(d.display_repo)}</h2>
              <div class="repo-meta">${esc(d.repo_key)} · ${esc(d.branch || "default")} @ ${esc((d.head_sha || "").slice(0, 12) || "—")}</div>
            </div>
            <button class="btn" id="closeDrawer" type="button">Close</button>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
            <span class="badge ${bCls}">${esc(d.verdict)}</span>
            <span class="host-tag">State: ${esc(d.status)}</span>
            <span class="host-tag">Fidelity: ${esc(d.fidelity ?? "N/A")}</span>
            <span class="host-tag">DMCA Risk: ${esc(d.dmca_risk ?? "N/A")}</span>
            <span class="host-tag">Novel: ${d.novel_pct !== null && d.novel_pct !== undefined ? esc(d.novel_pct) + "%" : "N/A"}</span>
            <span class="host-tag">License: ${esc(d.license)}</span>
          </div>
          ${d.notes ? `<div class="section"><h3>Notes</h3><div class="finding-detail">${esc(d.notes)}</div></div>` : ""}
          ${(relIn || relOut) ? `<div class="section"><h3>Relocation Lineage</h3><ul style="margin:0;padding-left:18px;font-size:0.85rem">${relIn}${relOut}</ul></div>` : ""}
          ${overlap ? `<div class="section"><h3>Codebase Overlap</h3>${overlap}</div>` : ""}
          <div class="section"><h3>Findings (${(d.findings || []).length})</h3>${findings}</div>
        `;
        document.getElementById("closeDrawer").addEventListener("click", () => backdrop.classList.remove("open"));
      } catch (err) {
        content.innerHTML = `<div class="empty">Failed to load build details: ${esc(err.message)}</div>`;
      }
    }

    async function loadBuilds() {
      try {
        const res = await fetch("/api/builds");
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        allEntries = data.entries || [];
        renderStats(data.stats || {});
        renderRows();
        document.getElementById("updatedAt").textContent = "Updated " + (data.generated_at || "").replace("T", " ").slice(0, 16) + " UTC";
      } catch (err) {
        document.getElementById("rows").innerHTML = `<tr><td colspan="8" class="empty">Error loading builds: ${esc(err.message)}</td></tr>`;
      }
    }

    document.getElementById("search").addEventListener("input", renderRows);
    document.getElementById("statusFilter").addEventListener("change", renderRows);
    document.getElementById("sortBy").addEventListener("change", renderRows);
    document.getElementById("refreshBtn").addEventListener("click", loadBuilds);
    document.getElementById("drawerBackdrop").addEventListener("click", (e) => {
      if (e.target.id === "drawerBackdrop") e.target.classList.remove("open");
    });
    document.getElementById("verdictPills").querySelectorAll(".pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("verdictPills").querySelectorAll(".pill").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeVerdict = btn.getAttribute("data-verdict");
        renderRows();
      });
    });

    loadBuilds();
  </script>
</body>
</html>
"""
