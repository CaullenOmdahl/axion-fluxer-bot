"""
Public Axion repository knowledge index & read-only GitHub API tools.

INVARIANT: Only approved public/contributor-safe Axion docs are indexed.
Private GPU repository paths are never accessed or exposed.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any

import httpx

logger = logging.getLogger("axion.repo")


class RepoKnowledge:
    """Indexes bundled public Axion docs and queries live GitHub issues/PRs."""

    def __init__(
        self,
        docs_dir: str,
        github_repo: str = "CaullenOmdahl/Axion",
        github_token: str = "",
    ) -> None:
        self._docs_dir = docs_dir
        self._github_repo = github_repo
        self._github_token = github_token.strip()
        self._docs: dict[str, str] = {}
        self._http = httpx.AsyncClient(
            base_url="https://api.github.com",
            headers=self._gh_headers(),
            timeout=15.0,
        )
        self.load_local_docs()

    def _gh_headers(self) -> dict[str, str]:
        h = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "AxionFluxerBot/1.0",
        }
        if self._github_token:
            h["Authorization"] = f"Bearer {self._github_token}"
        return h

    async def close(self) -> None:
        await self._http.aclose()

    def load_local_docs(self) -> int:
        """Load bundled approved docs from disk into memory."""
        self._docs.clear()
        if not os.path.isdir(self._docs_dir):
            return 0
        for root, _, filenames in os.walk(self._docs_dir):
            for fname in sorted(filenames):
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, self._docs_dir).replace("\\", "/")
                try:
                    self._docs[rel] = open(full, "r", encoding="utf-8", errors="replace").read()
                except OSError as exc:
                    logger.warning("Failed reading doc %s: %s", rel, exc)
        logger.info("Indexed %d public Axion doc(s)", len(self._docs))
        return len(self._docs)

    def list_docs(self) -> list[str]:
        return sorted(self._docs.keys())

    def search_docs(self, query: str, limit: int = 5) -> str:
        """Keyword search over indexed Axion docs returning matching excerpts."""
        terms = [t.lower() for t in re.findall(r"[a-zA-Z0-9_-]{2,}", query)]
        if not terms:
            return "Available docs: " + ", ".join(self.list_docs())

        scored: list[tuple[int, str, str]] = []
        for path, text in self._docs.items():
            lower = text.lower()
            score = sum(lower.count(t) for t in terms) + sum(5 for t in terms if t in path.lower())
            if score <= 0:
                continue
            # Extract best matching paragraph/line window
            lines = text.splitlines()
            best_idx = 0
            best_line_score = -1
            for i, line in enumerate(lines):
                ls = sum(1 for t in terms if t in line.lower())
                if ls > best_line_score:
                    best_line_score = ls
                    best_idx = i
            snippet = "\n".join(lines[max(0, best_idx - 2) : min(len(lines), best_idx + 8)])
            scored.append((score, path, snippet[:600]))

        if not scored:
            return f"No matches for '{query}'. Available docs: {', '.join(self.list_docs())}"

        scored.sort(key=lambda x: -x[0])
        parts = [f"### `{path}`\n{snippet}" for _, path, snippet in scored[:limit]]
        return "\n\n".join(parts)

    def read_doc(self, path: str, offset: int = 0, max_chars: int = 3500) -> str:
        clean = path.strip().lstrip("/")
        if clean not in self._docs:
            return f"Doc `{clean}` not found. Available: {', '.join(self.list_docs())}"
        text = self._docs[clean]
        chunk = text[offset : offset + max_chars]
        if offset + max_chars < len(text):
            chunk += f"\n\n... (truncated; {len(text) - offset - max_chars} chars remaining)"
        return chunk

    async def list_github_issues(self, state: str = "open", label: str = "", limit: int = 10) -> str:
        """Fetch live issues/PRs from the Axion GitHub repository."""
        params: dict[str, Any] = {"state": state, "per_page": min(max(limit, 1), 20)}
        if label:
            params["labels"] = label
        try:
            resp = await self._http.get(f"/repos/{self._github_repo}/issues", params=params)
            if resp.status_code == 404:
                return "GitHub repo is private and GITHUB_TOKEN is not configured on the bot."
            resp.raise_for_status()
            items = resp.json()
            if not items:
                return f"No {state} issues found" + (f" with label `{label}`." if label else ".")
            lines = []
            for it in items:
                kind = "PR" if "pull_request" in it else "Issue"
                labels = ", ".join(lb["name"] for lb in (it.get("labels") or []))
                label_str = f" [{labels}]" if labels else ""
                lines.append(f"- **#{it['number']}** ({kind}, {it['state']}){label_str}: {it['title']} — {it['html_url']}")
            return "\n".join(lines)
        except Exception as exc:
            return f"GitHub lookup failed: {exc}"

    async def get_github_issue(self, number: int) -> str:
        """Fetch a specific issue or PR summary from GitHub."""
        try:
            resp = await self._http.get(f"/repos/{self._github_repo}/issues/{number}")
            if resp.status_code == 404:
                return f"Issue #{number} not found (or GITHUB_TOKEN is missing for private repo)."
            resp.raise_for_status()
            it = resp.json()
            body = (it.get("body") or "").strip()[:1800]
            labels = ", ".join(lb["name"] for lb in (it.get("labels") or []))
            return (
                f"**#{it['number']}: {it['title']}** ({it['state']})\n"
                f"URL: {it['html_url']}\n"
                f"Labels: {labels or 'none'}\n\n{body}"
            )
        except Exception as exc:
            return f"GitHub issue lookup failed: {exc}"
