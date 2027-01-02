"""
Async Fluxer REST & Gateway WebSocket client.

Fluxer's Gateway does not use bitwise intents: bots receive MESSAGE_CREATE and
MESSAGE_UPDATE for all visible channels automatically after Op 2 Identify.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin, urlparse

import httpx
import websockets

logger = logging.getLogger("axion.fluxer")

# Bots may send 4000 characters per message (docs.fluxer.com); the margin leaves room for code-fence repair.
MAX_MESSAGE_CHARS = 3900


def split_message(text: str, limit: int = MAX_MESSAGE_CHARS) -> list[str]:
    """Split long text at line or word ends, keeping code blocks intact across the parts."""
    parts: list[str] = []
    rest = text.strip()
    prefix = ""
    while rest:
        room = limit - len(prefix) - 4  # 4 = the "\n```" that may have to be added
        if len(prefix) + len(rest) <= limit:
            parts.append(prefix + rest)
            break
        cut = rest.rfind("\n", room // 2, room)
        if cut < 0:
            cut = rest.rfind(" ", room // 2, room)
        if cut < 0:
            cut = room
        part = prefix + rest[:cut].rstrip()
        rest = rest[cut:].lstrip("\n ") if cut < room else rest[cut:]
        prefix = ""
        if part.count("```") % 2:  # Cut inside a code block: close it here, reopen it next.
            part += "\n```"
            prefix = "```\n"
        parts.append(part)
    return parts


class FluxerClient:
    """Minimal, resilient Fluxer REST + Gateway client."""

    def __init__(self, bot_token: str, api_base: str = "https://api.fluxer.app/v1") -> None:
        self._token = bot_token
        self._api_base = api_base.rstrip("/")
        self._http = httpx.AsyncClient(
            base_url=self._api_base,
            headers={
                "Authorization": f"Bot {bot_token}",
                "User-Agent": "AxionFluxerBot/1.0",
                "Accept": "application/json",
            },
            timeout=20.0,
        )
        self.bot_user_id: str = ""
        self._channel_cache: dict[str, dict[str, Any]] = {}
        self._dm_channel_cache: dict[str, str] = {}

    async def close(self) -> None:
        await self._http.aclose()

    async def download_attachment(
        self,
        attachment: dict[str, Any],
        *,
        max_bytes: int = 16 * 1024 * 1024,
    ) -> tuple[bytes, str] | None:
        """Fetch one Fluxer message attachment, or None when unavailable or too large.

        Signed media URLs are fetched without the bot token; API attachment routes on the
        Fluxer API host use the authenticated client. The body is capped while streaming so a
        malformed content-length cannot exhaust memory.
        """
        raw_url = str(attachment.get("url") or attachment.get("proxy_url") or "").strip()
        if not raw_url:
            return None
        url = urljoin(self._api_base + "/", raw_url)
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return None
        fresh: httpx.AsyncClient | None = None
        if parsed.netloc == urlparse(self._api_base).netloc:
            client = self._http
        else:
            fresh = httpx.AsyncClient(timeout=20.0, follow_redirects=True)
            client = fresh
        try:
            async with client.stream("GET", url) as resp:
                if resp.status_code != 200:
                    logger.warning("attachment GET %s failed: HTTP %s", attachment.get("filename", "?"), resp.status_code)
                    return None
                declared = resp.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > max_bytes:
                    return None
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        return None
                    chunks.append(chunk)
                header_type = resp.headers.get("content-type", "")
                return b"".join(chunks), header_type
        except Exception as exc:
            logger.warning("attachment GET %s failed: %s", attachment.get("filename", "?"), exc)
            return None
        finally:
            if fresh is not None:
                await fresh.aclose()

    async def get_me(self) -> dict[str, Any]:
        resp = await self._http.get("/users/@me")
        resp.raise_for_status()
        me = resp.json()
        self.bot_user_id = str(me["id"])
        return me

    async def get_gateway_url(self) -> str:
        resp = await self._http.get("/gateway/bot")
        resp.raise_for_status()
        return str(resp.json()["url"])

    async def get_channel(self, channel_id: str) -> dict[str, Any]:
        if channel_id in self._channel_cache:
            return self._channel_cache[channel_id]
        resp = await self._http.get(f"/channels/{channel_id}")
        if resp.status_code == 200:
            data = resp.json()
            self._channel_cache[channel_id] = data
            return data
        return {"id": channel_id, "name": "unknown"}

    async def send_message(
        self,
        channel_id: str,
        content: str = "",
        *,
        embeds: list[dict[str, Any]] | None = None,
        reply_to_message_id: str | None = None,
        notify_all: bool = False,
        suppress_embeds: bool = False,
    ) -> dict[str, Any] | None:
        """
        Send one message, or several when `content` is too long for one. Returns the last.

        INVARIANT: text can only notify everyone or a role when `notify_all` is set, so a
        reply that merely quotes "@everyone" never pings the server.
        """
        if content:
            from .source_sanitize import scrub_gtahub_mentions

            content = scrub_gtahub_mentions(content)
        if len(content) > MAX_MESSAGE_CHARS:
            sent = None
            parts = split_message(content)
            for i, part in enumerate(parts):
                sent = await self.send_message(
                    channel_id,
                    part,
                    embeds=embeds if i == len(parts) - 1 else None,
                    reply_to_message_id=reply_to_message_id if i == 0 else None,
                    notify_all=notify_all,
                    suppress_embeds=suppress_embeds,
                )
                if sent is None:
                    return None
            return sent
        payload: dict[str, Any] = {
            "allowed_mentions": {"parse": ["users", "roles", "everyone"] if notify_all else ["users"]}
        }
        if suppress_embeds:
            payload["flags"] = 1 << 2  # SUPPRESS_EMBEDS (prevents link preview cards)
        if content:
            payload["content"] = content
        if embeds:
            payload["embeds"] = embeds
        if reply_to_message_id:
            payload["message_reference"] = {"message_id": reply_to_message_id}
        resp = await self._request("POST", f"/channels/{channel_id}/messages", json=payload)
        if resp.status_code in (200, 201):
            return resp.json()
        # If the replied-to message was deleted mid-scan, retry once without message_reference.
        if resp.status_code == 404 and reply_to_message_id and "UNKNOWN_MESSAGE" in resp.text:
            payload.pop("message_reference", None)
            resp = await self._request("POST", f"/channels/{channel_id}/messages", json=payload)
            if resp.status_code in (200, 201):
                return resp.json()
        logger.warning("send_message(%s) failed: HTTP %s %s", channel_id, resp.status_code, resp.text[:250])
        return None

    async def replace_with_card(
        self,
        channel_id: str,
        message_id: str,
        embed: dict[str, Any] | None,
        *,
        content: str = "",
    ) -> bool:
        """Turn one of the bot's own messages into a card (or reset to plain text when `embed is None`)."""
        embeds = [embed] if embed is not None else []
        resp = await self._request(
            "PATCH", f"/channels/{channel_id}/messages/{message_id}", json={"content": content, "embeds": embeds}
        )
        if resp.status_code != 200:
            logger.warning("replace_with_card(%s) failed: HTTP %s %s", message_id, resp.status_code, resp.text[:200])
        return resp.status_code == 200

    async def add_reaction(self, channel_id: str, message_id: str, emoji: str) -> bool:
        from urllib.parse import quote
        encoded = quote(emoji, safe="")
        resp = await self._http.put(f"/channels/{channel_id}/messages/{message_id}/reactions/{encoded}/@me")
        if resp.status_code in (200, 204):
            return True
        logger.warning("add_reaction(%s) failed: HTTP %s %s", emoji, resp.status_code, resp.text[:200])
        return False

    async def pin_message(self, channel_id: str, message_id: str) -> bool:
        resp = await self._http.put(f"/channels/{channel_id}/pins/{message_id}")
        return resp.status_code in (200, 204)

    async def unpin_message(self, channel_id: str, message_id: str) -> bool:
        resp = await self._http.delete(f"/channels/{channel_id}/pins/{message_id}")
        return resp.status_code in (200, 204)

    async def add_member_role(self, guild_id: str, user_id: str, role_id: str) -> bool:
        resp = await self._http.put(f"/guilds/{guild_id}/members/{user_id}/roles/{role_id}")
        if resp.status_code in (200, 204):
            return True
        logger.warning("add_member_role(%s, %s) failed: HTTP %s %s", user_id, role_id, resp.status_code, resp.text[:200])
        return False

    async def remove_member_role(self, guild_id: str, user_id: str, role_id: str) -> bool:
        resp = await self._http.delete(f"/guilds/{guild_id}/members/{user_id}/roles/{role_id}")
        if resp.status_code in (200, 204):
            return True
        logger.warning("remove_member_role(%s, %s) failed: HTTP %s %s", user_id, role_id, resp.status_code, resp.text[:200])
        return False

    async def list_guild_channels(self, guild_id: str) -> list[dict[str, Any]]:
        resp = await self._http.get(f"/guilds/{guild_id}/channels")
        return resp.json() if resp.status_code == 200 else []

    async def list_guild_roles(self, guild_id: str) -> list[dict[str, Any]]:
        resp = await self._http.get(f"/guilds/{guild_id}/roles")
        return resp.json() if resp.status_code == 200 else []

    async def list_guild_members(self, guild_id: str, limit: int = 100) -> list[dict[str, Any]]:
        resp = await self._http.get(f"/guilds/{guild_id}/members", params={"limit": min(max(limit, 1), 200)})
        return resp.json() if resp.status_code == 200 else []

    async def list_all_members(self, guild_id: str, *, max_age_s: float = 900.0) -> list[dict[str, Any]]:
        """Every member, page by page (`limit=1000`), cached briefly so large guilds (90k+) don't stall."""
        import time

        cache = getattr(self, "_members_cache", None)
        if cache is None:
            cache = {}
            self._members_cache = cache
        now = time.monotonic()
        cached = cache.get(guild_id)
        if cached is not None and (now - cached[0]) < max_age_s:
            return cached[1]

        found: list[dict[str, Any]] = []
        after = "0"
        for _ in range(250):  # up to 250,000 members at limit=1000
            page = await self.read(f"/guilds/{guild_id}/members", limit=1000, after=after) or []
            if not page:
                break
            found.extend(page)
            if len(page) < 1000:
                break
            next_after = str(page[-1]["user"]["id"])
            if next_after == after:
                break
            after = next_after
        if found:
            cache[guild_id] = (now, found)
        return found

    async def get_member(self, guild_id: str, user_id: str) -> dict[str, Any] | None:
        """Current member record (roles included), or None when not in the server."""
        return await self.read(f"/guilds/{guild_id}/members/{user_id}")

    async def search_messages(
        self,
        guild_id: str,
        *,
        author_ids: list[str] | None = None,
        content: str | None = None,
        channel_ids: list[str] | None = None,
        hits_per_page: int = 25,
        page: int = 1,
    ) -> dict[str, Any]:
        """Search indexed messages in `guild_id` via Fluxer's `POST /search/messages` endpoint.

        Returns the parsed JSON dict (`messages`, `channels`, `total`, `page`, `cursor`) or `{}`
        on failure. Fluxer caps `hits_per_page` at 25.
        """
        body: dict[str, Any] = {
            "scope": "current",
            "context_guild_id": str(guild_id),
            "hits_per_page": max(1, min(int(hits_per_page), 25)),
            "page": max(1, int(page)),
        }
        if author_ids:
            body["author_id"] = [str(a) for a in author_ids]
        if content:
            body["content"] = str(content)
        if channel_ids:
            body["channel_id"] = [str(c) for c in channel_ids]
        resp = await self._request("POST", "/search/messages", json=body)
        if resp.status_code == 200:
            data = resp.json()
            return data if isinstance(data, dict) else {}
        logger.warning("POST /search/messages failed: HTTP %s %s", resp.status_code, resp.text[:200])
        return {}

    async def start_thread(self, channel_id: str, message_id: str, name: str) -> str:
        """Open a thread on one message and return its ID, or "" where that is not possible.

        A thread is a channel of its own, so `send_message` works with the returned ID.
        """
        resp = await self._request(
            "POST", f"/channels/{channel_id}/messages/{message_id}/threads", json={"name": name[:100]}
        )
        if resp.status_code in (200, 201):
            return str(resp.json().get("id") or "")
        # Expected in DMs, inside threads and in servers that do not let the bot open threads.
        logger.info("start_thread(%s) not possible: HTTP %s %s", message_id, resp.status_code, resp.text[:200])
        return ""

    async def get_owner_id(self, guild_id: str) -> str:
        guild = await self.read(f"/guilds/{guild_id}")
        return str((guild or {}).get("owner_id") or "")

    def forget_channel(self, channel_id: str) -> None:
        """Drop a cached channel after it was changed."""
        self._channel_cache.pop(channel_id, None)

    async def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Send a request, respecting Fluxer rate limits (header or JSON `retry_after`)."""
        resp = await self._http.request(method, path, **kwargs)
        for _ in range(3):
            if resp.status_code != 429:
                break
            wait = 0.5
            hdr = resp.headers.get("Retry-After")
            if hdr:
                try:
                    wait = float(hdr)
                except ValueError:
                    pass
            else:
                try:
                    body = resp.json()
                    if isinstance(body, dict) and body.get("retry_after") is not None:
                        wait = float(body["retry_after"])
                except Exception:
                    pass
            await asyncio.sleep(min(max(wait + 0.05, 0.15), 15.0))
            resp = await self._http.request(method, path, **kwargs)
        return resp

    async def read(self, path: str, **params: Any) -> Any:
        """GET `path` and return its JSON, or None on any failure."""
        resp = await self._request("GET", path, params=params or None)
        if resp.status_code == 200:
            return resp.json()
        logger.warning("GET %s failed: HTTP %s", path, resp.status_code)
        return None

    async def write(self, method: str, path: str, body: Any, reason: str) -> str:
        """Change something. Returns "" on success, otherwise what Fluxer said."""
        # Header values must be plain ASCII; the full reason is also in #mod-log.
        audit = reason.encode("ascii", "replace").decode().replace("\n", " ")[:500]
        kwargs: dict[str, Any] = {"headers": {"X-Audit-Log-Reason": audit}}
        if body is not None:
            kwargs["json"] = body
        resp = await self._request(method, path, **kwargs)
        if resp.status_code < 300:
            return ""
        logger.warning("%s %s failed: HTTP %s %s", method, path, resp.status_code, resp.text[:250])
        try:
            said = str(resp.json().get("message") or "")
        except Exception:
            said = ""
        return f"Fluxer refused it (HTTP {resp.status_code}{': ' + said if said else ''})"

    async def set_timeout(self, guild_id: str, user_id: str, minutes: int, reason: str) -> str:
        """Time a member out for `minutes`, or end the timeout when it is 0."""
        until = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=minutes)).isoformat() if minutes else None
        return await self.write("PATCH", f"/guilds/{guild_id}/members/{user_id}", {"communication_disabled_until": until}, reason)

    async def delete_messages(self, channel_id: str, ids: list[str], reason: str) -> str:
        """Delete several messages, one at a time if Fluxer won't take them together."""
        if len(ids) > 1 and not await self.write("POST", f"/channels/{channel_id}/messages/bulk-delete", {"message_ids": ids}, reason):
            return ""
        failed = 0
        for mid in ids:
            failed += bool(await self.write("DELETE", f"/channels/{channel_id}/messages/{mid}", None, reason))
        return f"{failed} of {len(ids)} messages could not be deleted" if failed else ""

    async def get_recent_messages(
        self,
        channel_id: str,
        limit: int = 10,
        *,
        before: str = "",
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": min(max(limit, 1), 100)}
        if before:
            params["before"] = before
        resp = await self._http.get(f"/channels/{channel_id}/messages", params=params)
        return resp.json() if resp.status_code == 200 else []

    async def send_dm(
        self,
        user_id: str,
        content: str = "",
        *,
        embeds: list[dict[str, Any]] | None = None,
    ) -> bool:
        """Open (or reuse) a DM channel with `user_id` and send a private message."""
        dm_id = self._dm_channel_cache.get(user_id)
        if not dm_id:
            resp = await self._http.post("/users/@me/channels", json={"recipient_id": user_id})
            if resp.status_code not in (200, 201):
                logger.warning("open_dm(%s) failed: HTTP %s %s", user_id, resp.status_code, resp.text[:200])
                return False
            dm_id = str(resp.json().get("id", ""))
            if not dm_id:
                return False
            self._dm_channel_cache[user_id] = dm_id
        msg = await self.send_message(dm_id, content, embeds=embeds)
        return msg is not None

    async def delete_message(self, channel_id: str, message_id: str) -> bool:
        resp = await self._http.delete(f"/channels/{channel_id}/messages/{message_id}")
        if resp.status_code in (200, 204):
            return True
        logger.warning("delete_message(%s/%s) failed: HTTP %s", channel_id, message_id, resp.status_code)
        return False

    async def timeout_member(self, guild_id: str, user_id: str, minutes: int = 60, reason: str = "") -> bool:
        until = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=minutes)).isoformat()
        headers = {"X-Audit-Log-Reason": reason[:200]} if reason else {}
        resp = await self._http.patch(
            f"/guilds/{guild_id}/members/{user_id}",
            json={"communication_disabled_until": until},
            headers=headers,
        )
        if resp.status_code in (200, 204):
            return True
        logger.warning("timeout_member(%s) failed: HTTP %s %s", user_id, resp.status_code, resp.text[:200])
        return False

    async def ban_member(self, guild_id: str, user_id: str, reason: str = "") -> bool:
        headers = {"X-Audit-Log-Reason": reason[:200]} if reason else {}
        resp = await self._http.put(
            f"/guilds/{guild_id}/bans/{user_id}",
            json={"delete_message_seconds": 3600},
            headers=headers,
        )
        if resp.status_code in (200, 204):
            return True
        logger.warning("ban_member(%s) failed: HTTP %s %s", user_id, resp.status_code, resp.text[:200])
        return False

    async def run_gateway(
        self,
        on_dispatch: Callable[[str, dict[str, Any]], Awaitable[None]],
    ) -> None:
        """Connect to Fluxer's Gateway with automatic heartbeat and reconnect."""
        gateway_url = await self.get_gateway_url()
        if "?" not in gateway_url:
            gateway_url = f"{gateway_url}/?v=1&encoding=json"
        logger.info("Connecting to Fluxer Gateway: %s", gateway_url.split("?")[0])

        backoff = 2.0
        while True:
            seq: int | None = None
            heartbeat_task: asyncio.Task[None] | None = None
            try:
                async with websockets.connect(
                    gateway_url,
                    max_size=16 * 1024 * 1024,
                    ping_interval=None,
                ) as ws:
                    backoff = 2.0
                    async for raw in ws:
                        pkt = json.loads(raw)
                        op = pkt.get("op")
                        if pkt.get("s") is not None:
                            seq = pkt["s"]

                        if op == 10:  # Hello
                            interval_ms = int(pkt["d"]["heartbeat_interval"])
                            logger.info("Gateway Hello received (heartbeat=%dms)", interval_ms)

                            async def _heartbeat_loop(interval: float) -> None:
                                while True:
                                    await asyncio.sleep(interval)
                                    await ws.send(json.dumps({"op": 1, "d": seq}))

                            heartbeat_task = asyncio.create_task(_heartbeat_loop(interval_ms / 1000.0))

                            # Identify (Fluxer does not use bitwise intents)
                            await ws.send(
                                json.dumps(
                                    {
                                        "op": 2,
                                        "d": {
                                            "token": self._token,
                                            "properties": {
                                                "os": "linux",
                                                "browser": "axion-fluxer-bot",
                                                "device": "axion-fluxer-bot",
                                            },
                                        },
                                    }
                                )
                            )
                        elif op == 1:  # Server requested immediate heartbeat
                            await ws.send(json.dumps({"op": 1, "d": seq}))
                        elif op == 7:  # Reconnect
                            logger.info("Gateway requested reconnect (op 7)")
                            break
                        elif op == 9:  # Invalid session
                            logger.warning("Gateway invalid session (op 9); re-identifying")
                            await asyncio.sleep(2.0)
                            break
                        elif op == 0:  # Dispatch
                            event_name = str(pkt.get("t", ""))
                            data = pkt.get("d") or {}
                            if event_name == "READY":
                                user = data.get("user") or {}
                                if user.get("id"):
                                    self.bot_user_id = str(user["id"])
                                logger.info(
                                    "Gateway READY as %s (%s)",
                                    user.get("username", "unknown"),
                                    self.bot_user_id,
                                )
                            else:
                                asyncio.create_task(self._safe_dispatch(on_dispatch, event_name, data))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Gateway connection closed (%s); reconnecting in %.1fs", exc, backoff)
            finally:
                if heartbeat_task:
                    heartbeat_task.cancel()
            await asyncio.sleep(backoff)
            backoff = min(backoff * 1.8, 30.0)

    @staticmethod
    async def _safe_dispatch(
        handler: Callable[[str, dict[str, Any]], Awaitable[None]],
        event_name: str,
        data: dict[str, Any],
    ) -> None:
        try:
            await handler(event_name, data)
        except Exception as exc:
            logger.exception("Error handling event %s: %s", event_name, exc)
