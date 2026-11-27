"""Signed webhook alert delivery with retries.

Payloads include both ``content`` (Discord) and ``text`` (Slack) keys so the
same request works with either incoming-webhook format, plus structured fields
for custom receivers. Each request is signed:

    X-ServicePulse-Timestamp: <unix seconds>
    X-ServicePulse-Signature: sha256=<hex HMAC of "<timestamp>.<raw body>">

Receivers verify with ``verify_signature`` and reject stale timestamps to
prevent replay attacks.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from .repository import Repository
from .timeutil import to_iso, utcnow

SIGNATURE_HEADER = "X-ServicePulse-Signature"
TIMESTAMP_HEADER = "X-ServicePulse-Timestamp"


def sign_payload(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode("utf-8") + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def verify_signature(
    secret: str, timestamp: str, body: bytes, signature: str, *, tolerance_s: int = 300, now: float | None = None
) -> bool:
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    current = time.time() if now is None else now
    if abs(current - ts) > tolerance_s:
        return False
    return hmac.compare_digest(sign_payload(secret, timestamp, body), signature)


def build_payload(event: str, incident: dict[str, Any], endpoint: dict[str, Any]) -> dict[str, Any]:
    icon = "🔴" if event == "opened" else "✅"
    verb = "DOWN" if event == "opened" else "RECOVERED"
    text = f"{icon} [{incident['severity'].upper()}] {endpoint['name']} is {verb} — {incident['cause']} ({endpoint['url']})"
    return {
        "content": text,
        "text": text,
        "event": f"incident.{event}",
        "incident": {
            "id": incident["id"],
            "status": incident["status"],
            "severity": incident["severity"],
            "cause": incident["cause"],
            "first_failure_at": incident["first_failure_at"],
            "opened_at": incident["opened_at"],
            "resolved_at": incident.get("resolved_at"),
        },
        "endpoint": {"id": endpoint["id"], "name": endpoint["name"], "url": endpoint["url"]},
    }


class AlertDispatcher:
    def __init__(
        self,
        repo: Repository,
        client: httpx.AsyncClient,
        *,
        url: str | None,
        secret: str,
        max_attempts: int = 4,
        base_delay: float = 1.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.repo = repo
        self.client = client
        self.url = url
        self.secret = secret
        self.max_attempts = max(1, max_attempts)
        self.base_delay = base_delay
        self.sleep = sleep

    async def send(self, event: str, incident: dict[str, Any], endpoint: dict[str, Any]) -> dict[str, Any]:
        created_at = to_iso(utcnow())
        if not self.url:
            self.repo.record_delivery(incident["id"], event, None, "skipped", 0, None, "No webhook configured", created_at)
            return {"status": "skipped", "attempts": 0}

        body = json.dumps(build_payload(event, incident, endpoint), separators=(",", ":")).encode("utf-8")
        attempts = 0
        last_code: int | None = None
        last_error: str | None = None
        status = "failed"

        while attempts < self.max_attempts:
            attempts += 1
            timestamp = str(int(time.time()))
            headers = {
                "Content-Type": "application/json",
                TIMESTAMP_HEADER: timestamp,
                SIGNATURE_HEADER: sign_payload(self.secret, timestamp, body),
            }
            try:
                resp = await self.client.post(self.url, content=body, headers=headers, timeout=10.0)
                last_code = resp.status_code
                if 200 <= resp.status_code < 300:
                    status, last_error = "delivered", None
                    break
                last_error = f"HTTP {resp.status_code}"
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    break  # client errors won't succeed on retry
            except httpx.HTTPError as exc:
                last_error = f"{type(exc).__name__}: {exc}"[:300]
            if attempts < self.max_attempts:
                await self.sleep(self.base_delay * (2 ** (attempts - 1)))  # 1s, 2s, 4s, ...

        self.repo.record_delivery(incident["id"], event, self.url, status, attempts, last_code, last_error, created_at)
        return {"status": status, "attempts": attempts, "last_status_code": last_code, "last_error": last_error}
