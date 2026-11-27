"""Probe execution: one HTTP check against one endpoint.

A probe never raises. Every outcome - success, timeout, DNS failure, TLS
failure, wrong status, slow response, failed JSON assertion - is captured as a
``ProbeResult`` so the scheduler and incident engine can treat failures as data.
"""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

from .security import BlockedTargetError, check_resolved_target
from .timeutil import utcnow

SslInspector = Callable[[str, int, float], Awaitable[int | None]]

_MISSING = object()


@dataclass
class ProbeResult:
    ok: bool
    checked_at: datetime
    status_code: int | None = None
    latency_ms: float | None = None
    error_type: str | None = None
    error_detail: str | None = None
    failed_checks: list[str] = field(default_factory=list)
    ssl_days_remaining: int | None = None


# --------------------------------------------------------------------------- #
# JSON assertions
# --------------------------------------------------------------------------- #


def resolve_path(doc: Any, path: str) -> Any:
    """Walk a dot path (``a.b.0.c``) through dicts and lists."""
    current = doc
    for segment in path.split("."):
        if isinstance(current, dict):
            if segment not in current:
                return _MISSING
            current = current[segment]
        elif isinstance(current, list):
            if not segment.lstrip("-").isdigit():
                return _MISSING
            idx = int(segment)
            if not -len(current) <= idx < len(current):
                return _MISSING
            current = current[idx]
        else:
            return _MISSING
    return current


def evaluate_assertions(doc: Any, assertions: list[dict[str, Any]]) -> list[str]:
    failures: list[str] = []
    for a in assertions:
        path, op, expected = a["path"], a.get("op", "equals"), a.get("value")
        actual = resolve_path(doc, path)
        if op == "exists":
            if actual is _MISSING:
                failures.append(f"'{path}' is missing")
        elif actual is _MISSING:
            failures.append(f"'{path}' is missing (expected {op} {expected!r})")
        elif op == "equals" and actual != expected:
            failures.append(f"'{path}' = {actual!r}, expected {expected!r}")
        elif op == "contains":
            haystack = actual if isinstance(actual, (list, str)) else str(actual)
            needle = expected if isinstance(haystack, list) else str(expected)
            if needle not in haystack:
                failures.append(f"'{path}' does not contain {expected!r}")
    return failures


# --------------------------------------------------------------------------- #
# TLS certificate inspection
# --------------------------------------------------------------------------- #


def _cert_days_remaining(host: str, port: int, timeout: float) -> int | None:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    not_after = cert.get("notAfter") if cert else None
    if not not_after:
        return None
    expires = ssl.cert_time_to_seconds(not_after)
    return int((expires - time.time()) // 86_400)


class CachedSslInspector:
    """Certificates change rarely; inspect each host at most once per TTL."""

    def __init__(self, ttl_seconds: float = 3600.0) -> None:
        self.ttl = ttl_seconds
        self._cache: dict[tuple[str, int], tuple[float, int | None]] = {}

    async def __call__(self, host: str, port: int, timeout: float) -> int | None:
        key = (host, port)
        hit = self._cache.get(key)
        if hit and time.monotonic() - hit[0] < self.ttl:
            return hit[1]
        try:
            days = await asyncio.to_thread(_cert_days_remaining, host, port, timeout)
        except (OSError, ssl.SSLError):
            days = None  # the HTTP request itself will surface TLS failures
        self._cache[key] = (time.monotonic(), days)
        return days


# --------------------------------------------------------------------------- #
# Error classification
# --------------------------------------------------------------------------- #


def classify_transport_error(exc: Exception) -> str:
    if isinstance(exc, httpx.TimeoutException):
        return "timeout"
    text = str(exc).lower()
    if "certificate" in text or "ssl" in text or "tls" in text:
        return "ssl"
    if "name or service not known" in text or "nodename nor servname" in text or "getaddrinfo" in text:
        return "dns"
    return "connection"


# --------------------------------------------------------------------------- #
# Probe
# --------------------------------------------------------------------------- #


async def run_probe(
    endpoint: dict[str, Any],
    client: httpx.AsyncClient,
    *,
    allow_private: bool = False,
    ssl_inspector: SslInspector | None = None,
    ssl_min_days: int = 7,
) -> ProbeResult:
    checked_at = utcnow()
    url = endpoint["url"]
    assertions = endpoint.get("assertions") or []

    try:
        await asyncio.to_thread(check_resolved_target, url, allow_private)
    except BlockedTargetError as exc:
        return ProbeResult(False, checked_at, error_type="blocked_target", error_detail=str(exc))

    timeout = endpoint["timeout_ms"] / 1000.0
    start = time.perf_counter()
    try:
        response = await client.request(
            endpoint.get("method", "GET"),
            url,
            headers=endpoint.get("headers") or {},
            timeout=timeout,
            follow_redirects=True,
        )
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
    except httpx.HTTPError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return ProbeResult(
            False,
            checked_at,
            latency_ms=latency_ms,
            error_type=classify_transport_error(exc),
            error_detail=f"{type(exc).__name__}: {exc}"[:500],
        )

    result = ProbeResult(True, checked_at, status_code=response.status_code, latency_ms=latency_ms)
    failures: list[tuple[str, str]] = []  # (error_type, message), first one wins

    if response.status_code != endpoint["expected_status"]:
        failures.append(
            ("status_mismatch", f"status {response.status_code}, expected {endpoint['expected_status']}")
        )

    if assertions and endpoint.get("method", "GET") != "HEAD":
        try:
            doc = json.loads(response.content or b"null")
        except ValueError:
            failures.append(("invalid_json", "response body is not valid JSON"))
        else:
            failures.extend(("assertion_failed", msg) for msg in evaluate_assertions(doc, assertions))

    if latency_ms > endpoint["max_latency_ms"]:
        failures.append(("latency_exceeded", f"latency {latency_ms:.0f}ms > {endpoint['max_latency_ms']}ms"))

    parts = urlsplit(url)
    if parts.scheme == "https" and ssl_inspector is not None and parts.hostname:
        days = await ssl_inspector(parts.hostname, parts.port or 443, timeout)
        result.ssl_days_remaining = days
        if days is not None and days < ssl_min_days:
            failures.append(("ssl_expiring", f"TLS certificate expires in {days} day(s)"))

    if failures:
        result.ok = False
        result.error_type = failures[0][0]
        result.error_detail = failures[0][1]
        result.failed_checks = [msg for _, msg in failures]
    return result


def as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
