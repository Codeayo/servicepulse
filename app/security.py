"""SSRF protection for user-supplied probe targets.

A monitoring service makes outbound requests to URLs that users submit, which
makes it a classic Server-Side Request Forgery vector: an attacker could point
a probe at ``http://169.254.169.254/`` (cloud metadata) or internal services.

Two layers:
1. ``validate_target_syntax`` - cheap check at creation time (scheme, host,
   literal private IPs, ``localhost``). No DNS, so creation never flakes.
2. ``check_resolved_target`` - at probe time, resolve the hostname and reject
   if *any* resolved address is non-public (mitigates DNS tricks).
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit


class BlockedTargetError(ValueError):
    pass


def _is_disallowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _host(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise BlockedTargetError("Only http and https URLs are allowed.")
    if not parts.hostname:
        raise BlockedTargetError("URL has no hostname.")
    return parts.hostname


def validate_target_syntax(url: str, allow_private: bool) -> None:
    host = _host(url)
    if allow_private:
        return
    if host.lower() in ("localhost", "localhost.localdomain") or host.lower().endswith(".localhost"):
        raise BlockedTargetError("Loopback targets are blocked (set SERVICEPULSE_ALLOW_PRIVATE_TARGETS=true for local dev).")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return  # a hostname; resolved and checked at probe time
    if _is_disallowed(ip):
        raise BlockedTargetError(f"Target address {ip} is private/reserved and blocked.")


def check_resolved_target(url: str, allow_private: bool) -> None:
    host = _host(url)
    if allow_private:
        return
    validate_target_syntax(url, allow_private)
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise BlockedTargetError(f"Could not resolve host '{host}': {exc}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if _is_disallowed(ip):
            raise BlockedTargetError(f"Host '{host}' resolves to non-public address {ip}.")
