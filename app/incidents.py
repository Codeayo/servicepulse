"""Incident lifecycle state machine.

    healthy --(N consecutive failures)--> OPEN --(operator)--> ACKNOWLEDGED
       ^                                    |                       |
       +----(M consecutive successes)-------+-----------------------+  (auto-resolve)

Requiring N failures before opening (and M successes before resolving)
suppresses alert noise from one-off network blips ("flapping").
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from .alerts import AlertDispatcher
from .probe import ProbeResult
from .repository import Repository
from .timeutil import to_iso

log = logging.getLogger("servicepulse.incidents")

UNREACHABLE = {"timeout", "dns", "connection", "ssl", "blocked_target"}
DEGRADED = {"latency_exceeded", "ssl_expiring"}


def decide(endpoint: dict[str, Any], result_ok: bool, has_active_incident: bool) -> str | None:
    """Pure transition function: returns 'open', 'resolve', or None."""
    if not result_ok and not has_active_incident and endpoint["consecutive_failures"] >= endpoint["failure_threshold"]:
        return "open"
    if result_ok and has_active_incident and endpoint["consecutive_successes"] >= endpoint["recovery_threshold"]:
        return "resolve"
    return None


def classify_severity(result: ProbeResult) -> str:
    if result.error_type in UNREACHABLE or (result.status_code is not None and result.status_code >= 500):
        return "critical"
    if result.error_type in DEGRADED:
        return "minor"
    return "major"


class IncidentManager:
    def __init__(self, repo: Repository, alerter: AlertDispatcher) -> None:
        self.repo = repo
        self.alerter = alerter
        self._tasks: set[asyncio.Task] = set()

    def _dispatch(self, event: str, incident: dict[str, Any], endpoint: dict[str, Any]) -> None:
        # Alerts are delivered in the background so slow webhooks (and their
        # retry back-off) never delay the probe loop.
        task = asyncio.create_task(self.alerter.send(event, incident, endpoint))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def drain(self) -> None:
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    def process(self, endpoint: dict[str, Any], result: ProbeResult) -> dict[str, Any] | None:
        active = self.repo.active_incident(endpoint["id"])
        action = decide(endpoint, result.ok, active is not None)

        if action == "open":
            first_failure = self.repo.first_failure_since_last_success(endpoint["id"]) or to_iso(result.checked_at)
            cause = result.error_detail or result.error_type or "health check failed"
            incident = self.repo.create_incident(
                endpoint["id"], classify_severity(result), cause, first_failure, result.error_type
            )
            log.warning("Incident #%s opened for %s: %s", incident["id"], endpoint["name"], cause)
            self._dispatch("opened", incident, endpoint)
            return {"action": "opened", "incident_id": incident["id"]}

        if action == "resolve" and active is not None:
            incident = self.repo.resolve_incident(active["id"], "auto")
            log.info("Incident #%s auto-resolved for %s", active["id"], endpoint["name"])
            if incident:
                self._dispatch("resolved", incident, endpoint)
            return {"action": "resolved", "incident_id": active["id"]}

        if not result.ok and active is not None and result.error_type and result.error_type != active["error_type"]:
            # Record failure-mode changes mid-incident (e.g. slow -> 500) once, not on every probe.
            self.repo.db.execute(
                "UPDATE incidents SET error_type = ? WHERE id = ?", (result.error_type, active["id"])
            )
            self.repo.add_incident_event(
                active["id"], "update", f"Failure mode changed to {result.error_type}: {result.error_detail}"
            )
        return None
