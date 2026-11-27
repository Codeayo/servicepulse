"""Async background probe scheduler with concurrency limits and drift tracking."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any

import httpx

from .config import Settings
from .incidents import IncidentManager
from .probe import CachedSslInspector, ProbeResult, run_probe
from .repository import Repository
from .timeutil import ms_between, utcnow

log = logging.getLogger("servicepulse.scheduler")


class ProbeScheduler:
    def __init__(
        self,
        repo: Repository,
        incidents: IncidentManager,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> None:
        self.repo = repo
        self.incidents = incidents
        self.client = client
        self.settings = settings
        self.ssl_inspector = CachedSslInspector()
        self._sem = asyncio.Semaphore(settings.max_concurrency)
        self._in_flight: set[int] = set()
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()
        self._last_prune: datetime | None = None

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop.clear()
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        await self.incidents.drain()

    async def probe_once(self, endpoint: dict[str, Any], due_at: datetime | None = None) -> dict[str, Any]:
        started = utcnow()
        drift_ms = ms_between(due_at, started) if due_at else 0.0
        async with self._sem:
            result: ProbeResult = await run_probe(
                endpoint,
                self.client,
                allow_private=self.settings.allow_private_targets,
                ssl_inspector=self.ssl_inspector,
                ssl_min_days=self.settings.ssl_min_days,
            )
        updated = self.repo.record_run(endpoint["id"], result, drift_ms)
        transition = self.incidents.process(updated, result)
        return {
            "endpoint_id": endpoint["id"],
            "ok": result.ok,
            "status_code": result.status_code,
            "latency_ms": result.latency_ms,
            "error_type": result.error_type,
            "error_detail": result.error_detail,
            "ssl_days_remaining": result.ssl_days_remaining,
            "schedule_drift_ms": round(drift_ms, 2) if drift_ms is not None else None,
            "transition": transition,
        }

    async def _run_scheduled(self, endpoint: dict[str, Any], due_at: datetime | None) -> None:
        ep_id = endpoint["id"]
        try:
            await self.probe_once(endpoint, due_at=due_at)
        except Exception:  # pragma: no cover - defensive guard for background loop
            log.exception("Unhandled error probing endpoint %s", ep_id)
        finally:
            self._in_flight.discard(ep_id)

    async def tick(self) -> int:
        now = utcnow()
        due = self.repo.due_endpoints(now)
        launched = 0
        for ep, due_at in due:
            if ep["id"] in self._in_flight:
                continue
            self._in_flight.add(ep["id"])
            asyncio.create_task(self._run_scheduled(ep, due_at))
            launched += 1

        if self._last_prune is None or (now - self._last_prune).total_seconds() >= 3600:
            self.repo.prune_runs(self.settings.retention_days)
            self._last_prune = now
        return launched

    async def _loop(self) -> None:
        while not self._stop.is_set():
            await self.tick()
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.settings.tick_seconds)
            except asyncio.TimeoutError:
                pass
