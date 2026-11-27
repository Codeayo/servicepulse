"""FastAPI application for ServicePulse."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .alerts import AlertDispatcher
from .config import Settings, load_settings
from .db import Database
from .incidents import IncidentManager
from .models import DemoModeIn, EndpointIn, EndpointPatch, ResolveIn
from .repository import Repository
from .scheduler import ProbeScheduler
from .security import BlockedTargetError, validate_target_syntax

_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def create_app(settings: Settings | None = None, transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    cfg = settings or load_settings()
    demo_state = {"mode": "healthy"}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = Database(cfg.db_path)
        repo = Repository(db)
        client = httpx.AsyncClient(transport=transport)
        alerter = AlertDispatcher(
            repo,
            client,
            url=cfg.webhook_url,
            secret=cfg.webhook_secret,
            max_attempts=cfg.alert_max_attempts,
            base_delay=cfg.alert_base_delay,
        )
        incidents = IncidentManager(repo, alerter)
        scheduler = ProbeScheduler(repo, incidents, client, cfg)

        app.state.settings = cfg
        app.state.db = db
        app.state.repo = repo
        app.state.incidents = incidents
        app.state.scheduler = scheduler
        app.state.demo_state = demo_state

        if cfg.scheduler_enabled:
            scheduler.start()
        try:
            yield
        finally:
            await scheduler.stop()
            await client.aclose()
            db.close()

    app = FastAPI(
        title="ServicePulse API",
        version="1.0.0",
        description="Synthetic API reliability monitoring, SLA percentiles, and incident triage.",
        lifespan=lifespan,
    )

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html_path = _STATIC_DIR / "index.html"
        if not html_path.exists():
            return HTMLResponse("<h1>ServicePulse API</h1><p>Open /docs for OpenAPI.</p>")
        return HTMLResponse(html_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health(request: Request) -> dict[str, Any]:
        return {
            "status": "ok",
            "scheduler_enabled": cfg.scheduler_enabled,
            "allow_private_targets": cfg.allow_private_targets,
        }

    @app.get("/api/summary")
    def summary(request: Request) -> dict[str, Any]:
        return request.app.state.repo.summary()

    # ------------------------------------------------------------------ #
    # Endpoints
    # ------------------------------------------------------------------ #

    @app.get("/api/endpoints")
    def list_endpoints(request: Request) -> dict[str, Any]:
        repo: Repository = request.app.state.repo
        items = []
        for ep in repo.list_endpoints():
            ep["stats_24h"] = repo.endpoint_stats(ep["id"], window_hours=24)
            ep["active_incident"] = repo.active_incident(ep["id"])
            items.append(ep)
        return {"endpoints": items}

    @app.post("/api/endpoints", status_code=201)
    def create_endpoint(body: EndpointIn, request: Request) -> dict[str, Any]:
        try:
            validate_target_syntax(body.url, cfg.allow_private_targets)
        except BlockedTargetError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        ep = request.app.state.repo.create_endpoint(body)
        return {"endpoint": ep}

    @app.get("/api/endpoints/{endpoint_id}")
    def get_endpoint(endpoint_id: int, request: Request) -> dict[str, Any]:
        repo: Repository = request.app.state.repo
        ep = repo.get_endpoint(endpoint_id)
        if not ep:
            raise HTTPException(status_code=404, detail="Endpoint not found.")
        return {
            "endpoint": ep,
            "stats_24h": repo.endpoint_stats(endpoint_id, window_hours=24),
            "hourly_uptime": repo.hourly_uptime(endpoint_id, hours=24),
            "recent_runs": repo.recent_runs(endpoint_id, limit=30),
            "active_incident": repo.active_incident(endpoint_id),
        }

    @app.patch("/api/endpoints/{endpoint_id}")
    def update_endpoint(endpoint_id: int, body: EndpointPatch, request: Request) -> dict[str, Any]:
        ep = request.app.state.repo.update_endpoint(endpoint_id, body.model_dump())
        if not ep:
            raise HTTPException(status_code=404, detail="Endpoint not found.")
        return {"endpoint": ep}

    @app.delete("/api/endpoints/{endpoint_id}")
    def delete_endpoint(endpoint_id: int, request: Request) -> dict[str, Any]:
        if not request.app.state.repo.delete_endpoint(endpoint_id):
            raise HTTPException(status_code=404, detail="Endpoint not found.")
        return {"deleted": endpoint_id}

    @app.post("/api/endpoints/{endpoint_id}/probe")
    async def trigger_probe(endpoint_id: int, request: Request) -> dict[str, Any]:
        repo: Repository = request.app.state.repo
        ep = repo.get_endpoint(endpoint_id)
        if not ep:
            raise HTTPException(status_code=404, detail="Endpoint not found.")
        result = await request.app.state.scheduler.probe_once(ep)
        return {"probe": result}

    @app.get("/api/endpoints/{endpoint_id}/runs")
    def endpoint_runs(endpoint_id: int, request: Request, limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        repo: Repository = request.app.state.repo
        if not repo.get_endpoint(endpoint_id):
            raise HTTPException(status_code=404, detail="Endpoint not found.")
        return {"runs": repo.recent_runs(endpoint_id, limit=limit)}

    # ------------------------------------------------------------------ #
    # Incidents & Public Status
    # ------------------------------------------------------------------ #

    @app.get("/api/incidents")
    def list_incidents(
        request: Request,
        status: str | None = Query(None, pattern="^(active|open|acknowledged|resolved)$"),
    ) -> dict[str, Any]:
        return {"incidents": request.app.state.repo.list_incidents(status=status)}

    @app.get("/api/incidents/{incident_id}")
    def get_incident(incident_id: int, request: Request) -> dict[str, Any]:
        inc = request.app.state.repo.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found.")
        return {"incident": inc}

    @app.post("/api/incidents/{incident_id}/acknowledge")
    def acknowledge_incident(incident_id: int, request: Request) -> dict[str, Any]:
        inc = request.app.state.repo.acknowledge_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found.")
        return {"incident": inc}

    @app.post("/api/incidents/{incident_id}/resolve")
    def resolve_incident(incident_id: int, body: ResolveIn, request: Request) -> dict[str, Any]:
        inc = request.app.state.repo.resolve_incident(incident_id, "manual", note=body.root_cause_note)
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found.")
        return {"incident": inc}

    @app.get("/api/status")
    def public_status(request: Request) -> dict[str, Any]:
        repo: Repository = request.app.state.repo
        summary_data = repo.summary()
        services = []
        for ep in repo.list_endpoints():
            if not ep["is_active"]:
                continue
            stats = repo.endpoint_stats(ep["id"], window_hours=24)
            inc = repo.active_incident(ep["id"])
            services.append(
                {
                    "id": ep["id"],
                    "name": ep["name"],
                    "status": "degraded" if inc else ("pending" if ep["last_checked_at"] is None else "operational"),
                    "uptime_24h_pct": stats["uptime_pct"],
                    "p95_ms": stats["p95_ms"],
                }
            )
        return {
            "overall": "degraded" if summary_data["down"] > 0 else "operational",
            "summary": summary_data,
            "services": services,
            "active_incidents": repo.list_incidents(status="active"),
        }

    # ------------------------------------------------------------------ #
    # Built-in Demo Target (for local failure-injection demos)
    # ------------------------------------------------------------------ #

    @app.get("/api/demo/target")
    async def demo_target() -> JSONResponse:
        mode = demo_state["mode"]
        if mode == "slow":
            await asyncio.sleep(0.6)
        elif mode == "error":
            return JSONResponse({"status": "unavailable", "error": "simulated upstream 503"}, status_code=503)
        elif mode == "bad_payload":
            return JSONResponse({"status": "degraded", "region": "us-east-1"}, status_code=200)
        return JSONResponse({"status": "ok", "region": "us-east-1", "version": "2.4.1"}, status_code=200)

    @app.post("/api/demo/target/mode")
    def set_demo_mode(body: DemoModeIn) -> dict[str, str]:
        demo_state["mode"] = body.mode
        return {"mode": demo_state["mode"]}

    @app.post("/api/demo/seed")
    def seed_demo_endpoints(request: Request) -> dict[str, Any]:
        if not cfg.allow_private_targets:
            raise HTTPException(
                status_code=400,
                detail="Demo seed targets localhost; set SERVICEPULSE_ALLOW_PRIVATE_TARGETS=true.",
            )
        repo: Repository = request.app.state.repo
        if repo.list_endpoints():
            return {"seeded": 0, "endpoints": repo.list_endpoints()}
        base = str(request.base_url).rstrip("/")
        samples = [
            EndpointIn(
                name="Checkout API (Demo)",
                url=f"{base}/api/demo/target",
                expected_status=200,
                max_latency_ms=350,
                interval_sec=15,
                failure_threshold=2,
                recovery_threshold=2,
                assertions=[{"path": "status", "op": "equals", "value": "ok"}],
            ),
            EndpointIn(
                name="ServicePulse Health",
                url=f"{base}/api/health",
                expected_status=200,
                max_latency_ms=250,
                interval_sec=30,
                failure_threshold=2,
                recovery_threshold=2,
                assertions=[{"path": "status", "op": "equals", "value": "ok"}],
            ),
        ]
        created = [repo.create_endpoint(s) for s in samples]
        return {"seeded": len(created), "endpoints": created}

    return app


app = create_app()
