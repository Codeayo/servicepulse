# ServicePulse — Synthetic API Reliability & Incident Triage

**ServicePulse** is a synthetic API monitoring, SLA tracking, and incident management platform built with **Python, FastAPI, asyncio, and SQLite (WAL mode)**. It continuously probes HTTP/HTTPS endpoints, validates status codes, latency thresholds, JSON body assertions, and TLS certificate expiration, and manages incident lifecycles with HMAC-signed webhook alerts.

## Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    Dashboard & Public Status UI (/)                     │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ REST (/api/*)
┌───────────────────────────────────▼─────────────────────────────────────┐
│                        FastAPI Server (app/main.py)                     │
│                                                                         │
│  ┌──────────────────────┐    ┌───────────────────────────────────────┐  │
│  │ ProbeScheduler       │───▶│ Probe Engine (app/probe.py)           │  │
│  │ (asyncio + drift)    │    │ • SSRF protection (app/security.py)   │  │
│  └──────────┬───────────┘    │ • HTTP status, latency, JSON paths    │  │
│             │                │ • Cached TLS cert expiry inspection   │  │
│             ▼                └──────────────────┬────────────────────┘  │
│  ┌──────────────────────┐                       │                       │
│  │ IncidentManager      │◀──────────────────────┘                       │
│  │ (N-fail / M-recover) │───▶ AlertDispatcher (HMAC-SHA256 + backoff)   │
│  └──────────┬───────────┘                                               │
│             ▼                                                           │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │ SQLite WAL Store (app/db.py, app/repository.py)                   │  │
│  │ endpoints · probe_runs · incidents · incident_events · deliveries │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

## Key Engineering Highlights
- **SSRF Defense-in-Depth (`app/security.py`):** Blocks loopback, private, and link-local IP ranges (e.g., `169.254.169.254`) both at registration time and post-DNS resolution at probe time.
- **Anti-Flapping Incident State Machine (`app/incidents.py`):** Requires `N` consecutive failures to open an incident and `M` consecutive successes to auto-resolve, tracking `time_to_detect_ms` and `time_to_resolve_ms`.
- **Signed Webhook Alerts (`app/alerts.py`):** Signs payloads with `X-ServicePulse-Timestamp` and `X-ServicePulse-Signature` (`sha256=` HMAC) with exponential backoff retries (`1s, 2s, 4s...`).
- **Built-in Demo Failure Injector:** Switch the local `/api/demo/target` endpoint between `healthy`, `slow`, `error` (`503`), and `bad_payload` to watch incidents open and auto-resolve in real time.

## Quick Start

### Local Python
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
SERVICEPULSE_ALLOW_PRIVATE_TARGETS=true .venv/bin/uvicorn app.main:app --reload --port 8000
# Open http://localhost:8000
```

### Docker Compose
```bash
docker compose up --build
```

### Run Tests
```bash
.venv/bin/pytest -v
```
