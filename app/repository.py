"""Data access and metric calculations."""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta
from typing import Any

from .db import Database
from .models import EndpointIn
from .probe import ProbeResult
from .timeutil import from_iso, ms_between, to_iso, utcnow


def percentile(values: list[float], pct: float) -> float | None:
    """Nearest-rank percentile (the definition most SLO tooling uses)."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100.0 * len(ordered)))
    return round(ordered[rank - 1], 2)


def _endpoint_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    row = dict(row)
    row["assertions"] = json.loads(row.pop("assertions_json") or "[]")
    row["headers"] = json.loads(row.pop("headers_json") or "{}")
    row["is_active"] = bool(row["is_active"])
    return row


class Repository:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ------------------------------------------------------------------ #
    # Endpoints
    # ------------------------------------------------------------------ #

    def create_endpoint(self, data: EndpointIn) -> dict[str, Any]:
        endpoint_id = self.db.execute(
            """
            INSERT INTO endpoints (name, url, method, expected_status, max_latency_ms, timeout_ms,
                interval_sec, failure_threshold, recovery_threshold, assertions_json, headers_json,
                is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                data.name,
                data.url,
                data.method,
                data.expected_status,
                data.max_latency_ms,
                data.timeout_ms,
                data.interval_sec,
                data.failure_threshold,
                data.recovery_threshold,
                json.dumps([a.model_dump() for a in data.assertions]),
                json.dumps(data.headers),
                int(data.is_active),
                to_iso(utcnow()),
            ),
        )
        return self.get_endpoint(endpoint_id)  # type: ignore[return-value]

    def get_endpoint(self, endpoint_id: int) -> dict[str, Any] | None:
        return _endpoint_row(self.db.query_one("SELECT * FROM endpoints WHERE id = ?", (endpoint_id,)))

    def list_endpoints(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM endpoints ORDER BY id")
        return [_endpoint_row(r) for r in rows]  # type: ignore[misc]

    def update_endpoint(self, endpoint_id: int, fields: dict[str, Any]) -> dict[str, Any] | None:
        allowed = {"is_active", "interval_sec", "max_latency_ms"}
        updates = {k: (int(v) if isinstance(v, bool) else v) for k, v in fields.items() if k in allowed and v is not None}
        if updates:
            assignments = ", ".join(f"{k} = ?" for k in updates)
            self.db.execute(f"UPDATE endpoints SET {assignments} WHERE id = ?", (*updates.values(), endpoint_id))
        return self.get_endpoint(endpoint_id)

    def delete_endpoint(self, endpoint_id: int) -> bool:
        return self.db.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,)) > 0

    def due_endpoints(self, now: datetime) -> list[tuple[dict[str, Any], datetime | None]]:
        """Active endpoints whose next check time has passed, with that due time."""
        due: list[tuple[dict[str, Any], datetime | None]] = []
        for ep in self.list_endpoints():
            if not ep["is_active"]:
                continue
            last = from_iso(ep["last_checked_at"])
            if last is None:
                due.append((ep, None))
                continue
            due_at = last + timedelta(seconds=ep["interval_sec"])
            if due_at <= now:
                due.append((ep, due_at))
        return due

    # ------------------------------------------------------------------ #
    # Probe runs
    # ------------------------------------------------------------------ #

    def record_run(self, endpoint_id: int, result: ProbeResult, drift_ms: float | None) -> dict[str, Any]:
        self.db.execute(
            """
            INSERT INTO probe_runs (endpoint_id, checked_at, ok, status_code, latency_ms, error_type,
                error_detail, ssl_days_remaining, failed_checks_json, schedule_drift_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                endpoint_id,
                to_iso(result.checked_at),
                int(result.ok),
                result.status_code,
                result.latency_ms,
                result.error_type,
                result.error_detail,
                result.ssl_days_remaining,
                json.dumps(result.failed_checks),
                None if drift_ms is None else round(drift_ms, 2),
            ),
        )
        if result.ok:
            self.db.execute(
                """UPDATE endpoints SET last_checked_at = ?, consecutive_failures = 0,
                   consecutive_successes = consecutive_successes + 1 WHERE id = ?""",
                (to_iso(result.checked_at), endpoint_id),
            )
        else:
            self.db.execute(
                """UPDATE endpoints SET last_checked_at = ?, consecutive_successes = 0,
                   consecutive_failures = consecutive_failures + 1 WHERE id = ?""",
                (to_iso(result.checked_at), endpoint_id),
            )
        return self.get_endpoint(endpoint_id)  # type: ignore[return-value]

    def recent_runs(self, endpoint_id: int, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM probe_runs WHERE endpoint_id = ? ORDER BY checked_at DESC LIMIT ?",
            (endpoint_id, limit),
        )
        for r in rows:
            r["ok"] = bool(r["ok"])
            r["failed_checks"] = json.loads(r.pop("failed_checks_json") or "[]")
        return rows

    def first_failure_since_last_success(self, endpoint_id: int) -> str | None:
        row = self.db.query_one(
            """
            SELECT MIN(checked_at) AS first_failure FROM probe_runs
            WHERE endpoint_id = ? AND ok = 0
              AND checked_at > COALESCE(
                  (SELECT MAX(checked_at) FROM probe_runs WHERE endpoint_id = ? AND ok = 1), '')
            """,
            (endpoint_id, endpoint_id),
        )
        return row["first_failure"] if row else None

    def endpoint_stats(self, endpoint_id: int, window_hours: int = 24) -> dict[str, Any]:
        since = to_iso(utcnow() - timedelta(hours=window_hours))
        rows = self.db.query(
            "SELECT ok, latency_ms, ssl_days_remaining FROM probe_runs WHERE endpoint_id = ? AND checked_at >= ?",
            (endpoint_id, since),
        )
        total = len(rows)
        ok_count = sum(r["ok"] for r in rows)
        latencies = [r["latency_ms"] for r in rows if r["ok"] and r["latency_ms"] is not None]
        ssl_days = next((r["ssl_days_remaining"] for r in reversed(rows) if r["ssl_days_remaining"] is not None), None)
        return {
            "window_hours": window_hours,
            "checks": total,
            "successful_checks": ok_count,
            "uptime_pct": round(100.0 * ok_count / total, 3) if total else None,
            "p50_ms": percentile(latencies, 50),
            "p95_ms": percentile(latencies, 95),
            "p99_ms": percentile(latencies, 99),
            "avg_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
            "ssl_days_remaining": ssl_days,
        }

    def hourly_uptime(self, endpoint_id: int, hours: int = 24) -> list[dict[str, Any]]:
        now = utcnow()
        start = now - timedelta(hours=hours)
        rows = self.db.query(
            "SELECT checked_at, ok FROM probe_runs WHERE endpoint_id = ? AND checked_at >= ?",
            (endpoint_id, to_iso(start)),
        )
        buckets = [{"total": 0, "ok": 0} for _ in range(hours)]
        for r in rows:
            idx = int((from_iso(r["checked_at"]) - start).total_seconds() // 3600)  # type: ignore[operator]
            if 0 <= idx < hours:
                buckets[idx]["total"] += 1
                buckets[idx]["ok"] += r["ok"]
        out = []
        for i, b in enumerate(buckets):
            out.append(
                {
                    "hour_start": to_iso(start + timedelta(hours=i)),
                    "checks": b["total"],
                    "uptime_pct": round(100.0 * b["ok"] / b["total"], 2) if b["total"] else None,
                }
            )
        return out

    def prune_runs(self, older_than_days: int) -> int:
        cutoff = to_iso(utcnow() - timedelta(days=older_than_days))
        return self.db.execute("DELETE FROM probe_runs WHERE checked_at < ?", (cutoff,))

    # ------------------------------------------------------------------ #
    # Incidents
    # ------------------------------------------------------------------ #

    def active_incident(self, endpoint_id: int) -> dict[str, Any] | None:
        return self.db.query_one(
            "SELECT * FROM incidents WHERE endpoint_id = ? AND status IN ('open', 'acknowledged') ORDER BY id DESC LIMIT 1",
            (endpoint_id,),
        )

    def create_incident(
        self, endpoint_id: int, severity: str, cause: str, first_failure_at: str, error_type: str | None = None
    ) -> dict[str, Any]:
        now = to_iso(utcnow())
        incident_id = self.db.execute(
            """INSERT INTO incidents (endpoint_id, status, severity, cause, error_type, first_failure_at, opened_at)
               VALUES (?, 'open', ?, ?, ?, ?, ?)""",
            (endpoint_id, severity, cause, error_type, first_failure_at, now),
        )
        self.add_incident_event(incident_id, "opened", cause)
        return self.get_incident(incident_id)  # type: ignore[return-value]

    def acknowledge_incident(self, incident_id: int) -> dict[str, Any] | None:
        changed = self.db.execute(
            "UPDATE incidents SET status = 'acknowledged', acknowledged_at = ? WHERE id = ? AND status = 'open'",
            (to_iso(utcnow()), incident_id),
        )
        if changed:
            self.add_incident_event(incident_id, "acknowledged", "Incident acknowledged by operator")
        return self.get_incident(incident_id)

    def resolve_incident(self, incident_id: int, resolution: str, note: str | None = None) -> dict[str, Any] | None:
        changed = self.db.execute(
            """UPDATE incidents SET status = 'resolved', resolved_at = ?, resolution = ?,
               root_cause_note = COALESCE(?, root_cause_note)
               WHERE id = ? AND status != 'resolved'""",
            (to_iso(utcnow()), resolution, note, incident_id),
        )
        if changed:
            msg = "Recovered: endpoint passed consecutive health checks" if resolution == "auto" else f"Resolved manually: {note}"
            self.add_incident_event(incident_id, "resolved", msg)
        return self.get_incident(incident_id)

    def add_incident_event(self, incident_id: int, kind: str, message: str) -> None:
        self.db.execute(
            "INSERT INTO incident_events (incident_id, at, kind, message) VALUES (?, ?, ?, ?)",
            (incident_id, to_iso(utcnow()), kind, message),
        )

    def get_incident(self, incident_id: int) -> dict[str, Any] | None:
        inc = self.db.query_one(
            """SELECT i.*, e.name AS endpoint_name, e.url AS endpoint_url
               FROM incidents i JOIN endpoints e ON e.id = i.endpoint_id WHERE i.id = ?""",
            (incident_id,),
        )
        if inc is None:
            return None
        inc["timeline"] = self.db.query(
            "SELECT at, kind, message FROM incident_events WHERE incident_id = ? ORDER BY at, id", (incident_id,)
        )
        inc["alerts"] = self.db.query(
            "SELECT event, target, status, attempts, last_status_code, last_error, created_at, finished_at "
            "FROM alert_deliveries WHERE incident_id = ? ORDER BY id",
            (incident_id,),
        )
        inc["time_to_detect_ms"] = ms_between(from_iso(inc["first_failure_at"]), from_iso(inc["opened_at"]))
        inc["time_to_resolve_ms"] = ms_between(from_iso(inc["opened_at"]), from_iso(inc["resolved_at"]))
        return inc

    def list_incidents(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        sql = """SELECT i.*, e.name AS endpoint_name FROM incidents i
                 JOIN endpoints e ON e.id = i.endpoint_id"""
        params: tuple[Any, ...] = ()
        if status == "active":
            sql += " WHERE i.status IN ('open', 'acknowledged')"
        elif status:
            sql += " WHERE i.status = ?"
            params = (status,)
        sql += " ORDER BY i.opened_at DESC LIMIT ?"
        rows = self.db.query(sql, (*params, limit))
        for r in rows:
            r["time_to_detect_ms"] = ms_between(from_iso(r["first_failure_at"]), from_iso(r["opened_at"]))
            r["time_to_resolve_ms"] = ms_between(from_iso(r["opened_at"]), from_iso(r["resolved_at"]))
        return rows

    def record_delivery(
        self,
        incident_id: int,
        event: str,
        target: str | None,
        status: str,
        attempts: int,
        last_status_code: int | None,
        last_error: str | None,
        created_at: str,
    ) -> None:
        self.db.execute(
            """INSERT INTO alert_deliveries (incident_id, event, target, status, attempts, last_status_code,
                   last_error, created_at, finished_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (incident_id, event, target, status, attempts, last_status_code, last_error, created_at, to_iso(utcnow())),
        )

    # ------------------------------------------------------------------ #
    # Summary
    # ------------------------------------------------------------------ #

    def summary(self) -> dict[str, Any]:
        endpoints = self.list_endpoints()
        active_incident_ids = {
            r["endpoint_id"]
            for r in self.db.query("SELECT endpoint_id FROM incidents WHERE status IN ('open', 'acknowledged')")
        }
        up = down = pending = paused = 0
        for ep in endpoints:
            if not ep["is_active"]:
                paused += 1
            elif ep["last_checked_at"] is None:
                pending += 1
            elif ep["consecutive_failures"] > 0 or ep["id"] in active_incident_ids:
                down += 1
            else:
                up += 1
        since = to_iso(utcnow() - timedelta(hours=24))
        agg = self.db.query_one(
            "SELECT COUNT(*) AS total, COALESCE(SUM(ok), 0) AS ok FROM probe_runs WHERE checked_at >= ?", (since,)
        ) or {"total": 0, "ok": 0}
        resolved = self.list_incidents(status="resolved", limit=500)
        all_incidents = self.list_incidents(limit=500)
        ttd = [i["time_to_detect_ms"] for i in all_incidents if i["time_to_detect_ms"] is not None]
        ttr = [i["time_to_resolve_ms"] for i in resolved if i["time_to_resolve_ms"] is not None]
        return {
            "endpoints": len(endpoints),
            "up": up,
            "down": down,
            "pending": pending,
            "paused": paused,
            "active_incidents": len(active_incident_ids),
            "checks_24h": agg["total"],
            "uptime_24h_pct": round(100.0 * agg["ok"] / agg["total"], 3) if agg["total"] else None,
            "mean_time_to_detect_s": round(sum(ttd) / len(ttd) / 1000.0, 2) if ttd else None,
            "mean_time_to_resolve_s": round(sum(ttr) / len(ttr) / 1000.0, 2) if ttr else None,
        }
