"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, replace


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    db_path: str = "data/servicepulse.db"
    scheduler_enabled: bool = True
    tick_seconds: float = 1.0
    max_concurrency: int = 20
    # Secure by default: probing private/loopback/link-local addresses is
    # blocked to prevent SSRF. Enable only for local development.
    allow_private_targets: bool = False
    ssl_min_days: int = 7
    webhook_url: str | None = None
    webhook_secret: str = "change-me"
    alert_max_attempts: int = 4
    alert_base_delay: float = 1.0
    retention_days: int = 14

    def with_overrides(self, **kwargs) -> "Settings":
        return replace(self, **kwargs)


def load_settings() -> Settings:
    env = os.environ
    return Settings(
        db_path=env.get("SERVICEPULSE_DB", Settings.db_path),
        scheduler_enabled=_bool(env.get("SERVICEPULSE_SCHEDULER"), True),
        tick_seconds=float(env.get("SERVICEPULSE_TICK_SECONDS", Settings.tick_seconds)),
        max_concurrency=int(env.get("SERVICEPULSE_MAX_CONCURRENCY", Settings.max_concurrency)),
        allow_private_targets=_bool(env.get("SERVICEPULSE_ALLOW_PRIVATE_TARGETS"), False),
        ssl_min_days=int(env.get("SERVICEPULSE_SSL_MIN_DAYS", Settings.ssl_min_days)),
        webhook_url=env.get("SERVICEPULSE_WEBHOOK_URL") or None,
        webhook_secret=env.get("SERVICEPULSE_WEBHOOK_SECRET", Settings.webhook_secret),
        alert_max_attempts=int(env.get("SERVICEPULSE_ALERT_MAX_ATTEMPTS", Settings.alert_max_attempts)),
        alert_base_delay=float(env.get("SERVICEPULSE_ALERT_BASE_DELAY", Settings.alert_base_delay)),
        retention_days=int(env.get("SERVICEPULSE_RETENTION_DAYS", Settings.retention_days)),
    )
