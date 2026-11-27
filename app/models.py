"""Request/response schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class Assertion(BaseModel):
    """A check against the JSON response body.

    ``path`` is a dot path into the document, e.g. ``status.indicator`` or
    ``items.0.id`` (numeric segments index into lists).
    """

    path: str = Field(..., min_length=1, max_length=200)
    op: Literal["equals", "exists", "contains"] = "equals"
    value: Any = None


class EndpointIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    url: str = Field(..., min_length=8, max_length=2000)
    method: Literal["GET", "HEAD", "POST"] = "GET"
    expected_status: int = Field(200, ge=100, le=599)
    max_latency_ms: int = Field(1000, ge=1, le=60_000)
    timeout_ms: int = Field(5000, ge=100, le=30_000)
    interval_sec: int = Field(60, ge=5, le=86_400)
    failure_threshold: int = Field(2, ge=1, le=10)
    recovery_threshold: int = Field(2, ge=1, le=10)
    assertions: list[Assertion] = Field(default_factory=list, max_length=20)
    headers: dict[str, str] = Field(default_factory=dict)
    is_active: bool = True

    @field_validator("url")
    @classmethod
    def _scheme(cls, v: str) -> str:
        v = v.strip()
        if not v.lower().startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        return v


class EndpointPatch(BaseModel):
    is_active: bool | None = None
    interval_sec: int | None = Field(None, ge=5, le=86_400)
    max_latency_ms: int | None = Field(None, ge=1, le=60_000)


class ResolveIn(BaseModel):
    root_cause_note: str = Field(..., min_length=3, max_length=2000)


class DemoModeIn(BaseModel):
    mode: Literal["healthy", "slow", "error", "bad_payload"]
