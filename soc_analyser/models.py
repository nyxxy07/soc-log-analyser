"""Shared event helpers and constants."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

SEVERITY_ORDER = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def iso_timestamp(value: datetime) -> str:
    """Return a timezone-aware ISO timestamp using a compact UTC suffix."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def public_event(event: dict[str, Any]) -> dict[str, Any]:
    """Convert an internal event into a JSON/template-safe dictionary."""
    result = dict(event)
    result["timestamp"] = iso_timestamp(event["timestamp"])
    return result
