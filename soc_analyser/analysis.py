"""Filtering and dashboard aggregation."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

from .detector import detect_alerts
from .models import SEVERITY_ORDER, public_event


def _parse_filter_date(value: str | None, end: bool = False) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if len(value) == 10 and end:
        parsed = parsed.replace(hour=23, minute=59, second=59)
    if parsed.tzinfo is None:
        parsed = parsed.astimezone()
    return parsed


def filter_events(events: list[dict[str, Any]], filters: dict[str, str]) -> list[dict[str, Any]]:
    severity = filters.get("severity", "").lower()
    ip = filters.get("ip", "").lower()
    event_type = filters.get("event_type", "").lower()
    start = _parse_filter_date(filters.get("start"))
    end = _parse_filter_date(filters.get("end"), end=True)
    result = []
    for event in events:
        if severity and event["severity"] != severity:
            continue
        if ip and ip not in event["ip_address"].lower():
            continue
        if event_type and event["event_type"] != event_type:
            continue
        if start and event["timestamp"] < start.astimezone(event["timestamp"].tzinfo):
            continue
        if end and event["timestamp"] > end.astimezone(event["timestamp"].tzinfo):
            continue
        result.append(event)
    return result


def dashboard_data(events: list[dict[str, Any]], filters: dict[str, str] | None = None) -> dict[str, Any]:
    filters = filters or {}
    visible = filter_events(events, filters)
    alerts = detect_alerts(visible)
    severity_counts = Counter(event["severity"] for event in visible)
    type_counts = Counter(event["event_type"] for event in visible)
    ip_counts = Counter(event["ip_address"] for event in visible if event["ip_address"] != "unknown")
    timeline = Counter(event["timestamp"].strftime("%Y-%m-%d %H:00") for event in visible)
    return {
        "summary": {
            "total_events": len(visible), "total_alerts": len(alerts),
            "critical_events": severity_counts["critical"], "unique_ips": len(ip_counts),
        },
        "events": [public_event(event) for event in sorted(visible, key=lambda item: item["timestamp"], reverse=True)],
        "alerts": [{**alert, "timestamp": public_event({"timestamp": alert["timestamp"]})["timestamp"]} for alert in alerts],
        "charts": {
            "severity": dict(severity_counts), "event_types": dict(type_counts.most_common(8)),
            "top_ips": dict(ip_counts.most_common(8)), "timeline": dict(sorted(timeline.items())),
        },
        "options": {
            "severities": list(SEVERITY_ORDER),
            "ips": sorted({event["ip_address"] for event in events}),
            "event_types": sorted({event["event_type"] for event in events}),
        },
    }
