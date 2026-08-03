"""Rule-based security detections designed to be easy to understand and extend."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from typing import Any

from .models import SEVERITY_ORDER


def _alert(rule: str, title: str, severity: str, events: list[dict[str, Any]], description: str, recommendation: str) -> dict[str, Any]:
    latest = max(events, key=lambda item: item["timestamp"])
    ips = sorted({event["ip_address"] for event in events})
    return {
        "id": f"alert-{rule}-{latest['id']}", "rule": rule, "title": title,
        "severity": severity, "timestamp": latest["timestamp"],
        "ip_address": ", ".join(ips[:3]), "event_type": latest["event_type"],
        "event_count": len(events), "description": description,
        "recommendation": recommendation, "evidence": [event["id"] for event in events[-10:]],
    }


def detect_alerts(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    ordered = sorted(events, key=lambda item: item["timestamp"])

    # Five or more failed logins from one IP within five minutes.
    failures: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in ordered:
        if event["event_type"] == "failed_login":
            failures[event["ip_address"]].append(event)
    for ip, group in failures.items():
        for index, event in enumerate(group):
            window = [item for item in group[index:] if item["timestamp"] <= event["timestamp"] + timedelta(minutes=5)]
            if len(window) >= 5:
                alerts.append(_alert("failed-login-burst", "Failed-login burst", "high", window,
                    f"{len(window)} failed logins came from {ip} within five minutes.",
                    "Validate the account activity, check authentication logs, and consider temporarily blocking the source."))
                break

    # Ten or more total events or three event types from one IP.
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in ordered:
        if event["ip_address"] != "unknown":
            by_ip[event["ip_address"]].append(event)
    for ip, group in by_ip.items():
        types = {item["event_type"] for item in group}
        if len(group) >= 10 or (len(group) >= 5 and len(types) >= 3):
            alerts.append(_alert("suspicious-ip", "Suspicious IP activity", "medium", group,
                f"{ip} generated {len(group)} events across {len(types)} event types.",
                "Review the source reputation, affected assets, and the full activity timeline."))

    unusual = [event for event in ordered if event["status_code"] and (event["status_code"] >= 500 or event["status_code"] in {401, 403, 429})]
    for code, count in Counter(event["status_code"] for event in unusual).items():
        group = [event for event in unusual if event["status_code"] == code]
        if count >= 3:
            alerts.append(_alert("unusual-status", f"Unusual HTTP {code} responses", "medium", group,
                f"HTTP status {code} appeared {count} times.",
                "Inspect the requested endpoints and correlate them with web server and application logs."))

    error_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in ordered:
        if "error" in event["message"].lower() or event["event_type"] == "application_error":
            error_groups[(event["ip_address"], event["message"])].append(event)
    for (ip, message), group in error_groups.items():
        if len(group) >= 3:
            alerts.append(_alert("repeated-error", "Repeated application error", "medium", group,
                f'The same error occurred {len(group)} times for {ip}: "{message[:100]}".',
                "Check the application trace, dependency health, and whether the pattern indicates probing."))

    for event in ordered:
        if SEVERITY_ORDER[event["severity"]] >= SEVERITY_ORDER["high"]:
            alerts.append(_alert("high-severity", "High-severity event", event["severity"], [event],
                event["message"], "Escalate for analyst review and follow the incident response playbook."))

    return sorted(alerts, key=lambda item: (SEVERITY_ORDER[item["severity"]], item["timestamp"]), reverse=True)
