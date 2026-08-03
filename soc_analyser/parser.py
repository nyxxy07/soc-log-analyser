"""Parsers for common CSV and plain-text security logs."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

TIMESTAMP_KEYS = ("timestamp", "time", "datetime", "date", "@timestamp")
IP_KEYS = ("ip_address", "ip", "source_ip", "src_ip", "client_ip", "remote_addr")
EVENT_KEYS = ("event_type", "event", "action", "category", "type")
STATUS_KEYS = ("status_code", "status", "http_status", "code")
SEVERITY_KEYS = ("severity", "level", "priority")
MESSAGE_KEYS = ("message", "description", "details", "msg")
USER_KEYS = ("username", "user", "account")
SUPPORTED_SUFFIXES = {".csv", ".log", ".txt"}

COMBINED_LOG = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^]]+)]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)(?:\s+[^\"]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
)
KEY_VALUE = re.compile(r'(\w+)=((?:"[^"]*")|(?:\[[^]]*])|\S+)')
IP_PATTERN = re.compile(r'(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?![\w:])')


class LogParseError(ValueError):
    """Raised when a supplied log cannot be interpreted safely."""


def _first(row: dict[str, Any], keys: Iterable[str], default: Any = "") -> Any:
    lowered = {str(key).strip().lower(): value for key, value in row.items()}
    for key in keys:
        if key in lowered and lowered[key] not in (None, ""):
            return lowered[key]
    return default


def parse_timestamp(value: Any) -> datetime:
    """Parse common SOC timestamps and normalize them to UTC."""
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value or "").strip()
        if not text:
            raise LogParseError("A timestamp is required for every event.")
        parsed = None
        for fmt in (
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%d %H:%M:%S",
            "%d/%b/%Y:%H:%M:%S %z",
            "%b %d %H:%M:%S",
        ):
            try:
                parsed = datetime.strptime(text, fmt)
                if fmt == "%b %d %H:%M:%S":
                    parsed = parsed.replace(year=datetime.now(timezone.utc).year)
                break
            except ValueError:
                continue
        if parsed is None:
            try:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError as exc:
                raise LogParseError(f"Unsupported timestamp: {text}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def infer_event_type(message: str, status_code: int | None = None) -> str:
    text = message.lower()
    if any(term in text for term in ("failed login", "login failed", "authentication failure", "invalid password")):
        return "failed_login"
    if any(term in text for term in ("login success", "successful login", "session opened")):
        return "successful_login"
    if "malware" in text or "virus" in text:
        return "malware"
    if "firewall" in text or "blocked" in text or "denied" in text:
        return "firewall"
    if status_code:
        return "web_request"
    if "error" in text or "exception" in text:
        return "application_error"
    return "system_event"


def infer_severity(message: str, status_code: int | None = None) -> str:
    text = message.lower()
    if any(term in text for term in ("critical", "malware", "ransomware", "data exfiltration")):
        return "critical"
    if any(term in text for term in ("high", "attack", "breach", "privilege escalation")):
        return "high"
    if status_code and status_code >= 500:
        return "medium"
    if any(term in text for term in ("failed", "error", "denied", "blocked", "warning")):
        return "medium"
    return "info"


def normalize_event(row: dict[str, Any], line_number: int, source: str) -> dict[str, Any]:
    message = str(_first(row, MESSAGE_KEYS, "Event recorded")).strip()
    raw_status = _first(row, STATUS_KEYS, "")
    try:
        status_code = int(raw_status) if str(raw_status).strip() else None
    except (TypeError, ValueError):
        status_code = None
    ip_address = str(_first(row, IP_KEYS, "unknown")).strip() or "unknown"
    raw_severity = str(_first(row, SEVERITY_KEYS, "")).lower().strip()
    severity = raw_severity if raw_severity in {"info", "low", "medium", "high", "critical"} else infer_severity(message, status_code)
    event_type = str(_first(row, EVENT_KEYS, "")).lower().strip().replace(" ", "_")
    return {
        "id": f"evt-{line_number:04d}",
        "timestamp": parse_timestamp(_first(row, TIMESTAMP_KEYS)),
        "ip_address": ip_address,
        "event_type": event_type or infer_event_type(message, status_code),
        "severity": severity,
        "status_code": status_code,
        "username": str(_first(row, USER_KEYS, "-")).strip() or "-",
        "message": message,
        "source": source,
        "line_number": line_number,
        "raw": {str(k): str(v) for k, v in row.items() if v is not None},
    }


def parse_csv(content: str, source: str = "uploaded.csv") -> list[dict[str, Any]]:
    try:
        reader = csv.DictReader(io.StringIO(content.lstrip("\ufeff")))
        if not reader.fieldnames:
            raise LogParseError("The CSV file has no header row.")
        events = [normalize_event(row, index, source) for index, row in enumerate(reader, start=2) if any(row.values())]
    except csv.Error as exc:
        raise LogParseError(f"Invalid CSV: {exc}") from exc
    if not events:
        raise LogParseError("No log events were found in the CSV file.")
    return events


def _parse_text_line(line: str, line_number: int, source: str) -> dict[str, Any]:
    stripped = line.strip()
    if stripped.startswith("{"):
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise LogParseError(f"Invalid JSON on line {line_number}.") from exc
        return normalize_event(row, line_number, source)

    apache = COMBINED_LOG.match(stripped)
    if apache:
        data = apache.groupdict()
        return normalize_event({
            "timestamp": data["timestamp"], "ip": data["ip"],
            "status": data["status"], "event": "web_request",
            "message": f'{data["method"]} {data["path"]}',
        }, line_number, source)

    pairs = {key.lower(): value.strip('"[]') for key, value in KEY_VALUE.findall(stripped)}
    timestamp_match = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)", stripped)
    if timestamp_match and not _first(pairs, TIMESTAMP_KEYS):
        pairs["timestamp"] = timestamp_match.group(1)
    if not pairs.get("message"):
        pairs["message"] = stripped
    if not _first(pairs, IP_KEYS):
        match = IP_PATTERN.search(stripped)
        if match:
            pairs["ip"] = match.group(0)
    return normalize_event(pairs, line_number, source)


def parse_text(content: str, source: str = "uploaded.log") -> list[dict[str, Any]]:
    events = []
    errors = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            events.append(_parse_text_line(line, line_number, source))
        except LogParseError as exc:
            errors.append(str(exc))
    if not events:
        detail = f" First error: {errors[0]}" if errors else ""
        raise LogParseError(f"No parseable log events were found.{detail}")
    return events


def parse_upload(filename: str, content: bytes) -> list[dict[str, Any]]:
    suffix = Path(filename).suffix.lower()
    if suffix not in SUPPORTED_SUFFIXES:
        raise LogParseError("Unsupported file type. Upload a .csv, .log, or .txt file.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LogParseError("The file must use UTF-8 text encoding.") from exc
    return parse_csv(text, filename) if suffix == ".csv" else parse_text(text, filename)
