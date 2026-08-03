from datetime import timezone

import pytest

from soc_analyser.parser import LogParseError, parse_csv, parse_text, parse_upload


def test_parses_csv_and_normalizes_fields():
    content = "timestamp,source_ip,action,level,http_status,user,message\n2026-01-01T10:00:00Z,192.0.2.1,login failed,high,401,sam,Failed login\n"
    event = parse_csv(content)[0]
    assert event["ip_address"] == "192.0.2.1"
    assert event["event_type"] == "login_failed"
    assert event["status_code"] == 401
    assert event["timestamp"].tzinfo == timezone.utc


def test_parses_key_value_and_web_server_text_formats():
    content = """2026-07-21T10:00:00Z ip=198.51.100.8 event=failed_login message=\"Failed login\"
203.0.113.9 - - [21/Jul/2026:10:05:00 +0000] \"GET /admin HTTP/1.1\" 403 210"""
    events = parse_text(content)
    assert events[0]["event_type"] == "failed_login"
    assert events[1]["event_type"] == "web_request"
    assert events[1]["status_code"] == 403


def test_rejects_unknown_extension_and_empty_file():
    with pytest.raises(LogParseError, match="Unsupported file type"):
        parse_upload("events.exe", b"nothing")
    with pytest.raises(LogParseError, match="No parseable"):
        parse_text("# comments only")
