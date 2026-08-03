from soc_analyser.detector import detect_alerts
from soc_analyser.parser import parse_csv


def make_csv(rows):
    header = "timestamp,ip_address,event_type,severity,status_code,username,message\n"
    return parse_csv(header + "\n".join(rows))


def test_detects_failed_login_burst():
    rows = [f"2026-01-01T10:0{i}:00Z,198.51.100.2,failed_login,medium,401,admin,Failed login" for i in range(5)]
    alerts = detect_alerts(make_csv(rows))
    assert any(alert["rule"] == "failed-login-burst" and alert["severity"] == "high" for alert in alerts)


def test_detects_status_errors_repeated_errors_and_high_severity():
    rows = [
        "2026-01-01T10:00:00Z,192.0.2.2,application_error,medium,500,-,Database error",
        "2026-01-01T10:01:00Z,192.0.2.2,application_error,medium,500,-,Database error",
        "2026-01-01T10:02:00Z,192.0.2.2,application_error,medium,500,-,Database error",
        "2026-01-01T10:03:00Z,192.0.2.3,malware,critical,,-,Malware quarantined",
    ]
    rules = {alert["rule"] for alert in detect_alerts(make_csv(rows))}
    assert {"unusual-status", "repeated-error", "high-severity"} <= rules


def test_detects_high_volume_suspicious_ip():
    rows = [f"2026-01-01T10:{i:02d}:00Z,203.0.113.5,web_request,info,200,-,GET /page{i}" for i in range(10)]
    assert "suspicious-ip" in {alert["rule"] for alert in detect_alerts(make_csv(rows))}
