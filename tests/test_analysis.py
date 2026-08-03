from soc_analyser.analysis import dashboard_data, filter_events
from soc_analyser.parser import parse_csv


DATA = """timestamp,ip_address,event_type,severity,status_code,username,message
2026-01-01T10:00:00Z,192.0.2.1,web_request,info,200,-,OK
2026-01-02T11:00:00Z,192.0.2.2,failed_login,high,401,admin,Failed login
2026-01-03T12:00:00Z,192.0.2.2,malware,critical,,-,Malware detected
"""


def test_filters_by_all_supported_dimensions():
    events = parse_csv(DATA)
    assert len(filter_events(events, {"severity": "high"})) == 1
    assert len(filter_events(events, {"ip": "192.0.2.2"})) == 2
    assert len(filter_events(events, {"event_type": "web_request"})) == 1
    assert len(filter_events(events, {"start": "2026-01-02", "end": "2026-01-02"})) == 1


def test_dashboard_builds_summary_charts_and_public_timestamps():
    result = dashboard_data(parse_csv(DATA))
    assert result["summary"] == {"total_events": 3, "total_alerts": 2, "critical_events": 1, "unique_ips": 2}
    assert result["charts"]["severity"]["critical"] == 1
    assert result["events"][0]["timestamp"].endswith("Z")
