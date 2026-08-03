import io


def test_dashboard_and_api_load(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"SOC Log Analyser" in response.data
    payload = client.get("/api/analysis").get_json()
    assert payload["summary"]["total_events"] > 0
    assert payload["alerts"]


def test_csv_upload_replaces_dataset(client):
    csv_data = b"timestamp,ip_address,event_type,severity,message\n2026-01-01T00:00:00Z,192.0.2.1,system_event,info,Test event\n"
    response = client.post("/upload", data={"log_file": (io.BytesIO(csv_data), "small.csv")}, content_type="multipart/form-data")
    assert response.status_code == 302
    assert client.get("/api/analysis").get_json()["summary"]["total_events"] == 1


def test_invalid_upload_is_handled_without_losing_dataset(client):
    before = client.get("/api/analysis").get_json()["summary"]["total_events"]
    response = client.post("/upload", data={"log_file": (io.BytesIO(b"bad"), "bad.bin")}, content_type="multipart/form-data", follow_redirects=True)
    assert b"Upload error" in response.data
    assert client.get("/api/analysis").get_json()["summary"]["total_events"] == before


def test_api_filter_and_invalid_date(client):
    assert all(event["severity"] == "critical" for event in client.get("/api/analysis?severity=critical").get_json()["events"])
    assert client.get("/api/analysis?start=not-a-date").status_code == 400
