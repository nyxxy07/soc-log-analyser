# SOC Log Analyser

A beginner-friendly, local Security Operations Center (SOC) portfolio project. It accepts CSV and plain-text logs, normalizes them with Python, applies transparent detection rules, and presents results in a clean investigation dashboard.

No paid APIs, API keys, database, or cloud services are required. Uploaded file contents remain in application memory and are not written to disk.

## Features

- Upload `.csv`, `.log`, and `.txt` files (UTF-8, up to 5 MB)
- Parse CSV, key/value text, line-delimited JSON, and common web access-log lines
- Normalize timestamps, IPs, event types, severity, status codes, users, and messages
- Detect failed-login bursts, suspicious IP behavior, unusual HTTP status codes, repeated errors, and high-severity events
- Filter by severity, IP address, event type, and date/time range
- View summary cards, activity/severity/source/type charts, alert results, and normalized events
- Open each alert to see its rule, description, evidence count, and recommended next step
- Run entirely locally with safe synthetic demonstration data

## Screenshots

Add portfolio screenshots to the [`screenshots/`](screenshots/) folder after starting the app. Suggested captures:

1. Full dashboard with the included demonstration dataset
2. An open **Investigation details** dialog
3. A filtered view showing only high or critical events

![Dashboard screenshot placeholder](screenshots/dashboard.png)

> The image link is intentionally a placeholder until you capture the app in your own browser.

## Quick start

Python 3.10 or newer is recommended.

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. The safe sample CSV loads automatically. Use the upload area to try [`sample_data/sample_auth.log`](sample_data/sample_auth.log) or your own file.

For Flask's CLI instead:

```bash
flask --app app run --debug
```

The development server is for local learning only. Do not expose debug mode to an untrusted network.

## Deploy to Render

The included [`render.yaml`](render.yaml) defines a Render web service that installs the Python dependencies and starts the application with Gunicorn. Create a new Blueprint in Render and connect this repository; Render will supply the `PORT` environment variable used by the start command.

To exercise the production server locally, choose a port and run:

```bash
PORT=8000 gunicorn --bind 0.0.0.0:$PORT app:app
```

Running `python app.py` without `PORT` continues to use Flask's debug server at <http://127.0.0.1:5000>.

## Supported input

CSV files need a header row. The parser recognizes common aliases, so fields such as `source_ip`, `src_ip`, and `client_ip` all become `ip_address`. A useful canonical header is:

```csv
timestamp,ip_address,event_type,severity,status_code,username,message
2026-01-01T10:00:00Z,198.51.100.10,failed_login,medium,401,test,Failed login invalid password
```

Plain-text examples:

```text
2026-01-01T10:00:00Z ip=198.51.100.10 event=failed_login severity=medium user=test message="Failed login"
203.0.113.9 - - [01/Jan/2026:10:05:00 +0000] "GET /admin HTTP/1.1" 403 210
{"timestamp":"2026-01-01T10:10:00Z","ip":"192.0.2.3","event":"malware","severity":"critical","message":"File quarantined"}
```

Timestamps without an explicit timezone are interpreted as UTC. The sample IPs use RFC 5737 documentation ranges and do not represent real hosts.

## Detection rules

| Detection | Default trigger | Analyst value |
|---|---|---|
| Failed-login burst | 5+ failures from one IP within 5 minutes | Highlights possible password guessing |
| Suspicious IP | 10+ events, or 5+ events across 3+ types | Surfaces high-volume or varied behavior |
| Unusual status | 3+ responses with 401, 403, 429, or 5xx | Finds access attempts and service errors |
| Repeated error | Same error from the same IP 3+ times | Finds persistent failures or probing |
| High-severity event | Any `high` or `critical` event | Ensures urgent source events are reviewed |

These rules are intentionally readable and deterministic. Adjust thresholds in [`soc_analyser/detector.py`](soc_analyser/detector.py) as an extension exercise. They are learning aids, not replacements for a production SIEM or an incident-response process.

## Project structure

```text
soc-log-analyser/
├── app.py                    # Local development entry point
├── soc_analyser/
│   ├── parser.py             # Input parsing and normalization
│   ├── detector.py           # Explainable detection rules
│   ├── analysis.py           # Filtering and dashboard aggregation
│   └── web.py                # Flask routes and application factory
├── templates/index.html      # Dashboard markup
├── static/css/style.css      # Responsive visual design
├── static/js/dashboard.js    # Filters, charts, tables, and modal
├── sample_data/              # Safe synthetic CSV and text logs
├── tests/                    # Parser, detection, analysis, and route tests
├── screenshots/              # Portfolio screenshot destination
└── requirements.txt
```

## Run tests

```bash
python -m pytest -v
```

## Beginner extension ideas

- Add a new rule for impossible travel or new administrator accounts.
- Store investigation notes in SQLite.
- Export filtered alerts to CSV.
- Add unit tests before changing a threshold.
- Map alerts to MITRE ATT&CK techniques.

## Privacy and limitations

- Files are held in server memory only, but log content is visible to anyone who can access the running dashboard.
- Restarting the app restores the bundled demo dataset.
- Text formats vary widely; adapt `parser.py` for a specific vendor before relying on its fields.
- Validate and sanitize sensitive logs according to your organization's policy.

## License

This educational project is available under the [MIT License](LICENSE).
