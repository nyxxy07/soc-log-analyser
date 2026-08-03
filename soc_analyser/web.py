"""Flask application factory and routes."""

from __future__ import annotations

from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from .analysis import dashboard_data
from .parser import LogParseError, parse_upload

MAX_UPLOAD_BYTES = 5 * 1024 * 1024


def create_app(test_config: dict | None = None) -> Flask:
    root = Path(__file__).resolve().parent.parent
    app = Flask(__name__, template_folder=str(root / "templates"), static_folder=str(root / "static"))
    app.config.from_mapping(SECRET_KEY="local-development-key", MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES)
    if test_config:
        app.config.update(test_config)

    sample = root / "sample_data" / "sample_security_logs.csv"
    app.extensions["soc_events"] = parse_upload(sample.name, sample.read_bytes())
    app.extensions["soc_source"] = sample.name
    app.extensions["soc_message"] = "Loaded safe demonstration data."

    @app.get("/")
    def index():
        return render_template("index.html", source=app.extensions["soc_source"], message=app.extensions["soc_message"])

    @app.post("/upload")
    def upload():
        uploaded = request.files.get("log_file")
        if not uploaded or not uploaded.filename:
            app.extensions["soc_message"] = "Choose a CSV, LOG, or TXT file first."
            return redirect(url_for("index"))
        filename = secure_filename(uploaded.filename)
        try:
            app.extensions["soc_events"] = parse_upload(filename, uploaded.read())
            app.extensions["soc_source"] = filename
            app.extensions["soc_message"] = f"Analysed {len(app.extensions['soc_events'])} events from {filename}."
        except LogParseError as exc:
            app.extensions["soc_message"] = f"Upload error: {exc}"
        return redirect(url_for("index"))

    @app.post("/reset")
    def reset():
        app.extensions["soc_events"] = parse_upload(sample.name, sample.read_bytes())
        app.extensions["soc_source"] = sample.name
        app.extensions["soc_message"] = "Restored safe demonstration data."
        return redirect(url_for("index"))

    @app.get("/api/analysis")
    def analysis_api():
        filters = {name: request.args.get(name, "") for name in ("severity", "ip", "event_type", "start", "end")}
        try:
            return jsonify(dashboard_data(app.extensions["soc_events"], filters))
        except ValueError:
            return jsonify({"error": "Use a valid ISO date/time in the filters."}), 400

    @app.errorhandler(413)
    def too_large(_error):
        app.extensions["soc_message"] = "Upload error: file exceeds the 5 MB limit."
        return redirect(url_for("index"))

    return app
