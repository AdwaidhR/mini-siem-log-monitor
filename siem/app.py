"""Flask application: REST API plus the single-page dashboard."""
from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from .engine import ingest_text
from .rules import rule_catalog
from .storage import Storage

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_DIR = ROOT / "data" / "sample"
SAMPLE_YEAR = 2026
MAX_UPLOAD_BYTES = 10 * 1024 * 1024


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    storage = Storage(db_path or os.environ.get("SIEM_DB", "siem.db"))
    app.extensions["storage"] = storage

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    def err(message, code=400):
        return jsonify({"error": message}), code

    @app.errorhandler(413)
    def too_large(_):
        return err(f"File too large. The limit is {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.", 413)

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/api/summary")
    def summary():
        return jsonify(storage.summary())

    @app.get("/api/alerts")
    def alerts():
        return jsonify(storage.list_alerts(request.args.get("severity"), request.args.get("status"), request.args.get("q")))

    @app.get("/api/alerts/<alert_id>")
    def alert_detail(alert_id):
        a = storage.get_alert(alert_id)
        return jsonify(a) if a else err("Alert not found.", 404)

    @app.patch("/api/alerts/<alert_id>")
    def alert_update(alert_id):
        body = request.get_json(silent=True) or {}
        try:
            ok = storage.set_status(alert_id, body.get("status", ""))
        except ValueError as e:
            return err(str(e))
        return jsonify(storage.get_alert(alert_id)) if ok else err("Alert not found.", 404)

    @app.get("/api/events")
    def events():
        limit = min(max(request.args.get("limit", 100, type=int), 1), 500)
        return jsonify(storage.query_events(limit, request.args.get("type"), request.args.get("ip"), request.args.get("q")))

    @app.get("/api/rules")
    def rules():
        return jsonify(rule_catalog())

    @app.post("/api/ingest")
    def ingest():
        f = request.files.get("file")
        if not f or not f.filename:
            return err("No file received. Choose a log file to upload.")
        text = f.read().decode("utf-8", errors="replace")
        try:
            result = ingest_text(storage, text, os.path.basename(f.filename), request.form.get("format", "auto"),
                                 request.form.get("year", type=int))
        except ValueError as e:
            return err(str(e))
        return jsonify(result)

    @app.post("/api/load-sample")
    def load_sample():
        files = sorted(SAMPLE_DIR.glob("*.log"))
        if not files:
            return err("Sample data not found. Run scripts/generate_sample_data.py first.", 404)
        results = [ingest_text(storage, p.read_text(encoding="utf-8"), p.name, "auto", SAMPLE_YEAR) for p in files]
        return jsonify({"files": results})

    @app.post("/api/reset")
    def reset():
        storage.reset()
        return jsonify({"ok": True})

    return app
