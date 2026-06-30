#!/usr/bin/env python3
"""
app.py
------
Flask real-time monitoring dashboard (FR-09) bound to localhost (NFR-07).

Provides:
  * A single-page dashboard with summary indicators, an attack-type
    distribution chart, a connection-rate timeline, top scanning sources,
    and the active block list.
  * A JSON API the page polls every few seconds for live updates.
  * A manual-unblock endpoint (FR-10) that removes an iptables rule and marks
    the block inactive, without restarting the detection engine.

The dashboard reads the same SQLite database the engine writes to. For the
manual unblock it instantiates a PreventionEngine to remove the live iptables
rule, then flips the DB flag.
"""

import argparse
import os
import sys

import yaml
from flask import Flask, jsonify, render_template, request

# Allow running as `python3 dashboard/app.py` from the project root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ids.database import Database          # noqa: E402
from ids.prevention import PreventionEngine  # noqa: E402


def create_app(config):
    app = Flask(__name__)
    db = Database(config["database"]["path"])
    prevention = PreventionEngine(
        enabled=config["prevention"]["enabled"],
        block_action=config["prevention"]["block_action"],
        rate_limit_pps=config["prevention"]["rate_limit_pps"],
    )
    refresh = config["dashboard"]["refresh_seconds"]

    @app.route("/")
    def index():
        return render_template("dashboard.html", refresh_seconds=refresh)

    @app.route("/api/summary")
    def api_summary():
        metric = db.get_latest_metric() or {}
        return jsonify({
            "alert_count": db.get_alert_count(),
            "active_blocks": len(db.get_active_blocks()),
            "pps": metric.get("pps", 0),
            "avg_latency_ms": metric.get("avg_latency_ms", 0),
            "memory_mb": metric.get("memory_mb", 0),
        })

    @app.route("/api/alerts")
    def api_alerts():
        return jsonify(db.get_recent_alerts(limit=50))

    @app.route("/api/scan_distribution")
    def api_scan_distribution():
        return jsonify(db.get_scan_type_distribution())

    @app.route("/api/rate_timeline")
    def api_rate_timeline():
        return jsonify(db.get_rate_timeline(limit=50))

    @app.route("/api/top_sources")
    def api_top_sources():
        return jsonify(db.get_top_sources(limit=10))

    @app.route("/api/blocks")
    def api_blocks():
        return jsonify(db.get_active_blocks())

    @app.route("/api/unblock", methods=["POST"])
    def api_unblock():
        """Manual unblock (FR-10): remove iptables rule + flip DB flag."""
        source_ip = (request.json or {}).get("source_ip")
        if not source_ip:
            return jsonify({"ok": False, "error": "source_ip required"}), 400
        prevention.unblock(source_ip)
        rows = db.deactivate_block(source_ip)
        return jsonify({"ok": True, "unblocked": source_ip, "rules_cleared": rows})

    return app


def load_config(path):
    with open(path, "r") as fh:
        return yaml.safe_load(fh)


def main():
    parser = argparse.ArgumentParser(description="IDS/IPS monitoring dashboard.")
    parser.add_argument("--config", default="config/config.yaml")
    args = parser.parse_args()
    cfg = load_config(args.config)
    app = create_app(cfg)
    # Bound to localhost by default (NFR-07). debug=False for stability.
    app.run(host=cfg["dashboard"]["host"],
            port=cfg["dashboard"]["port"], debug=False)


if __name__ == "__main__":
    main()
