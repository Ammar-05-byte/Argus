"""Local Web Dashboard and REST API for Argus.

Provides versioned endpoints (/api/v1) for bindings, alerts, history,
stats, and health status over the local SQLite persistence layer.
"""

import logging
import os

from flask import Flask, jsonify, render_template, request

from core.engine import ArgusEngine

logger = logging.getLogger(__name__)


def create_app(engine: ArgusEngine) -> Flask:
    """Create and configure the Flask web application."""
    template_dir = os.path.join(os.path.dirname(__file__), "templates")
    static_dir = os.path.join(os.path.dirname(__file__), "static")

    app = Flask(
        __name__,
        template_folder=template_dir,
        static_folder=static_dir,
    )
    app.config["JSON_SORT_KEYS"] = False
    app.config["TEMPLATES_AUTO_RELOAD"] = True

    if engine.config.web_host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "SECURITY WARNING: Web dashboard is bound to non-loopback host '%s'. "
            "Traffic is unauthenticated; ensure network access is restricted.",
            engine.config.web_host,
        )

    @app.route("/")
    def index():
        """Serve the security dashboard UI."""
        return render_template(
            "dashboard.html",
            config=engine.config,
        )

    @app.route("/api/v1/health")
    def api_health():
        """Monitor status, capture health, and queue metrics."""
        sniffer_err = engine.sniffer.error_message
        status = "ERROR" if sniffer_err else ("RUNNING" if engine.is_running else "STOPPED")

        metrics_dict = engine.metrics.to_dict()
        return jsonify(
            {
                "status": status,
                "interface": engine.config.interface or "default",
                "passive_only": True,
                "sniffer_error": sniffer_err,
                "metrics": metrics_dict,
                "gateway_configured": bool(engine.config.gateway_ip),
                "gateway_ip": engine.config.gateway_ip,
                "trusted_gateway_macs": list(engine.config.gateway_macs),
                "offline_mode": engine.config.offline_mode,
            }
        )

    @app.route("/api/v1/telemetry")
    def api_telemetry():
        """Unified endpoint combining health, stats, bindings, and alerts for high-speed UI polling."""
        sniffer_err = engine.sniffer.error_message
        status = "ERROR" if sniffer_err else ("RUNNING" if engine.is_running else "STOPPED")
        metrics_dict = engine.metrics.to_dict()
        db_stats = engine.database.get_stats()

        search = request.args.get("search", "").strip() or None
        bindings = engine.database.get_bindings(limit=100, offset=0, search=search)
        alerts = engine.database.get_alerts(limit=50, offset=0)

        return jsonify(
            {
                "health": {
                    "status": status,
                    "interface": engine.config.interface or "default",
                    "passive_only": True,
                    "sniffer_error": sniffer_err,
                    "uptime_seconds": metrics_dict["uptime_seconds"],
                    "gateway_configured": bool(engine.config.gateway_ip),
                    "gateway_ip": engine.config.gateway_ip,
                    "trusted_gateway_macs": list(engine.config.gateway_macs),
                },
                "stats": {
                    "database": db_stats,
                    "metrics": metrics_dict,
                },
                "bindings": {
                    "items": [b.to_dict() for b in bindings],
                    "total": db_stats["total_bindings"],
                },
                "alerts": {
                    "items": [a.to_dict() for a in alerts],
                    "total": db_stats["total_alerts"],
                },
            }
        )

    @app.route("/api/v1/bindings")
    def api_bindings():
        """Get live IPv4-to-MAC observed bindings."""
        try:
            limit = min(int(request.args.get("limit", 100)), 1000)
            offset = max(int(request.args.get("offset", 0)), 0)
        except ValueError:
            return jsonify({"error": "Invalid limit or offset parameter"}), 400

        search = request.args.get("search", "").strip() or None
        bindings = engine.database.get_bindings(limit=limit, offset=offset, search=search)
        total = engine.database.get_bindings_count()

        return jsonify(
            {
                "items": [b.to_dict() for b in bindings],
                "total": total,
                "limit": limit,
                "offset": offset,
            }
        )

    @app.route("/api/v1/alerts")
    def api_alerts():
        """Get security alerts feed."""
        try:
            limit = min(int(request.args.get("limit", 100)), 1000)
            offset = max(int(request.args.get("offset", 0)), 0)
        except ValueError:
            return jsonify({"error": "Invalid limit or offset parameter"}), 400

        alert_type = request.args.get("type", "").strip() or None
        severity = request.args.get("severity", "").strip() or None

        alerts = engine.database.get_alerts(
            limit=limit, offset=offset, alert_type=alert_type, severity=severity
        )
        stats = engine.database.get_stats()

        return jsonify(
            {
                "items": [a.to_dict() for a in alerts],
                "total": stats["total_alerts"],
                "limit": limit,
                "offset": offset,
            }
        )

    @app.route("/api/v1/history")
    def api_history():
        """Get binding change history audit log."""
        try:
            limit = min(int(request.args.get("limit", 100)), 1000)
            offset = max(int(request.args.get("offset", 0)), 0)
        except ValueError:
            return jsonify({"error": "Invalid limit or offset parameter"}), 400

        ip = request.args.get("ip", "").strip() or None
        change_type = request.args.get("type", "").strip() or None

        history = engine.database.get_change_history(
            limit=limit, offset=offset, ip=ip, change_type=change_type
        )
        return jsonify(
            {
                "items": [h.to_dict() for h in history],
                "limit": limit,
                "offset": offset,
            }
        )

    @app.route("/api/v1/stats")
    def api_stats():
        """Get high-level statistics and alert counters."""
        db_stats = engine.database.get_stats()
        metrics_dict = engine.metrics.to_dict()

        return jsonify(
            {
                "database": db_stats,
                "metrics": metrics_dict,
                "uptime_seconds": metrics_dict["uptime_seconds"],
            }
        )

    return app
