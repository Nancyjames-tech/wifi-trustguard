"""
Wi-Fi TrustGuard - Main Flask Application
Active Modules (Complete 7-Module Mini-Project):
    Module 1: Project Setup and Dashboard
    Module 2: Nearby Wi-Fi Scanner (Windows WLAN)
    Module 3: Potential Evil Twin Indicator Analysis
    Module 4: Wi-Fi Security Analysis
    Module 5: Wi-Fi Fingerprint Storage and Comparison (SQLite)
    Module 6: AI-Based Risk Classification (Random Forest, synthetic training data)
    Module 7: Alerts and Recommendations

Internal execution order preserves real data dependencies:
    M2 Scan -> M4 Security Analysis -> M5 SQLite Fingerprint Comparison
    -> M3 Evil Twin Indicator Analysis -> M6 AI Risk Classification -> M7 Alerts

Run locally with:
    .venv\\Scripts\\python.exe app.py
"""

from datetime import datetime
from flask import Flask, jsonify, render_template

from config import Config, DATA_DIR
from modules.alerts_engine import GENERAL_SAFETY_TIPS, generate_alerts_and_recommendations
from modules.evil_twin_analyzer import analyze_evil_twin_indicators
from modules.fingerprint_store import (
    compare_and_store_scan,
    get_fingerprint_overview,
    init_db,
    update_scan_risk_summary,
)
from modules.risk_classifier import (
    FEATURE_DESCRIPTIONS,
    classify_networks,
    get_model_info,
    load_model_bundle,
)
from modules.security_analyzer import analyze_networks
from modules.wifi_scanner import scan_wifi_networks


def create_app() -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__)
    app.config.from_object(Config)

    # Ensure the data folder, SQLite DB, and Random Forest model exist
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    init_db(app.config["DB_PATH"])
    load_model_bundle(app.config["MODEL_PATH"], auto_train=True)

    # Ordered list of the 7 mini-project modules (new presentation order)
    modules = [
        {
            "number": 1,
            "name": "Project Setup & Dashboard",
            "short_name": "Dashboard",
            "description": "Flask server, project structure, and cybersecurity dashboard UI.",
            "status": "active",
            "status_label": "Active",
        },
        {
            "number": 2,
            "name": "Nearby Wi-Fi Scanner",
            "short_name": "Wi-Fi Scanner",
            "description": "Scan nearby networks using Windows WLAN commands.",
            "status": "active",
            "status_label": "Active",
        },
        {
            "number": 3,
            "name": "Potential Evil Twin Indicator Analysis",
            "short_name": "Evil Twin",
            "description": "Correlate duplicate SSIDs, security mismatches, new BSSIDs, and fingerprint changes.",
            "status": "active",
            "status_label": "Active",
        },
        {
            "number": 4,
            "name": "Wi-Fi Security Analysis",
            "short_name": "Security Analysis",
            "description": "Identify open networks, weak encryption, duplicate SSIDs, and mismatches.",
            "status": "active",
            "status_label": "Active",
        },
        {
            "number": 5,
            "name": "Wi-Fi Fingerprint Storage & Comparison",
            "short_name": "Fingerprints",
            "description": "Store scan history in SQLite and compare against previous observations.",
            "status": "active",
            "status_label": "Active",
        },
        {
            "number": 6,
            "name": "AI-Based Risk Classification",
            "short_name": "AI Risk Model",
            "description": "Classify risks (Low / Medium / High) using Random Forest (synthetic demo data).",
            "status": "active",
            "status_label": "Active",
        },
        {
            "number": 7,
            "name": "Alerts & Recommendations",
            "short_name": "Alerts & Advice",
            "description": "Show security alerts, explanations, safety advice, and scan history.",
            "status": "active",
            "status_label": "Active",
        },
    ]

    # In-memory reference to the most recent real scan result (Module 5 persists all scans to SQLite)
    latest_scan = {
        "result": None,
    }

    def get_display_model_info() -> dict:
        """Overlay updated module-number labels without altering the saved .joblib file."""
        info = dict(get_model_info(app.config["MODEL_PATH"]))
        info["feature_descriptions"] = dict(FEATURE_DESCRIPTIONS)
        if info.get("feature_importances"):
            info["feature_importances"] = [
                {
                    **item,
                    "description": FEATURE_DESCRIPTIONS.get(item.get("feature"), item.get("description", "")),
                }
                for item in info["feature_importances"]
            ]
        return info

    def build_summary():
        """Compute current KPI values strictly from real scan, analysis & ML risk data."""
        result = latest_scan["result"]
        if result and result.get("success"):
            analysis = result.get("analysis") or {}
            risk_summary = result.get("risk_summary") or {}
            return {
                "networks_detected": str(result["count"]),
                "open_networks": str(analysis.get("open_networks", 0)),
                "suspicious_indicators": str(analysis.get("suspicious_indicators", 0)),
                "high_risk_alerts": str(risk_summary.get("high_count", 0)),
                "last_scan": result["scan_time"],
                "interface": result.get("interface") or "Unknown",
            }
        return {
            "networks_detected": "—",
            "open_networks": "—",
            "suspicious_indicators": "—",
            "high_risk_alerts": "—",
            "last_scan": "No scan performed yet",
            "interface": "Not scanned yet",
        }

    @app.route("/")
    def dashboard():
        """Render the main Wi-Fi TrustGuard cybersecurity dashboard."""
        result = latest_scan["result"]
        has_scanned = bool(result and result.get("success"))
        initial_networks = result["networks"] if has_scanned else []
        initial_analysis = result.get("analysis") if has_scanned else None
        initial_fp_summary = result.get("fingerprint_summary") if has_scanned else None
        initial_risk_summary = result.get("risk_summary") if has_scanned else None
        initial_alerts = result.get("alerts_data") if has_scanned else None
        initial_evil_twin = result.get("evil_twin_data") if has_scanned else None
        fp_overview = get_fingerprint_overview(app.config["DB_PATH"])
        model_info = get_display_model_info()
        completed_count = sum(1 for mod in modules if mod["status"] == "active")

        return render_template(
            "dashboard.html",
            app_name=app.config["APP_NAME"],
            app_subtitle=app.config["APP_SUBTITLE"],
            app_version=app.config["APP_VERSION"],
            current_module=app.config["CURRENT_MODULE"],
            modules=modules,
            completed_count=completed_count,
            summary=build_summary(),
            networks=initial_networks,
            analysis=initial_analysis,
            fingerprint_summary=initial_fp_summary,
            risk_summary=initial_risk_summary,
            alerts_data=initial_alerts,
            evil_twin_data=initial_evil_twin,
            safety_tips=GENERAL_SAFETY_TIPS,
            model_info=model_info,
            fp_overview=fp_overview,
            has_scanned=has_scanned,
        )

    @app.route("/api/scan", methods=["GET", "POST"])
    def api_scan():
        """
        Execute the pipeline in true technical dependency order:
          M2 Scan -> M4 Security Analysis -> M5 SQLite Fingerprint Comparison
          -> M3 Evil Twin Indicator Analysis -> M6 AI Risk -> M7 Alerts
        """
        result = scan_wifi_networks()
        if result["success"]:
            # 1. Module 4: Security analysis (produces duplicate groups & security tiers)
            analyzed = analyze_networks(result["networks"])
            result["networks"] = analyzed["networks"]
            result["analysis"] = analyzed["summary"]

            # 2. Module 5: SQLite fingerprint storage & comparison against history
            stored = compare_and_store_scan(result, app.config["DB_PATH"])
            result["networks"] = stored["networks"]
            result["scan_id"] = stored["scan_id"]
            result["fingerprint_summary"] = stored["fingerprint_summary"]

            # 3. Module 3: Potential Evil Twin indicator analysis (reuses M4 & M5 outputs)
            result["evil_twin_data"] = analyze_evil_twin_indicators(
                result["networks"],
                result["analysis"],
            )

            # 4. Module 6: AI-based risk classification (Random Forest – synthetic demo data)
            classified = classify_networks(result["networks"], app.config["MODEL_PATH"])
            result["networks"] = classified["networks"]
            result["risk_summary"] = classified["risk_summary"]

            # Persist basic Low/Medium/High counts to SQLite scan history
            update_scan_risk_summary(
                result["scan_id"],
                result["risk_summary"],
                app.config["DB_PATH"],
            )

            # 5. Module 7: Alerts & safety recommendations (reuses M4–M6 outputs)
            alerts_data = generate_alerts_and_recommendations(
                result["networks"],
                result["analysis"],
                result["fingerprint_summary"],
                result["risk_summary"],
            )
            result["alerts_data"] = alerts_data

            latest_scan["result"] = result
            return jsonify(result), 200
        return jsonify(result), 503

    @app.route("/api/evil-twin")
    def api_evil_twin():
        """Return Module 3 Potential Evil Twin indicator analysis for the latest real scan."""
        result = latest_scan["result"]
        if not result or not result.get("success"):
            return jsonify(
                {
                    "has_scan": False,
                    "evil_twin_data": None,
                    "message": "No Wi-Fi scan performed in this session yet. Run /api/scan first.",
                }
            ), 200
        return jsonify(
            {
                "has_scan": True,
                "scan_time": result["scan_time"],
                "evil_twin_data": result.get("evil_twin_data"),
            }
        ), 200

    @app.route("/api/alerts")
    def api_alerts():
        """Return Module 7 alerts, recommendations, and SQLite scan history risk summary."""
        overview = get_fingerprint_overview(app.config["DB_PATH"])
        result = latest_scan["result"]
        if not result or not result.get("success"):
            return jsonify(
                {
                    "has_scan": False,
                    "alerts_data": None,
                    "recent_scans": overview["recent_scans"],
                    "history_risk_totals": overview["history_risk_totals"],
                    "general_tips": GENERAL_SAFETY_TIPS,
                    "message": "No Wi-Fi scan performed in this session yet. Run /api/scan to generate alerts.",
                }
            ), 200
        return jsonify(
            {
                "has_scan": True,
                "scan_time": result["scan_time"],
                "alerts_data": result.get("alerts_data"),
                "recent_scans": overview["recent_scans"],
                "history_risk_totals": overview["history_risk_totals"],
            }
        ), 200

    @app.route("/api/model")
    def api_model():
        """Return Random Forest metadata, input features, importances, and synthetic-data disclaimer."""
        return jsonify(get_display_model_info()), 200

    @app.route("/api/risk")
    def api_risk():
        """Return Module 6 risk classification summary and per-network explanations for the latest scan."""
        result = latest_scan["result"]
        if not result or not result.get("success"):
            return jsonify(
                {
                    "has_scan": False,
                    "risk_summary": None,
                    "predictions": [],
                    "message": "No Wi-Fi scan performed yet. Run /api/scan first.",
                }
            ), 200
        predictions = [
            {
                "ssid": n.get("display_ssid") or n.get("ssid"),
                "bssid": n.get("bssid"),
                "risk": n.get("risk"),
            }
            for n in result["networks"]
        ]
        return jsonify(
            {
                "has_scan": True,
                "scan_time": result["scan_time"],
                "risk_summary": result.get("risk_summary"),
                "predictions": predictions,
            }
        ), 200

    @app.route("/api/fingerprints")
    def api_fingerprints():
        """Return stored SQLite scan stats, recent scans, and known AP fingerprints."""
        return jsonify(get_fingerprint_overview(app.config["DB_PATH"])), 200

    @app.route("/api/analysis")
    def api_analysis():
        """Return Module 4 security analysis for the latest real scan."""
        result = latest_scan["result"]
        if not result or not result.get("success"):
            return jsonify(
                {
                    "has_scan": False,
                    "analysis": None,
                    "message": "No Wi-Fi scan performed yet. Run /api/scan first.",
                }
            ), 200
        return jsonify(
            {
                "has_scan": True,
                "scan_time": result["scan_time"],
                "interface": result.get("interface"),
                "analysis": result.get("analysis"),
            }
        ), 200

    @app.route("/api/status")
    def api_status():
        """Simple health-check endpoint to verify the Flask backend is running."""
        return jsonify(
            {
                "status": "ok",
                "app_name": app.config["APP_NAME"],
                "version": app.config["APP_VERSION"],
                "current_module": app.config["CURRENT_MODULE"],
                "completed_modules": [1, 2, 3, 4, 5, 6, 7],
                "server_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "message": "Flask backend is running and connected to the dashboard.",
            }
        )

    return app


app = create_app()


if __name__ == "__main__":
    app.run(
        host=Config.HOST,
        port=Config.PORT,
        debug=Config.DEBUG,
    )
