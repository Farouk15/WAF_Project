"""
Small Flask backend used to test and demonstrate the firewall.

    python backend/app.py                  # 127.0.0.1:8000, proxy-only access enforced
    python backend/app.py --allow-direct   # also accept requests that bypass the proxy

Endpoints
    GET  /                 home page with links and forms
    GET  /search?q=...     normal search over a small in-memory product list
    GET  /feedback         form that accepts user input
    POST /feedback         processes the form and shows the (escaped) input
    GET  /echo?msg=...     reflects user input SAFELY (HTML-escaped by Jinja2)
    POST /api/echo         JSON / raw body echo (used by the tests)
    GET  /preferences?theme=dark  sets a preference cookie
    GET  /health           health check (JSON)
    GET  /slow?seconds=N   waits N seconds (max 10) - used to test proxy timeouts

The backend is deliberately *safe* (autoescaping, no database string building).
The point of the project is that the firewall blocks attacks before they reach
any backend, not that this backend is vulnerable.
"""
from __future__ import annotations

import argparse
import hmac
import json
import time
from pathlib import Path

from flask import Flask, abort, jsonify, render_template, request

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "config.json"

PRODUCTS = [
    {"id": 1, "name": "Laptop Stand", "category": "Accessories", "price": 29.99},
    {"id": 2, "name": "Wireless Mouse", "category": "Accessories", "price": 19.50},
    {"id": 3, "name": "Mechanical Keyboard", "category": "Peripherals", "price": 74.00},
    {"id": 4, "name": "USB-C Hub", "category": "Accessories", "price": 34.90},
    {"id": 5, "name": "27-inch Monitor", "category": "Displays", "price": 219.00},
    {"id": 6, "name": "Noise-Cancelling Headphones", "category": "Audio", "price": 149.00},
    {"id": 7, "name": "Webcam HD", "category": "Peripherals", "price": 45.00},
    {"id": 8, "name": "O'Reilly Python Book", "category": "Books", "price": 39.99},
]


def load_settings(config_path: Path = CONFIG_PATH) -> dict:
    with open(config_path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    backend = cfg.get("backend", {})
    return {
        "host": backend.get("host", "127.0.0.1"),
        "port": int(backend.get("port", 8000)),
        "enforce_proxy_only": bool(backend.get("enforce_proxy_only", True)),
        "auth_header": cfg["proxy"].get("backend_auth_header", "X-WAF-Auth"),
        "auth_token": cfg["proxy"].get("backend_auth_token", ""),
    }


def create_app(settings: dict | None = None) -> Flask:
    settings = settings or load_settings()
    app = Flask(__name__)
    app.config["WAF_SETTINGS"] = settings
    feedback_store = []

    @app.before_request
    def require_proxy():
        """Refuse requests that did not come through the firewall (shared-secret header)."""
        s = app.config["WAF_SETTINGS"]
        if not s["enforce_proxy_only"] or not s["auth_token"]:
            return None
        supplied = request.headers.get(s["auth_header"], "")
        if not hmac.compare_digest(supplied.encode(), s["auth_token"].encode()):
            return (render_template("direct_access.html"), 403)
        return None

    @app.after_request
    def add_disclosure_header(resp):
        # Deliberately leaks implementation details so the demo can show the proxy removing them.
        resp.headers["X-Powered-By"] = "Flask-Demo-Backend/1.0"
        return resp

    @app.route("/")
    def home():
        return render_template("index.html")

    @app.route("/search")
    def search():
        q = request.args.get("q", "").strip()
        results = [p for p in PRODUCTS if q.lower() in p["name"].lower() or q.lower() in p["category"].lower()] \
            if q else []
        return render_template("search.html", q=q, results=results)

    @app.route("/feedback", methods=["GET", "POST"])
    def feedback():
        if request.method == "POST":
            name = request.form.get("name", "").strip()[:100]
            message = request.form.get("message", "").strip()[:2000]
            if not name or not message:
                return render_template("feedback.html", error="Name and message are required."), 400
            feedback_store.append({"name": name, "message": message})
            return render_template("feedback_thanks.html", name=name, message=message,
                                   count=len(feedback_store))
        return render_template("feedback.html", error=None)

    @app.route("/echo")
    def echo():
        msg = request.args.get("msg", "")
        return render_template("echo.html", msg=msg)

    @app.route("/api/echo", methods=["POST"])
    def api_echo():
        data = request.get_json(silent=True)
        return jsonify({
            "received_json": data,
            "body_length": len(request.get_data()),
            "content_type": request.content_type,
            "forwarded_for": request.headers.get("X-Forwarded-For"),
        })

    @app.route("/preferences")
    def preferences():
        """Stores a display preference in a cookie (used to test the proxy's cookie hardening)."""
        theme = request.args.get("theme", "light")
        if theme not in ("light", "dark"):
            theme = "light"
        resp = jsonify({"theme": theme})
        resp.set_cookie("theme", theme, max_age=86400)
        return resp

    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "service": "demo-backend", "time": time.time()})

    @app.route("/slow")
    def slow():
        try:
            seconds = min(float(request.args.get("seconds", "1")), 10.0)
        except ValueError:
            abort(400)
        time.sleep(max(seconds, 0))
        return jsonify({"slept": seconds})

    return app


def main():
    parser = argparse.ArgumentParser(description="Demo backend for the WAF project")
    parser.add_argument("--host", help="listen address (default from config)")
    parser.add_argument("--port", type=int, help="listen port (default from config)")
    parser.add_argument("--allow-direct", action="store_true",
                        help="do not require the proxy's secret header (NOT recommended)")
    args = parser.parse_args()

    settings = load_settings()
    if args.host:
        settings["host"] = args.host
    if args.port:
        settings["port"] = args.port
    if args.allow_direct:
        settings["enforce_proxy_only"] = False

    app = create_app(settings)
    print(f"Demo backend on http://{settings['host']}:{settings['port']}/ "
          f"(proxy-only access: {'ON' if settings['enforce_proxy_only'] else 'OFF'})")
    print("Open the site through the firewall instead: http://127.0.0.1:8080/")
    app.run(host=settings["host"], port=settings["port"], threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
