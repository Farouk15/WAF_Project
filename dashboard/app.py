"""
Security monitoring dashboard (Flask).

    python dashboard/app.py            ->  http://127.0.0.1:9090/

Where the data comes from (nothing is invented):
    * logs/audit.log         - every decision the firewall made (LogStore)
    * GET /__waf/stats       - live counters and loaded rules from the running firewall
    * GET backend /health    - whether the backend application is up
    * benchmark / detection jobs - real requests sent on demand (jobs.py)
    * reports/evaluation_results.json - the last run of evaluation/run_evaluation.py

The dashboard runs as its own process on its own port, NOT behind the firewall:
it displays attack strings from the log, which the firewall would (correctly)
block, and an admin interface should not share the protected site's traffic.

Security of the dashboard itself:
    * listens on 127.0.0.1 only;
    * Host header must be localhost / 127.0.0.1 (stops DNS-rebinding attacks);
    * state-changing requests must be JSON POSTs from the dashboard's own origin;
    * strict Content-Security-Policy, all page data is inserted with textContent
      (never innerHTML), so logged XSS payloads are shown as text, never executed.
"""
from __future__ import annotations

import json
import mimetypes
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import requests  # noqa: E402
from flask import Flask, abort, jsonify, render_template, request, send_file  # noqa: E402

from dashboard.jobs import JobBusy, JobManager  # noqa: E402
from dashboard.log_store import CATEGORY_KEYS, LogStore, compact  # noqa: E402
from proxy.config_loader import load_config  # noqa: E402

LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}

# WINDOWS FIX: Python's mimetypes module reads file types from the Windows registry, and on many
# PCs ".js" is registered as "text/plain". Flask would then serve dashboard.js as text/plain and,
# because of the "X-Content-Type-Options: nosniff" header, the browser refuses to run it
# (the page loads, but every number stays at 0). Register the correct types explicitly.
for _ext, _type in ((".js", "text/javascript"), (".css", "text/css"), (".svg", "image/svg+xml"),
                    (".json", "application/json")):
    mimetypes.add_type(_type, _ext)


def write_json_atomic(path: Path, data: dict, retries: int = 20) -> None:
    """Write via a temp file + os.replace so the firewall never reads a half-written file.

    On Windows os.replace fails while another process has the target open, so retry briefly.
    """
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for attempt in range(retries):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(0.05 * (attempt + 1))
    raise PermissionError(f"Could not replace {path} (file locked)")


def create_app(config: dict | None = None, *, log_path=None, proxy_url=None, backend_url=None,
               rules_path=None, reports_dir=None) -> Flask:
    config = config or load_config()
    pcfg, dcfg = config["proxy"], config.get("dashboard", {})
    admin = config.get("admin", {})

    proxy_url = proxy_url or f"http://127.0.0.1:{pcfg['listen_port']}"
    backend_url = backend_url or pcfg["backend_url"]
    stats_url = proxy_url + admin.get("stats_path", "/__waf/stats")
    auth = {pcfg["backend_auth_header"]: pcfg["backend_auth_token"]}
    log_path = Path(log_path or Path(config["logging"]["directory"]) / config["logging"].get("audit_file", "audit.log"))
    rules_path = Path(rules_path or config["security"]["rules_path"])
    reports_dir = Path(reports_dir or ROOT / "reports")

    app = Flask(__name__)
    app.json.sort_keys = False
    store = LogStore(log_path, max_records=int(dcfg.get("max_records_in_memory", 20000)))
    jobs = JobManager(reports_dir / "dashboard_jobs.json")
    http = requests.Session()
    http.trust_env = False
    app.extensions["waf"] = {"store": store, "jobs": jobs, "proxy_url": proxy_url, "backend_url": backend_url}

    # ------------------------------------------------------------ security
    @app.before_request
    def protect():
        host = (request.host or "").rsplit(":", 1)[0] if not request.host.startswith("[") else \
            request.host.split("]")[0] + "]"
        if host not in LOCAL_HOSTS:
            abort(403, "Dashboard is only available on localhost")
        if request.method not in ("GET", "HEAD"):
            if not request.is_json:
                abort(415, "JSON body required")
            origin = request.headers.get("Origin")
            if origin and urlsplit(origin).hostname not in LOCAL_HOSTS:
                abort(403, "Cross-origin request refused")

    @app.after_request
    def headers(resp):
        # Belt and braces for the Windows registry problem above: force the right type for our scripts.
        if request.path.endswith(".js"):
            resp.headers["Content-Type"] = "text/javascript; charset=utf-8"
        elif request.path.endswith(".css"):
            resp.headers["Content-Type"] = "text/css; charset=utf-8"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                                   "img-src 'self' data:; connect-src 'self'; "
                                                   "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------------ helpers
    def proxy_status() -> dict:
        try:
            r = http.get(stats_url, timeout=1.5)
            if r.status_code == 200:
                return {"online": True, **r.json()}
            return {"online": False, "error": f"HTTP {r.status_code}"}
        except (requests.RequestException, ValueError) as exc:
            return {"online": False, "error": exc.__class__.__name__}

    def backend_status() -> dict:
        try:
            t = time.perf_counter()
            r = http.get(backend_url + "/health", headers=auth, timeout=1.5)
            return {"online": r.status_code == 200, "status_code": r.status_code,
                    "response_ms": round((time.perf_counter() - t) * 1000, 2)}
        except requests.RequestException as exc:
            return {"online": False, "error": exc.__class__.__name__}

    def read_rules() -> dict:
        with open(rules_path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def int_arg(name, default, lo=0, hi=10**9):
        try:
            return max(lo, min(hi, int(request.args.get(name, default))))
        except (TypeError, ValueError):
            return default

    def filters():
        return {"decision": request.args.get("decision") or None,
                "category": request.args.get("category") or None,
                "q": (request.args.get("q") or "").strip() or None,
                "source": request.args.get("source") or None}

    # ------------------------------------------------------------ pages
    @app.route("/")
    def index():
        return render_template("index.html", poll_ms=int(dcfg.get("poll_interval_ms", 2000)))

    # ------------------------------------------------------------ API
    @app.route("/api/summary")
    def api_summary():
        store.refresh()
        return jsonify({"summary": store.summary(), "timeline": store.timeline_buckets(300, 5),
                        "rps_10s": store.rate(10), "server_time": time.time()})

    @app.route("/api/status")
    def api_status():
        p = proxy_status()
        return jsonify({
            "firewall": p,
            "backend": backend_status(),
            "config": {
                "proxy_url": proxy_url, "backend_url": backend_url, "mode": config["security"].get("mode"),
                "expose_block_reason": config["security"].get("expose_block_reason", True),
                "log_file": str(log_path), "rules_file": str(rules_path),
                "allowed_methods": pcfg.get("allowed_methods"),
                "max_body_bytes": pcfg.get("max_body_bytes"),
                "response_headers_added": list(config["security"].get("response_headers", {}).get("add", {})),
                "response_headers_removed": config["security"].get("response_headers", {}).get("remove", []),
                "smuggling_checks": config["security"].get("smuggling", {}),
            },
            "server_time": time.time(),
        })

    @app.route("/api/traffic")
    def api_traffic():
        store.refresh()
        items, total = store.query(**filters(), after=int_arg("after", 0), limit=int_arg("limit", 100, 1, 500))
        return jsonify({"items": [compact(r) for r in items], "total_matching": total,
                        "last_seq": store.last_seq()})

    @app.route("/api/record/<request_id>")
    def api_record(request_id):
        store.refresh()
        rec = store.get(request_id)
        if rec is None:
            abort(404)
        return jsonify(rec)

    @app.route("/api/attacks")
    def api_attacks():
        store.refresh()
        data = store.attacks()
        descriptions = {}
        try:
            descriptions = {r["id"]: r for r in read_rules().get("rules", [])}
        except (OSError, ValueError):
            pass
        data["top_rules"] = [{"id": rid, "hits": n,
                              "category": descriptions.get(rid, {}).get("category", "evasion" if rid.startswith("ENC") else ""),
                              "description": descriptions.get(rid, {}).get("description",
                                                                         "Excessive URL encoding" if rid.startswith("ENC") else "")}
                             for rid, n in data["top_rules"]]
        data["category_names"] = {v: k for k, v in CATEGORY_KEYS.items()}
        return jsonify(data)

    @app.route("/api/performance")
    def api_performance():
        store.refresh()
        evaluation = None
        try:
            ev = json.loads((reports_dir / "evaluation_results.json").read_text(encoding="utf-8"))
            evaluation = {"generated": ev.get("generated"), "environment": ev.get("environment"),
                          "latency": {k: ev["latency"][k] for k in ("direct_backend", "through_proxy",
                                                                     "blocked_by_proxy", "proxy_added_latency_mean_ms")
                                      if k in ev.get("latency", {})},
                          "throughput": ev.get("throughput"), "detection": ev.get("detection", {}).get("overall")}
        except (OSError, ValueError, KeyError):
            pass
        return jsonify({"live": store.performance(), "jobs": jobs.state(), "evaluation_report": evaluation})

    @app.route("/api/logs")
    def api_logs():
        store.refresh()
        size = int_arg("size", 50, 1, 500)
        page = int_arg("page", 1, 1)
        items, total = store.query(**filters(), limit=size, offset=(page - 1) * size)
        return jsonify({"items": [store.public(r) for r in items], "total_matching": total,
                        "page": page, "size": size, "records_in_memory": len(store.records)})

    @app.route("/api/logs/download")
    def api_logs_download():
        if not log_path.exists():
            abort(404, "No audit log yet")
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return send_file(log_path, mimetype="application/x-ndjson", as_attachment=True,
                         download_name=f"waf_audit_{stamp}.jsonl")

    @app.route("/api/logs/export")
    def api_logs_export():
        store.refresh()
        items, _ = store.query(**filters(), limit=100000)
        body = json.dumps([store.public(r) for r in items], indent=2, ensure_ascii=False)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return app.response_class(body, mimetype="application/json", headers={
            "Content-Disposition": f'attachment; filename="waf_audit_filtered_{stamp}.json"'})

    @app.route("/api/rules")
    def api_rules():
        try:
            doc = read_rules()
        except (OSError, ValueError) as exc:
            return jsonify({"error": f"Cannot read rules file: {exc}"}), 500
        p = proxy_status()
        active = set(p.get("rules", {}).get("active_rule_ids", [])) if p.get("online") else None
        store.refresh()
        rules = []
        for r in doc.get("rules", []):
            cat_enabled = doc.get("categories", {}).get(r["category"], {}).get("enabled", True)
            rules.append({**{k: r.get(k) for k in ("id", "category", "description", "pattern", "score", "forms")},
                          "enabled": bool(r.get("enabled", True)),
                          "category_enabled": cat_enabled,
                          "active_in_firewall": (r["id"] in active) if active is not None else None,
                          "hits": store.rule_hits.get(r["id"], 0)})
        return jsonify({"rules": rules, "categories": doc.get("categories", {}),
                        "firewall_online": p.get("online", False),
                        "firewall_loaded_at": p.get("rules", {}).get("loaded_at"),
                        "reload_error": p.get("rules", {}).get("reload_error"),
                        "reload_seconds": config["security"].get("rules_reload_seconds", 2)})

    @app.route("/api/rules/<rule_id>", methods=["POST"])
    def api_rule_toggle(rule_id):
        body = request.get_json(silent=True) or {}
        if not isinstance(body.get("enabled"), bool):
            abort(400, "'enabled' must be true or false")
        doc = read_rules()
        for r in doc.get("rules", []):
            if r["id"] == rule_id:
                r["enabled"] = body["enabled"]
                break
        else:
            abort(404, "Unknown rule")
        write_json_atomic(rules_path, doc)
        return jsonify({"id": rule_id, "enabled": body["enabled"],
                        "note": f"The firewall reloads rules.json within "
                                f"{config['security'].get('rules_reload_seconds', 2)} s."})

    # ------------------------------------------------------------ jobs
    @app.route("/api/jobs")
    def api_jobs():
        return jsonify(jobs.state())

    @app.route("/api/jobs/benchmark", methods=["POST"])
    def api_job_benchmark():
        body = request.get_json(silent=True) or {}
        max_n = int(dcfg.get("benchmark_max_requests", 5000))
        max_c = int(dcfg.get("benchmark_max_concurrency", 50))
        try:
            params = {"latency_requests": max(5, min(max_n, int(body.get("latency_requests", 100)))),
                      "throughput_requests": max(10, min(max_n, int(body.get("throughput_requests", 300)))),
                      "concurrency": max(1, min(max_c, int(body.get("concurrency", 10))))}
        except (TypeError, ValueError):
            abort(400, "numbers expected")
        if not proxy_status().get("online") or not backend_status().get("online"):
            return jsonify({"error": "Firewall and backend must both be running to benchmark."}), 409

        def run(params, progress):
            from evaluation.benchmark import compare_throughput, measure_latency
            lat = measure_latency(proxy_url, backend_url, auth, params["latency_requests"],
                                  progress=lambda d, t: progress(d, t * 2, "latency"))
            thr = compare_throughput(proxy_url, backend_url, auth, params["throughput_requests"],
                                     params["concurrency"],
                                     progress=lambda d, t: progress(t + d, t * 2, "throughput"))
            summary = {"direct_mean_ms": lat["direct_backend"]["mean_ms"],
                       "proxy_mean_ms": lat["through_proxy"]["mean_ms"],
                       "added_latency_ms": lat["proxy_added_latency_mean_ms"],
                       "direct_rps": thr["direct_backend"]["requests_per_second"],
                       "proxy_rps": thr["through_proxy"]["requests_per_second"]}
            return {"latency": lat, "throughput": thr}, summary

        try:
            return jsonify(jobs.start("benchmark", params, run)), 202
        except JobBusy as exc:
            return jsonify({"error": str(exc)}), 409

    @app.route("/api/jobs/detection", methods=["POST"])
    def api_job_detection():
        if not proxy_status().get("online"):
            return jsonify({"error": "The firewall must be running."}), 409

        def run(params, progress):
            from evaluation.run_evaluation import evaluate_detection
            res = evaluate_detection(proxy_url, progress=lambda d, t: progress(d, t, "sending dataset"))
            o = res["overall"]
            return res, {"detection_rate": o["detection_rate"], "false_positive_rate": o["false_positive_rate"],
                         "malicious": o["malicious"], "benign": o["benign"]}

        try:
            return jsonify(jobs.start("detection", {}, run)), 202
        except JobBusy as exc:
            return jsonify({"error": str(exc)}), 409

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(415)
    def json_error(err):
        return jsonify({"error": getattr(err, "description", str(err))}), err.code

    return app


def main():
    import argparse
    ap = argparse.ArgumentParser(description="WAF security dashboard")
    ap.add_argument("--port", type=int, help="dashboard port (default from config, 9090)")
    args = ap.parse_args()
    config = load_config()
    dcfg = config.get("dashboard", {})
    host, port = dcfg.get("host", "127.0.0.1"), args.port or int(dcfg.get("port", 9090))
    app = create_app(config)
    print(f"WAF dashboard on http://{host}:{port}/  (reading {app.extensions['waf']['store'].path})")
    app.run(host=host, port=port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
