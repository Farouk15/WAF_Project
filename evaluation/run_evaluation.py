"""
Evaluation: detection effectiveness and performance of the firewall.

    python evaluation/run_evaluation.py
    python evaluation/run_evaluation.py --latency-requests 500

By default the script starts its OWN backend and firewall as separate
processes on ports 18000 / 18080 (so it does not disturb a demo running on
8000 / 8080), runs every measurement, stops them again and writes:

    reports/evaluation_report.md     (readable report)
    reports/evaluation_results.json  (raw numbers)

Use --use-running to measure an already running backend + firewall instead.
All numbers in the report come from this run - nothing is hard-coded.
"""
from __future__ import annotations

import argparse
import json
import platform
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from evaluation.benchmark import compare_throughput, make_session, measure_latency  # noqa: E402
from logging_system.audit_logger import read_audit_log  # noqa: E402
from proxy.config_loader import load_config  # noqa: E402

DATASET = ROOT / "evaluation" / "dataset.json"
REPORTS = ROOT / "reports"
AUDIT_NAME = "evaluation_audit.log"

# (name, raw request bytes, expected status)
SMUGGLING_CASES = [
    ("CL + TE together (CL.TE / TE.CL)", b"POST /api/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG", 400),
    ("Two different Content-Length", b"POST /api/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 5\r\n\r\nhello", 400),
    ("Obfuscated TE 'chunked, identity'", b"POST /api/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n", 400),
    ("TE with space before colon", b"POST /api/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n", 400),
    ("Duplicate Transfer-Encoding", b"POST /api/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: x\r\n\r\n0\r\n\r\n", 400),
    ("Invalid Content-Length '+5'", b"POST /api/echo HTTP/1.1\r\nHost: x\r\nContent-Length: +5\r\n\r\nhello", 400),
    ("Obsolete line folding", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: b\r\n c\r\n\r\n", 400),
    ("Bare LF line ending", b"GET / HTTP/1.1\r\nHost: x\nX-A: b\r\n\r\n", 400),
    ("TE in HTTP/1.0", b"POST /api/echo HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
    ("Malformed chunk size", b"POST /api/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nab\r\n0\r\n\r\n", 400),
    ("Malformed request line", b"GARBAGE\r\nHost: x\r\n\r\n", 400),
    ("Missing Host (HTTP/1.1)", b"GET / HTTP/1.1\r\nUser-Agent: t\r\n\r\n", 400),
    ("Duplicate Host", b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
    ("Unsupported HTTP version", b"GET / HTTP/2.0\r\nHost: x\r\n\r\n", 505),
    ("Valid chunked request (must PASS)", b"POST /api/echo HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", 200),
]


def session() -> requests.Session:
    return make_session("WAF-Evaluation/1.0")


def wait_for(url: str, timeout: float = 15.0, headers=None) -> None:
    s = session()
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if s.get(url, timeout=1, headers=headers).status_code < 500:
                return
        except requests.RequestException:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"{url} did not come up within {timeout}s")


def port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def send_item(s, proxy_url, item):
    loc, payload = item["location"], item["payload"]
    if loc == "query":
        return s.get(proxy_url + "/search", params={"q": payload}, timeout=10)
    if loc == "form":
        return s.post(proxy_url + "/feedback", data={"name": "Evaluator", "message": payload}, timeout=10)
    return s.post(proxy_url + "/api/echo", json={"text": payload}, timeout=10)


def raw_status(port: int, data: bytes) -> int:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(data)
        buf = b""
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
    try:
        return int(buf.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return -1


def evaluate_detection(proxy_url: str, progress=None) -> dict:
    items = json.loads(DATASET.read_text(encoding="utf-8"))["items"]
    s = session()
    rows = []
    for i, item in enumerate(items):
        if progress and i % 10 == 0:
            progress(i, len(items))
        r = send_item(s, proxy_url, item)
        rows.append({**item, "status": r.status_code, "blocked": r.status_code == 403,
                     "block_reason": r.headers.get("X-WAF-Block-Reason")})

    def stats(subset_mal, subset_ben):
        tp = sum(r["blocked"] for r in subset_mal)
        fn = len(subset_mal) - tp
        fp = sum(r["blocked"] for r in subset_ben)
        tn = len(subset_ben) - fp
        return {
            "malicious": len(subset_mal), "benign": len(subset_ben),
            "true_positives": tp, "false_negatives": fn, "false_positives": fp, "true_negatives": tn,
            "detection_rate": round(tp / len(subset_mal), 4) if subset_mal else None,
            "false_positive_rate": round(fp / len(subset_ben), 4) if subset_ben else None,
            "precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
            "accuracy": round((tp + tn) / (len(subset_mal) + len(subset_ben)), 4) if rows else None,
        }

    mal = [r for r in rows if r["label"] == "malicious"]
    ben = [r for r in rows if r["label"] == "benign"]
    per_cat = {}
    for cat in sorted({r["category"] for r in mal}):
        sub = [r for r in mal if r["category"] == cat]
        hit = sum(r["blocked"] for r in sub)
        per_cat[cat] = {"payloads": len(sub), "blocked": hit, "detection_rate": round(hit / len(sub), 4)}
    return {
        "overall": stats(mal, ben),
        "per_category": per_cat,
        "missed_attacks": [{"category": r["category"], "location": r["location"], "payload": r["payload"]}
                           for r in mal if not r["blocked"]],
        "false_positives": [{"location": r["location"], "payload": r["payload"], "reason": r["block_reason"]}
                            for r in ben if r["blocked"]],
        "non_200_benign": [{"payload": r["payload"], "status": r["status"]} for r in ben
                           if not r["blocked"] and r["status"] != 200],
    }


def evaluate_smuggling(proxy_port: int) -> dict:
    results = []
    for name, data, expected in SMUGGLING_CASES:
        got = raw_status(proxy_port, data)
        results.append({"case": name, "expected": expected, "got": got, "pass": got == expected})
    return {"cases": results, "passed": sum(r["pass"] for r in results), "total": len(results)}


def evaluate_latency(proxy_url: str, backend_url: str, auth: dict, n: int) -> dict:
    result = measure_latency(proxy_url, backend_url, auth, n)
    result.pop("samples", None)
    return result


def evaluate_throughput(proxy_url: str, backend_url: str, auth: dict, total: int = 400, workers: int = 10) -> dict:
    return compare_throughput(proxy_url, backend_url, auth, total, workers)


def pct(x):
    return "n/a" if x is None else f"{x * 100:.1f}%"


def write_report(res: dict) -> Path:
    det, ov = res["detection"], res["detection"]["overall"]
    lat, sm, thr, st = res["latency"], res["smuggling"], res["throughput"], res["proxy_stats"]
    L = []
    L.append("# Evaluation Report - Application-Layer Firewall and Reverse HTTP Proxy\n")
    L.append(f"Generated: {res['generated']}  ")
    L.append(f"Machine: {res['environment']['platform']}, Python {res['environment']['python']}  ")
    L.append(f"Firewall mode: {st.get('mode')}, active rules: {res['environment']['rules']}\n")
    L.append("All figures below were measured during this run of `evaluation/run_evaluation.py`.\n")

    L.append("## 1. Detection effectiveness\n")
    L.append(f"Dataset: `evaluation/dataset.json` - {ov['malicious']} malicious payloads and {ov['benign']} benign inputs, "
             "spread over query string, form body and JSON body.\n")
    L.append("| Metric | Value |\n|---|---|")
    L.append(f"| Detection rate (malicious requests blocked) | **{pct(ov['detection_rate'])}** ({ov['true_positives']}/{ov['malicious']}) |")
    L.append(f"| False positive rate (benign requests blocked) | **{pct(ov['false_positive_rate'])}** ({ov['false_positives']}/{ov['benign']}) |")
    L.append(f"| Precision | {pct(ov['precision'])} |")
    L.append(f"| Accuracy | {pct(ov['accuracy'])} |")
    L.append(f"| True positives / false negatives | {ov['true_positives']} / {ov['false_negatives']} |")
    L.append(f"| False positives / true negatives | {ov['false_positives']} / {ov['true_negatives']} |\n")
    L.append("| Category | Payloads | Blocked | Detection rate |\n|---|---|---|---|")
    for cat, c in det["per_category"].items():
        L.append(f"| {cat} | {c['payloads']} | {c['blocked']} | {pct(c['detection_rate'])} |")
    L.append("")
    if det["missed_attacks"]:
        L.append("**Missed attacks (false negatives)** - shown honestly; these illustrate the limits of regex signatures:\n")
        for m in det["missed_attacks"]:
            L.append(f"- [{m['category']}, {m['location']}] `{m['payload']}`")
        L.append("")
    if det["false_positives"]:
        L.append("**Benign inputs that were blocked (false positives):**\n")
        for m in det["false_positives"]:
            L.append(f"- [{m['location']}] `{m['payload']}` -> {m['reason']}")
        L.append("")
    else:
        L.append("No benign input in the dataset was blocked.\n")

    L.append("## 2. HTTP framing / request smuggling checks\n")
    L.append(f"{sm['passed']} of {sm['total']} cases behaved as expected.\n")
    L.append("| Case | Expected | Got | Result |\n|---|---|---|---|")
    for c in sm["cases"]:
        L.append(f"| {c['case']} | {c['expected']} | {c['got']} | {'PASS' if c['pass'] else 'FAIL'} |")
    L.append("")

    L.append("## 3. Performance\n")
    L.append(f"Sequential requests, {lat['direct_backend']['n']} of each kind, interleaved (`GET /search?q=mouse`).\n")
    L.append("| Path | Mean (ms) | Median (ms) | 95th pct (ms) | 99th pct (ms) | Min (ms) | Max (ms) |\n|---|---|---|---|---|---|---|")
    for label, key in (("Direct to backend (baseline)", "direct_backend"), ("Through the firewall", "through_proxy"),
                       ("Attack blocked by the firewall", "blocked_by_proxy")):
        x = lat[key]
        L.append(f"| {label} | {x['mean_ms']} | {x['median_ms']} | {x['p95_ms']} | {x['p99_ms']} | {x['min_ms']} | {x['max_ms']} |")
    L.append("")
    L.append(f"- **Proxy-added latency:** {lat['proxy_added_latency_mean_ms']} ms mean, "
             f"{lat['proxy_added_latency_median_ms']} ms median (through-proxy minus direct).")
    L.append(f"- **Proxy-internal overhead** (measured inside the proxy, excluding backend time): "
             f"{st.get('avg_proxy_overhead_ms')} ms average.")
    td, tp = thr["direct_backend"], thr["through_proxy"]
    L.append(f"\n**Throughput** ({tp['requests']} requests per run, {tp['concurrent_clients']} concurrent clients):\n")
    L.append("| Path | Requests/s | Duration (s) | Successful | Failed |\n|---|---|---|---|---|")
    L.append(f"| Direct to backend | {td['requests_per_second']} | {td['seconds']} | {td['successful']} | {td['failed']} |")
    L.append(f"| Through the firewall | **{tp['requests_per_second']}** | {tp['seconds']} | {tp['successful']} | {tp['failed']} |")
    L.append(f"\nThroughput reduction caused by the firewall: {thr['throughput_reduction_percent']} %.\n")

    L.append("## 4. Firewall counters (from `/__waf/stats` after the run)\n")
    L.append("| Counter | Value |\n|---|---|")
    for k in ("requests_processed", "allowed", "malicious_detected", "malicious_blocked",
              "rejected_protocol_violations", "backend_errors", "avg_total_handling_ms", "avg_backend_time_ms"):
        L.append(f"| {k} | {st.get(k)} |")
    L.append(f"| detections_by_category | {st.get('detections_by_category')} |\n")
    al = res["audit_log"]
    L.append(f"Audit log `{al['file']}`: {al['records']} JSON records "
             f"({', '.join(f'{k}: {v}' for k, v in al['by_decision'].items())}).\n")

    L.append("## 5. Interpretation and threats to validity\n")
    L.append("- The dataset was written by the project author with knowledge of the rules, so the detection rate is "
             "optimistic. Real attackers adapt payloads to bypass signatures (see the missed attacks above).")
    L.append("- Benign samples were chosen to be *tricky* (apostrophes, SQL words in English, `<` characters), but real "
             "application traffic would be needed for a trustworthy false-positive rate.")
    L.append("- Latency is measured on localhost with the Flask development server; absolute numbers depend on the "
             "machine. The proxy opens a new backend connection per request (no connection pooling), which is "
             "simple and safe but adds connection-setup time.")
    L.append("- In block mode, *detected* and *blocked* are the same number; run the firewall with `--mode monitor` "
             "to detect and log without blocking.")
    out = REPORTS / "evaluation_report.md"
    out.write_text("\n".join(L) + "\n", encoding="utf-8")
    return out


def main():
    ap = argparse.ArgumentParser(description="Evaluate the firewall")
    ap.add_argument("--use-running", action="store_true", help="measure an already running backend and firewall")
    ap.add_argument("--proxy-port", type=int, default=18080)
    ap.add_argument("--backend-port", type=int, default=18000)
    ap.add_argument("--latency-requests", type=int, default=200, help="requests of each kind for latency")
    ap.add_argument("--throughput-requests", type=int, default=400, help="requests per throughput run")
    ap.add_argument("--concurrency", type=int, default=10, help="parallel clients for throughput")
    args = ap.parse_args()

    cfg = load_config()
    auth = {cfg["proxy"]["backend_auth_header"]: cfg["proxy"]["backend_auth_token"]}
    if args.use_running:
        args.proxy_port, args.backend_port = cfg["proxy"]["listen_port"], cfg["backend"]["port"]
    proxy_url = f"http://127.0.0.1:{args.proxy_port}"
    backend_url = f"http://127.0.0.1:{args.backend_port}"

    procs = []
    audit_file = Path(cfg["logging"]["directory"]) / (AUDIT_NAME if not args.use_running else cfg["logging"]["audit_file"])
    try:
        if not args.use_running:
            for p in (args.proxy_port, args.backend_port):
                if not port_free(p):
                    sys.exit(f"Port {p} is already in use - choose others with --proxy-port/--backend-port.")
            if audit_file.exists():
                audit_file.unlink()
            print(f"Starting backend on {backend_url} and firewall on {proxy_url} ...")
            procs.append(subprocess.Popen([sys.executable, str(ROOT / "backend" / "app.py"), "--port", str(args.backend_port)],
                                          cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            procs.append(subprocess.Popen([sys.executable, str(ROOT / "main.py"), "--port", str(args.proxy_port),
                                           "--backend", backend_url, "--audit-file", AUDIT_NAME, "--quiet"],
                                          cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        wait_for(backend_url + "/health", headers=auth)
        wait_for(proxy_url + "/health")

        print("1/4 detection dataset ...")
        detection = evaluate_detection(proxy_url)
        print("2/4 smuggling / malformed requests ...")
        smuggling = evaluate_smuggling(args.proxy_port)
        print(f"3/4 latency ({args.latency_requests} x 3 requests) ...")
        latency = evaluate_latency(proxy_url, backend_url, auth, args.latency_requests)
        print("4/4 concurrent throughput ...")
        throughput = evaluate_throughput(proxy_url, backend_url, auth, args.throughput_requests, args.concurrency)
        stats = session().get(proxy_url + "/__waf/stats").json()
        time.sleep(0.5)
        records = read_audit_log(audit_file)
        by_decision = {}
        for r in records:
            by_decision[r.get("decision")] = by_decision.get(r.get("decision"), 0) + 1

        results = {
            "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "environment": {"platform": platform.platform(), "python": platform.python_version(),
                            "rules": sum(1 for r in cfg["security"]["rules"]["rules"] if r.get("enabled", True))},
            "detection": detection, "smuggling": smuggling, "latency": latency,
            "throughput": throughput, "proxy_stats": stats,
            "audit_log": {"file": str(audit_file.relative_to(ROOT)) if audit_file.is_relative_to(ROOT) else str(audit_file),
                          "records": len(records), "by_decision": by_decision},
        }
        REPORTS.mkdir(exist_ok=True)
        (REPORTS / "evaluation_results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
        report = write_report(results)

        ov = detection["overall"]
        print("\n=========== RESULTS ===========")
        print(f"Detection rate      : {pct(ov['detection_rate'])} ({ov['true_positives']}/{ov['malicious']})")
        print(f"False positive rate : {pct(ov['false_positive_rate'])} ({ov['false_positives']}/{ov['benign']})")
        print(f"Smuggling checks    : {smuggling['passed']}/{smuggling['total']} as expected")
        print(f"Proxy-added latency : {latency['proxy_added_latency_mean_ms']} ms (mean)")
        print(f"Throughput          : {throughput['through_proxy']['requests_per_second']} req/s through proxy, "
              f"{throughput['direct_backend']['requests_per_second']} req/s direct")
        print(f"Report              : {report}")
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()
