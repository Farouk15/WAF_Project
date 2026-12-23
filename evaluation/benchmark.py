"""
Latency and throughput measurement, shared by evaluation/run_evaluation.py
and the dashboard's "Run benchmark" button, so both report numbers produced
by the same code.

Everything here sends REAL HTTP requests and times them with
time.perf_counter(); nothing is estimated or simulated.

* Direct requests go straight to the backend (they carry the proxy's secret
  header, otherwise the backend would refuse them) = the baseline.
* Proxied requests go through the firewall.
* The difference is the latency the firewall adds.
"""
from __future__ import annotations

import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

USER_AGENT = "WAF-Benchmark/1.0"


def make_session(user_agent: str = USER_AGENT) -> requests.Session:
    s = requests.Session()
    s.trust_env = False                     # ignore HTTP_PROXY / HTTPS_PROXY environment variables
    s.headers["User-Agent"] = user_agent
    return s


def percentile(values, p):
    values = sorted(values)
    if not values:
        return 0.0
    k = (len(values) - 1) * p / 100
    f, c = int(k), min(int(k) + 1, len(values) - 1)
    return values[f] + (values[c] - values[f]) * (k - f)


def summarize(ms: list) -> dict:
    if not ms:
        return {"n": 0}
    return {"n": len(ms), "mean_ms": round(statistics.mean(ms), 3), "median_ms": round(statistics.median(ms), 3),
            "p95_ms": round(percentile(ms, 95), 3), "p99_ms": round(percentile(ms, 99), 3),
            "min_ms": round(min(ms), 3), "max_ms": round(max(ms), 3)}


def measure_latency(proxy_url: str, backend_url: str, auth: dict, n: int = 200,
                    path: str = "/search?q=mouse", warmup: int = 20, progress=None) -> dict:
    """Interleave direct / proxied / blocked requests so all three share the same background noise."""
    s = make_session()
    for _ in range(warmup):
        s.get(backend_url + path, headers=auth, timeout=10)
        s.get(proxy_url + path, timeout=10)
    direct, proxied, blocked = [], [], []
    errors = 0
    for i in range(n):
        t = time.perf_counter(); r1 = s.get(backend_url + path, headers=auth, timeout=10)
        direct.append((time.perf_counter() - t) * 1000)
        t = time.perf_counter(); r2 = s.get(proxy_url + path, timeout=10)
        proxied.append((time.perf_counter() - t) * 1000)
        t = time.perf_counter(); r3 = s.get(proxy_url + "/search", params={"q": "' OR '1'='1"}, timeout=10)
        blocked.append((time.perf_counter() - t) * 1000)
        errors += (r1.status_code != 200) + (r2.status_code != 200) + (r3.status_code != 403)
        if progress and (i % 10 == 0 or i == n - 1):
            progress(i + 1, n)
    d, p = summarize(direct), summarize(proxied)
    return {
        "requests_each": n, "path": path, "unexpected_status_codes": errors,
        "direct_backend": d, "through_proxy": p, "blocked_by_proxy": summarize(blocked),
        "proxy_added_latency_mean_ms": round(p["mean_ms"] - d["mean_ms"], 3),
        "proxy_added_latency_median_ms": round(p["median_ms"] - d["median_ms"], 3),
        "samples": {"direct": [round(x, 3) for x in direct[:500]],
                    "proxied": [round(x, 3) for x in proxied[:500]]},
    }


def measure_throughput(base_url: str, n: int = 400, concurrency: int = 10, headers: dict | None = None,
                       path: str = "/search?q=mouse", progress=None) -> dict:
    """Send n GET requests from `concurrency` parallel clients and count requests per second."""
    local = threading.local()
    done = [0]
    lock = threading.Lock()

    def one(_):
        if not hasattr(local, "s"):
            local.s = make_session()
        try:
            ok = local.s.get(base_url + path, headers=headers, timeout=15).status_code == 200
        except requests.RequestException:
            ok = False
        with lock:
            done[0] += 1
            if progress and (done[0] % 20 == 0 or done[0] == n):
                progress(done[0], n)
        return ok

    t = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(one, range(n)))
    elapsed = time.perf_counter() - t
    return {"requests": n, "concurrent_clients": concurrency, "seconds": round(elapsed, 3),
            "requests_per_second": round(n / elapsed, 1) if elapsed else 0.0,
            "successful": sum(results), "failed": n - sum(results)}


def compare_throughput(proxy_url: str, backend_url: str, auth: dict, n: int = 400,
                       concurrency: int = 10, progress=None) -> dict:
    direct = measure_throughput(backend_url, n, concurrency, headers=auth,
                                progress=(lambda d, t: progress(d, 2 * t)) if progress else None)
    proxied = measure_throughput(proxy_url, n, concurrency,
                                 progress=(lambda d, t: progress(t + d, 2 * t)) if progress else None)
    drop = None
    if direct["requests_per_second"]:
        drop = round(100 * (1 - proxied["requests_per_second"] / direct["requests_per_second"]), 1)
    return {"direct_backend": direct, "through_proxy": proxied, "throughput_reduction_percent": drop}
