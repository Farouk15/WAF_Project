"""
Basic performance measurement: the same request is sent directly to the
backend (with the proxy's secret header, to measure the baseline) and through
the firewall.  The difference is the latency added by the proxy.

The assertion is deliberately generous - timing depends on the machine.  The
measured values are printed (run pytest with -s to see them).  For a full
report use:  python evaluation/run_evaluation.py
"""
from __future__ import annotations

import statistics
import time

N = 60


def _timed_gets(http, url, headers=None):
    times = []
    for _ in range(N):
        t0 = time.perf_counter()
        r = http.get(url, headers=headers)
        times.append((time.perf_counter() - t0) * 1000)
        assert r.status_code == 200
    return times


def test_proxy_added_latency(proxy, backend, http):
    direct_url = f"http://127.0.0.1:{backend.port}/search?q=mouse"
    auth = {backend.settings["auth_header"]: backend.settings["auth_token"]}
    _timed_gets(http, direct_url, auth)                  # warm-up
    direct = _timed_gets(http, direct_url, auth)
    proxied = _timed_gets(http, proxy.url + "/search?q=mouse")

    d_avg, p_avg = statistics.mean(direct), statistics.mean(proxied)
    print(f"\n direct avg {d_avg:.2f} ms | via proxy avg {p_avg:.2f} ms | added {p_avg - d_avg:.2f} ms")
    assert p_avg - d_avg < 250, "proxy added more than 250 ms on average"


def test_blocking_is_fast(proxy, http):
    times = []
    for _ in range(N):
        t0 = time.perf_counter()
        r = http.get(proxy.url + "/search", params={"q": "' OR '1'='1"})
        times.append((time.perf_counter() - t0) * 1000)
        assert r.status_code == 403
    print(f"\n blocked-request avg {statistics.mean(times):.2f} ms")
    assert statistics.mean(times) < 250


def test_concurrent_requests(proxy, http):
    from concurrent.futures import ThreadPoolExecutor
    import requests

    def one(i):
        s = requests.Session()
        s.trust_env = False
        q = "' OR 1=1--" if i % 4 == 0 else f"item{i}"
        return i, s.get(proxy.url + "/search", params={"q": q}, timeout=15).status_code

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(one, range(80)))
    for i, status in results:
        assert status == (403 if i % 4 == 0 else 200)


# Requirements 6 and 7 through the shared benchmark module (same code the dashboard uses)
def test_latency_benchmark_reports_min_max_and_added(proxy, backend):
    from evaluation.benchmark import measure_latency
    auth = {backend.settings["auth_header"]: backend.settings["auth_token"]}
    r = measure_latency(proxy.url, f"http://127.0.0.1:{backend.port}", auth, n=30, warmup=5)
    for side in ("direct_backend", "through_proxy", "blocked_by_proxy"):
        s = r[side]
        assert s["n"] == 30
        assert 0 < s["min_ms"] <= s["median_ms"] <= s["max_ms"]
        assert s["min_ms"] <= s["mean_ms"] <= s["max_ms"]
    assert r["unexpected_status_codes"] == 0
    assert r["proxy_added_latency_mean_ms"] == round(r["through_proxy"]["mean_ms"] - r["direct_backend"]["mean_ms"], 3)
    print(f"\n direct {r['direct_backend']['mean_ms']} ms, proxy {r['through_proxy']['mean_ms']} ms, "
          f"added {r['proxy_added_latency_mean_ms']} ms")


def test_throughput_direct_vs_proxied_configurable(proxy, backend):
    from evaluation.benchmark import compare_throughput
    auth = {backend.settings["auth_header"]: backend.settings["auth_token"]}
    r = compare_throughput(proxy.url, f"http://127.0.0.1:{backend.port}", auth, n=120, concurrency=6)
    for side in ("direct_backend", "through_proxy"):
        assert r[side]["requests"] == 120 and r[side]["concurrent_clients"] == 6
        assert r[side]["successful"] == 120 and r[side]["requests_per_second"] > 0
    print(f"\n direct {r['direct_backend']['requests_per_second']} req/s, "
          f"proxy {r['through_proxy']['requests_per_second']} req/s")
