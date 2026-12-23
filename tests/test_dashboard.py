"""
Dashboard tests: the numbers shown must be the firewall's REAL numbers.

A dedicated firewall (fresh audit log) receives a known mix of traffic; the
dashboard API is then compared with counts computed independently from the
log file itself.  Also covers filters/search, the log viewer and download,
rule toggling against the live firewall, the benchmark job, and the
dashboard's own security (Host check, CSRF, CSP, no inline script).
"""
from __future__ import annotations

import json
import re
import shutil
import socket
import time
from collections import Counter

import pytest

from dashboard.app import create_app
from dashboard.log_store import LogStore
from logging_system.audit_logger import read_audit_log
from tests.conftest import free_port, start_proxy, wait_for_count

TRAFFIC = [
    ("GET", "/search", {"q": "keyboard"}), ("GET", "/search", {"q": "O'Reilly"}), ("GET", "/", None),
    ("POST", "/feedback", {"name": "Ann", "message": "Nice shop"}),
    ("GET", "/search", {"q": "' OR '1'='1"}), ("GET", "/search", {"q": "1 UNION SELECT a FROM b--"}),
    ("POST", "/feedback", {"name": "admin'--", "message": "x"}),
    ("GET", "/echo", {"msg": "<script>alert(1)</script>"}), ("GET", "/echo", {"msg": "<img src=x onerror=alert(1)>"}),
    ("DELETE", "/health", None),
]
RAW = [b"POST /api/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
       b"BROKEN REQUEST\r\n\r\n"]
EXPECTED_TOTAL = len(TRAFFIC) + len(RAW)


@pytest.fixture(scope="module")
def env(base_config, backend, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("dash")
    rules = tmp / "rules.json"
    shutil.copy(base_config["security"]["rules_path"], rules)
    p = start_proxy(base_config, tmp, f"http://127.0.0.1:{backend.port}",
                    {"security.rules_path": str(rules), "security.rules_reload_seconds": 0.2})
    import requests
    s = requests.Session()
    s.trust_env = False
    for method, path, data in TRAFFIC:
        if method == "GET":
            s.get(p.url + path, params=data)
        elif method == "POST":
            s.post(p.url + path, data=data)
        else:
            s.request(method, p.url + path)
    for raw in RAW:
        with socket.create_connection(("127.0.0.1", p.port)) as c:
            c.sendall(raw)
            c.recv(4096)
    wait_for_count(p.audit_path, EXPECTED_TOTAL)
    app = create_app(base_config, log_path=p.audit_path, proxy_url=p.url,
                     backend_url=f"http://127.0.0.1:{backend.port}", rules_path=rules, reports_dir=tmp / "reports")
    app.testing = True
    yield {"proxy": p, "client": app.test_client(), "rules": rules, "http": s, "app": app}
    p.stop()


def counts_from_file(path):
    recs = read_audit_log(path)
    dec = Counter(r["decision"] for r in recs)
    cat = Counter(c for r in recs for c in set(r["attack_categories"]))
    return recs, dec, cat


# --------------------------------------------------------------- data accuracy
def test_summary_matches_audit_log_exactly(env):
    recs, dec, cat = counts_from_file(env["proxy"].audit_path)
    s = env["client"].get("/api/summary").get_json()["summary"]
    assert s["total"] == len(recs) == EXPECTED_TOTAL
    assert s["allowed"] == dec["allow"] == 4
    assert s["blocked"] == dec["block"] == 5
    assert s["rejected"] == dec["reject"] == 3
    assert s["denied"] == dec["block"] + dec["reject"]
    assert s["sqli"] == cat["SQL Injection"] == 3
    assert s["xss"] == cat["Cross-Site Scripting"] == 2
    assert s["smuggling"] == cat["HTTP Request Smuggling"] == 1
    assert s["protocol"] == cat["Protocol Violation"] == 1
    assert s["policy"] == cat["Policy"] == 1
    assert s["other_suspicious"] == 3
    assert s["invalid_lines"] == 0


def test_summary_agrees_with_live_firewall_counters(env):
    stats = env["http"].get(env["proxy"].url + "/__waf/stats").json()
    s = env["client"].get("/api/summary").get_json()["summary"]
    assert stats["requests_processed"] == s["total"]
    assert stats["malicious_blocked"] == s["blocked"]
    assert stats["allowed"] == s["allowed"]
    assert stats["rejected_protocol_violations"] + stats["rejected_policy"] == s["rejected"]


def test_performance_numbers_come_from_log(env):
    recs, _, _ = counts_from_file(env["proxy"].audit_path)
    perf = env["client"].get("/api/performance").get_json()["live"]
    totals = [r["timing_ms"]["total"] for r in recs]
    fwd = [r for r in recs if r["timing_ms"]["backend"] is not None]
    assert perf["requests_processed"] == len(recs)
    assert perf["requests_forwarded"] == len(fwd) == 4
    assert perf["min_latency_ms"] == min(totals) and perf["max_latency_ms"] == max(totals)
    assert perf["avg_latency_ms"] == pytest.approx(sum(totals) / len(totals), abs=0.001)
    overhead = sum(r["timing_ms"]["total"] - r["timing_ms"]["backend"] for r in fwd) / len(fwd)
    assert perf["forwarded"]["avg_proxy_overhead_ms"] == pytest.approx(overhead, abs=0.002)
    assert len(perf["recent_latency"]) == 4


def test_attacks_endpoint(env):
    a = env["client"].get("/api/attacks").get_json()
    assert a["by_category"]["sqli"] == 3 and a["by_category"]["xss"] == 2
    assert len(a["recent_blocked"]) == 5
    ids = [r["id"] for r in a["top_rules"]]
    assert "SQLI-002" in ids and "XSS-001" in ids
    assert all(r["description"] for r in a["top_rules"])
    kinds = {k for r in a["recent_protocol"] for k in r["category_keys"]}
    assert kinds == {"smuggling", "protocol"}


# --------------------------------------------------------------- traffic table / filters / search
def test_traffic_filters_and_search(env):
    c = env["client"]
    allt = c.get("/api/traffic").get_json()
    assert allt["total_matching"] == EXPECTED_TOTAL
    assert allt["items"][0]["seq"] > allt["items"][-1]["seq"]                 # newest first
    blocked = c.get("/api/traffic?decision=block").get_json()["items"]
    assert len(blocked) == 5 and all(i["decision"] == "block" for i in blocked)
    denied = c.get("/api/traffic?decision=denied").get_json()["items"]
    assert len(denied) == 8
    xss = c.get("/api/traffic?category=xss").get_json()["items"]
    assert len(xss) == 2 and all("xss" in i["category_keys"] for i in xss)
    clean = c.get("/api/traffic?category=none").get_json()["items"]
    assert all(not i["category_keys"] for i in clean) and len(clean) == 4
    hit = c.get("/api/traffic?q=UNION").get_json()["items"]
    assert len(hit) == 1 and "UNION" in hit[0]["url"]
    by_rule = c.get("/api/traffic?q=sqli-005").get_json()["items"]           # search by rule id
    assert len(by_rule) == 1 and by_rule[0]["method"] == "POST"
    newer = c.get(f"/api/traffic?after={allt['last_seq']}").get_json()
    assert newer["items"] == []                                             # incremental polling cursor


def test_record_detail(env):
    item = env["client"].get("/api/traffic?category=sqli").get_json()["items"][0]
    rec = env["client"].get(f"/api/record/{item['id']}").get_json()
    assert rec["request_id"] == item["id"]
    assert rec["detection"]["matched_rules"]
    assert not any(k.startswith("_") for k in rec)
    assert env["client"].get("/api/record/doesnotexist").status_code == 404


# --------------------------------------------------------------- logs viewer
def test_logs_pagination_filters_download_export(env):
    c = env["client"]
    page1 = c.get("/api/logs?size=5&page=1").get_json()
    page3 = c.get("/api/logs?size=5&page=3").get_json()
    assert page1["total_matching"] == EXPECTED_TOTAL and len(page1["items"]) == 5 and len(page3["items"]) == 2
    assert {r["request_id"] for r in page1["items"]}.isdisjoint({r["request_id"] for r in page3["items"]})
    sqli = c.get("/api/logs?category=sqli&decision=block").get_json()
    assert sqli["total_matching"] == 3
    dl = c.get("/api/logs/download")
    assert dl.status_code == 200 and "attachment" in dl.headers["Content-Disposition"]
    lines = dl.data.decode("utf-8").splitlines()
    assert len(lines) == EXPECTED_TOTAL and all(json.loads(x) for x in lines)
    ex = c.get("/api/logs/export?category=xss")
    exported = json.loads(ex.data)
    assert len(exported) == 2 and all(r["attack_categories"] == ["Cross-Site Scripting"] for r in exported)


# --------------------------------------------------------------- live updates
def test_new_traffic_appears_incrementally(env):
    c = env["client"]
    last = c.get("/api/traffic").get_json()["last_seq"]
    env["http"].get(env["proxy"].url + "/search", params={"q": "incremental-check"})
    deadline = time.time() + 5
    while time.time() < deadline:
        env["app"].extensions["waf"]["store"].refresh(force=True)
        new = c.get(f"/api/traffic?after={last}").get_json()["items"]
        if new:
            break
        time.sleep(0.05)
    assert len(new) == 1 and "incremental-check" in new[0]["url"]


# --------------------------------------------------------------- status & rules
def test_status_reports_firewall_and_backend(env):
    s = env["client"].get("/api/status").get_json()
    assert s["firewall"]["online"] is True and s["backend"]["online"] is True
    assert s["firewall"]["mode"] == "block"
    assert s["firewall"]["rules"]["active_rules"] == 30


def test_rule_toggle_takes_effect_in_live_firewall(env):
    c, http, url = env["client"], env["http"], env["proxy"].url
    assert http.get(url + "/echo", params={"msg": "<script>x"}).status_code == 403
    r = c.post("/api/rules/XSS-001", json={"enabled": False})
    assert r.status_code == 200
    time.sleep(0.5)
    assert http.get(url + "/echo", params={"msg": "<script>x"}).status_code == 200
    rules = c.get("/api/rules").get_json()
    x = next(r for r in rules["rules"] if r["id"] == "XSS-001")
    assert x["enabled"] is False and x["active_in_firewall"] is False
    c.post("/api/rules/XSS-001", json={"enabled": True})
    time.sleep(0.5)
    assert http.get(url + "/echo", params={"msg": "<script>x"}).status_code == 403
    assert c.post("/api/rules/NOPE-1", json={"enabled": True}).status_code == 404
    assert c.post("/api/rules/XSS-001", json={"enabled": "yes"}).status_code == 400


def test_dashboard_works_when_firewall_is_offline(base_config, tmp_path):
    app = create_app(base_config, log_path=tmp_path / "none.log", proxy_url=f"http://127.0.0.1:{free_port()}",
                     backend_url=f"http://127.0.0.1:{free_port()}", reports_dir=tmp_path)
    c = app.test_client()
    st = c.get("/api/status").get_json()
    assert st["firewall"]["online"] is False and st["backend"]["online"] is False
    assert c.get("/api/summary").get_json()["summary"]["total"] == 0
    assert c.post("/api/jobs/benchmark", json={}).status_code == 409   # refuses instead of faking results


# --------------------------------------------------------------- jobs (real measurements)
def test_benchmark_job_measures_real_requests(env):
    c = env["client"]
    before = len(read_audit_log(env["proxy"].audit_path))
    r = c.post("/api/jobs/benchmark", json={"latency_requests": 10, "throughput_requests": 40, "concurrency": 4})
    assert r.status_code == 202
    assert c.post("/api/jobs/benchmark", json={}).status_code == 409       # only one job at a time
    deadline = time.time() + 60
    while time.time() < deadline:
        cur = c.get("/api/jobs").get_json()["current"]
        if cur["status"] != "running":
            break
        time.sleep(0.2)
    assert cur["status"] == "done", cur
    res = c.get("/api/jobs").get_json()["latest"]["benchmark"]["result"]
    lat, thr = res["latency"], res["throughput"]
    assert lat["direct_backend"]["n"] == 10 and lat["through_proxy"]["n"] == 10
    for k in ("mean_ms", "min_ms", "max_ms", "p95_ms"):
        assert lat["through_proxy"][k] > 0 and lat["direct_backend"][k] > 0
    assert lat["unexpected_status_codes"] == 0
    assert thr["through_proxy"]["successful"] == 40 and thr["direct_backend"]["successful"] == 40
    assert thr["through_proxy"]["requests_per_second"] > 0
    # The benchmark's proxied requests really went through the firewall (20 warm-up + 2x10 + 40):
    after = wait_for_count(env["proxy"].audit_path, before + 80)
    assert len(after) - before == 80
    assert all(r["user_agent"].startswith("WAF-Benchmark") for r in after[before:])


def test_detection_job_measures_dataset(env):
    c = env["client"]
    assert c.post("/api/jobs/detection", json={}).status_code == 202
    deadline = time.time() + 90
    while time.time() < deadline:
        cur = c.get("/api/jobs").get_json()["current"]
        if cur["status"] != "running":
            break
        time.sleep(0.3)
    assert cur["status"] == "done", cur
    o = c.get("/api/jobs").get_json()["latest"]["detection"]["result"]["overall"]
    assert o["malicious"] == 87 and o["benign"] == 63
    assert o["false_positive_rate"] == 0.0           # Requirement 3: no benign input blocked
    assert o["detection_rate"] >= 0.9
    s = c.get("/api/summary").get_json()["summary"]
    assert s["test_traffic"]["total"] >= 150          # test traffic is labelled, not hidden
    real = c.get("/api/traffic?source=real&limit=500").get_json()["items"]
    assert all(not i["test_traffic"] for i in real)


# --------------------------------------------------------------- dashboard security
def test_dashboard_security_controls(env):
    c = env["client"]
    assert c.get("/api/summary", headers={"Host": "evil.example"}).status_code == 403      # DNS rebinding
    assert c.post("/api/rules/XSS-001", data="enabled=false").status_code == 415            # form CSRF
    assert c.post("/api/rules/XSS-001", json={"enabled": True},
                  headers={"Origin": "http://evil.example"}).status_code == 403              # cross-origin
    page = c.get("/")
    csp = page.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    html = page.data.decode()
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "inline script found"
    assert " style=" not in html
    js = c.get("/static/dashboard.js").data.decode()
    assert "innerHTML" not in js.replace("innerHTML is never used", "")


def test_logged_xss_payload_is_returned_as_data(env):
    # The API returns payloads as JSON strings; the UI renders them with textContent only.
    items = env["client"].get("/api/traffic?category=xss").get_json()["items"]
    assert any("%3Cscript%3E" in i["url"] for i in items)


# --------------------------------------------------------------- log store robustness
def test_log_store_rotation_and_invalid_lines(tmp_path):
    path = tmp_path / "audit.log"
    path.write_text('{"decision":"allow","timestamp":"2026-01-01T00:00:00+00:00"}\nnot json\n', encoding="utf-8")
    store = LogStore(path)
    store.refresh(force=True)
    assert store.total == 1 and store.invalid_lines == 1
    with open(path, "a", encoding="utf-8") as fh:
        fh.write('{"decision":"block","attack_categories":["SQL Injection"]}\n')
        fh.write('{"decision":"allow"')                       # partial line still being written
    store.refresh(force=True)
    assert store.total == 2
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("}\n")
    path.rename(tmp_path / "audit.log.1")                     # rotation, like RotatingFileHandler
    path.write_text('{"decision":"reject","attack_categories":["Protocol Violation"]}\n', encoding="utf-8")
    store.refresh(force=True)
    assert store.total == 4                                   # nothing lost across rotation
    assert store.summary()["sqli"] == 1 and store.summary()["protocol"] == 1


def test_log_store_ignores_stale_stat_size_windows(tmp_path, monkeypatch):
    """On Windows os.stat() can report a cached size (e.g. 0) for a file another process keeps
    open for appending. The dashboard must still see new records (regression test)."""
    import os as _os
    import dashboard.log_store as ls
    real_stat = _os.stat

    class Stale:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, name):
            return 0 if name == "st_size" else getattr(self._st, name)

    monkeypatch.setattr(ls.os, "stat", lambda p, *a, **k: Stale(real_stat(p, *a, **k)))
    path = tmp_path / "audit.log"
    writer = open(path, "a", encoding="utf-8")             # stays open, like the firewall's handler
    try:
        store = LogStore(path)
        for i in range(3):
            writer.write(json.dumps({"decision": "block", "attack_categories": ["SQL Injection"], "n": i}) + "\n")
            writer.flush()
            store.refresh(force=True)
            assert store.total == i + 1
        assert store.summary()["sqli"] == 3
        assert store.summary()["log_size_bytes"] > 0
    finally:
        writer.close()


def test_scripts_served_as_javascript_even_if_windows_registry_says_text_plain(base_config, tmp_path):
    """Windows registry often maps .js to text/plain; with nosniff the browser would refuse to run it."""
    import mimetypes
    mimetypes.add_type("text/plain", ".js")                    # simulate the broken Windows registry
    mimetypes.add_type("text/plain", ".css")
    try:
        app = create_app(base_config, log_path=tmp_path / "a.log", reports_dir=tmp_path)
        c = app.test_client()
        for path in ("/static/dashboard.js", "/static/charts.js"):
            r = c.get(path)
            assert r.status_code == 200
            assert r.headers["Content-Type"].startswith("text/javascript"), r.headers["Content-Type"]
            assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert c.get("/static/dashboard.css").headers["Content-Type"].startswith("text/css")
    finally:
        mimetypes.add_type("text/javascript", ".js")
        mimetypes.add_type("text/css", ".css")
