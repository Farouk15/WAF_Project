"""
End-to-end tests of the reverse proxy: forwarding, legitimate traffic,
header sanitisation, logging, error handling and architecture enforcement.
"""
from __future__ import annotations

import json
import time

import pytest

from logging_system.audit_logger import read_audit_log
from tests.conftest import free_port, start_proxy, wait_for_log


# 1. Normal GET request ---------------------------------------------------------
def test_normal_get_homepage(proxy, http):
    r = http.get(proxy.url + "/")
    assert r.status_code == 200
    assert "Welcome to the Demo Shop" in r.text


def test_normal_get_search(proxy, http):
    r = http.get(proxy.url + "/search", params={"q": "keyboard"})
    assert r.status_code == 200
    assert "Mechanical Keyboard" in r.text


def test_health_endpoint(proxy, http):
    r = http.get(proxy.url + "/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_static_file_passes(proxy, http):
    r = http.get(proxy.url + "/static/style.css")
    assert r.status_code == 200
    assert "font-family" in r.text


# 2. Normal POST request --------------------------------------------------------
def test_normal_post_form(proxy, http):
    r = http.post(proxy.url + "/feedback", data={"name": "Mona", "message": "Fast delivery, thank you!"})
    assert r.status_code == 200
    assert "Thank you, Mona!" in r.text


def test_normal_post_json(proxy, http):
    r = http.post(proxy.url + "/api/echo", json={"item": "USB-C Hub", "qty": 2})
    assert r.status_code == 200
    body = r.json()
    assert body["received_json"] == {"item": "USB-C Hub", "qty": 2}
    assert body["forwarded_for"] == "127.0.0.1"


def test_head_request(proxy, http):
    r = http.head(proxy.url + "/health")
    assert r.status_code == 200
    assert r.content == b""


# 9. Normal requests that must NOT be blocked (false-positive checks) -------------
BENIGN_INPUTS = [
    "O'Brien",
    "Can I select an item from the list?",
    "Tom & Jerry",
    "C# and C++ books",
    "50% off - today only",
    "rock 'n' roll",
    "1 + 1 = 2",
    "I <3 this shop",
    "Where is my order? It's late; please check.",
    "SELECT your plan from the options below",
    "email: first.last@example.com",
    "price < 100 and rating > 4",
    "The script for the play is ready",
    "javascript tutorial for beginners",
    "drop-down menu doesn't open",
    "union station",
    "online=yes",
    "-- end of message --",
    "mother-in-law's recipe",
    "What's new in version 2.0?",
]


@pytest.mark.parametrize("text", BENIGN_INPUTS)
def test_benign_query_not_blocked(proxy, http, text):
    r = http.get(proxy.url + "/search", params={"q": text})
    assert r.status_code == 200, f"false positive for {text!r}: {r.headers.get('X-WAF-Block-Reason')}"


@pytest.mark.parametrize("text", BENIGN_INPUTS)
def test_benign_form_not_blocked(proxy, http, text):
    r = http.post(proxy.url + "/feedback", data={"name": "Sara", "message": text})
    assert r.status_code == 200, f"false positive for {text!r}: {r.headers.get('X-WAF-Block-Reason')}"


def test_benign_json_not_blocked(proxy, http):
    r = http.post(proxy.url + "/api/echo", json={"comment": "I'd select the blue one from the catalogue"})
    assert r.status_code == 200


# Response header sanitisation ---------------------------------------------------
def test_disclosure_headers_removed_and_security_headers_added(proxy, http):
    r = http.get(proxy.url + "/")
    assert "Server" not in r.headers                 # Werkzeug/x.y Python/x.y removed
    assert "X-Powered-By" not in r.headers           # added by the backend, removed by proxy
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in r.headers
    assert "Referrer-Policy" in r.headers
    assert r.headers["Connection"].lower() == "close"
    assert r.headers.get("X-Request-ID")


def test_blocked_response_also_has_security_headers(proxy, http):
    r = http.get(proxy.url + "/search", params={"q": "' OR 1=1--"})
    assert r.status_code == 403
    assert r.headers["X-Content-Type-Options"] == "nosniff"


# Architecture: the backend refuses traffic that bypasses the firewall ------------
def test_direct_backend_access_refused(backend, http):
    r = http.get(f"http://127.0.0.1:{backend.port}/")
    assert r.status_code == 403
    assert "only accepts requests that come through" in r.text


def test_client_cannot_spoof_proxy_secret(proxy, http, backend):
    # A client sending a fake secret header through the proxy must not confuse anything,
    # and the header must be replaced by the proxy's own value.
    r = http.get(proxy.url + "/health", headers={backend.settings["auth_header"]: "fake"})
    assert r.status_code == 200


def test_method_not_allowed(proxy, http):
    r = http.request("DELETE", proxy.url + "/health")
    assert r.status_code == 405
    assert "GET" in r.headers.get("Allow", "")


# 8. Backend unavailable ---------------------------------------------------------
def test_backend_unavailable_returns_502(base_config, http, tmp_path):
    dead_port = free_port()                           # nothing listens here
    p = start_proxy(base_config, tmp_path, f"http://127.0.0.1:{dead_port}",
                    {"proxy.connect_timeout_seconds": 3})
    try:
        r = http.get(p.url + "/", timeout=15)
        assert r.status_code == 502
        assert "Bad Gateway" in r.text
        records = wait_for_log(p.audit_path, lambda rec: rec["decision"] == "error")
        assert records and records[-1]["status"] == 502
    finally:
        p.stop()


def test_backend_timeout_returns_504(base_config, backend, http, tmp_path):
    p = start_proxy(base_config, tmp_path, f"http://127.0.0.1:{backend.port}",
                    {"proxy.read_timeout_seconds": 1})
    try:
        started = time.time()
        r = http.get(p.url + "/slow", params={"seconds": "3"}, timeout=15)
        assert r.status_code == 504
        assert time.time() - started < 3
    finally:
        p.stop()


# Logging --------------------------------------------------------------------------
REQUIRED_LOG_FIELDS = {"timestamp", "client_ip", "method", "url", "detection", "attack_categories",
                       "decision", "status"}


def test_audit_log_records_allowed_and_blocked(proxy, http):
    http.get(proxy.url + "/search", params={"q": "log-check-allowed"})
    http.get(proxy.url + "/search", params={"q": "<script>alert('log-check')</script>"})
    wait_for_log(proxy.audit_path, lambda rec: rec["decision"] == "block" and "log-check" in (rec.get("url") or ""))
    records = read_audit_log(proxy.audit_path)
    allowed = [r for r in records if "log-check-allowed" in (r.get("url") or "")]
    blocked = [r for r in records if "log-check" in (r.get("url") or "") and r["decision"] == "block"]
    assert allowed and blocked
    for rec in (allowed[-1], blocked[-1]):
        assert REQUIRED_LOG_FIELDS <= rec.keys()
        json.dumps(rec)                               # valid JSON-serialisable record
    assert allowed[-1]["decision"] == "allow" and allowed[-1]["status"] == 200
    assert blocked[-1]["status"] == 403
    assert blocked[-1]["attack_categories"] == ["Cross-Site Scripting"]
    assert blocked[-1]["detection"]["matched_rules"]


def test_stats_endpoint(proxy, http):
    r = http.get(proxy.url + "/__waf/stats")
    assert r.status_code == 200
    stats = r.json()
    assert stats["requests_processed"] > 0
    for key in ("malicious_detected", "malicious_blocked", "avg_proxy_overhead_ms"):
        assert key in stats


def test_monitor_mode_forwards_but_logs(base_config, backend, http, tmp_path):
    p = start_proxy(base_config, tmp_path, f"http://127.0.0.1:{backend.port}", {"security.mode": "monitor"})
    try:
        r = http.get(p.url + "/search", params={"q": "1' UNION SELECT password FROM users--"})
        assert r.status_code == 200                   # not blocked in monitor mode ...
        recs = wait_for_log(p.audit_path, lambda rec: rec["decision"] == "monitor")
        assert recs, "monitor-mode detection was not logged"
        rec = recs[-1]
        assert rec["attack_categories"] == ["SQL Injection"]
    finally:
        p.stop()


# Requirement 5 additions: cookie hardening, X-XSS-Protection, legitimate behaviour preserved
def test_cookie_flags_added_without_breaking_cookie(proxy, http):
    r = http.get(proxy.url + "/preferences", params={"theme": "dark"})
    assert r.status_code == 200 and r.json() == {"theme": "dark"}
    cookie = r.headers["Set-Cookie"]
    assert cookie.startswith("theme=dark")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert http.cookies.get("theme") == "dark"            # the browser/client still receives the cookie


def test_x_xss_protection_header(proxy, http):
    r = http.get(proxy.url + "/")
    assert r.headers["X-XSS-Protection"] == "0"           # modern recommendation (OWASP): disable legacy filter


def test_block_reason_can_be_hidden(base_config, backend, http, tmp_path):
    p = start_proxy(base_config, tmp_path, f"http://127.0.0.1:{backend.port}",
                    {"security.expose_block_reason": False})
    try:
        r = http.get(p.url + "/search", params={"q": "' OR '1'='1"})
        assert r.status_code == 403
        assert "X-WAF-Block-Reason" not in r.headers
        assert "SQL Injection" not in r.text
    finally:
        p.stop()


def test_policy_reject_not_counted_as_protocol_violation(base_config, backend, http, tmp_path):
    p = start_proxy(base_config, tmp_path, f"http://127.0.0.1:{backend.port}")
    try:
        http.request("DELETE", p.url + "/health")
        stats = http.get(p.url + "/__waf/stats").json()
        assert stats["rejected_policy"] == 1
        assert stats["rejected_protocol_violations"] == 0
        assert stats["rules"]["active_rules"] > 0 and stats["status"] == "running"
    finally:
        p.stop()


def test_rules_hot_reload_and_bad_file_keeps_old_rules(base_config, backend, http, tmp_path):
    import shutil
    rules = tmp_path / "rules.json"
    shutil.copy(base_config["security"]["rules_path"], rules)
    p = start_proxy(base_config, tmp_path, f"http://127.0.0.1:{backend.port}",
                    {"security.rules_path": str(rules), "security.rules_reload_seconds": 0.2})
    try:
        assert http.get(p.url + "/echo", params={"msg": "<script>x"}).status_code == 403
        doc = json.loads(rules.read_text(encoding="utf-8"))
        for r in doc["rules"]:
            if r["id"] == "XSS-001":
                r["enabled"] = False
        rules.write_text(json.dumps(doc), encoding="utf-8")
        time.sleep(0.4)
        assert http.get(p.url + "/echo", params={"msg": "<script>x"}).status_code == 200
        rules.write_text("{ this is not json", encoding="utf-8")          # broken edit
        time.sleep(0.4)
        assert http.get(p.url + "/echo", params={"msg": "<script>x"}).status_code == 200   # still the last good rules
        assert http.get(p.url + "/search", params={"q": "' OR 1=1--"}).status_code == 403
        assert http.get(p.url + "/__waf/stats").json()["rules"]["reload_error"]
    finally:
        p.stop()
