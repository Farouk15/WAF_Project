"""
Requirement 8 - JSON audit logging.

Checks the REAL log file written by a running firewall: every line is valid
JSON and carries every required field, for allowed, blocked and rejected
requests alike.  Also checks the asynchronous writer (no record lost on
shutdown, drops are counted instead of silently lost).
"""
from __future__ import annotations

import json
import socket
import time
from datetime import datetime

from logging_system.audit_logger import AuditLogger
from tests.conftest import start_proxy, wait_for_count

REQUIRED = {
    "timestamp": str, "client_ip": str, "method": (str, type(None)), "path": (str, type(None)),
    "detection_result": str, "attack_categories": list, "decision": str, "status": int,
}


def _send_mix(p, http):
    http.get(p.url + "/search", params={"q": "laptop"})                         # allowed
    http.post(p.url + "/feedback", data={"name": "A", "message": "hello"})       # allowed POST
    http.get(p.url + "/search", params={"q": "' OR '1'='1"})                    # SQLi -> block
    http.get(p.url + "/echo", params={"msg": "<script>alert(1)</script>"})      # XSS -> block
    http.request("DELETE", p.url + "/health")                                    # 405 policy
    with socket.create_connection(("127.0.0.1", p.port)) as s:                   # smuggling -> 400
        s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        s.recv(4096)


def test_every_line_is_valid_json_with_required_fields(base_config, backend, http, tmp_path):
    p = start_proxy(base_config, tmp_path, f"http://127.0.0.1:{backend.port}")
    try:
        _send_mix(p, http)
        wait_for_count(p.audit_path, 6)
        lines = p.audit_path.read_text(encoding="utf-8").splitlines()
    finally:
        p.stop()
    assert len(lines) == 6
    records = [json.loads(line) for line in lines]            # raises if any line is not JSON
    for rec in records:
        for field, typ in REQUIRED.items():
            assert field in rec, f"missing {field} in {rec}"
            assert isinstance(rec[field], typ), f"{field} has wrong type in {rec}"
        datetime.fromisoformat(rec["timestamp"])               # valid ISO-8601 timestamp
        assert rec["client_ip"] == "127.0.0.1"
    by = {(r["decision"], r["status"]) for r in records}
    assert ("allow", 200) in by and ("block", 403) in by and ("reject", 405) in by and ("reject", 400) in by
    sqli = next(r for r in records if r["attack_categories"] == ["SQL Injection"])
    assert sqli["path"] == "/search" and sqli["detection_result"] == "malicious" and sqli["method"] == "GET"
    assert sqli["detection"]["matched_rules"]
    xss = next(r for r in records if r["attack_categories"] == ["Cross-Site Scripting"])
    assert xss["decision"] == "block"
    allowed = [r for r in records if r["decision"] == "allow"]
    assert all(r["detection_result"] == "clean" and r["attack_categories"] == [] for r in allowed)
    smug = next(r for r in records if r["status"] == 400)
    assert smug["attack_categories"] == ["HTTP Request Smuggling"]
    assert smug["detection_result"] == "protocol_violation"
    policy = next(r for r in records if r["status"] == 405)
    assert policy["detection_result"] == "policy_violation"


def test_log_stored_in_configured_local_directory(base_config, backend, http, tmp_path):
    p = start_proxy(base_config, tmp_path, f"http://127.0.0.1:{backend.port}")
    try:
        http.get(p.url + "/health")
        wait_for_count(p.audit_path, 1)
        assert p.audit_path.parent == tmp_path and p.audit_path.exists()
    finally:
        p.stop()


def test_async_writer_flushes_everything_on_close(tmp_path):
    logger = AuditLogger({"directory": str(tmp_path), "audit_file": "a.log"})
    for i in range(500):
        logger.log({"decision": "allow", "n": i})
    logger.close()                                             # must drain the queue first
    lines = (tmp_path / "a.log").read_text(encoding="utf-8").splitlines()
    assert [json.loads(x)["n"] for x in lines] == list(range(500))


def test_full_queue_drops_are_counted_not_silent(tmp_path):
    logger = AuditLogger({"directory": str(tmp_path), "audit_file": "b.log", "queue_size": 5})
    real = logger._handler.handle
    logger._handler.handle = lambda rec: (time.sleep(0.02), real(rec))   # simulate a very slow disk
    for i in range(60):
        logger.log({"decision": "block", "n": i})
    logger.close()
    assert logger.dropped > 0
    assert logger.queued + logger.dropped == 60
    assert logger.written == logger.queued


def test_allowed_requests_can_be_excluded(tmp_path):
    logger = AuditLogger({"directory": str(tmp_path), "audit_file": "c.log", "log_allowed_requests": False})
    logger.log({"decision": "allow"})
    logger.log({"decision": "block"})
    logger.close()
    lines = (tmp_path / "c.log").read_text(encoding="utf-8").splitlines()
    assert [json.loads(x)["decision"] for x in lines] == ["block"]
