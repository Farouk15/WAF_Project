"""
HTTP framing / request-smuggling protection.  Raw bytes are written to the
proxy socket because normal HTTP client libraries refuse to send malformed
requests.  Each rejected request must get 400 (or the stated status) and the
connection must be closed.
"""
from __future__ import annotations

import socket
import time

import pytest

from logging_system.audit_logger import read_audit_log
from tests.conftest import status_of, wait_for_log

H = b"Host: 127.0.0.1\r\n"


def req(*lines: bytes, body: bytes = b"") -> bytes:
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


# 7. Conflicting framing headers -----------------------------------------------------
def test_cl_and_te_together_rejected(raw):
    # Classic CL.TE / TE.CL smuggling shape
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Length: 6", b"Transfer-Encoding: chunked",
               body=b"0\r\n\r\nG")
    resp = raw(data)
    assert status_of(resp) == 400
    assert b"Connection: close" in resp


def test_duplicate_conflicting_content_length_rejected(raw):
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Length: 5", b"Content-Length: 11",
               body=b"hello world")
    assert status_of(raw(data)) == 400


def test_duplicate_identical_content_length_rejected(raw):
    # Strict policy: even identical duplicates are refused (configurable).
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Length: 5", b"Content-Length: 5", body=b"hello")
    assert status_of(raw(data)) == 400


@pytest.mark.parametrize("value", [b"abc", b"-1", b"+5", b"5, 5", b"0x05", b"5 5", b""])
def test_invalid_content_length_rejected(raw, value):
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Length: " + value, body=b"hello")
    assert status_of(raw(data)) == 400


@pytest.mark.parametrize("te", [b"chunked, identity", b"xchunked", b"chunked\x0b", b"identity", b"gzip, chunked"])
def test_obfuscated_transfer_encoding_rejected(raw, te):
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Transfer-Encoding: " + te, body=b"0\r\n\r\n")
    assert status_of(raw(data)) == 400


def test_two_transfer_encoding_headers_rejected(raw):
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Transfer-Encoding: chunked",
               b"Transfer-Encoding: chunked", body=b"0\r\n\r\n")
    assert status_of(raw(data)) == 400


def test_space_before_colon_rejected(raw):
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Transfer-Encoding : chunked", body=b"0\r\n\r\n")
    assert status_of(raw(data)) == 400


def test_obsolete_line_folding_rejected(raw):
    data = req(b"GET / HTTP/1.1", H.strip(), b"X-Test: a", b" folded-continuation")
    assert status_of(raw(data)) == 400


def test_transfer_encoding_in_http10_rejected(raw):
    data = req(b"POST /api/echo HTTP/1.0", b"Transfer-Encoding: chunked", body=b"0\r\n\r\n")
    assert status_of(raw(data)) == 400


# 6. Malformed HTTP requests -----------------------------------------------------------
@pytest.mark.parametrize("line,expected", [
    (b"GARBAGE", 400),
    (b"GET /", 400),
    (b"GET / HTTP/1.1 extra", 400),
    (b"GET  / HTTP/1.1", 400),            # double space
    (b"GET http://evil.example/ HTTP/1.1", 400),  # absolute-form not accepted by reverse proxy
    (b"GET / HTTP/2.0", 505),
    (b"GET / HTTP/9.9", 505),
    (b"G\xc3\x89T / HTTP/1.1", 400),      # non-ASCII method
])
def test_malformed_request_line(raw, line, expected):
    assert status_of(raw(req(line, H.strip()))) == expected


def test_missing_host_header_rejected(raw):
    assert status_of(raw(req(b"GET / HTTP/1.1", b"User-Agent: test"))) == 400


def test_duplicate_host_header_rejected(raw):
    assert status_of(raw(req(b"GET / HTTP/1.1", H.strip(), b"Host: evil.example"))) == 400


def test_bare_lf_line_ending_rejected(raw):
    assert status_of(raw(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\nX-A: b\r\n\r\n")) == 400


def test_header_without_colon_rejected(raw):
    assert status_of(raw(req(b"GET / HTTP/1.1", H.strip(), b"NoColonHere"))) == 400


def test_control_character_in_header_rejected(raw):
    assert status_of(raw(req(b"GET / HTTP/1.1", H.strip(), b"X-Test: a\x00b"))) == 400


def test_oversized_headers_rejected(raw):
    big = b"X-Big: " + b"a" * 20000
    assert status_of(raw(req(b"GET / HTTP/1.1", H.strip(), big))) == 431


def test_body_too_large_rejected(raw):
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Length: 99999999")
    assert status_of(raw(data)) == 413


def test_truncated_body_times_out(raw):
    # Declares 100 bytes but sends 5 and stops: proxy must not hang forever (client timeout = 3s in tests).
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Length: 100", body=b"hello")
    started = time.time()
    resp = raw(data, timeout=10)
    assert status_of(resp) == 408
    assert time.time() - started < 8


def test_invalid_chunk_size_rejected(raw):
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Transfer-Encoding: chunked",
               body=b"zz\r\nhello\r\n0\r\n\r\n")
    assert status_of(raw(data)) == 400


def test_chunk_missing_crlf_rejected(raw):
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Transfer-Encoding: chunked",
               body=b"5\r\nhelloXX0\r\n\r\n")
    assert status_of(raw(data)) == 400


# Valid framing still works ------------------------------------------------------------
def test_valid_chunked_request_forwarded(raw):
    body = b"7\r\n{\"a\": 1\r\n1\r\n}\r\n0\r\n\r\n"
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Type: application/json",
               b"Transfer-Encoding: chunked", body=body)
    resp = raw(data)
    assert status_of(resp) == 200
    assert b'"received_json":{"a":1}' in resp.replace(b" ", b"")


def test_valid_content_length_request_forwarded(raw):
    payload = b'{"b": 2}'
    data = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Type: application/json",
               b"Content-Length: " + str(len(payload)).encode(), body=payload)
    assert status_of(raw(data)) == 200


def test_http10_request_forwarded(raw):
    assert status_of(raw(b"GET /health HTTP/1.0\r\n\r\n")) == 200


def test_expect_100_continue(proxy):
    payload = b'{"c": 3}'
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
        s.sendall(req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Type: application/json",
                      b"Expect: 100-continue", b"Content-Length: " + str(len(payload)).encode()))
        interim = s.recv(1024)
        assert interim.startswith(b"HTTP/1.1 100 Continue")
        s.sendall(payload)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    assert status_of(data) == 200


# Smuggled second request is never processed -----------------------------------------
def test_pipelined_smuggled_request_is_discarded(raw, proxy):
    smuggled = b"GET /search?q=SMUGGLED-MARKER HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    first = req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Type: application/json",
                b"Content-Length: 2", body=b"{}")
    resp = raw(first + smuggled)
    assert resp.count(b"HTTP/1.1 ") == 1            # exactly one response
    assert status_of(resp) == 200
    time.sleep(0.2)
    urls = [r.get("url") or "" for r in read_audit_log(proxy.audit_path)]
    assert not any("SMUGGLED-MARKER" in u for u in urls)


def test_smuggling_attempt_logged(raw, proxy):
    raw(req(b"POST /api/echo HTTP/1.1", H.strip(), b"Content-Length: 4", b"Transfer-Encoding: chunked",
            b"X-Marker: smuggle-log-test", body=b"0\r\n\r\n"))
    recs = wait_for_log(proxy.audit_path, lambda r: r.get("decision") == "reject"
                        and r.get("attack_categories") == ["HTTP Request Smuggling"])
    rec = recs[-1]
    assert rec["status"] == 400
    assert rec["attack_categories"] == ["HTTP Request Smuggling"]
