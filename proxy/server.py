"""
The reverse-proxy server: ties parsing, inspection, forwarding, header
sanitisation, logging and metrics together.

Request pipeline (one request per client connection):

    1. parse request line + headers strictly            -> 400/414/431/505 on error
    2. method allow-list                                -> 405
    3. framing validation (request smuggling checks)    -> 400 / 413
    4. Expect: 100-continue handling, read body         -> 400 / 408 / 413
    5. SQLi / XSS inspection                            -> 403 (block mode)
    6. forward to backend                               -> 502 / 504 on failure
    7. sanitise response headers, send response, close connection
    8. JSON audit log entry + metrics

Every response carries "Connection: close" and the connection is closed after
one request.  This means bytes "smuggled" after a request body can never be
interpreted as a second request - they are simply discarded.
"""
from __future__ import annotations

import html
import ipaddress
import json
import logging
import os
import socket
import socketserver
import time
import uuid

from logging_system.audit_logger import AuditLogger
from proxy.forwarding import BackendError, forward_request
from proxy.metrics import Metrics
from proxy.parser import (CATEGORY_SMUGGLING, ClientClosed, FramingOptions, HTTPParseError, ParseLimits,
                          read_body, read_request_head, validate_framing)
from security.detection import Detector
from security.headers import removed_header_names, sanitize_response_headers

log = logging.getLogger("waf")

REASONS = {
    200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
    408: "Request Timeout", 413: "Content Too Large", 414: "URI Too Long", 417: "Expectation Failed",
    431: "Request Header Fields Too Large", 500: "Internal Server Error", 501: "Not Implemented",
    502: "Bad Gateway", 504: "Gateway Timeout", 505: "HTTP Version Not Supported",
}
BODYLESS_STATUS = {204, 304}


class WAFProxyServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    block_on_close = False
    # POSIX: SO_REUSEADDR lets the firewall restart immediately even though closed client
    # connections are still in TIME_WAIT.  Windows: SO_REUSEADDR would let ANOTHER program
    # bind the same port and steal traffic, so there SO_EXCLUSIVEADDRUSE is used instead.
    allow_reuse_address = os.name != "nt"
    request_queue_size = 128

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(self, config: dict, audit_file_name: str | None = None):
        self.config = config
        self.proxy_cfg = config["proxy"]
        self.security_cfg = config["security"]
        self.mode = self.security_cfg.get("mode", "block")
        self.detector = Detector(self.security_cfg)
        self.audit = AuditLogger(config["logging"], audit_file_name)
        self.metrics = Metrics()
        self.limits = ParseLimits(
            max_request_line=int(self.proxy_cfg["max_request_line_bytes"]),
            max_header_bytes=int(self.proxy_cfg["max_header_bytes"]),
            max_header_count=int(self.proxy_cfg["max_header_count"]),
            max_body_bytes=int(self.proxy_cfg["max_body_bytes"]),
        )
        self.framing_options = FramingOptions(**self.security_cfg.get("smuggling", {}))
        admin = config.get("admin", {})
        self.stats_path = admin.get("stats_path", "/__waf/stats") if admin.get("stats_endpoint_enabled", True) else None
        super().__init__((self.proxy_cfg["listen_host"], int(self.proxy_cfg["listen_port"])), WAFRequestHandler)

    @property
    def port(self) -> int:
        return self.server_address[1]

    def status(self) -> dict:
        """Everything the dashboard needs to know about the running firewall."""
        self.detector.maybe_reload()
        return {
            "status": "running",
            "mode": self.mode,
            "listen": f"{self.server_address[0]}:{self.server_address[1]}",
            "backend": self.proxy_cfg["backend_url"],
            **self.metrics.snapshot(),
            "rules": self.detector.status(),
            "audit_log": self.audit.stats(),
        }

    def server_close(self):
        super().server_close()
        self.audit.close()


class WAFRequestHandler(socketserver.StreamRequestHandler):
    server: WAFProxyServer

    def setup(self):
        self.timeout = float(self.server.proxy_cfg["client_timeout_seconds"])
        super().setup()

    # ------------------------------------------------------------------ main
    def handle(self):
        srv = self.server
        started = time.perf_counter()
        client_ip, client_port = self.client_address[0], self.client_address[1]
        self.record = {
            "timestamp": srv.audit.timestamp(),
            "request_id": uuid.uuid4().hex[:12],
            "client_ip": client_ip,
            "client_port": client_port,
            "method": None,
            "url": None,
            "http_version": None,
            "user_agent": None,
            "mode": srv.mode,
        }
        self.started = started
        try:
            self._process(client_ip)
        except ClientClosed:
            return
        except HTTPParseError as exc:
            self._reject(exc.status, exc.detail, exc.category)
        except (socket.timeout, TimeoutError):
            self._reject(408, "Client did not send a complete request in time", "Protocol Violation")
        except (ConnectionError, BrokenPipeError):
            return                                   # client went away
        except Exception:                            # never let one request kill the server
            log.exception("Unexpected error while handling request %s", self.record["request_id"])
            try:
                self._send_simple(500, "Internal error in the firewall.")
            except OSError:
                pass
            self._finish_log("error", 500, detail="internal proxy error")

    def _process(self, client_ip: str):
        srv = self.server
        srv.detector.maybe_reload()                      # pick up rules changed from the dashboard
        req = read_request_head(self.rfile, srv.limits)
        self.record.update(method=req.method, url=req.target, path=req.path, http_version=req.version,
                           user_agent=req.get("User-Agent"))

        # --- statistics endpoint (local only) ---------------------------
        if srv.stats_path and req.path == srv.stats_path and req.method == "GET":
            if ipaddress.ip_address(client_ip.split("%")[0]).is_loopback:
                body = json.dumps(srv.status(), indent=2).encode()
                self._send(200, [("Content-Type", "application/json")], body)
                return                               # not counted / not logged as traffic
            self._reject(404, "Not found", "Policy")
            return

        # --- method allow-list -------------------------------------------
        if req.method not in srv.proxy_cfg["allowed_methods"]:
            self._reject(405, f"Method {req.method} is not allowed", "Policy",
                         extra_headers=[("Allow", ", ".join(srv.proxy_cfg["allowed_methods"]))])
            return

        # --- framing / smuggling checks, then body -----------------------
        framing = validate_framing(req, srv.framing_options, srv.limits)
        expect = req.get("Expect")
        if expect is not None:
            if expect.lower() == "100-continue" and req.version == "HTTP/1.1":
                if framing.kind != "none":
                    self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            else:
                self._reject(417, f"Unsupported Expect value {expect!r}", "Protocol Violation")
                return
        req.body = read_body(self.rfile, framing, srv.limits)

        # --- inspection --------------------------------------------------
        result = srv.detector.inspect(req)
        lcfg = srv.config["logging"]
        self.record["detection"] = result.to_log(int(lcfg.get("snippet_max_length", 120)),
                                                 bool(lcfg.get("include_payload_snippets", True)))
        if result.malicious and srv.mode == "block":
            self._send_block_page(result)
            return

        # --- forwarding --------------------------------------------------
        try:
            upstream = forward_request(req, client_ip, srv.proxy_cfg)
        except BackendError as exc:
            self._send_simple(exc.status, f"The backend application is unavailable ({exc.detail}).")
            self._finish_log("error", exc.status, detected=result.malicious,
                             categories=result.categories, detail=exc.detail, backend_error=True)
            return

        headers = sanitize_response_headers(upstream.headers, srv.security_cfg.get("response_headers", {}))
        self.record["response_headers_removed"] = removed_header_names(upstream.headers, headers)
        head_cl = None
        if req.method == "HEAD":
            head_cl = next((v for n, v in upstream.headers if n.lower() == "content-length"), None)
        self._send(upstream.status, headers, upstream.body, reason=upstream.reason,
                   head_only=(req.method == "HEAD"), head_content_length=head_cl)
        decision = "monitor" if result.malicious else "allow"
        self._finish_log(decision, upstream.status, detected=result.malicious,
                         categories=result.categories, backend_status=upstream.status,
                         backend_ms=upstream.elapsed_ms)

    # ------------------------------------------------------------- responses
    def _send(self, status: int, headers: list, body: bytes, reason: str | None = None,
              head_only: bool = False, head_content_length: str | None = None):
        reason = reason or REASONS.get(status, "")
        lines = [f"HTTP/1.1 {status} {reason}"]
        lines += [f"{n}: {v}" for n, v in headers]
        if status in BODYLESS_STATUS or 100 <= status < 200:
            body = b""
        elif head_only:
            if head_content_length is not None:
                lines.append(f"Content-Length: {head_content_length}")
            body = b""
        else:
            lines.append(f"Content-Length: {len(body)}")
        if self.server.proxy_cfg.get("add_request_id_header", True):
            lines.append(f"X-Request-ID: {self.record['request_id']}")
        lines.append("Connection: close")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
        self.wfile.write(head + body)
        self.wfile.flush()
        self.record["status"] = status

    def _security_headers(self, content_type: str) -> list:
        return sanitize_response_headers([("Content-Type", content_type), ("Cache-Control", "no-store")],
                                         self.server.security_cfg.get("response_headers", {}))

    def _send_simple(self, status: int, message: str, extra_headers=None):
        reason = REASONS.get(status, "Error")
        page = (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{status} {reason}</title></head>"
                f"<body><h1>{status} {reason}</h1><p>{html.escape(message)}</p>"
                f"<p>Request ID: {self.record['request_id']}</p></body></html>").encode()
        self._send(status, self._security_headers("text/html; charset=utf-8") + (extra_headers or []), page)

    def _send_block_page(self, result):
        cats = ", ".join(result.categories)
        expose = bool(self.server.security_cfg.get("expose_block_reason", True))
        reason = (f"<p>Reason: potential <strong>{html.escape(cats)}</strong> detected.</p>" if expose
                  else "<p>The request was rejected by the security policy.</p>")
        page = ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>403 Forbidden</title></head><body>"
                "<h1>403 Forbidden - Request blocked by the Application Firewall</h1>"
                f"{reason}"
                f"<p>Request ID: {self.record['request_id']} (quote this ID to the administrator)</p>"
                "</body></html>").encode()
        headers = self._security_headers("text/html; charset=utf-8")
        if expose:
            headers.append(("X-WAF-Block-Reason", cats))
        self._send(403, headers, page)
        self._finish_log("block", 403, detected=True, categories=result.categories)

    def _reject(self, status: int, detail: str, category: str, extra_headers=None):
        try:
            self._send_simple(status, detail, extra_headers)
        except OSError:
            pass
        self._finish_log("reject", status, detected=(category == CATEGORY_SMUGGLING),
                         categories=[category], detail=detail)

    # ---------------------------------------------------------------- finish
    def _finish_log(self, decision: str, status: int, detected: bool = False, categories=(),
                    backend_status=None, backend_ms=None, detail=None, backend_error=False):
        srv = self.server
        total_ms = (time.perf_counter() - self.started) * 1000
        if decision in ("block", "monitor"):
            result_label = "malicious"
        elif decision == "reject":
            result_label = "policy_violation" if "Policy" in categories else "protocol_violation"
        elif "detection" in self.record:
            result_label = "clean"
        else:
            result_label = "not_inspected"
        self.record.update({
            "decision": decision,
            "detected": bool(detected),
            "detection_result": result_label,
            "attack_categories": list(categories),
            "status": status,
            "backend_status": backend_status,
            "latency_ms": round(total_ms, 3),
            "timing_ms": {"total": round(total_ms, 3),
                          "backend": round(backend_ms, 3) if backend_ms is not None else None},
        })
        self.record.setdefault("path", (self.record.get("url") or "").split("?", 1)[0] or None)
        if detail:
            self.record["detail"] = detail
        srv.audit.log(self.record)
        srv.metrics.record(decision, categories,
                           detected=(decision in ("block", "monitor")),
                           total_ms=total_ms, upstream_ms=backend_ms, backend_error=backend_error)
        url = (self.record.get("url") or "-")[:100]
        tag = f" [{', '.join(categories)}]" if categories else ""
        log.info("%-7s %s %s %s%s (%.1f ms)", decision.upper(), status,
                 self.record.get("method") or "-", url, tag, total_ms)

    def finish(self):
        # "Lingering close": stop sending, then briefly drain unread client data so the
        # OS does not answer with a TCP RST that could destroy our error response.
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(0.5)
            drained, deadline = 0, time.monotonic() + 1.0
            while drained < 1_048_576 and time.monotonic() < deadline:
                chunk = self.connection.recv(65536)
                if not chunk:
                    break
                drained += len(chunk)
        except OSError:
            pass
        try:
            super().finish()
        except OSError:
            pass
