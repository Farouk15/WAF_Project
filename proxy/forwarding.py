"""
Forwarding of approved requests to the backend web application.

Uses http.client from the standard library rather than the requests library
on purpose: a proxy must pass the backend's response bytes through unchanged,
while requests transparently decompresses bodies and adds its own default
headers.  A new backend connection is used for every request and closed
afterwards ("Connection: close"), so no data can leak from one client's
request into another's on a shared backend connection.
"""
from __future__ import annotations

import http.client
import socket
import time
from dataclasses import dataclass, field

# Hop-by-hop headers (RFC 9110 7.6.1) are meaningful only for a single
# connection and must not be forwarded.
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-connection", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
}
# Headers the proxy always recomputes itself.
RECOMPUTED = {"content-length", "expect", "x-forwarded-for", "x-forwarded-host",
              "x-forwarded-proto", "x-real-ip"}


class BackendError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


@dataclass
class UpstreamResponse:
    status: int
    reason: str
    headers: list = field(default_factory=list)
    body: bytes = b""
    elapsed_ms: float = 0.0


def connection_listed_headers(headers: list) -> set:
    """Names listed in the Connection header are hop-by-hop too."""
    listed = set()
    for name, value in headers:
        if name.lower() == "connection":
            listed.update(token.strip().lower() for token in value.split(",") if token.strip())
    return listed


def build_upstream_headers(request, client_ip: str, proxy_cfg: dict) -> list:
    auth_header = (proxy_cfg.get("backend_auth_header") or "").lower()
    drop = HOP_BY_HOP | RECOMPUTED | connection_listed_headers(request.headers)
    if auth_header:
        drop.add(auth_header)   # never let a client spoof the proxy's secret header

    out = [(n, v) for (n, v) in request.headers if n.lower() not in drop]
    host = request.get("Host", "")
    out.append(("X-Forwarded-For", client_ip))
    out.append(("X-Real-IP", client_ip))
    out.append(("X-Forwarded-Proto", "http"))
    if host:
        out.append(("X-Forwarded-Host", host))
    if request.version == "HTTP/1.0" and not host:
        backend = proxy_cfg["backend"]
        out.append(("Host", f"{backend['host']}:{backend['port']}"))
    if auth_header and proxy_cfg.get("backend_auth_token"):
        out.append((proxy_cfg["backend_auth_header"], proxy_cfg["backend_auth_token"]))
    if request.body or request.method in ("POST", "PUT", "PATCH"):
        out.append(("Content-Length", str(len(request.body))))
    out.append(("Connection", "close"))
    return out


def forward_request(request, client_ip: str, proxy_cfg: dict) -> UpstreamResponse:
    backend = proxy_cfg["backend"]
    conn_cls = http.client.HTTPSConnection if backend["scheme"] == "https" else http.client.HTTPConnection
    conn = conn_cls(backend["host"], backend["port"], timeout=proxy_cfg["connect_timeout_seconds"])
    target = backend["base_path"] + request.target if request.target != "*" else "*"
    started = time.perf_counter()
    try:
        try:
            conn.connect()
        except socket.timeout:
            raise BackendError(504, "Timed out connecting to backend")
        except OSError as exc:
            raise BackendError(502, f"Backend unreachable: {exc.__class__.__name__}")
        conn.sock.settimeout(proxy_cfg["read_timeout_seconds"])

        conn.putrequest(request.method, target, skip_host=True, skip_accept_encoding=True)
        for name, value in build_upstream_headers(request, client_ip, proxy_cfg):
            conn.putheader(name, value)
        conn.endheaders(request.body or None)

        resp = conn.getresponse()
        limit = int(proxy_cfg["max_response_bytes"])
        body = resp.read(limit + 1)
        if len(body) > limit:
            raise BackendError(502, "Backend response exceeds max_response_bytes")
        return UpstreamResponse(
            status=resp.status,
            reason=resp.reason or "",
            headers=resp.getheaders(),          # list of tuples, keeps duplicate Set-Cookie headers
            body=body,
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )
    except BackendError:
        raise
    except socket.timeout:
        raise BackendError(504, "Backend did not respond in time")
    except (http.client.HTTPException, OSError) as exc:
        raise BackendError(502, f"Invalid or interrupted backend response: {exc.__class__.__name__}")
    finally:
        conn.close()
