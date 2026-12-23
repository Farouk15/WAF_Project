"""
Shared test fixtures.

The tests start a REAL backend (Flask/Werkzeug) and a REAL firewall proxy on
free local ports in background threads, then send HTTP requests to the proxy.
So every test checks actual proxy behaviour end to end, not just a regex.
Nothing needs to be started by hand before running pytest.
"""
from __future__ import annotations

import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from werkzeug.serving import make_server  # noqa: E402

from backend.app import create_app, load_settings  # noqa: E402
from proxy.config_loader import load_config, with_overrides  # noqa: E402
from proxy.server import WAFProxyServer  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Running:
    """A server running in a daemon thread."""

    def __init__(self, server):
        self.server = server
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def wait_until_up(port: int, timeout: float = 5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server on port {port} did not start")


@pytest.fixture(scope="session")
def base_config():
    return load_config()


@pytest.fixture(scope="session")
def backend(base_config):
    settings = load_settings()
    settings["port"] = free_port()
    app = create_app(settings)
    srv = make_server("127.0.0.1", settings["port"], app, threaded=True)
    running = Running(srv)
    wait_until_up(settings["port"])
    running.port = settings["port"]
    running.settings = settings
    yield running
    running.stop()


def start_proxy(base_config, tmp_dir: Path, backend_url: str, extra: dict | None = None) -> Running:
    overrides = {
        "proxy.listen_port": 0,          # 0 = let the OS pick a free port
        "proxy.backend_url": backend_url,
        "logging.directory": str(tmp_dir),
    }
    overrides.update(extra or {})
    cfg = with_overrides(base_config, overrides)
    srv = WAFProxyServer(cfg)
    running = Running(srv)
    running.port = srv.port
    running.url = f"http://127.0.0.1:{srv.port}"
    running.audit_path = srv.audit.path
    wait_until_up(srv.port)
    return running


@pytest.fixture(scope="session")
def proxy(base_config, backend, tmp_path_factory):
    running = start_proxy(base_config, tmp_path_factory.mktemp("logs"),
                          f"http://127.0.0.1:{backend.port}",
                          {"proxy.client_timeout_seconds": 3})
    yield running
    running.stop()


@pytest.fixture(scope="session")
def http():
    """requests session that ignores HTTP_PROXY/HTTPS_PROXY environment variables."""
    s = requests.Session()
    s.trust_env = False
    yield s
    s.close()


def raw_request(port: int, data: bytes, timeout: float = 5.0) -> bytes:
    """Send raw bytes to the proxy and return everything it sends back until it closes."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(data)
        chunks = []
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


def status_of(raw: bytes) -> int:
    first = raw.split(b"\r\n", 1)[0]
    parts = first.split(b" ")
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else -1


@pytest.fixture
def raw(proxy):
    return lambda data, timeout=5.0: raw_request(proxy.port, data, timeout)


def wait_for_log(path, predicate, timeout: float = 3.0) -> list:
    """The proxy writes the audit record right AFTER sending the response, so poll briefly."""
    from logging_system.audit_logger import read_audit_log
    deadline = time.time() + timeout
    while True:
        matching = [r for r in read_audit_log(path) if predicate(r)]
        if matching or time.time() > deadline:
            return matching
        time.sleep(0.05)


def wait_for_count(path, n: int, timeout: float = 5.0) -> list:
    """Wait until the audit log holds at least n records (the proxy logs right after responding)."""
    from logging_system.audit_logger import read_audit_log
    deadline = time.time() + timeout
    while True:
        recs = read_audit_log(path)
        if len(recs) >= n or time.time() > deadline:
            return recs
        time.sleep(0.02)
