"""
Live classroom demonstration against the LOCAL firewall (127.0.0.1:8080).

Start the backend and the firewall first (two terminals), then run:

    python evaluation/demo_attacks.py

It sends a few legitimate requests and a few classic SQL injection / XSS test
strings to your own local test application and prints what the firewall did.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from logging_system.audit_logger import read_audit_log  # noqa: E402
from proxy.config_loader import load_config  # noqa: E402

cfg = load_config()
PROXY = f"http://127.0.0.1:{cfg['proxy']['listen_port']}"
s = requests.Session()
s.trust_env = False

DEMO = [
    ("Legitimate search", "GET", "/search", {"q": "keyboard"}),
    ("Legitimate name with apostrophe", "GET", "/search", {"q": "O'Reilly"}),
    ("Legitimate form post", "POST", "/feedback", {"name": "Omar", "message": "Great service!"}),
    ("SQLi - auth bypass", "POST", "/feedback", {"name": "admin'--", "message": "x"}),
    ("SQLi - tautology", "GET", "/search", {"q": "' OR '1'='1"}),
    ("SQLi - UNION", "GET", "/search", {"q": "1 UNION SELECT username, password FROM users"}),
    ("XSS - script tag", "GET", "/echo", {"msg": "<script>alert('XSS')</script>"}),
    ("XSS - event handler", "GET", "/echo", {"msg": "<img src=x onerror=alert(1)>"}),
    ("XSS - double URL-encoded", "GET", "/echo?msg=%253Cscript%253Ealert(1)%253C%252Fscript%253E", None),
]


def main():
    try:
        s.get(PROXY + "/health", timeout=3)
    except requests.RequestException:
        sys.exit(f"Firewall not reachable at {PROXY}. Start backend/app.py and main.py first.")

    print(f"{'Test':34} {'Status':>6}  Decision")
    print("-" * 78)
    for name, method, path, data in DEMO:
        if method == "GET":
            r = s.get(PROXY + path, params=data, timeout=10)
        else:
            r = s.post(PROXY + path, data=data, timeout=10)
        decision = f"BLOCKED ({r.headers.get('X-WAF-Block-Reason')})" if r.status_code == 403 else "allowed"
        print(f"{name:34} {r.status_code:>6}  {decision}")

    r = s.get(PROXY + "/")
    print("\nResponse headers on a normal page (note: no Server / X-Powered-By):")
    for h in ("Server", "X-Powered-By", "X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"):
        print(f"  {h:24}: {r.headers.get(h, '(removed)')}")

    time.sleep(0.3)
    log_path = Path(cfg["logging"]["directory"]) / cfg["logging"]["audit_file"]
    last = read_audit_log(log_path)[-4:]
    print(f"\nLast audit log entries ({log_path}):")
    for rec in last:
        print(f"  {rec['timestamp']} {rec['decision']:7} {rec['status']} {rec['method']} {rec['url'][:60]} "
              f"{rec['attack_categories']}")


if __name__ == "__main__":
    main()
