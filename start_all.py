"""
Start the whole demo with ONE command (Windows CMD, PowerShell or VS Code terminal):

    python start_all.py

It starts three separate processes, waits until each one answers, opens the
dashboard in your browser and keeps running until you press Ctrl+C, which
stops all three.

    Backend web app   http://127.0.0.1:8000   (only reachable through the firewall)
    Firewall / proxy  http://127.0.0.1:8080   <- browse the protected site here
    Dashboard         http://127.0.0.1:9090   <- monitoring console

Options:  --no-browser   do not open the browser
          --mode monitor start the firewall in monitor (detect-only) mode
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from proxy.config_loader import load_config  # noqa: E402


def wait_for(url: str, headers=None, timeout: float = 20.0, proc=None) -> bool:
    s = requests.Session()
    s.trust_env = False
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            return False                       # the process already exited (e.g. port in use)
        try:
            if s.get(url, headers=headers, timeout=1).status_code < 500:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.3)
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description="Start backend, firewall and dashboard together")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--mode", choices=["block", "monitor"])
    args = ap.parse_args()

    cfg = load_config()
    p, d = cfg["proxy"], cfg.get("dashboard", {})
    backend_url = p["backend_url"]
    proxy_url = f"http://127.0.0.1:{p['listen_port']}"
    dash_url = f"http://127.0.0.1:{d.get('port', 9090)}"
    auth = {p["backend_auth_header"]: p["backend_auth_token"]}

    py = sys.executable
    fw_cmd = [py, str(ROOT / "main.py")] + (["--mode", args.mode] if args.mode else [])
    specs = [
        ("backend", [py, str(ROOT / "backend" / "app.py")], backend_url + "/health", auth),
        ("firewall", fw_cmd, proxy_url + cfg.get("admin", {}).get("stats_path", "/__waf/stats"), None),
        ("dashboard", [py, str(ROOT / "dashboard" / "app.py")], dash_url + "/api/summary", None),
    ]
    log_dir = ROOT / "logs"
    log_dir.mkdir(exist_ok=True)
    procs = []
    try:
        for name, cmd, check_url, headers in specs:
            out = open(log_dir / f"{name}_console.log", "w", encoding="utf-8")
            env = dict(os.environ, PYTHONUNBUFFERED="1")
            procs.append((name, subprocess.Popen(cmd, cwd=ROOT, stdout=out, stderr=subprocess.STDOUT, env=env), out))
            if not wait_for(check_url, headers, proc=procs[-1][1]):
                out.flush()
                print(f"[!] {name} did not start - see logs/{name}_console.log")
                try:
                    print("    " + (log_dir / f"{name}_console.log").read_text(encoding="utf-8").strip()[-400:])
                except OSError:
                    pass
                return 1
            print(f"[ok] {name:9} started")

        print("\n" + "=" * 62)
        print(f"  Protected website : {proxy_url}/")
        print(f"  Dashboard         : {dash_url}/")
        print("  Console output    : logs/*_console.log")
        print("  Press Ctrl+C to stop everything.")
        print("=" * 62, flush=True)
        if not args.no_browser:
            webbrowser.open(dash_url + "/")
        while True:
            for name, proc, _ in procs:
                if proc.poll() is not None:
                    print(f"[!] {name} exited with code {proc.returncode} - see logs/{name}_console.log")
                    return 1
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping...")
        return 0
    finally:
        for name, proc, out in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            out.close()


if __name__ == "__main__":
    sys.exit(main())
