"""
Start the Application-Layer Firewall / Reverse HTTP Proxy.

    python main.py                      # uses config/config.json
    python main.py --port 8080 --backend http://127.0.0.1:8000
    python main.py --mode monitor       # detect and log, but do not block

Stop with Ctrl+C.
"""
from __future__ import annotations

import argparse
import logging
import sys

from proxy.config_loader import ConfigError, load_config, with_overrides
from proxy.server import WAFProxyServer


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Application-Layer Firewall and Reverse HTTP Proxy")
    p.add_argument("--config", help="path to config.json (default: config/config.json)")
    p.add_argument("--host", help="listen address (default from config)")
    p.add_argument("--port", type=int, help="listen port (default from config)")
    p.add_argument("--backend", help="backend URL, e.g. http://127.0.0.1:8000")
    p.add_argument("--mode", choices=["block", "monitor"], help="block attacks or only log them")
    p.add_argument("--audit-file", help="audit log file name inside the logs directory")
    p.add_argument("--quiet", action="store_true", help="do not print one line per request")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        config = load_config(args.config)
        overrides = {}
        if args.host:
            overrides["proxy.listen_host"] = args.host
        if args.port is not None:
            overrides["proxy.listen_port"] = args.port
        if args.backend:
            overrides["proxy.backend_url"] = args.backend
        if args.mode:
            overrides["security.mode"] = args.mode
        if overrides:
            config = with_overrides(config, overrides)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    level = logging.WARNING if args.quiet else getattr(logging, config["logging"].get("console_level", "INFO"))
    logging.basicConfig(level=level, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")

    try:
        server = WAFProxyServer(config, audit_file_name=args.audit_file)
    except OSError as exc:
        print(f"Cannot listen on {config['proxy']['listen_host']}:{config['proxy']['listen_port']}: {exc}",
              file=sys.stderr)
        print("Is another program (or another copy of the firewall) already using this port?", file=sys.stderr)
        return 1

    host, port = server.server_address[:2]
    print("=" * 66)
    print(" Application-Layer Firewall / Reverse HTTP Proxy")
    print(f" Listening on : http://{host}:{port}/")
    print(f" Backend      : {config['proxy']['backend_url']}")
    print(f" Mode         : {config['security']['mode'].upper()}")
    print(f" Rules        : {len(server.detector.rules)} active ({config['security']['rules_path']})")
    print(f" Audit log    : {server.audit.path}")
    print(" Press Ctrl+C to stop.")
    print("=" * 66, flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nStopping firewall...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
