"""
Configuration loading.

Reads config/config.json and config/rules.json, resolves relative paths
against the project directory, and validates the values that the rest of the
code relies on. Fails early with a clear message instead of crashing later.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "config.json"


class ConfigError(Exception):
    """Raised when the configuration file is missing or invalid."""


def _read_json(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        raise ConfigError(f"Configuration file not found: {path}")
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {path}: line {exc.lineno}, column {exc.colno}: {exc.msg}")


def load_config(path: str | Path | None = None) -> dict:
    """Load and validate the main configuration and its rules file."""
    config_path = Path(path) if path else DEFAULT_CONFIG_PATH
    config_path = config_path.resolve()
    config = _read_json(config_path)

    for section in ("proxy", "security", "logging"):
        if section not in config:
            raise ConfigError(f"Missing section '{section}' in {config_path}")

    # Rules file is resolved relative to the config file's own directory.
    rules_name = config["security"].get("rules_file", "rules.json")
    rules_path = Path(rules_name)
    if not rules_path.is_absolute():
        rules_path = config_path.parent / rules_path
    config["security"]["rules"] = _read_json(rules_path)
    config["security"]["rules_path"] = str(rules_path)

    # Log directory is resolved relative to the project root.
    log_dir = Path(config["logging"].get("directory", "logs"))
    if not log_dir.is_absolute():
        log_dir = PROJECT_ROOT / log_dir
    config["logging"]["directory"] = str(log_dir)

    validate_config(config)
    config["_config_path"] = str(config_path)
    return config


def parse_backend_url(url: str) -> dict:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ConfigError(f"backend_url must start with http:// or https:// (got {url!r})")
    if not parts.hostname:
        raise ConfigError(f"backend_url has no host name: {url!r}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return {"scheme": parts.scheme, "host": parts.hostname, "port": port,
            "base_path": parts.path.rstrip("/")}


def validate_config(config: dict) -> None:
    proxy = config["proxy"]
    port = proxy.get("listen_port")
    if not isinstance(port, int) or not (0 <= port <= 65535):
        raise ConfigError("proxy.listen_port must be an integer between 0 and 65535")
    proxy["backend"] = parse_backend_url(proxy.get("backend_url", ""))

    for key in ("connect_timeout_seconds", "read_timeout_seconds", "client_timeout_seconds",
                "max_request_line_bytes", "max_header_bytes", "max_header_count",
                "max_body_bytes", "max_response_bytes"):
        value = proxy.get(key)
        if not isinstance(value, (int, float)) or value <= 0:
            raise ConfigError(f"proxy.{key} must be a positive number")

    proxy["allowed_methods"] = [m.upper() for m in proxy.get("allowed_methods", ["GET", "POST"])]

    mode = config["security"].get("mode", "block")
    if mode not in ("block", "monitor"):
        raise ConfigError("security.mode must be 'block' or 'monitor'")

    rules = config["security"]["rules"]
    if "rules" not in rules or "categories" not in rules:
        raise ConfigError("rules.json must contain 'categories' and 'rules'")
    seen = set()
    for rule in rules["rules"]:
        for field in ("id", "category", "pattern", "score"):
            if field not in rule:
                raise ConfigError(f"Rule {rule.get('id', '?')} is missing '{field}'")
        if rule["id"] in seen:
            raise ConfigError(f"Duplicate rule id {rule['id']}")
        seen.add(rule["id"])
        if rule["category"] not in rules["categories"]:
            raise ConfigError(f"Rule {rule['id']} uses unknown category {rule['category']!r}")


def with_overrides(config: dict, overrides: dict) -> dict:
    """Return a deep copy of config with dotted-key overrides, e.g. {'proxy.listen_port': 9090}."""
    new = copy.deepcopy(config)
    for dotted, value in overrides.items():
        node = new
        keys = dotted.split(".")
        for key in keys[:-1]:
            node = node.setdefault(key, {})
        node[keys[-1]] = value
    validate_config(new)
    return new
