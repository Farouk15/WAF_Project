"""
Response header sanitisation.

* Removes headers that disclose server software/versions (Server, X-Powered-By, ...).
* Removes hop-by-hop headers coming from the backend connection.
* Adds browser security headers (nosniff, X-Frame-Options, CSP, ...) when the
  backend has not set them itself.  With override_existing=false the backend's
  own value always wins, so legitimate backend behaviour is not broken.
* Hardens cookies: adds the SameSite / HttpOnly attributes to Set-Cookie
  headers that do not already have them (configurable, see config.json).

HSTS (Strict-Transport-Security) is intentionally NOT added: browsers ignore it
over plain HTTP, and this demo proxy does not terminate TLS.  For the same
reason the "Secure" cookie flag is off by default (it would stop the browser
from sending the cookie back over plain http://127.0.0.1).
"""
from __future__ import annotations

from proxy.forwarding import HOP_BY_HOP, connection_listed_headers

ALWAYS_STRIPPED = HOP_BY_HOP | {"content-length"}   # Content-Length is recomputed by the proxy


def harden_cookie(value: str, cookie_cfg: dict) -> str:
    """Add missing security attributes to one Set-Cookie value."""
    attrs = [a.strip().lower() for a in value.split(";")[1:]]
    names = {a.split("=", 1)[0] for a in attrs}
    out = value.rstrip("; ")
    if cookie_cfg.get("httponly", True) and "httponly" not in names:
        out += "; HttpOnly"
    samesite = cookie_cfg.get("samesite", "Lax")
    if samesite and "samesite" not in names:
        out += f"; SameSite={samesite}"
    if cookie_cfg.get("secure", False) and "secure" not in names:
        out += "; Secure"
    return out


def sanitize_response_headers(headers: list, response_cfg: dict) -> list:
    remove = {h.lower() for h in response_cfg.get("remove", [])}
    drop = ALWAYS_STRIPPED | remove | connection_listed_headers(headers)
    cleaned = [(n, v) for (n, v) in headers if n.lower() not in drop]

    cookie_cfg = response_cfg.get("cookie_flags", {})
    if cookie_cfg.get("enabled", False):
        cleaned = [(n, harden_cookie(v, cookie_cfg) if n.lower() == "set-cookie" else v) for n, v in cleaned]

    present = {n.lower() for n, _ in cleaned}
    override = bool(response_cfg.get("override_existing", False))
    for name, value in response_cfg.get("add", {}).items():
        if name.lower() in present:
            if not override:
                continue
            cleaned = [(n, v) for (n, v) in cleaned if n.lower() != name.lower()]
        cleaned.append((name, value))
    return cleaned


def removed_header_names(original: list, cleaned: list) -> list:
    """Names that were stripped (for the audit log / demonstration)."""
    kept = {n.lower() for n, _ in cleaned}
    return sorted({n for n, _ in original if n.lower() not in kept and n.lower() != "content-length"})
