"""
Request inspection engine (SQL injection and XSS detection).

How a decision is made
----------------------
1.  Every user-controlled value is extracted separately: URL path, each
    query parameter name and value, each form/JSON field, selected headers.
2.  Each value is canonicalised (security/canonicalization.py).
3.  Every rule in config/rules.json is matched against the canonical forms.
    A matching rule adds its score to its category (sqli / xss) FOR THAT VALUE.
4.  If one category's score for one value reaches the category threshold
    (default 5), the request is malicious.

Scoring is what keeps false positives down: strong signatures such as
"UNION SELECT" or "<script" score 6 and block on their own, while weak hints
such as "select ... from" (normal English: "select an item from the list")
score 3 and only block in combination with other evidence.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import unquote

from security.canonicalization import canonicalize
from security.rules import RuleError, compile_rules

log = logging.getLogger("waf")

EVASION_CATEGORY = "evasion"
EVASION_NAME = "Encoding Evasion"
MAX_JSON_VALUES = 2000


@dataclass
class Match:
    rule_id: str
    category: str
    score: int
    location: str
    description: str
    matched_text: str


@dataclass
class InspectionResult:
    malicious: bool = False
    categories: list = field(default_factory=list)       # human readable names, e.g. ["SQL Injection"]
    category_keys: list = field(default_factory=list)    # e.g. ["sqli"]
    matches: list = field(default_factory=list)          # all rule matches (also below threshold)
    max_scores: dict = field(default_factory=dict)       # highest per-value score per category
    inputs_inspected: int = 0

    def to_log(self, snippet_len: int = 120, include_snippets: bool = True) -> dict:
        out = {
            "malicious": self.malicious,
            "attack_categories": self.categories,
            "scores": self.max_scores,
            "inputs_inspected": self.inputs_inspected,
            "matched_rules": [],
        }
        for m in self.matches:
            entry = {"rule_id": m.rule_id, "category": m.category, "score": m.score, "location": m.location}
            if include_snippets:
                entry["matched_text"] = m.matched_text[:snippet_len]
            out["matched_rules"].append(entry)
        return out


def split_urlencoded(raw: str) -> list:
    """Split a query string / form body into (raw_name, raw_value) WITHOUT decoding.

    Decoding happens later in canonicalisation, so we control how many times it happens.
    """
    pairs = []
    for part in raw.split("&"):
        if not part:
            continue
        name, _, value = part.partition("=")
        pairs.append((name, value))
    return pairs


def _walk_json(node, prefix: str, out: list, depth: int = 0):
    if len(out) >= MAX_JSON_VALUES or depth > 32:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            out.append((f"{prefix}.{k}#name", str(k)))
            _walk_json(v, f"{prefix}.{k}", out, depth + 1)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _walk_json(v, f"{prefix}[{i}]", out, depth + 1)
    elif isinstance(node, str):
        out.append((prefix, node))
    elif node is not None and not isinstance(node, bool):
        out.append((prefix, str(node)))


def _multipart_text_parts(body: bytes, content_type: str, include_files: bool) -> list:
    """Very small multipart/form-data splitter: returns (field_name, text) for each part."""
    boundary = None
    for piece in content_type.split(";"):
        piece = piece.strip()
        if piece.lower().startswith("boundary="):
            boundary = piece[9:].strip('"')
    if not boundary:
        return [("body", body.decode("utf-8", "replace"))]
    parts = []
    for chunk in body.split(b"--" + boundary.encode("latin-1")):
        if chunk in (b"", b"--", b"--\r\n", b"\r\n"):
            continue
        head, sep, content = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        head_text = head.decode("latin-1", "replace")
        is_file = "filename=" in head_text.lower()
        name = "part"
        for token in head_text.replace("\r\n", ";").split(";"):
            token = token.strip()
            if token.lower().startswith("name="):
                name = token[5:].strip('"')
        parts.append((f"body.{name}#headers", head_text))
        if is_file and not include_files:
            continue
        parts.append((f"body.{name}", content.rstrip(b"\r\n").decode("utf-8", "replace")))
    return parts


class Detector:
    def __init__(self, security_cfg: dict):
        self.cfg = security_cfg.get("inspection", {})
        self.enabled = bool(self.cfg.get("enabled", True))
        # Rules are kept as ONE tuple so a reload swaps them atomically: a request that is
        # being inspected keeps using the old set, the next request sees the new set.
        self._state = compile_rules(security_cfg["rules"])
        self.rules_path = security_cfg.get("rules_path")
        self.reload_interval = float(security_cfg.get("rules_reload_seconds", 2))
        self.loaded_at = time.time()
        self.reload_error = None
        self._reload_lock = threading.Lock()
        self._last_check = time.monotonic()
        self._signature = self._file_signature()
        self.max_passes = int(self.cfg.get("max_decode_passes", 3))
        self.max_len = int(self.cfg.get("max_inspect_length", 65536))
        self.block_excessive = bool(self.cfg.get("block_on_excessive_encoding", True))
        self.inspect_headers = [h.lower() for h in self.cfg.get("inspect_headers", [])]

    # ---- rule hot-reload --------------------------------------------------
    @property
    def categories(self):
        return self._state[0]

    @property
    def rules(self):
        return self._state[1]

    def _file_signature(self):
        if not self.rules_path:
            return None
        try:
            st = os.stat(self.rules_path)
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def maybe_reload(self) -> bool:
        """Re-read rules.json if it changed on disk (checked at most every rules_reload_seconds).

        A broken file never replaces working rules: the old rules stay active and the
        error is reported through status() (shown on the dashboard).
        """
        if not self.rules_path or self.reload_interval <= 0:
            return False
        now = time.monotonic()
        if now - self._last_check < self.reload_interval:
            return False
        if not self._reload_lock.acquire(blocking=False):
            return False
        try:
            self._last_check = now
            sig = self._file_signature()
            if sig is None or sig == self._signature:
                return False
            try:
                with open(self.rules_path, "r", encoding="utf-8") as fh:
                    doc = json.load(fh)
                for raw in doc.get("rules", []):
                    for key in ("id", "category", "pattern", "score"):
                        if key not in raw:
                            raise RuleError(f"rule {raw.get('id', '?')} is missing '{key}'")
                new_state = compile_rules(doc)
            except (OSError, ValueError, RuleError) as exc:
                # file may be half-written (Windows) or invalid: keep the old rules, retry later
                self.reload_error = f"{exc.__class__.__name__}: {exc}"
                log.warning("Rules NOT reloaded, keeping previous rules: %s", self.reload_error)
                return False
            self._state = new_state
            self._signature = sig
            self.loaded_at = time.time()
            self.reload_error = None
            log.info("Rules reloaded: %d active", len(new_state[1]))
            return True
        finally:
            self._reload_lock.release()

    def status(self) -> dict:
        categories, rules = self._state
        return {
            "active_rule_ids": [r.id for r in rules],
            "active_rules": len(rules),
            "categories": {k: {"name": c.name, "threshold": c.threshold, "enabled": c.enabled}
                           for k, c in categories.items()},
            "loaded_at": self.loaded_at,
            "reload_error": self.reload_error,
            "rules_path": self.rules_path,
        }

    # ---- input extraction ------------------------------------------------
    def extract_inputs(self, request) -> list:
        """Return a list of (location, raw_value, plus_as_space)."""
        inputs = []
        if self.cfg.get("inspect_path", True) and request.path not in ("", "/", "*"):
            inputs.append(("path", request.path, False))

        if self.cfg.get("inspect_query", True) and request.query:
            for name, value in split_urlencoded(request.query):
                if self.cfg.get("inspect_parameter_names", True):
                    inputs.append((f"query.{unquote(name)[:40]}#name", name, True))
                inputs.append((f"query.{unquote(name)[:40]}", value, True))
            # The whole query string as one value catches payloads split across parameters.
            inputs.append(("query_string", request.query, True))

        if self.cfg.get("inspect_body", True) and request.body:
            inputs.extend(self._body_inputs(request))

        for name, value in request.headers:
            lname = name.lower()
            if lname in self.inspect_headers:
                if lname == "cookie":
                    for cookie in value.split(";"):
                        cname, _, cval = cookie.strip().partition("=")
                        inputs.append((f"cookie.{cname[:40]}", cval, False))
                else:
                    inputs.append((f"header.{name}", value, False))
        return inputs

    def _body_inputs(self, request) -> list:
        ctype = (request.get("Content-Type") or "").lower()
        body = request.body[: self.max_len * 4]
        if "application/x-www-form-urlencoded" in ctype:
            text = body.decode("latin-1")
            out = []
            for name, value in split_urlencoded(text):
                if self.cfg.get("inspect_parameter_names", True):
                    out.append((f"body.{unquote(name)[:40]}#name", name, True))
                out.append((f"body.{unquote(name)[:40]}", value, True))
            out.append(("body_raw", text, True))
            return out
        if "json" in ctype:
            try:
                doc = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return [("body_raw", body.decode("utf-8", "replace"), False)]
            values = []
            _walk_json(doc, "json", values)
            return [(loc, val, False) for loc, val in values]
        if "multipart/form-data" in ctype:
            return [(loc, val, False) for loc, val in
                    _multipart_text_parts(body, request.get("Content-Type") or "",
                                          bool(self.cfg.get("inspect_multipart_files", False)))]
        if ctype.startswith("text/") or "xml" in ctype or not ctype:
            return [("body_raw", body.decode("utf-8", "replace"), False)]
        return []   # binary content types (images, octet-stream) are not inspected

    # ---- inspection ------------------------------------------------------
    def inspect(self, request) -> InspectionResult:
        result = InspectionResult()
        if not self.enabled:
            return result
        categories, rules = self._state          # one consistent snapshot for this request
        flagged = set()

        for location, raw, plus in self.extract_inputs(request):
            if not raw:
                continue
            result.inputs_inspected += 1
            forms = canonicalize(raw, self.max_passes, self.max_len, plus_as_space=plus)

            if forms.excessive_encoding:
                result.matches.append(Match("ENC-001", EVASION_CATEGORY, 10, location,
                                            f"Value still URL-encoded after {self.max_passes} decoding passes",
                                            raw[:200]))
                if self.block_excessive:
                    flagged.add(EVASION_CATEGORY)

            per_value = {}
            for rule in rules:
                hit = rule.search(forms)
                if hit is not None:
                    per_value[rule.category] = per_value.get(rule.category, 0) + rule.score
                    result.matches.append(Match(rule.id, rule.category, rule.score, location,
                                                rule.description, hit))
            for cat, score in per_value.items():
                result.max_scores[cat] = max(score, result.max_scores.get(cat, 0))
                if score >= categories[cat].threshold:
                    flagged.add(cat)

        if flagged:
            result.malicious = True
            result.category_keys = sorted(flagged)
            result.categories = [EVASION_NAME if k == EVASION_CATEGORY else categories[k].name
                                 for k in result.category_keys]
        return result
