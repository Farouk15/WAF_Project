"""
LogStore - turns the firewall's JSON audit log into dashboard data.

The audit log (logs/audit.log) is the single source of truth: the dashboard
never invents numbers, it only counts what the firewall actually wrote.

How it works
------------
* The file is read incrementally: each refresh() continues from the byte
  offset where the previous one stopped, so a large log is not re-parsed
  every two seconds.
* An incomplete last line (the firewall is still writing it) is left for the
  next refresh.
* Log rotation (audit.log renamed to audit.log.1) is detected by the file
  shrinking or its identity changing; reading then restarts at offset 0 of
  the new file and the running totals are kept.
* Lines that are not valid JSON are counted (invalid_lines) - this is the
  live check that the log really is valid JSON.
* Totals cover every record read since the dashboard started (it reads the
  whole current log at start-up); the newest `max_records` records are kept
  in memory for the tables and the log viewer.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

CATEGORY_KEYS = {
    "SQL Injection": "sqli",
    "Cross-Site Scripting": "xss",
    "HTTP Request Smuggling": "smuggling",
    "Protocol Violation": "protocol",
    "Encoding Evasion": "evasion",
    "Policy": "policy",
}
OTHER_SUSPICIOUS = ("smuggling", "protocol", "evasion", "policy")
TEST_AGENTS = ("WAF-Benchmark", "WAF-Evaluation")
DECISION_GROUP = {"allow": "allowed", "block": "blocked", "reject": "blocked",
                  "monitor": "other", "error": "other"}


def parse_ts(value) -> float | None:
    try:
        return datetime.fromisoformat(value).timestamp()
    except (TypeError, ValueError):
        return None


def category_keys(rec: dict) -> list:
    return [CATEGORY_KEYS.get(c, "other") for c in (rec.get("attack_categories") or [])]


def is_test_traffic(rec: dict) -> bool:
    """Requests sent by the dashboard's own benchmark / detection test (marked by User-Agent)."""
    return (rec.get("user_agent") or "").startswith(TEST_AGENTS)


def rule_ids(rec: dict) -> list:
    seen = []
    for m in (rec.get("detection") or {}).get("matched_rules", []):
        if m.get("rule_id") not in seen:
            seen.append(m.get("rule_id"))
    return seen


def compact(rec: dict) -> dict:
    """The fields the traffic table needs."""
    return {
        "seq": rec["_seq"],
        "id": rec.get("request_id"),
        "time": rec.get("timestamp"),
        "client_ip": rec.get("client_ip"),
        "method": rec.get("method"),
        "url": rec.get("url"),
        "path": rec.get("path"),
        "attack_types": rec.get("attack_categories") or [],
        "category_keys": category_keys(rec),
        "decision": rec.get("decision"),
        "status": rec.get("status"),
        "latency_ms": rec.get("latency_ms", (rec.get("timing_ms") or {}).get("total")),
        "user_agent": rec.get("user_agent"),
        "rules": rule_ids(rec),
        "detail": rec.get("detail"),
        "test_traffic": is_test_traffic(rec),
    }


def _search_blob(rec: dict) -> str:
    parts = [rec.get("url"), rec.get("client_ip"), rec.get("request_id"), rec.get("method"),
             rec.get("user_agent"), rec.get("detail"), str(rec.get("status")), rec.get("decision"),
             " ".join(rec.get("attack_categories") or [])]
    for m in (rec.get("detection") or {}).get("matched_rules", []):
        parts += [m.get("rule_id"), m.get("matched_text"), m.get("location")]
    return " ".join(p for p in parts if p).lower()


class LogStore:
    def __init__(self, path, max_records: int = 20000, min_refresh_interval: float = 0.5):
        self.path = Path(path)
        self.max_records = max_records
        self.min_refresh_interval = min_refresh_interval
        self._lock = threading.RLock()
        self._offset = 0
        self._identity = None
        self._last_refresh = 0.0
        self._seq = 0
        self.records = deque(maxlen=max_records)
        self._by_id = {}
        self.reset_totals()

    def reset_totals(self):
        self.total = 0
        self.invalid_lines = 0
        self.by_decision = Counter()
        self.by_category = Counter()
        self.by_status = Counter()
        self.rule_hits = Counter()
        self.test_counts = Counter()             # same keys as the summary, for built-in test traffic
        self.timeline = {}                       # epoch second -> Counter(allowed/blocked/other)
        self.lat_all = {"n": 0, "sum": 0.0, "min": None, "max": None}
        self.lat_fwd = {"n": 0, "sum_total": 0.0, "sum_backend": 0.0, "sum_overhead": 0.0,
                        "min_total": None, "max_total": None, "min_overhead": None, "max_overhead": None}
        self.recent_latency = deque(maxlen=300)  # (ts, total_ms, backend_ms) of forwarded requests
        self.first_ts = None
        self.last_ts = None
        self.rotations = 0
        self._last_size = 0

    # ------------------------------------------------------------- reading
    def _file_identity(self, st):
        return (st.st_dev, st.st_ino) if st.st_ino else None

    def refresh(self, force: bool = False) -> int:
        """Read newly written lines. Returns the number of new records.

        WINDOWS NOTE: os.stat(path) may return a *cached* size for a file that another
        process (the firewall) still has open for appending - the size can stay at 0 while
        the file is growing.  So the size is never taken from os.stat(path): the file is
        opened and its real end is found through the open handle (fstat / seek to end).
        """
        with self._lock:
            now = time.monotonic()
            if not force and now - self._last_refresh < self.min_refresh_interval:
                return 0
            self._last_refresh = now
            try:
                fh = open(self.path, "rb")
            except OSError:
                return 0                          # not created yet, or locked during rotation - retry
            with fh:
                ident = self._file_identity(os.fstat(fh.fileno()))
                size = fh.seek(0, os.SEEK_END)    # true current size, via the handle
                self._last_size = size
                if size < self._offset or (self._identity and ident and ident != self._identity):
                    # File was rotated (audit.log -> audit.log.1) or truncated. First finish
                    # reading the rotated file so records written just before rotation are not lost.
                    self._drain_rotated()
                    self._offset = 0
                    self.rotations += 1
                self._identity = ident
                if size <= self._offset:
                    return 0
                fh.seek(self._offset)
                data = fh.read()                  # read to the real end, whatever stat said
            end = data.rfind(b"\n")
            if end == -1:
                return 0                          # only a partial line so far
            self._offset += end + 1
            return self._parse_lines(data[: end + 1])

    def _drain_rotated(self):
        rotated = self.path.with_name(self.path.name + ".1")
        try:
            with open(rotated, "rb") as fh:
                if not self._identity or self._file_identity(os.fstat(fh.fileno())) != self._identity:
                    return
                fh.seek(self._offset)
                data = fh.read()
        except OSError:
            return
        if data:
            self._parse_lines(data)

    def _parse_lines(self, data: bytes) -> int:
        added = 0
        for raw in data.splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw.decode("utf-8"))
                if not isinstance(rec, dict):
                    raise ValueError("not an object")
            except (ValueError, UnicodeDecodeError):
                self.invalid_lines += 1
                continue
            self._ingest(rec)
            added += 1
        return added

    def _ingest(self, rec: dict):
        self._seq += 1
        rec["_seq"] = self._seq
        rec["_ts"] = parse_ts(rec.get("timestamp"))
        rec["_search"] = _search_blob(rec)
        if len(self.records) == self.records.maxlen:
            old = self.records[0]
            self._by_id.pop(old.get("request_id"), None)
        self.records.append(rec)
        if rec.get("request_id"):
            self._by_id[rec["request_id"]] = rec

        self.total += 1
        decision = rec.get("decision") or "unknown"
        self.by_decision[decision] += 1
        self.by_status[str(rec.get("status"))] += 1
        keys = set(category_keys(rec))
        for key in keys:
            self.by_category[key] += 1
        if is_test_traffic(rec):
            self.test_counts["total"] += 1
            self.test_counts[decision] += 1
            for key in keys:
                self.test_counts[key] += 1
        if decision in ("block", "monitor"):
            for rid in rule_ids(rec):
                self.rule_hits[rid] += 1

        ts = rec["_ts"]
        if ts is not None:
            self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
            self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)
            sec = int(ts)
            bucket = self.timeline.setdefault(sec, Counter())
            bucket[DECISION_GROUP.get(decision, "other")] += 1
            if len(self.timeline) > 4000:                     # keep about one hour
                for k in sorted(self.timeline)[:-3600]:
                    del self.timeline[k]

        timing = rec.get("timing_ms") or {}
        total_ms = timing.get("total")
        if isinstance(total_ms, (int, float)):
            la = self.lat_all
            la["n"] += 1
            la["sum"] += total_ms
            la["min"] = total_ms if la["min"] is None else min(la["min"], total_ms)
            la["max"] = total_ms if la["max"] is None else max(la["max"], total_ms)
            backend_ms = timing.get("backend")
            if isinstance(backend_ms, (int, float)):
                lf = self.lat_fwd
                overhead = max(0.0, total_ms - backend_ms)
                lf["n"] += 1
                lf["sum_total"] += total_ms
                lf["sum_backend"] += backend_ms
                lf["sum_overhead"] += overhead
                for key, val in (("total", total_ms), ("overhead", overhead)):
                    lf[f"min_{key}"] = val if lf[f"min_{key}"] is None else min(lf[f"min_{key}"], val)
                    lf[f"max_{key}"] = val if lf[f"max_{key}"] is None else max(lf[f"max_{key}"], val)
                self.recent_latency.append((ts, round(total_ms, 3), round(backend_ms, 3)))

    # ------------------------------------------------------------- queries
    @staticmethod
    def _matches(rec, decision=None, category=None, q=None, source=None) -> bool:
        if source == "real" and is_test_traffic(rec):
            return False
        if source == "test" and not is_test_traffic(rec):
            return False
        if decision:
            d = rec.get("decision")
            if decision == "denied":
                if d not in ("block", "reject"):
                    return False
            elif d != decision:
                return False
        if category:
            keys = category_keys(rec)
            if category == "none":
                if keys:
                    return False
            elif category == "attack":
                if not keys:
                    return False
            elif category not in keys:
                return False
        if q and q.lower() not in rec["_search"]:
            return False
        return True

    def query(self, decision=None, category=None, q=None, source=None, after: int = 0, limit: int = 100,
              offset: int = 0):
        """Newest first. Returns (items, total_matching)."""
        with self._lock:
            matching = [r for r in reversed(self.records)
                        if r["_seq"] > after and self._matches(r, decision, category, q, source)]
        return matching[offset: offset + limit], len(matching)

    def get(self, request_id: str):
        with self._lock:
            rec = self._by_id.get(request_id)
            if rec is None:
                return None
            return {k: v for k, v in rec.items() if not k.startswith("_")}

    @staticmethod
    def public(rec: dict) -> dict:
        return {k: v for k, v in rec.items() if not k.startswith("_")}

    def last_seq(self) -> int:
        return self._seq

    # ------------------------------------------------------------- aggregates
    def rate(self, seconds: int, now: float | None = None) -> float:
        now = now or time.time()
        start = int(now) - seconds
        with self._lock:
            n = sum(sum(c.values()) for s, c in self.timeline.items() if start < s <= int(now))
        return round(n / seconds, 2)

    def timeline_buckets(self, window: int = 300, step: int = 5, now: float | None = None) -> list:
        now = int(now or time.time())
        start = now - window
        out = []
        with self._lock:
            for b in range(start - start % step, now + 1, step):
                agg = Counter()
                for s in range(b, b + step):
                    if s in self.timeline:
                        agg.update(self.timeline[s])
                out.append({"t": b, "allowed": agg["allowed"], "blocked": agg["blocked"], "other": agg["other"]})
        return out

    def summary(self) -> dict:
        with self._lock:
            d, c = self.by_decision, self.by_category
            return {
                "total": self.total,
                "allowed": d["allow"],
                "blocked": d["block"],
                "rejected": d["reject"],
                "denied": d["block"] + d["reject"],
                "monitored": d["monitor"],
                "errors": d["error"],
                "sqli": c["sqli"],
                "xss": c["xss"],
                "smuggling": c["smuggling"],
                "protocol": c["protocol"],
                "evasion": c["evasion"],
                "policy": c["policy"],
                "other_suspicious": sum(c[k] for k in OTHER_SUSPICIOUS),
                "invalid_lines": self.invalid_lines,
                "test_traffic": dict(self.test_counts),
                "first_ts": self.first_ts,
                "last_ts": self.last_ts,
                "rotations": self.rotations,
                "records_in_memory": len(self.records),
                "log_file": str(self.path),
                "log_size_bytes": self._last_size,
            }

    def attacks(self, recent: int = 15) -> dict:
        with self._lock:
            recent_blocked = [compact(r) for r in reversed(self.records)
                              if r.get("decision") in ("block", "monitor")][:recent]
            recent_protocol = [compact(r) for r in reversed(self.records)
                               if r.get("decision") == "reject"
                               and set(category_keys(r)) & {"smuggling", "protocol"}][:recent]
            return {
                "by_category": dict(self.by_category),
                "top_rules": self.rule_hits.most_common(10),
                "recent_blocked": recent_blocked,
                "recent_protocol": recent_protocol,
                "by_status": dict(self.by_status),
            }

    def performance(self) -> dict:
        with self._lock:
            la, lf = self.lat_all, self.lat_fwd
            totals = [t for _, t, _ in self.recent_latency]

            def avg(s, n):
                return round(s / n, 3) if n else None
            span = (self.last_ts - self.first_ts) if self.first_ts and self.last_ts else 0
            return {
                "requests_processed": self.total,
                "requests_forwarded": lf["n"],
                "avg_latency_ms": avg(la["sum"], la["n"]),
                "min_latency_ms": la["min"],
                "max_latency_ms": la["max"],
                "forwarded": {
                    "avg_total_ms": avg(lf["sum_total"], lf["n"]),
                    "avg_backend_ms": avg(lf["sum_backend"], lf["n"]),
                    "avg_proxy_overhead_ms": avg(lf["sum_overhead"], lf["n"]),
                    "min_total_ms": lf["min_total"], "max_total_ms": lf["max_total"],
                    "min_overhead_ms": round(lf["min_overhead"], 3) if lf["min_overhead"] is not None else None,
                    "max_overhead_ms": round(lf["max_overhead"], 3) if lf["max_overhead"] is not None else None,
                },
                "recent_p95_total_ms": round(sorted(totals)[int(0.95 * (len(totals) - 1))], 3) if totals else None,
                "recent_latency": [{"t": t, "total": tot, "backend": be} for t, tot, be in self.recent_latency],
                "rps_10s": self.rate(10),
                "rps_60s": self.rate(60),
                "average_rps_whole_log": round(self.total / span, 2) if span > 0 else None,
            }
