"""
Thread-safe runtime counters for the performance / effectiveness evaluation.

Exposed as JSON at GET /__waf/stats (loopback clients only).
"""
from __future__ import annotations

import threading
import time


class Metrics:
    def __init__(self):
        self._lock = threading.Lock()
        self.started = time.time()
        self.total_requests = 0
        self.allowed = 0
        self.blocked = 0                 # blocked by detection rules (403)
        self.detected = 0                # malicious, whether blocked or only monitored
        self.rejected_protocol = 0       # malformed / smuggling attempts (4xx from parser)
        self.rejected_policy = 0         # e.g. 405 method not allowed (not an attack)
        self.backend_errors = 0          # 502 / 504
        self.by_category = {}
        self._total_ms = 0.0
        self._upstream_ms = 0.0
        self._forwarded = 0
        self._overhead_ms = 0.0

    def record(self, decision: str, categories=(), detected: bool = False,
               total_ms: float = 0.0, upstream_ms: float | None = None, backend_error: bool = False):
        with self._lock:
            self.total_requests += 1
            if decision == "allow":
                self.allowed += 1
            elif decision == "block":
                self.blocked += 1
            elif decision == "reject":
                if "Policy" in categories:
                    self.rejected_policy += 1
                else:
                    self.rejected_protocol += 1
            if detected:
                self.detected += 1
            for c in categories:
                if c != "Policy":
                    self.by_category[c] = self.by_category.get(c, 0) + 1
            if backend_error:
                self.backend_errors += 1
            self._total_ms += total_ms
            if upstream_ms is not None:
                self._forwarded += 1
                self._upstream_ms += upstream_ms
                self._overhead_ms += max(0.0, total_ms - upstream_ms)

    def snapshot(self) -> dict:
        with self._lock:
            n = self.total_requests
            fwd = self._forwarded
            return {
                "uptime_seconds": round(time.time() - self.started, 1),
                "requests_processed": n,
                "allowed": self.allowed,
                "malicious_detected": self.detected,
                "malicious_blocked": self.blocked,
                "rejected_protocol_violations": self.rejected_protocol,
                "rejected_policy": self.rejected_policy,
                "started_at": self.started,
                "backend_errors": self.backend_errors,
                "detections_by_category": dict(self.by_category),
                "avg_total_handling_ms": round(self._total_ms / n, 3) if n else 0.0,
                "avg_backend_time_ms": round(self._upstream_ms / fwd, 3) if fwd else 0.0,
                "avg_proxy_overhead_ms": round(self._overhead_ms / fwd, 3) if fwd else 0.0,
                "requests_forwarded": fwd,
            }
