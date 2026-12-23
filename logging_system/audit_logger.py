"""
JSON audit logging (asynchronous).

Every security decision is written as ONE JSON object per line ("JSON Lines")
to logs/audit.log.  One object per line keeps the file appendable and easy to
process (each line can be parsed with json.loads), and it cannot be broken by
attacker-controlled text because every value is JSON-escaped.

Writing is asynchronous: request threads only put the finished JSON line on an
in-memory queue (microseconds); a single background thread writes the lines to
disk.  Slow disk I/O therefore never delays a client response.  If the queue is
ever full (disk far slower than traffic), records are dropped and COUNTED, so
the loss is visible on the dashboard instead of silent.

The file is rotated by size (logging.handlers.RotatingFileHandler).
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import queue
import threading
from datetime import datetime, timezone
from pathlib import Path

_STOP = object()


class AuditLogger:
    def __init__(self, logging_cfg: dict, file_name: str | None = None):
        self.enabled = bool(logging_cfg.get("enabled", True))
        self.log_allowed = bool(logging_cfg.get("log_allowed_requests", True))
        self.include_snippets = bool(logging_cfg.get("include_payload_snippets", True))
        self.snippet_len = int(logging_cfg.get("snippet_max_length", 120))
        self.path = Path(logging_cfg["directory"]) / (file_name or logging_cfg.get("audit_file", "audit.log"))
        self.queued = 0
        self.written = 0
        self.dropped = 0
        self._count_lock = threading.Lock()
        self._handler = None
        self._thread = None
        self._queue: queue.Queue = queue.Queue(maxsize=int(logging_cfg.get("queue_size", 10000)))
        if self.enabled:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handler = logging.handlers.RotatingFileHandler(
                self.path, maxBytes=int(logging_cfg.get("max_bytes", 5 * 1024 * 1024)),
                backupCount=int(logging_cfg.get("backup_count", 5)), encoding="utf-8", delay=True)
            self._handler.setFormatter(logging.Formatter("%(message)s"))
            self._thread = threading.Thread(target=self._writer, name="audit-log-writer", daemon=True)
            self._thread.start()

    @staticmethod
    def timestamp() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="milliseconds")

    def log(self, record: dict) -> None:
        if not self.enabled:
            return
        if record.get("decision") == "allow" and not self.log_allowed:
            return
        record.setdefault("timestamp", self.timestamp())
        line = json.dumps(record, ensure_ascii=False)
        with self._count_lock:
            try:
                self._queue.put_nowait(line)
                self.queued += 1
            except queue.Full:
                self.dropped += 1

    def _writer(self) -> None:
        while True:
            item = self._queue.get()
            if item is _STOP:
                break
            try:
                self._handler.handle(logging.makeLogRecord({"msg": item, "levelno": logging.INFO,
                                                            "levelname": "INFO"}))
                self.written += 1
            except Exception:       # never let a disk error kill the writer thread
                with self._count_lock:
                    self.dropped += 1

    def flush(self, timeout: float = 5.0) -> None:
        """Block until everything queued so far is on disk (used by shutdown and tests)."""
        import time
        deadline = time.monotonic() + timeout
        target = self.queued
        while self.written + self.dropped < target and time.monotonic() < deadline:
            time.sleep(0.01)

    def stats(self) -> dict:
        return {"queued": self.queued, "written": self.written, "dropped": self.dropped,
                "pending": self._queue.qsize(), "file": str(self.path)}

    def close(self) -> None:
        if self._thread and self._thread.is_alive():
            self._queue.put(_STOP)
            self._thread.join(timeout=5)
        if self._handler:
            self._handler.close()


def read_audit_log(path) -> list:
    """Helper used by tests and the evaluation script."""
    records = []
    p = Path(path)
    if not p.exists():
        return records
    with open(p, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records
