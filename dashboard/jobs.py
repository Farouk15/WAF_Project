"""
Background measurement jobs started from the dashboard.

* "benchmark"  - real latency + throughput measurement, direct backend vs.
                 through the firewall (evaluation/benchmark.py).
* "detection"  - sends the labelled dataset (evaluation/dataset.json) through
                 the LIVE firewall and computes detection rate / false-positive rate.

Only one job runs at a time (two would distort each other's timings).
Results are kept in memory and saved to reports/dashboard_jobs.json so they
survive a dashboard restart.  Every result carries its timestamp and parameters.
"""
from __future__ import annotations

import json
import threading
import time
import traceback
import uuid
from pathlib import Path


class JobBusy(Exception):
    pass


class JobManager:
    def __init__(self, store_path: Path, history_size: int = 10):
        self.store_path = Path(store_path)
        self.history_size = history_size
        self._lock = threading.Lock()
        self.current = None
        self.history = {"benchmark": [], "detection": []}
        self._load()

    def _load(self):
        try:
            data = json.loads(self.store_path.read_text(encoding="utf-8"))
            for kind in self.history:
                self.history[kind] = list(data.get(kind, []))[-self.history_size:]
        except (OSError, ValueError):
            pass

    def _save(self):
        try:
            self.store_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.store_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.history, indent=1), encoding="utf-8")
            tmp.replace(self.store_path)
        except OSError:
            pass

    def state(self) -> dict:
        with self._lock:
            cur = dict(self.current) if self.current else None
        return {"current": cur,
                "latest": {k: (v[-1] if v else None) for k, v in self.history.items()},
                "history": {k: [{x: h[x] for x in ("id", "kind", "status", "started", "finished", "params", "summary")
                                 if x in h} for h in v] for k, v in self.history.items()}}

    def start(self, kind: str, params: dict, func) -> dict:
        """func(params, progress) -> (result_dict, summary_dict)."""
        with self._lock:
            if self.current and self.current["status"] == "running":
                raise JobBusy(f"A {self.current['kind']} job is already running")
            job = {"id": uuid.uuid4().hex[:10], "kind": kind, "status": "running", "params": params,
                   "started": time.time(), "finished": None, "progress": 0.0, "phase": "starting"}
            self.current = job

        def progress(done, total, phase=None):
            job["progress"] = round(done / total, 3) if total else 0.0
            if phase:
                job["phase"] = phase

        def run():
            try:
                result, summary = func(params, progress)
                job.update(status="done", result=result, summary=summary, progress=1.0, phase="finished")
            except Exception as exc:
                job.update(status="error", error=f"{exc.__class__.__name__}: {exc}",
                           trace=traceback.format_exc(limit=3), phase="failed")
            job["finished"] = time.time()
            with self._lock:
                self.history[kind] = (self.history[kind] + [dict(job)])[-self.history_size:]
                self._save()

        threading.Thread(target=run, name=f"job-{kind}", daemon=True).start()
        return dict(job)
