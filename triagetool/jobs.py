"""Lightweight in-process async job manager for non-blocking GUI scans."""

from __future__ import annotations

import threading
import time
import uuid
from typing import Any, Callable, Dict, Optional


class JobManager:
    """Runs triage jobs on background threads and retains recent results in memory."""

    def __init__(self, max_jobs: int = 50) -> None:
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._max_jobs = max_jobs

    def submit(self, label: str, fn: Callable[[Callable[[str], None]], Dict[str, Any]]) -> str:
        job_id = uuid.uuid4().hex[:12]
        with self._lock:
            if len(self._jobs) >= self._max_jobs:
                oldest = next(iter(self._jobs))
                self._jobs.pop(oldest, None)
            self._jobs[job_id] = {
                "job_id": job_id,
                "label": label,
                "status": "running",
                "stage": "Starting analysis…",
                "created_at": time.time(),
                "result": None,
                "error": None,
            }

        def set_stage(msg: str) -> None:
            with self._lock:
                if job_id in self._jobs:
                    self._jobs[job_id]["stage"] = msg

        def worker() -> None:
            try:
                payload = fn(set_stage)
                with self._lock:
                    if job_id in self._jobs:
                        self._jobs[job_id]["status"] = "done"
                        self._jobs[job_id]["stage"] = "Complete"
                        self._jobs[job_id]["result"] = payload
            except Exception as exc:
                with self._lock:
                    if job_id in self._jobs:
                        self._jobs[job_id]["status"] = "error"
                        self._jobs[job_id]["stage"] = "Failed"
                        self._jobs[job_id]["error"] = str(exc)

        threading.Thread(target=worker, daemon=True).start()
        return job_id

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job else None
