"""Background scan worker with bounded concurrency and crash recovery."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Awaitable, Callable
from typing import Any

from easm.db import Database
from easm.runner import scan_domain

ScanFn = Callable[[str], Awaitable[dict[str, Any]]]


async def _default_scan_fn(domain: str) -> dict[str, Any]:
    return await scan_domain(domain)


class ScanWorker:
    """Polls SQLite for queued scan jobs and runs them outside HTTP request handlers."""

    def __init__(
        self,
        db: Database,
        max_concurrent_jobs: int = 4,
        poll_interval_s: float = 0.2,
        scan_fn: ScanFn | None = None,
    ) -> None:
        self.db = db
        self.max_concurrent_jobs = max(1, max_concurrent_jobs)
        self.poll_interval_s = poll_interval_s
        self.scan_fn: ScanFn = scan_fn or _default_scan_fn
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._in_flight: set[asyncio.Task[None]] = set()
        self._semaphore = asyncio.Semaphore(self.max_concurrent_jobs)

    async def start(self) -> None:
        """Recover any interrupted jobs from a previous crash and start polling."""
        recovered = self.db.recover_stuck_jobs()
        if recovered > 0:
            print(f"[INFO] Recovered {recovered} interrupted job(s) back to queued", file=sys.stderr)
        self._stop_event.clear()
        self._task = asyncio.create_task(self._poll_loop())

    async def stop(self) -> None:
        """Signal the worker to stop and wait for active jobs to finish."""
        self._stop_event.set()
        if self._task is not None:
            await self._task
        if self._in_flight:
            await asyncio.gather(*self._in_flight, return_exceptions=True)

    async def _run_job(self, job: dict[str, Any]) -> None:
        job_id = int(job["job_id"])
        scan_id = str(job["scan_id"])
        tenant_key_id = str(job["tenant_key_id"])
        domain = str(job["domain"])

        try:
            async with self._semaphore:
                report = await self.scan_fn(domain)
                findings = list(report.get("findings", []))
                self.db.save_job_results(
                    job_id=job_id,
                    scan_id=scan_id,
                    tenant_key_id=tenant_key_id,
                    domain=domain,
                    findings=findings,
                )
        except Exception as exc:
            self.db.fail_job(job_id=job_id, scan_id=scan_id, error=f"{type(exc).__name__}: {exc}")

    async def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            if len(self._in_flight) < self.max_concurrent_jobs:
                job = self.db.claim_next_queued_job()
                if job is not None:
                    task = asyncio.create_task(self._run_job(job))
                    self._in_flight.add(task)
                    task.add_done_callback(self._in_flight.discard)
                    continue
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.poll_interval_s)
            except TimeoutError:
                pass
