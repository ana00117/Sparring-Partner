import asyncio
import logging
from collections import defaultdict
from dataclasses import dataclass

from sparring.domain.events import BoutRequested

from .saga import BoutOutcome, new_bout_id

log = logging.getLogger(__name__)


@dataclass
class Job:
    bout_id: str
    request: BoutRequested

    @property
    def key(self) -> tuple[str, int]:
        return self.request.repo, self.request.pr_number


class BoutRunner:
    """Queue-based load leveling with competing consumers.

    Webhooks only enqueue, so a burst of pushes becomes queue depth instead of timeouts. Each installation gets
    a bulkhead so one busy monorepo cannot starve other customers, and a new push to a PR supersedes the bout
    that is queued or running for its older commit.
    """

    def __init__(self, container, workers: int = 4, per_installation: int = 2):
        self._container = container
        self._workers = workers
        self._per_installation = per_installation
        self._queue: asyncio.Queue[Job] | None = None
        self._tasks: list[asyncio.Task] = []
        self._bulkheads: dict[str, asyncio.Semaphore] = {}
        self._latest: dict[tuple[str, int], str] = {}
        self._running: dict[str, asyncio.Task] = {}
        self.outcomes: dict[str, BoutOutcome] = {}
        self.skipped: list[str] = []

    @property
    def depth(self) -> int:
        return self._queue.qsize() if self._queue else 0

    @property
    def running(self) -> list[str]:
        return list(self._running)

    async def start(self) -> None:
        self._queue = asyncio.Queue()
        self._bulkheads = defaultdict(lambda: asyncio.Semaphore(self._per_installation))
        self._tasks = [asyncio.create_task(self._work(n), name=f"bout-worker-{n}") for n in range(self._workers)]

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []

    def submit(self, request: BoutRequested) -> str:
        job = Job(new_bout_id(), request)
        previous = self._latest.get(job.key)
        self._latest[job.key] = job.bout_id
        if previous and previous in self._running:
            self._running[previous].cancel()
        self._queue.put_nowait(job)
        return job.bout_id

    async def drain(self) -> None:
        await self._queue.join()

    async def _work(self, number: int) -> None:
        while True:
            job = await self._queue.get()
            try:
                if self._latest.get(job.key) != job.bout_id:
                    self.skipped.append(job.bout_id)
                    continue
                async with self._bulkheads[job.request.installation]:
                    await self._run(job)
            finally:
                self._queue.task_done()

    async def _run(self, job: Job) -> None:
        task = asyncio.create_task(self._container.saga(job.bout_id).run(job.request))
        self._running[job.bout_id] = task
        try:
            self.outcomes[job.bout_id] = await task
        except asyncio.CancelledError:
            if asyncio.current_task().cancelling():
                raise
            log.info("bout %s was superseded", job.bout_id)
        except Exception:
            log.exception("bout %s crashed", job.bout_id)
        finally:
            self._running.pop(job.bout_id, None)
