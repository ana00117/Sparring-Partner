import logging
import threading
from collections.abc import Awaitable, Callable

from .store import EventStore, StoredEvent

log = logging.getLogger(__name__)

Handler = Callable[[StoredEvent], Awaitable[None] | None]


class EventBus:
    """In-process pub-sub. Subscribers are isolated: one failing handler never blocks the others."""

    def __init__(self):
        self._subscribers: dict[str, Handler] = {}

    def subscribe(self, name: str, handler: Handler) -> None:
        self._subscribers[name] = handler

    def unsubscribe(self, name: str) -> None:
        self._subscribers.pop(name, None)

    async def publish(self, record: StoredEvent) -> None:
        for name, handler in list(self._subscribers.items()):
            try:
                result = handler(record)
                if result is not None:
                    await result
            except Exception:
                log.exception("subscriber %s failed on event %s", name, record.seq)


class IdempotentConsumer:
    """Wraps a handler so redelivered events are processed once per consumer."""

    def __init__(self, name: str, store: EventStore, handler: Handler):
        self.name = name
        self._store = store
        self._handler = handler

    async def __call__(self, record: StoredEvent) -> None:
        if not self._store.remember(self.name, record.event_id):
            return
        result = self._handler(record)
        if result is not None:
            await result


class OutboxRelay:
    """Publishes committed events that have not reached the bus yet, in commit order."""

    def __init__(self, store: EventStore, bus: EventBus):
        self._store = store
        self._bus = bus
        self._claimed: set[int] = set()
        self._lock = threading.Lock()

    async def drain(self) -> int:
        with self._lock:
            batch = [r for r in self._store.unpublished() if r.seq not in self._claimed]
            self._claimed.update(r.seq for r in batch)
        try:
            for record in batch:
                await self._bus.publish(record)
                self._store.mark_published([record.seq])
        finally:
            with self._lock:
                self._claimed.difference_update(r.seq for r in batch)
        return len(batch)
