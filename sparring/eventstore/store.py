import hashlib
import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sparring.domain.events import DomainEvent, parse_event

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    stream_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    type TEXT NOT NULL,
    data TEXT NOT NULL,
    metadata TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    UNIQUE (stream_id, version)
);
CREATE TABLE IF NOT EXISTS outbox (
    seq INTEGER PRIMARY KEY REFERENCES events(seq),
    published_at TEXT
);
CREATE TABLE IF NOT EXISTS inbox (
    consumer TEXT NOT NULL,
    message_id TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (consumer, message_id)
);
CREATE TRIGGER IF NOT EXISTS events_append_only_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_append_only_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
"""


class ConcurrencyError(Exception):
    pass


@dataclass(frozen=True)
class StoredEvent:
    seq: int
    event_id: str
    stream_id: str
    version: int
    type: str
    data: dict
    metadata: dict
    prev_hash: str
    hash: str
    occurred_at: str

    @property
    def event(self) -> DomainEvent:
        return parse_event(self.type, self.data)

    @property
    def name(self) -> str:
        return self.type.rsplit(".", 1)[0]

    def cloudevent(self) -> dict:
        return {
            "specversion": "1.0",
            "id": self.event_id,
            "source": "sparring-partner/orchestrator",
            "type": f"dev.sparring.{self.type}",
            "subject": self.stream_id,
            "time": self.occurred_at,
            "datacontenttype": "application/json",
            "sequence": self.seq,
            "data": self.data,
        }


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    events: int
    head: str
    broken_at: int | None = None


def canonical(data: dict) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def chain_hash(prev_hash: str, fields: dict) -> str:
    """Hash of the previous link plus every stored field of the event, so no column can change unnoticed."""
    return hashlib.sha256(f"{prev_hash}|{canonical(fields)}".encode()).hexdigest()


def _fields(
    event_id: str, stream_id: str, version: int, type_: str, data: dict, metadata: dict, occurred_at: str
) -> dict:
    return {
        "event_id": event_id,
        "stream_id": stream_id,
        "version": version,
        "type": type_,
        "data": data,
        "metadata": metadata,
        "occurred_at": occurred_at,
    }


class EventStore:
    """Append-only event log with optimistic concurrency, a SHA-256 hash chain and a transactional outbox."""

    def __init__(self, path: Path | str = ":memory:"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(SCHEMA)

    @property
    def connection(self) -> sqlite3.Connection:
        return self._db

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def append(
        self,
        stream_id: str,
        expected_version: int,
        events: list[DomainEvent],
        metadata: dict | None = None,
    ) -> list[StoredEvent]:
        stored = []
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                current = self._db.execute(
                    "SELECT COALESCE(MAX(version), 0) FROM events WHERE stream_id = ?", (stream_id,)
                ).fetchone()[0]
                if current != expected_version:
                    raise ConcurrencyError(f"{stream_id} is at version {current}, expected {expected_version}")
                prev_hash = self._head_hash()
                for offset, event in enumerate(events, start=1):
                    record = self._insert(stream_id, current + offset, event, metadata or {}, prev_hash)
                    prev_hash = record.hash
                    stored.append(record)
                self._db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._db.execute("ROLLBACK")
                raise ConcurrencyError(str(exc)) from exc
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return stored

    def _insert(self, stream_id: str, version: int, event: DomainEvent, metadata: dict, prev_hash: str) -> StoredEvent:
        data = event.model_dump(mode="json")
        type_ = event.type_key()
        event_id = str(uuid.uuid4())
        occurred_at = datetime.now(UTC).isoformat(timespec="milliseconds")
        digest = chain_hash(prev_hash, _fields(event_id, stream_id, version, type_, data, metadata, occurred_at))
        cursor = self._db.execute(
            "INSERT INTO events (event_id, stream_id, version, type, data, metadata, prev_hash, hash, occurred_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (event_id, stream_id, version, type_, canonical(data), canonical(metadata), prev_hash, digest, occurred_at),
        )
        self._db.execute("INSERT INTO outbox (seq) VALUES (?)", (cursor.lastrowid,))
        return StoredEvent(
            cursor.lastrowid, event_id, stream_id, version, type_, data, metadata, prev_hash, digest, occurred_at
        )

    def _head_hash(self) -> str:
        row = self._db.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else GENESIS

    def head_hash(self) -> str:
        with self._lock:
            return self._head_hash()

    def read_stream(self, stream_id: str) -> list[StoredEvent]:
        return self._select("WHERE stream_id = ? ORDER BY version", (stream_id,))

    def read_all(self, after_seq: int = 0) -> list[StoredEvent]:
        return self._select("WHERE seq > ? ORDER BY seq", (after_seq,))

    def unpublished(self) -> list[StoredEvent]:
        return self._select("WHERE seq IN (SELECT seq FROM outbox WHERE published_at IS NULL) ORDER BY seq", ())

    def mark_published(self, seqs: list[int]) -> None:
        now = datetime.now(UTC).isoformat()
        with self._lock:
            self._db.executemany("UPDATE outbox SET published_at = ? WHERE seq = ?", [(now, s) for s in seqs])

    def remember(self, consumer: str, message_id: str) -> bool:
        """Record a message for a consumer. Returns False if it was already handled."""
        with self._lock:
            cursor = self._db.execute(
                "INSERT OR IGNORE INTO inbox (consumer, message_id, received_at) VALUES (?, ?, ?)",
                (consumer, message_id, datetime.now(UTC).isoformat()),
            )
            return cursor.rowcount == 1

    def streams(self) -> list[str]:
        with self._lock:
            rows = self._db.execute("SELECT stream_id FROM events GROUP BY stream_id ORDER BY MIN(seq) DESC")
            return [row[0] for row in rows]

    def verify_chain(self) -> ChainReport:
        prev = GENESIS
        count = 0
        for record in self.read_all():
            fields = _fields(
                record.event_id,
                record.stream_id,
                record.version,
                record.type,
                record.data,
                record.metadata,
                record.occurred_at,
            )
            expected = chain_hash(prev, fields)
            if record.prev_hash != prev or record.hash != expected:
                return ChainReport(False, count, prev, broken_at=record.seq)
            prev = record.hash
            count += 1
        return ChainReport(True, count, prev)

    def _select(self, clause: str, params: tuple) -> list[StoredEvent]:
        with self._lock:
            rows = self._db.execute(f"SELECT * FROM events {clause}", params).fetchall()
        return [
            StoredEvent(
                row["seq"],
                row["event_id"],
                row["stream_id"],
                row["version"],
                row["type"],
                json.loads(row["data"]),
                json.loads(row["metadata"]),
                row["prev_hash"],
                row["hash"],
                row["occurred_at"],
            )
            for row in rows
        ]
