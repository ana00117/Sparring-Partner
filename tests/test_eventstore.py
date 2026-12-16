import asyncio
import sqlite3

import pytest
from helpers import bout_requested, recon

from sparring.domain import events as ev
from sparring.eventstore.bus import EventBus, IdempotentConsumer, OutboxRelay
from sparring.eventstore.store import GENESIS, ConcurrencyError, EventStore


@pytest.fixture
def store(tmp_path):
    events = EventStore(tmp_path / "events.db")
    yield events
    events.close()


def test_append_and_read_back(store):
    store.append("bout-1", 0, [bout_requested(), recon()], {"actor": "test"})
    records = store.read_stream("bout-1")
    assert [r.version for r in records] == [1, 2]
    assert isinstance(records[0].event, ev.BoutRequested)
    assert records[0].prev_hash == GENESIS
    assert records[1].prev_hash == records[0].hash
    assert records[1].metadata == {"actor": "test"}


def test_optimistic_concurrency(store):
    store.append("bout-1", 0, [bout_requested()], {})
    with pytest.raises(ConcurrencyError):
        store.append("bout-1", 0, [bout_requested()], {})
    assert len(store.read_stream("bout-1")) == 1


@pytest.mark.parametrize("statement", ["UPDATE events SET data = '{}'", "DELETE FROM events"])
def test_events_are_append_only(store, statement):
    store.append("bout-1", 0, [bout_requested()], {})
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store.connection.execute(statement)


def test_hash_chain_detects_tampering(store):
    store.append("bout-1", 0, [bout_requested(), recon()], {})
    store.append("bout-2", 0, [bout_requested()], {})
    report = store.verify_chain()
    assert report.ok and report.events == 3 and report.head == store.head_hash()

    store.connection.execute("DROP TRIGGER events_append_only_update")
    store.connection.execute("UPDATE events SET data = replace(data, 'Add a thing', 'Harmless') WHERE seq = 1")
    report = store.verify_chain()
    assert not report.ok
    assert report.broken_at == 1


def test_hash_chain_covers_metadata(store):
    store.append("bout-1", 0, [bout_requested()], {"actor": "orchestrator"})
    store.connection.execute("DROP TRIGGER events_append_only_update")
    store.connection.execute("""UPDATE events SET metadata = '{"actor":"someone else"}'""")
    assert store.verify_chain().broken_at == 1


def test_outbox_publishes_each_event_once_in_order(store):
    bus = EventBus()
    seen = []
    bus.subscribe("recorder", lambda record: seen.append(record.seq))
    relay = OutboxRelay(store, bus)
    store.append("bout-1", 0, [bout_requested(), recon()], {})
    assert asyncio.run(relay.drain()) == 2
    assert asyncio.run(relay.drain()) == 0
    assert seen == [1, 2]
    assert store.unpublished() == []


def test_a_failing_subscriber_does_not_block_the_others(store):
    bus = EventBus()
    seen = []

    def broken(record):
        raise RuntimeError("boom")

    bus.subscribe("broken", broken)
    bus.subscribe("recorder", lambda record: seen.append(record.seq))
    store.append("bout-1", 0, [bout_requested()], {})
    asyncio.run(OutboxRelay(store, bus).drain())
    assert seen == [1]


def test_idempotent_consumer_ignores_redelivery(store):
    store.append("bout-1", 0, [bout_requested()], {})
    record = store.read_stream("bout-1")[0]
    calls = []
    consumer = IdempotentConsumer("projector", store, calls.append)
    asyncio.run(consumer(record))
    asyncio.run(consumer(record))
    assert calls == [record]


def test_cloudevents_envelope(store):
    store.append("bout-1", 0, [bout_requested()], {})
    envelope = store.read_stream("bout-1")[0].cloudevent()
    assert envelope["specversion"] == "1.0"
    assert envelope["type"] == "dev.sparring.BoutRequested.v1"
    assert envelope["subject"] == "bout-1"
    assert envelope["data"]["pr_number"] == 7


def test_unknown_event_type_is_rejected():
    with pytest.raises(ValueError):
        ev.parse_event("Nope.v1", {})
