import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient
from helpers import bout_requested

from sparring.container import build
from sparring.orchestrator.runner import BoutRunner
from sparring.service.app import create_app
from sparring.service.webhook import signature

SECRET = "s3cret"


@pytest.fixture
def client(settings):
    services = build(settings.with_(webhook_secret=SECRET), llm=None)
    with TestClient(create_app(services)) as test_client:
        yield test_client
    services.close()


def pr_payload(scenario: str = "04-docs-only", number: int = 44) -> dict:
    return {
        "action": "opened",
        "installation": {"id": "local"},
        "repository": {"full_name": "local/invoicely"},
        "pull_request": {
            "number": number,
            "title": "Document the local setup",
            "draft": False,
            "user": {"login": "sam-docs", "type": "User"},
            "head": {"ref": scenario, "sha": "c" * 40},
            "base": {"sha": "d" * 40},
        },
    }


def deliver(client, payload: dict, event: str = "pull_request", delivery: str = "d-1", secret: str = SECRET):
    body = json.dumps(payload).encode()
    headers = {
        "X-GitHub-Event": event,
        "X-GitHub-Delivery": delivery,
        "X-Hub-Signature-256": signature(secret, body),
        "Content-Type": "application/json",
    }
    return client.post("/webhooks/github", content=body, headers=headers)


def wait_for_verdict(client, bout_id: str, timeout: float = 30) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/api/bouts/{bout_id}")
        if response.status_code == 200 and response.json()["summary"]["state"] == "judged":
            return response.json()["summary"]
        time.sleep(0.05)
    raise AssertionError(f"{bout_id} did not finish")


def test_webhook_runs_a_bout_end_to_end(client):
    response = deliver(client, pr_payload())
    assert response.status_code == 202
    summary = wait_for_verdict(client, response.json()["bout_id"])
    assert summary["verdict"] == "PASS"
    events = client.get(f"/api/bouts/{summary['bout_id']}/events").json()
    assert events[0]["type"] == "dev.sparring.BoutRequested.v1"
    assert client.get("/api/audit").json()["intact"]


def test_bad_signature_is_rejected(client):
    assert deliver(client, pr_payload(), secret="wrong").status_code == 401


def test_redelivery_is_ignored(client):
    deliver(client, pr_payload(), event="ping", delivery="same")
    assert deliver(client, pr_payload(), delivery="same").json() == {"status": "duplicate"}


def test_ping_and_other_events(client):
    assert deliver(client, {"zen": "hi"}, event="ping", delivery="p").json() == {"status": "pong"}
    assert deliver(client, {}, event="push", delivery="q").json()["status"] == "ignored"


def test_malformed_and_unsupported_payloads(client):
    assert deliver(client, {"action": "opened"}, delivery="m").status_code == 422
    closed = dict(pr_payload(), action="closed")
    assert deliver(client, closed, delivery="c").json()["status"] == "ignored"
    remote = dict(pr_payload(), repository={"full_name": "acme/invoicely"})
    assert deliver(client, remote, delivery="r").status_code == 503


def test_missing_delivery_id(client):
    body = json.dumps(pr_payload()).encode()
    headers = {"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": signature(SECRET, body)}
    assert client.post("/webhooks/github", content=body, headers=headers).status_code == 400


def test_webhook_needs_a_configured_secret(container):
    with TestClient(create_app(container)) as client:
        assert deliver(client, pr_payload()).status_code == 503


def test_read_api(client):
    assert client.get("/api/health").json()["llm"] == "offline"
    assert [s["id"] for s in client.get("/api/scenarios").json()][0] == "01-agent-search"
    assert client.get("/api/bouts/nope").status_code == 404
    assert client.post("/api/scenarios/nope/bouts").status_code == 404
    queued = client.post("/api/scenarios/04-docs-only/bouts").json()
    assert wait_for_verdict(client, queued["bout_id"])["verdict"] == "PASS"


class Tracker:
    def __init__(self, delay: float):
        self.delay = delay
        self.active = 0
        self.peak = 0
        self.cancelled = []

    def saga(self, bout_id: str):
        tracker = self

        class Saga:
            async def run(self, request):
                tracker.active += 1
                tracker.peak = max(tracker.peak, tracker.active)
                try:
                    await asyncio.sleep(tracker.delay)
                except asyncio.CancelledError:
                    tracker.cancelled.append(bout_id)
                    raise
                finally:
                    tracker.active -= 1
                return request.pr_number

        return Saga()


def pr(number: int, installation: str = "a"):
    return bout_requested().model_copy(update={"pr_number": number, "installation": installation})


def run_jobs(tracker: Tracker, submit, workers: int = 4, per_installation: int = 2) -> BoutRunner:
    async def scenario():
        runner = BoutRunner(tracker, workers, per_installation)
        await runner.start()
        await submit(runner)
        await runner.drain()
        await runner.stop()
        return runner

    return asyncio.run(scenario())


def test_a_new_push_supersedes_the_running_bout():
    tracker = Tracker(delay=0.3)
    ids = []

    async def submit(runner):
        ids.append(runner.submit(pr(1)))
        await asyncio.sleep(0.05)
        ids.append(runner.submit(pr(1)))

    runner = run_jobs(tracker, submit)
    assert tracker.cancelled == [ids[0]]
    assert list(runner.outcomes) == [ids[1]]


def test_queued_bouts_for_an_old_commit_are_skipped():
    tracker = Tracker(delay=0.01)
    ids = []

    async def submit(runner):
        ids.append(runner.submit(pr(1)))
        ids.append(runner.submit(pr(1)))

    runner = run_jobs(tracker, submit)
    assert runner.skipped == [ids[0]]
    assert len(runner.outcomes) == 1


def test_installations_get_their_own_bulkhead():
    tracker = Tracker(delay=0.1)

    async def submit(runner):
        for number in range(1, 5):
            runner.submit(pr(number, installation="busy"))
        runner.submit(pr(9, installation="quiet"))

    runner = run_jobs(tracker, submit, workers=4, per_installation=1)
    assert len(runner.outcomes) == 5
    assert tracker.peak == 2
