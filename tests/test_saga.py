import asyncio
import json

from sparring.domain.bout import BoutState
from sparring.domain.model import Verdict


class BrokenRuntime:
    name = "broken"

    async def start(self, workspace, manifest):
        raise RuntimeError("the container runtime is down")


class SlowRuntime:
    name = "slow"

    async def start(self, workspace, manifest):
        await asyncio.sleep(60)


def event_names(container, bout_id):
    return [record.name for record in container.store.read_stream(bout_id)]


def check_run(container, pr_number):
    return json.loads((container.settings.out_dir / f"local-invoicely-pr{pr_number}" / "check.json").read_text())


def test_a_failed_step_compensates_and_fails_closed(container):
    container.runtime = BrokenRuntime()
    request = container.scm.scenario("02-admin-export").request()
    outcome = asyncio.run(container.saga().run(request))
    assert outcome.verdict is Verdict.INCONCLUSIVE
    assert outcome.conclusion == "failure"
    names = event_names(container, outcome.bout_id)
    assert names[-2:] == ["BoutCompensated", "VerdictIssued"]
    compensated = container.store.read_stream(outcome.bout_id)[-2].data
    assert compensated["failed_step"] == "sandbox"
    assert "the container runtime is down" in compensated["reason"]
    assert check_run(container, 42)["conclusion"] == "failure"
    assert not (container.settings.workspaces / outcome.bout_id).exists()


def test_a_hung_step_times_out(container):
    container.settings = container.settings.with_(step_timeout=0.2)
    container.runtime = SlowRuntime()
    outcome = asyncio.run(container.saga().run(container.scm.scenario("02-admin-export").request()))
    assert outcome.verdict is Verdict.INCONCLUSIVE
    reason = container.store.read_stream(outcome.bout_id)[-2].data["reason"]
    assert reason == "TimeoutError: no result in time during sandbox"


def test_a_superseded_bout_is_cancelled_and_cleans_up(container):
    container.runtime = SlowRuntime()
    saga = container.saga()

    async def scenario():
        task = asyncio.create_task(saga.run(container.scm.scenario("02-admin-export").request()))
        await asyncio.sleep(0.3)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())
    assert saga.bout.state is BoutState.CANCELLED
    assert event_names(container, saga.id)[-1] == "BoutCancelled"
    assert check_run(container, 42)["conclusion"] == "cancelled"
    assert not saga.workdir.exists()
