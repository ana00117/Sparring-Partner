import asyncio

import pytest
from helpers import SCENARIOS, make_settings

from sparring.container import build
from sparring.demo import run_scenario


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path / "data")


@pytest.fixture
def container(settings):
    services = build(settings, llm=None)
    yield services
    services.close()


@pytest.fixture(scope="session")
def bouts(tmp_path_factory):
    """Every scenario run once through the whole pipeline, shared by the end-to-end tests."""
    services = build(make_settings(tmp_path_factory.mktemp("bouts")), llm=None)
    runs = {scenario: asyncio.run(run_scenario(services, scenario)) for scenario in SCENARIOS}
    yield services, runs
    services.close()
