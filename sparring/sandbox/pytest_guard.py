"""Pytest plugin loaded into every test run Sparring Partner starts, so repo tests and regression tests run with
the same deny-all egress as the sandbox."""

from sparring.sandbox.egress import install


def pytest_configure(config):
    install(always=True)
