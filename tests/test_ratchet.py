import asyncio
import textwrap

import pytest

from sparring.ratchet.runner import run_pytest

PROBE = textwrap.dedent(
    """
    import os
    import socket

    import pytest


    def test_secrets_are_not_inherited():
        assert "ANTHROPIC_API_KEY" not in os.environ
        assert "GITHUB_TOKEN" not in os.environ


    def test_network_is_denied():
        with pytest.raises(PermissionError, match="egress denied"):
            socket.create_connection(("127.0.0.1", 9), timeout=1)
    """
)


def test_repo_tests_run_without_secrets_or_network(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-not-for-the-target")
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_not_for_the_target")
    (tmp_path / "test_probe.py").write_text(PROBE)
    outcome = asyncio.run(run_pytest(tmp_path, "test_probe.py", timeout=60))
    assert outcome.passed, outcome.tail()


def test_a_hanging_test_is_killed(tmp_path):
    (tmp_path / "test_hang.py").write_text("import time\n\n\ndef test_hang():\n    time.sleep(30)\n")
    with pytest.raises(TimeoutError):
        asyncio.run(run_pytest(tmp_path, "test_hang.py", timeout=1))
