import asyncio
import os
import sys
from dataclasses import dataclass
from pathlib import Path

import sparring

PACKAGE_ROOT = str(Path(sparring.__file__).resolve().parent.parent)
PASSED, FAILED, NO_TESTS = 0, 1, 5


@dataclass(frozen=True)
class PytestOutcome:
    exit_code: int
    output: str

    @property
    def passed(self) -> bool:
        return self.exit_code == PASSED

    @property
    def failed(self) -> bool:
        return self.exit_code == FAILED

    def tail(self, lines: int = 15) -> str:
        return "\n".join(self.output.strip().splitlines()[-lines:])


def _clean_env() -> dict[str, str]:
    keep = {"PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP"}
    env = {k: v for k, v in os.environ.items() if k in keep}
    env["PYTHONPATH"] = PACKAGE_ROOT
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


async def run_pytest(workspace: Path, target: str, timeout: float = 120.0) -> PytestOutcome:
    """Run pytest in a child process with a scrubbed environment: no API keys, no tokens, no network."""
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        "-p",
        "sparring.sandbox.pytest_guard",
        target,
    ]
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=workspace,
        env=_clean_env(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        output, _ = await asyncio.wait_for(process.communicate(), timeout)
    except (TimeoutError, asyncio.CancelledError):
        process.kill()
        await process.wait()
        raise
    return PytestOutcome(process.returncode, output.decode(errors="replace"))
