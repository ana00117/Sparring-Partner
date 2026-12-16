"""Deny-all egress for code running inside a sandbox.

The in-process runtime marks sandboxed work with a context variable, and a process-wide audit hook refuses
network and process-spawning calls while it is set. Audit hooks are a tripwire, not a kernel boundary: the
production runtime is gVisor with a deny-all network policy (ADR 5). This keeps the demo honest offline.
"""

import contextvars
import sys
from contextlib import contextmanager

BLOCKED_EVENTS = frozenset(
    {
        "socket.connect",
        "socket.getaddrinfo",
        "socket.sendto",
        "socket.sendmsg",
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.spawn",
    }
)

_active: contextvars.ContextVar[str | None] = contextvars.ContextVar("sparring_sandbox", default=None)
_state = {"installed": False, "always": False}


class EgressDenied(PermissionError):
    pass


def _audit(event: str, args: tuple) -> None:
    if event in BLOCKED_EVENTS and (_state["always"] or _active.get() is not None):
        raise EgressDenied(f"egress denied inside the sandbox ({event})")


def install(always: bool = False) -> None:
    if always:
        _state["always"] = True
    if not _state["installed"]:
        sys.addaudithook(_audit)
        _state["installed"] = True


@contextmanager
def contained(sandbox_id: str):
    install()
    token = _active.set(sandbox_id)
    try:
        yield
    finally:
        _active.reset(token)
