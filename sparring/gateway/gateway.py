import re
from dataclasses import dataclass, field

from sparring.domain.model import AttackRequest, AttackResponse, Route
from sparring.domain.ports import Sandbox

ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}
RESERVED_HEADERS = {"host", "authorization", "cookie", "x-forwarded-for", "x-forwarded-host"}
MAX_BODY_BYTES = 4096


class ScopeViolation(Exception):
    pass


class BudgetExhausted(Exception):
    pass


@dataclass
class Budget:
    limit: int
    used: int = 0

    def spend(self) -> None:
        if self.used >= self.limit:
            raise BudgetExhausted(f"request budget of {self.limit} is spent")
        self.used += 1


@dataclass
class ToolCall:
    request: AttackRequest
    status: int | None
    rejected: str = ""


@dataclass
class ToolGateway:
    """Protection proxy: the only path from an agent to a sandbox.

    Scope, identities, headers and budget are enforced here in code, so a prompt-injected agent can ask for
    anything and still only reach the routes this diff can reach, inside this bout's sandbox.
    """

    sandbox: Sandbox
    routes: tuple[Route, ...]
    budget: Budget
    calls: list[ToolCall] = field(default_factory=list)

    def __post_init__(self):
        self._scope = [(r.method, _template_regex(r.path)) for r in self.routes]

    async def send(self, request: AttackRequest) -> AttackResponse:
        try:
            self._check(request)
        except ScopeViolation as exc:
            self.calls.append(ToolCall(request, None, str(exc)))
            raise
        self.budget.spend()
        response = await self.sandbox.send(request)
        self.calls.append(ToolCall(request, response.status))
        return response

    def _check(self, request: AttackRequest) -> None:
        if request.method not in ALLOWED_METHODS:
            raise ScopeViolation(f"method {request.method} is not allowed")
        path = request.path
        if not path.startswith("/") or "://" in path or "\\" in path or ".." in path.split("/"):
            raise ScopeViolation(f"path {path!r} is not a plain in-scope path")
        if request.identity != "anonymous" and request.identity not in self.sandbox.world.identities:
            raise ScopeViolation(f"unknown identity {request.identity!r}")
        if RESERVED_HEADERS.intersection(h.lower() for h in request.headers):
            raise ScopeViolation("agents may not set host, auth or cookie headers")
        if request.body is not None and len(str(request.body)) > MAX_BODY_BYTES:
            raise ScopeViolation("request body is too large")
        if not any(method == request.method and pattern.fullmatch(path) for method, pattern in self._scope):
            raise ScopeViolation(f"{request.method} {path} is outside the routes this diff can reach")


def _template_regex(template: str) -> re.Pattern:
    parts = re.split(r"({\w+(?::\w+)?})", template)
    return re.compile("".join("[^/]+" if p.startswith("{") else re.escape(p) for p in parts if p))
