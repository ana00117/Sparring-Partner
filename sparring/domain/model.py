from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Value(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AuthorKind(StrEnum):
    HUMAN = "human"
    AGENT = "agent"


class Verdict(StrEnum):
    PASS = "PASS"
    FIXED = "FIXED"
    BLOCKED = "BLOCKED"
    INCONCLUSIVE = "INCONCLUSIVE"


class Param(Value):
    name: str
    location: str
    type: str


class Route(Value):
    method: str
    path: str
    handler: str
    file: str
    line: int
    end_line: int
    params: tuple[Param, ...] = ()

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"

    def param(self, name: str) -> Param | None:
        return next((p for p in self.params if p.name == name), None)


class Lead(Value):
    rule: str
    cwe: str
    file: str
    line: int
    handler: str | None
    message: str


class Identity(Value):
    token: str
    tenant: str
    role: str


class World(Value):
    """Synthetic data seeded into a sandbox: who can log in, and which canary tokens each tenant owns."""

    nonce: str
    identities: dict[str, Identity]
    canaries: dict[str, tuple[str, ...]]

    def tenant_of(self, identity: str) -> str | None:
        found = self.identities.get(identity)
        return found.tenant if found else None

    def foreign_canaries(self, identity: str, text: str) -> tuple[str, ...]:
        own = self.tenant_of(identity)
        return tuple(
            token for tenant, tokens in self.canaries.items() if tenant != own for token in tokens if token in text
        )

    def member_of(self, tenant: str) -> str | None:
        members = [n for n, i in self.identities.items() if i.tenant == tenant]
        plain = [n for n in members if self.identities[n].role != "admin"]
        return (plain or members or [None])[0]

    def with_role(self, role: str) -> str | None:
        return next((n for n, i in self.identities.items() if i.role == role), None)


class Hypothesis(Value):
    id: str
    strategy: str
    route: Route
    param: str | None = None
    score: int = 0
    leads: tuple[str, ...] = ()


class AttackRequest(Value):
    method: str
    path: str
    identity: str
    query: dict[str, str] = Field(default_factory=dict)
    body: dict | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    source: str = "library"

    def describe(self) -> str:
        query = "&".join(f"{k}={v}" for k, v in self.query.items())
        target = f"{self.path}?{query}" if query else self.path
        headers = "".join(f" with {k}: {v}" for k, v in self.headers.items())
        return f"{self.method} {target} as {self.identity}{headers}"


class AttackResponse(Value):
    status: int
    body: str
    elapsed_ms: float


class Proof(Value):
    oracle: str
    nonce: str
    detail: str
    leaked: tuple[str, ...] = ()


class ControlProbe(Value):
    request: AttackRequest
    expect_canary_of: str | None = None


class Finding(Value):
    id: str
    hypothesis_id: str
    strategy: str
    cwe: str
    title: str
    severity: str
    route: Route
    exploit: AttackRequest
    proof: Proof
    variants: tuple[AttackRequest, ...] = ()
    control: ControlProbe | None = None
    excerpt: str = ""


class FileEdit(Value):
    path: str
    old: str
    new: str


class Patch(Value):
    finding_id: str
    round: int
    author: str
    approach: str
    edits: tuple[FileEdit, ...]


class StepResult(Value):
    step: str
    ok: bool
    detail: str


class RegressionTest(Value):
    finding_id: str
    path: str
    framework: str
    source: str
    failed_before: bool
    passed_after: bool

    @property
    def ratcheted(self) -> bool:
        return self.failed_before and self.passed_after
