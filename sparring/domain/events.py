from typing import ClassVar

from pydantic import BaseModel, ConfigDict

from .model import (
    AttackRequest,
    AuthorKind,
    Finding,
    Hypothesis,
    Lead,
    Patch,
    RegressionTest,
    Route,
    StepResult,
    Verdict,
)

REGISTRY: dict[str, type["DomainEvent"]] = {}


class DomainEvent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: ClassVar[str] = ""
    version: ClassVar[int] = 1

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        cls.name = cls.__name__
        REGISTRY[cls.type_key()] = cls

    @classmethod
    def type_key(cls) -> str:
        return f"{cls.__name__}.v{cls.version}"


def parse_event(type_key: str, data: dict) -> DomainEvent:
    try:
        return REGISTRY[type_key].model_validate(data)
    except KeyError:
        raise ValueError(f"unknown event type {type_key}") from None


class BoutRequested(DomainEvent):
    repo: str
    pr_number: int
    head_ref: str
    head_sha: str
    base_sha: str
    title: str
    author: str
    author_kind: AuthorKind
    installation: str
    max_rounds: int = 3


class ReconCompleted(DomainEvent):
    changed_files: tuple[str, ...]
    routes: tuple[Route, ...]
    hypotheses: tuple[Hypothesis, ...]
    leads: tuple[Lead, ...]
    skipped: bool
    reason: str = ""


class SandboxReady(DomainEvent):
    sandbox_id: str
    runtime: str
    purpose: str
    egress: str
    nonce: str
    identities: tuple[str, ...]


class AttackAttempted(DomainEvent):
    hypothesis_id: str
    strategy: str
    request: AttackRequest
    status: int
    rejected: str = ""


class ExploitConfirmed(DomainEvent):
    finding: Finding


class AttackRoundCompleted(DomainEvent):
    attempts: int
    confirmed: int
    exhausted: bool


class PatchProposed(DomainEvent):
    patch: Patch
    diff: str
    diff_hash: str


class PatchVerified(DomainEvent):
    finding_id: str
    round: int
    steps: tuple[StepResult, ...]


class PatchRejected(DomainEvent):
    finding_id: str
    round: int
    failed_step: str
    reason: str
    steps: tuple[StepResult, ...]


class FindingEscalated(DomainEvent):
    finding_id: str
    rounds: int
    reason: str


class RegressionTestSynthesized(DomainEvent):
    test: RegressionTest


class VerdictIssued(DomainEvent):
    verdict: Verdict
    conclusion: str
    reasons: tuple[str, ...]
    policy_engine: str
    policy_version: str
    attestation_digest: str
    suggested_patch: str = ""


class AgentCallRecorded(DomainEvent):
    purpose: str
    outcome: str
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0


class SandboxTornDown(DomainEvent):
    sandbox_id: str
    reason: str


class BoutCompensated(DomainEvent):
    reason: str
    failed_step: str


class BoutCancelled(DomainEvent):
    reason: str
