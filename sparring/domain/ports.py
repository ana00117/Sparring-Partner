"""Ports the domain depends on. Adapters live outside the domain package and import from here, never the reverse."""

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .events import BoutRequested
from .manifest import Manifest
from .model import AttackRequest, AttackResponse, World


class Sandbox(Protocol):
    id: str
    runtime: str
    egress: str
    world: World

    async def send(self, request: AttackRequest) -> AttackResponse: ...

    async def close(self) -> None: ...


class SandboxRuntime(Protocol):
    name: str

    async def start(self, workspace: Path, manifest: Manifest) -> Sandbox: ...


@dataclass(frozen=True)
class Checkout:
    base: Path
    head: Path


class Scm(Protocol):
    async def checkout(self, request: BoutRequested, into: Path) -> Checkout: ...

    async def start_check(self, request: BoutRequested) -> str: ...

    async def complete_check(
        self, request: BoutRequested, check_id: str, conclusion: str, title: str, summary: str
    ) -> None: ...

    async def post_comment(self, request: BoutRequested, body: str) -> None: ...


@dataclass(frozen=True)
class LlmResult:
    data: dict
    input_tokens: int
    output_tokens: int
    model: str


class LlmRefusal(Exception):
    pass


class LlmUnavailable(Exception):
    pass


class LlmProvider(Protocol):
    name: str

    async def complete_json(self, system: str, prompt: str, schema: dict) -> LlmResult: ...


@dataclass(frozen=True)
class Decision:
    verdict: str
    conclusion: str
    reasons: tuple[str, ...]


class PolicyEngine(Protocol):
    name: str
    version: str

    def decide(self, document: dict) -> Decision: ...
