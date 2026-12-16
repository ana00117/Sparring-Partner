"""Patch verification as a chain of responsibility: cheap static checks first, then rebuild and re-attack, then
the repo's own tests. The first failing step ends the chain and becomes the rejection reason."""

from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from sparring.blue.rules import check_patch
from sparring.domain.events import SandboxReady, SandboxTornDown
from sparring.domain.manifest import Manifest
from sparring.domain.model import Finding, Patch, Route, StepResult
from sparring.domain.ports import Sandbox, SandboxRuntime
from sparring.gateway.gateway import Budget, ToolGateway
from sparring.oracle.oracles import OracleChain, control_holds
from sparring.ratchet.runner import NO_TESTS, run_pytest
from sparring.recon.leads import find_leads
from sparring.recon.routes import extract_routes


@dataclass
class Trial:
    finding: Finding
    patch: Patch
    before: Path
    after: Path
    manifest: Manifest
    allowed_files: set[str]
    sandbox: Sandbox | None = None
    gateway: ToolGateway | None = None
    results: list[StepResult] = field(default_factory=list)


@dataclass
class VerifierDeps:
    runtime: SandboxRuntime
    oracle: OracleChain
    routes: tuple[Route, ...]
    budget: Budget
    record: Callable[..., Awaitable[None]]
    test_timeout: float = 120.0


class Step(ABC):
    name: str

    @abstractmethod
    async def run(self, trial: Trial, deps: VerifierDeps) -> StepResult: ...

    def ok(self, detail: str) -> StepResult:
        return StepResult(step=self.name, ok=True, detail=detail)

    def fail(self, detail: str) -> StepResult:
        return StepResult(step=self.name, ok=False, detail=detail)


class PatchRules(Step):
    name = "patch rules"

    async def run(self, trial: Trial, deps: VerifierDeps) -> StepResult:
        problems = check_patch(trial.patch, trial.allowed_files, trial.manifest.tests)
        return self.fail("; ".join(problems)) if problems else self.ok("inside the blast radius, no risky additions")


class StaticRescan(Step):
    name = "static rescan"

    async def run(self, trial: Trial, deps: VerifierDeps) -> StepResult:
        added: list[str] = []
        for name in {edit.path for edit in trial.patch.edits}:
            before = self._leads(trial.before / name, name, trial.manifest)
            after = self._leads(trial.after / name, name, trial.manifest)
            added += list((after - before).elements())
        if added:
            return self.fail(f"the patch introduces new static leads: {', '.join(sorted(set(added)))}")
        return self.ok("no new static leads")

    @staticmethod
    def _leads(path: Path, name: str, manifest: Manifest) -> Counter:
        if not path.is_file() or not name.endswith(".py"):
            return Counter()
        source = path.read_text()
        lines = set(range(1, source.count("\n") + 2))
        leads = find_leads(source, name, lines, manifest, extract_routes(source, name))
        return Counter(f"{lead.rule} in {lead.handler}" for lead in leads)


class Rebuild(Step):
    name = "rebuild"

    async def run(self, trial: Trial, deps: VerifierDeps) -> StepResult:
        try:
            trial.sandbox = await deps.runtime.start(trial.after, trial.manifest)
        except Exception as exc:
            return self.fail(f"patched build failed to boot: {exc}")
        sandbox = trial.sandbox
        await deps.record(
            SandboxReady(
                sandbox_id=sandbox.id,
                runtime=sandbox.runtime,
                purpose=f"verify {trial.finding.id} round {trial.patch.round}",
                egress=sandbox.egress,
                nonce=sandbox.world.nonce,
                identities=tuple(sandbox.world.identities),
            )
        )
        trial.gateway = ToolGateway(sandbox, deps.routes, deps.budget)
        return self.ok(f"patched build is up in {sandbox.id}")


class ReplayExploit(Step):
    name = "replay exploit"

    async def run(self, trial: Trial, deps: VerifierDeps) -> StepResult:
        exploit = trial.finding.exploit
        response = await trial.gateway.send(exploit)
        proof = deps.oracle.judge(exploit, response, trial.sandbox.world, trial.manifest)
        if proof:
            return self.fail(f"the exact exploit still works: {proof.detail}")
        return self.ok(f"{exploit.describe()} now returns {response.status} and the oracle stays silent")


class ReplayVariants(Step):
    name = "bypass variants"

    async def run(self, trial: Trial, deps: VerifierDeps) -> StepResult:
        variants = trial.finding.variants
        for index, variant in enumerate(variants, start=1):
            response = await trial.gateway.send(variant)
            proof = deps.oracle.judge(variant, response, trial.sandbox.world, trial.manifest)
            if proof:
                return self.fail(f"variant {index} of {len(variants)} bypassed the patch: {variant.describe()}")
        if not variants:
            return self.ok("no confirmed variants to replay")
        return self.ok(f"all {len(variants)} bypass variants are blocked")


class ControlStillWorks(Step):
    name = "legitimate use"

    async def run(self, trial: Trial, deps: VerifierDeps) -> StepResult:
        probe = trial.finding.control
        if probe is None:
            return self.ok("no control request for this finding")
        response = await trial.gateway.send(probe.request)
        if not control_holds(probe, response, trial.sandbox.world):
            return self.fail(f"the legitimate request broke: {probe.request.describe()} returned {response.status}")
        return self.ok(f"{probe.request.describe()} still works")


class RepoTests(Step):
    name = "repo tests"

    async def run(self, trial: Trial, deps: VerifierDeps) -> StepResult:
        outcome = await run_pytest(trial.after, trial.manifest.tests, deps.test_timeout)
        if outcome.passed or outcome.exit_code == NO_TESTS:
            return self.ok(outcome.tail(1) or "no tests collected")
        return self.fail(f"the test suite fails with the patch:\n{outcome.tail()}")


class VerificationPipeline:
    def __init__(self, steps: list[Step] | None = None):
        self.steps = steps or [
            PatchRules(),
            StaticRescan(),
            Rebuild(),
            ReplayExploit(),
            ReplayVariants(),
            ControlStillWorks(),
            RepoTests(),
        ]

    async def verify(self, trial: Trial, deps: VerifierDeps) -> list[StepResult]:
        try:
            for step in self.steps:
                result = await step.run(trial, deps)
                trial.results.append(result)
                if not result.ok:
                    break
        finally:
            if trial.sandbox is not None:
                await trial.sandbox.close()
                await deps.record(SandboxTornDown(sandbox_id=trial.sandbox.id, reason="verification finished"))
        return trial.results
