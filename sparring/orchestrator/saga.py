"""The bout saga. One coroutine drives a bout through recon, attack, fix, verify, ratchet and verdict.

Every state change is an event, validated by the Bout aggregate before it is appended. Each step that acquires
something (a sandbox, a workspace, a pending check run) registers how to undo it, so a failure, a timeout or a
superseding push ends in compensation instead of an orphaned sandbox and a check stuck at pending.
"""

import asyncio
import contextlib
import hashlib
import logging
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from sparring.blue.agent import BlueAgent, PriorAttempt
from sparring.domain import events as ev
from sparring.domain.bout import TERMINAL, Bout
from sparring.domain.manifest import Manifest, load_manifest
from sparring.domain.model import Finding, StepResult, Verdict
from sparring.domain.ports import Sandbox
from sparring.gateway.gateway import Budget, ToolGateway
from sparring.llm.gateway import LlmCall
from sparring.policy.attest import envelope_digest
from sparring.policy.report import FindingReport, Report, render_comment, summary
from sparring.red.agent import RedAgent
from sparring.red.strategies import AttackContext
from sparring.verify.pipeline import Trial, VerifierDeps
from sparring.workspace import PatchError, apply_edits, fork, unified_diff

log = logging.getLogger(__name__)


def new_bout_id() -> str:
    return f"bout-{uuid.uuid4().hex[:12]}"


@dataclass
class BoutOutcome:
    bout_id: str
    verdict: Verdict
    conclusion: str
    reasons: tuple[str, ...]
    comment: str = ""
    attestation: dict = field(default_factory=dict)
    findings: list[FindingReport] = field(default_factory=list)
    suggested_patch: str = ""


class BoutSaga:
    def __init__(self, services, bout_id: str | None = None):
        self.s = services
        self.settings = services.settings
        self.bout = Bout(bout_id or new_bout_id())
        self.workdir = self.settings.workspaces / self.bout.id
        self._sandboxes: dict[str, Sandbox] = {}
        self._step = "request"
        self._check_id: str | None = None
        self._reports: dict[str, FindingReport] = {}
        self._recon: ev.ReconCompleted | None = None
        self._attempts = 0
        self._exhausted = False

    @property
    def id(self) -> str:
        return self.bout.id

    async def record(self, event: ev.DomainEvent) -> None:
        version = self.bout.version
        self.bout.apply(event)
        self.s.store.append(self.bout.id, version, [event], {"actor": "orchestrator", "step": self._step})
        await self.s.relay.drain()

    async def run(self, request: ev.BoutRequested) -> BoutOutcome:
        try:
            async with asyncio.timeout(self.settings.bout_timeout):
                await self.record(request)
                self._step = "check run"
                self._check_id = await self.s.scm.start_check(request)
                return await self._fight(request)
        except asyncio.CancelledError:
            await asyncio.shield(self._cancel(request, "superseded by a newer push"))
            raise
        except Exception as exc:
            reason = f"no result in time during {self._step}" if isinstance(exc, TimeoutError) else str(exc)
            log.exception("bout %s failed during %s", self.bout.id, self._step)
            return await self._fail(request, f"{type(exc).__name__}: {reason}")
        finally:
            await self._release_sandboxes("compensation")
            if not self.settings.keep_workspaces:
                shutil.rmtree(self.workdir, ignore_errors=True)

    async def _fight(self, request: ev.BoutRequested) -> BoutOutcome:
        self._step = "checkout"
        checkout = await self.s.scm.checkout(request, self.workdir)
        manifest = load_manifest(checkout.head)

        self._step = "recon"
        recon = self.s.recon.run(checkout.base, checkout.head, manifest)
        self._recon = recon
        await self.record(recon)
        if recon.skipped:
            return await self._judge(request, manifest, findings=[], suggested="")

        llm = self.s.llm.session(self.settings.token_budget, self._record_llm_call)
        budget = Budget(self.settings.max_requests)

        self._step = "sandbox"
        async with asyncio.timeout(self.settings.step_timeout):
            sandbox = await self.s.runtime.start(checkout.head, manifest)
        self._sandboxes[sandbox.id] = sandbox
        await self.record(self._sandbox_ready(sandbox, "attack the PR head"))

        self._step = "attack"
        red = RedAgent(self.s.strategies, self.s.oracle, llm)
        gateway = ToolGateway(sandbox, recon.routes, budget)
        result = await red.attack(
            recon.hypotheses, gateway, AttackContext(sandbox.world, manifest), checkout.head, self.record
        )
        self._attempts, self._exhausted = result.attempts, result.exhausted
        await self.record(
            ev.AttackRoundCompleted(
                attempts=result.attempts, confirmed=len(result.findings), exhausted=result.exhausted
            )
        )
        await self._release(sandbox, "attack round finished")

        current = fork(checkout.head, self.workdir / "patched")
        blue = BlueAgent(self.s.fixers, llm)
        editable = sorted(
            {name for name in recon.changed_files if name.startswith(f"{manifest.package}/") and name.endswith(".py")}
        )
        for finding in result.findings:
            self._step = f"fix {finding.id}"
            current = await self._fix(finding, blue, current, manifest, budget, editable, request.max_rounds)

        fixed = [r.finding for r in self._reports.values() if r.status == "fixed"]
        if fixed:
            self._step = "ratchet"
            vulnerable = fork(checkout.head, self.workdir / "ratchet-base")
            for finding in fixed:
                test = await self.s.ratchet.synthesize(finding, manifest, vulnerable, current)
                self._reports[finding.id].test = test
                await self.record(ev.RegressionTestSynthesized(test=test))

        suggested = unified_diff(checkout.head, current) if fixed else ""
        return await self._judge(request, manifest, findings=result.findings, suggested=suggested)

    async def _fix(
        self,
        finding: Finding,
        blue: BlueAgent,
        current: Path,
        manifest: Manifest,
        budget: Budget,
        editable: list[str],
        max_rounds: int,
    ) -> Path:
        report = self._reports.setdefault(finding.id, FindingReport(finding=finding, status="open", rounds=0))
        allowed = set(editable) | {finding.route.file}
        history: list[PriorAttempt] = []
        for round_ in range(1, max_rounds + 1):
            patch = await blue.propose(finding, current, manifest, round_, history, sorted(allowed))
            if patch is None:
                reason = "the blue agent has no candidate fix for this code shape"
                if history:
                    reason = f"the blue agent ran out of candidate fixes after {len(history)} rejected patch(es)"
                break
            candidate = fork(current, self.workdir / f"{finding.id.lower()}-round{round_}")
            try:
                apply_edits(candidate, patch.edits)
                diff, results = unified_diff(current, candidate), None
            except PatchError as exc:
                diff, results = "", [StepResult(step="apply", ok=False, detail=str(exc))]
            await self.record(
                ev.PatchProposed(patch=patch, diff=diff, diff_hash=hashlib.sha256(diff.encode()).hexdigest())
            )
            report.rounds = round_
            if results is None:
                trial = Trial(finding, patch, current, candidate, manifest, allowed)
                deps = VerifierDeps(
                    self.s.runtime, self.s.oracle, self._recon.routes, budget, self.record, self.settings.test_timeout
                )
                results = await self.s.verifier.verify(trial, deps)
            failed = next((r for r in results if not r.ok), None)
            if failed is None:
                await self.record(ev.PatchVerified(finding_id=finding.id, round=round_, steps=tuple(results)))
                report.status = "fixed"
                return candidate
            await self.record(
                ev.PatchRejected(
                    finding_id=finding.id,
                    round=round_,
                    failed_step=failed.step,
                    reason=failed.detail,
                    steps=tuple(results),
                )
            )
            report.last_reason = f"{failed.step}: {failed.detail}"
            history.append(PriorAttempt(patch.author, patch.approach, report.last_reason))
        else:
            reason = f"no patch survived {max_rounds} round(s) of re-attack"
        await self.record(ev.FindingEscalated(finding_id=finding.id, rounds=len(history), reason=reason))
        report.status = "escalated"
        report.last_reason = report.last_reason or reason
        return current

    async def _judge(
        self, request: ev.BoutRequested, manifest: Manifest, findings: list[Finding], suggested: str
    ) -> BoutOutcome:
        self._step = "verdict"
        recon = self._recon
        document = {
            "bout": {
                "status": "completed",
                "coverage": "partial" if self._exhausted else "complete",
                "author_kind": request.author_kind.value,
                "skipped": bool(recon and recon.skipped),
            },
            "findings": [
                {
                    "id": f.id,
                    "cwe": f.cwe,
                    "status": self._reports[f.id].status,
                    "ratcheted": bool(self._reports[f.id].test and self._reports[f.id].test.ratcheted),
                }
                for f in findings
            ],
            "config": manifest.policy.model_dump(),
        }
        return await self._decide(request, document, suggested)

    async def _decide(self, request: ev.BoutRequested, document: dict, suggested: str) -> BoutOutcome:
        policy = self.s.policy
        decision = policy.decide(document)
        verdict = Verdict(decision.verdict)
        reports = list(self._reports.values())
        envelope = self.s.attestor.attest(
            subject=f"{request.repo}#{request.pr_number}",
            commit=request.head_sha,
            predicate=self._predicate(request, decision, reports, f"{policy.name}@{policy.version}"),
        )
        digest = envelope_digest(envelope)
        report = Report(
            verdict=decision.verdict,
            conclusion=decision.conclusion,
            reasons=decision.reasons,
            policy=f"gate.rego {policy.version} via {policy.name}",
            attestation_digest=digest,
            findings=reports,
            unproven_leads=self._unproven_leads(),
            attacked_routes=[r.key for r in self._recon.routes] if self._recon else [],
            attempts=self._attempts,
            suggested_patch=suggested,
        )
        await self.record(
            ev.VerdictIssued(
                verdict=verdict,
                conclusion=decision.conclusion,
                reasons=decision.reasons,
                policy_engine=policy.name,
                policy_version=policy.version,
                attestation_digest=digest,
                suggested_patch=suggested,
            )
        )
        comment = render_comment(report)
        await self._publish(request, decision.conclusion, report.title, summary(report), comment)
        return BoutOutcome(
            self.bout.id, verdict, decision.conclusion, decision.reasons, comment, envelope, reports, suggested
        )

    async def _publish(self, request: ev.BoutRequested, conclusion: str, title: str, text: str, comment: str) -> None:
        self._step = "publish"
        try:
            if self._check_id:
                await self.s.scm.complete_check(request, self._check_id, conclusion, title, text)
            await self.s.scm.post_comment(request, comment)
        except Exception:
            log.exception("bout %s: verdict recorded but the SCM update failed", self.bout.id)

    def _predicate(self, request: ev.BoutRequested, decision, reports: list[FindingReport], policy: str) -> dict:
        return {
            "bout": self.bout.id,
            "repository": request.repo,
            "pullRequest": request.pr_number,
            "verdict": decision.verdict,
            "conclusion": decision.conclusion,
            "policy": policy,
            "runtime": self.s.runtime.name,
            "attackedRoutes": [r.key for r in self._recon.routes] if self._recon else [],
            "attempts": self._attempts,
            "findings": [
                {
                    "id": r.finding.id,
                    "cwe": r.finding.cwe,
                    "route": r.finding.route.key,
                    "oracle": r.finding.proof.oracle,
                    "status": r.status,
                    "variantsReplayed": len(r.finding.variants),
                    "regressionTest": r.test.path if r.test and r.test.ratcheted else None,
                }
                for r in reports
            ],
            "eventLogHead": self.s.store.head_hash(),
        }

    def _unproven_leads(self):
        if not self._recon:
            return []
        by_id = {h.id: h for h in self._recon.hypotheses}
        proven = {lead for r in self._reports.values() for lead in by_id[r.finding.hypothesis_id].leads}
        return [lead for lead in self._recon.leads if f"{lead.rule}@{lead.file}:{lead.line}" not in proven]

    async def _fail(self, request: ev.BoutRequested, reason: str) -> BoutOutcome:
        if self.bout.state in TERMINAL:
            return BoutOutcome(self.bout.id, self.bout.verdict, "unknown", (reason,))
        await self._release_sandboxes("compensation")
        if self.bout.version == 0:
            await self.record(request)
        await self.record(ev.BoutCompensated(reason=reason, failed_step=self._step))
        config = {"fail_mode": "closed", "auto_commit": False, "require_ratchet": True}
        with contextlib.suppress(FileNotFoundError, ValueError, KeyError):
            config = load_manifest(self.workdir / "head").policy.model_dump()
        document = {
            "bout": {
                "status": "inconclusive",
                "coverage": "partial",
                "author_kind": request.author_kind.value,
                "skipped": False,
            },
            "findings": [],
            "config": config,
        }
        return await self._decide(request, document, "")

    async def _cancel(self, request: ev.BoutRequested, reason: str) -> None:
        await self._release_sandboxes("superseded")
        if self.bout.state in TERMINAL or self.bout.version == 0:
            return
        await self.record(ev.BoutCancelled(reason=reason))
        if self._check_id:
            try:
                await self.s.scm.complete_check(request, self._check_id, "cancelled", "Superseded", reason)
            except Exception:
                log.exception("bout %s: could not cancel the check run", self.bout.id)

    async def _record_llm_call(self, call: LlmCall) -> None:
        await self.record(
            ev.AgentCallRecorded(
                purpose=call.purpose,
                outcome=call.outcome,
                model=call.model,
                input_tokens=call.input_tokens,
                output_tokens=call.output_tokens,
            )
        )

    def _sandbox_ready(self, sandbox: Sandbox, purpose: str) -> ev.SandboxReady:
        return ev.SandboxReady(
            sandbox_id=sandbox.id,
            runtime=sandbox.runtime,
            purpose=purpose,
            egress=sandbox.egress,
            nonce=sandbox.world.nonce,
            identities=tuple(sandbox.world.identities),
        )

    async def _release(self, sandbox: Sandbox, reason: str) -> None:
        self._sandboxes.pop(sandbox.id, None)
        await sandbox.close()
        if self.bout.version:
            await self.record(ev.SandboxTornDown(sandbox_id=sandbox.id, reason=reason))

    async def _release_sandboxes(self, reason: str) -> None:
        for sandbox in list(self._sandboxes.values()):
            try:
                await self._release(sandbox, reason)
            except Exception:
                log.exception("could not tear down %s", sandbox.id)
