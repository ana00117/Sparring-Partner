from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum

from . import events as ev
from .model import Verdict


class IllegalTransition(Exception):
    pass


class BoutState(StrEnum):
    NEW = "new"
    REQUESTED = "requested"
    RECONNED = "reconned"
    ATTACKING = "attacking"
    FIXING = "fixing"
    VERIFYING = "verifying"
    COMPENSATED = "compensated"
    JUDGED = "judged"
    CANCELLED = "cancelled"


TERMINAL = frozenset({BoutState.JUDGED, BoutState.CANCELLED})


class FindingStatus(StrEnum):
    OPEN = "open"
    VERIFYING = "verifying"
    FIXED = "fixed"
    ESCALATED = "escalated"


@dataclass
class FindingProgress:
    status: FindingStatus = FindingStatus.OPEN
    rounds: int = 0
    ratcheted: bool | None = None


@dataclass
class Bout:
    """The bout aggregate. Every state change goes through apply(), which enforces the transition table."""

    id: str
    state: BoutState = BoutState.NEW
    version: int = 0
    max_rounds: int = 3
    skipped: bool = False
    exhausted: bool = False
    verdict: Verdict | None = None
    findings: dict[str, FindingProgress] = field(default_factory=dict)
    pending: tuple[str, int] | None = None

    @classmethod
    def replay(cls, bout_id: str, history: list[ev.DomainEvent]) -> "Bout":
        bout = cls(bout_id)
        for event in history:
            bout.apply(event)
        return bout

    @property
    def open_findings(self) -> list[str]:
        unresolved = {FindingStatus.OPEN, FindingStatus.VERIFYING}
        return [fid for fid, f in self.findings.items() if f.status in unresolved]

    def can_apply(self, event: ev.DomainEvent) -> bool:
        try:
            self._handler_for(event)(event, dry_run=True)
        except IllegalTransition:
            return False
        return True

    def apply(self, event: ev.DomainEvent) -> None:
        self._handler_for(event)(event, dry_run=False)
        self.version += 1

    def _handler_for(self, event: ev.DomainEvent) -> Callable[..., None]:
        name = _ANY_STATE.get(type(event)) or _TRANSITIONS.get((self.state, type(event)))
        if name is None:
            raise IllegalTransition(f"{event.name} is not allowed in state {self.state}")
        return getattr(self, name)

    @staticmethod
    def _require(condition: bool, message: str) -> None:
        if not condition:
            raise IllegalTransition(message)

    def _stay(self, event: ev.DomainEvent, dry_run: bool) -> None:
        pass

    def _on_teardown(self, event: ev.DomainEvent, dry_run: bool) -> None:
        self._require(self.state is not BoutState.NEW, f"{event.name} needs a started bout")

    def _on_compensated(self, event: ev.BoutCompensated, dry_run: bool) -> None:
        self._require(self.state not in TERMINAL | {BoutState.NEW, BoutState.COMPENSATED}, "nothing to compensate")
        if not dry_run:
            self.state = BoutState.COMPENSATED
            self.pending = None

    def _on_cancelled(self, event: ev.BoutCancelled, dry_run: bool) -> None:
        self._require(self.state not in TERMINAL | {BoutState.NEW}, "bout is not running")
        if not dry_run:
            self.state = BoutState.CANCELLED
            self.pending = None

    def _on_requested(self, event: ev.BoutRequested, dry_run: bool) -> None:
        self._require(event.max_rounds >= 1, "max_rounds must be positive")
        if not dry_run:
            self.max_rounds = event.max_rounds
            self.state = BoutState.REQUESTED

    def _on_recon(self, event: ev.ReconCompleted, dry_run: bool) -> None:
        if not dry_run:
            self.skipped = event.skipped
            self.state = BoutState.RECONNED

    def _on_sandbox_ready(self, event: ev.SandboxReady, dry_run: bool) -> None:
        self._require(not self.skipped, "recon skipped this bout")
        if not dry_run:
            self.state = BoutState.ATTACKING

    def _on_skipped_verdict(self, event: ev.VerdictIssued, dry_run: bool) -> None:
        self._require(self.skipped, "only a skipped bout is judged straight after recon")
        self._require(event.verdict is Verdict.PASS, "a skipped bout can only pass")
        if not dry_run:
            self._judge(event.verdict)

    def _on_exploit(self, event: ev.ExploitConfirmed, dry_run: bool) -> None:
        self._require(event.finding.id not in self.findings, f"duplicate finding {event.finding.id}")
        if not dry_run:
            self.findings[event.finding.id] = FindingProgress()

    def _on_round_completed(self, event: ev.AttackRoundCompleted, dry_run: bool) -> None:
        if not dry_run:
            self.exhausted = event.exhausted
            self.state = BoutState.FIXING

    def _on_patch_proposed(self, event: ev.PatchProposed, dry_run: bool) -> None:
        patch = event.patch
        progress = self.findings.get(patch.finding_id)
        self._require(progress is not None, f"unknown finding {patch.finding_id}")
        self._require(progress.status is FindingStatus.OPEN, f"{patch.finding_id} is not open")
        self._require(patch.round == progress.rounds + 1, "rounds must be consecutive")
        self._require(patch.round <= self.max_rounds, "round budget exhausted")
        if not dry_run:
            progress.rounds = patch.round
            progress.status = FindingStatus.VERIFYING
            self.pending = (patch.finding_id, patch.round)
            self.state = BoutState.VERIFYING

    def _check_pending(self, finding_id: str, round_: int) -> None:
        self._require(self.pending == (finding_id, round_), "result does not match the patch under verification")

    def _on_patch_verified(self, event: ev.PatchVerified, dry_run: bool) -> None:
        self._check_pending(event.finding_id, event.round)
        if not dry_run:
            self.findings[event.finding_id].status = FindingStatus.FIXED
            self._resume_fixing()

    def _on_patch_rejected(self, event: ev.PatchRejected, dry_run: bool) -> None:
        self._check_pending(event.finding_id, event.round)
        if not dry_run:
            self.findings[event.finding_id].status = FindingStatus.OPEN
            self._resume_fixing()

    def _resume_fixing(self) -> None:
        self.pending = None
        self.state = BoutState.FIXING

    def _on_escalated(self, event: ev.FindingEscalated, dry_run: bool) -> None:
        progress = self.findings.get(event.finding_id)
        self._require(progress is not None, f"unknown finding {event.finding_id}")
        self._require(progress.status is FindingStatus.OPEN, f"{event.finding_id} is not open")
        if not dry_run:
            progress.status = FindingStatus.ESCALATED

    def _on_regression_test(self, event: ev.RegressionTestSynthesized, dry_run: bool) -> None:
        progress = self.findings.get(event.test.finding_id)
        self._require(progress is not None, f"unknown finding {event.test.finding_id}")
        self._require(progress.status is FindingStatus.FIXED, "only a fixed finding gets a regression test")
        self._require(progress.ratcheted is None, "regression test already recorded")
        if not dry_run:
            progress.ratcheted = event.test.ratcheted

    def _on_verdict(self, event: ev.VerdictIssued, dry_run: bool) -> None:
        self._require(not self.open_findings, "a verdict needs every finding resolved")
        if event.verdict is Verdict.PASS:
            self._require(not self.findings, "a bout with findings cannot pass")
        if event.verdict is Verdict.FIXED:
            self._require(
                bool(self.findings) and all(f.status is FindingStatus.FIXED for f in self.findings.values()),
                "FIXED needs every finding fixed",
            )
        if event.verdict is Verdict.BLOCKED:
            self._require(bool(self.findings), "BLOCKED needs a proven finding")
        if event.verdict is Verdict.INCONCLUSIVE:
            self._require(self.exhausted and not self.findings, "INCONCLUSIVE here means the budget ran out")
        if not dry_run:
            self._judge(event.verdict)

    def _on_compensated_verdict(self, event: ev.VerdictIssued, dry_run: bool) -> None:
        self._require(event.verdict is Verdict.INCONCLUSIVE, "a compensated bout is inconclusive")
        if not dry_run:
            self._judge(event.verdict)

    def _judge(self, verdict: Verdict) -> None:
        self.verdict = verdict
        self.state = BoutState.JUDGED


_ANY_STATE = {
    ev.SandboxTornDown: "_on_teardown",
    ev.AgentCallRecorded: "_on_teardown",
    ev.BoutCompensated: "_on_compensated",
    ev.BoutCancelled: "_on_cancelled",
}

_TRANSITIONS = {
    (BoutState.NEW, ev.BoutRequested): "_on_requested",
    (BoutState.REQUESTED, ev.ReconCompleted): "_on_recon",
    (BoutState.RECONNED, ev.SandboxReady): "_on_sandbox_ready",
    (BoutState.RECONNED, ev.VerdictIssued): "_on_skipped_verdict",
    (BoutState.ATTACKING, ev.AttackAttempted): "_stay",
    (BoutState.ATTACKING, ev.ExploitConfirmed): "_on_exploit",
    (BoutState.ATTACKING, ev.AttackRoundCompleted): "_on_round_completed",
    (BoutState.FIXING, ev.PatchProposed): "_on_patch_proposed",
    (BoutState.FIXING, ev.FindingEscalated): "_on_escalated",
    (BoutState.FIXING, ev.RegressionTestSynthesized): "_on_regression_test",
    (BoutState.FIXING, ev.VerdictIssued): "_on_verdict",
    (BoutState.VERIFYING, ev.SandboxReady): "_stay",
    (BoutState.VERIFYING, ev.PatchVerified): "_on_patch_verified",
    (BoutState.VERIFYING, ev.PatchRejected): "_on_patch_rejected",
    (BoutState.COMPENSATED, ev.VerdictIssued): "_on_compensated_verdict",
}
