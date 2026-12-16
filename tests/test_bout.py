import copy

import pytest
from helpers import (
    bout_requested,
    finding,
    patch_proposed,
    recon,
    regression_test,
    rejected,
    sandbox_ready,
    verdict,
    verified,
)
from hypothesis import given, settings
from hypothesis import strategies as st

from sparring.domain import events as ev
from sparring.domain.bout import TERMINAL, Bout, BoutState, FindingStatus, IllegalTransition
from sparring.domain.model import Verdict


def attacked(*findings: str, exhausted: bool = False) -> Bout:
    history = [bout_requested(), recon(), sandbox_ready()]
    history += [ev.ExploitConfirmed(finding=finding(fid)) for fid in findings]
    history.append(ev.AttackRoundCompleted(attempts=10, confirmed=len(findings), exhausted=exhausted))
    return Bout.replay("bout-1", history)


def test_clean_pass():
    bout = attacked()
    bout.apply(verdict(Verdict.PASS))
    assert bout.state is BoutState.JUDGED
    assert bout.verdict is Verdict.PASS
    assert bout.version == 5


def test_skipped_bout_goes_straight_to_a_pass():
    bout = Bout.replay("bout-1", [bout_requested(), recon(skipped=True)])
    assert not bout.can_apply(sandbox_ready())
    assert not bout.can_apply(verdict(Verdict.BLOCKED))
    bout.apply(verdict(Verdict.PASS))
    assert bout.state is BoutState.JUDGED


def test_fix_after_a_rejected_round():
    bout = attacked("F1")
    for event in (
        patch_proposed(round_=1),
        sandbox_ready(),
        rejected(round_=1),
        patch_proposed(round_=2),
        verified(round_=2),
    ):
        bout.apply(event)
    assert bout.findings["F1"].status is FindingStatus.FIXED
    assert bout.findings["F1"].rounds == 2
    bout.apply(regression_test())
    bout.apply(verdict(Verdict.FIXED))
    assert bout.verdict is Verdict.FIXED


def test_rounds_must_be_consecutive_and_within_budget():
    bout = attacked("F1")
    with pytest.raises(IllegalTransition, match="consecutive"):
        bout.apply(patch_proposed(round_=2))
    bout.apply(patch_proposed(round_=1))
    bout.apply(rejected(round_=1))
    bout.apply(patch_proposed(round_=2))
    bout.apply(rejected(round_=2))
    with pytest.raises(IllegalTransition, match="budget"):
        bout.apply(patch_proposed(round_=3))


def test_verification_result_must_match_the_pending_patch():
    bout = attacked("F1", "F2")
    bout.apply(patch_proposed("F1", 1))
    with pytest.raises(IllegalTransition, match="does not match"):
        bout.apply(verified("F2", 1))


def test_verdict_rules():
    bout = attacked("F1")
    assert not bout.can_apply(verdict(Verdict.FIXED)), "the finding is still open"
    bout.apply(ev.FindingEscalated(finding_id="F1", rounds=2, reason="out of rounds"))
    assert not bout.can_apply(verdict(Verdict.PASS))
    assert not bout.can_apply(verdict(Verdict.FIXED))
    assert bout.can_apply(verdict(Verdict.BLOCKED))


def test_regression_test_only_for_fixed_findings_and_only_once():
    bout = attacked("F1")
    with pytest.raises(IllegalTransition, match="only a fixed finding"):
        bout.apply(regression_test())
    bout.apply(patch_proposed())
    bout.apply(verified())
    bout.apply(regression_test())
    with pytest.raises(IllegalTransition, match="already recorded"):
        bout.apply(regression_test())


def test_inconclusive_needs_an_exhausted_budget():
    assert not attacked().can_apply(verdict(Verdict.INCONCLUSIVE))
    assert attacked(exhausted=True).can_apply(verdict(Verdict.INCONCLUSIVE))


def test_compensation_ends_inconclusive():
    bout = attacked("F1")
    bout.apply(ev.BoutCompensated(reason="sandbox died", failed_step="verify F1"))
    assert not bout.can_apply(verdict(Verdict.BLOCKED))
    bout.apply(verdict(Verdict.INCONCLUSIVE))
    assert bout.state is BoutState.JUDGED


def test_terminal_states_reject_everything_but_bookkeeping():
    bout = attacked()
    bout.apply(verdict(Verdict.PASS))
    assert not bout.can_apply(ev.BoutCancelled(reason="late push"))
    assert not bout.can_apply(ev.BoutCompensated(reason="x", failed_step="y"))
    assert bout.can_apply(ev.SandboxTornDown(sandbox_id="sbx-1", reason="cleanup"))


def test_duplicate_finding_ids_are_refused():
    bout = Bout.replay("bout-1", [bout_requested(), recon(), sandbox_ready(), ev.ExploitConfirmed(finding=finding())])
    with pytest.raises(IllegalTransition, match="duplicate"):
        bout.apply(ev.ExploitConfirmed(finding=finding()))


POOL = [
    bout_requested(),
    recon(),
    recon(skipped=True),
    sandbox_ready(),
    ev.ExploitConfirmed(finding=finding("F1")),
    ev.ExploitConfirmed(finding=finding("F2")),
    ev.AttackRoundCompleted(attempts=3, confirmed=1, exhausted=False),
    ev.AttackRoundCompleted(attempts=3, confirmed=0, exhausted=True),
    patch_proposed("F1", 1),
    patch_proposed("F1", 2),
    patch_proposed("F2", 1),
    verified("F1", 1),
    verified("F1", 2),
    verified("F2", 1),
    rejected("F1", 1),
    rejected("F2", 1),
    ev.FindingEscalated(finding_id="F1", rounds=1, reason="x"),
    ev.FindingEscalated(finding_id="F2", rounds=1, reason="x"),
    regression_test("F1"),
    regression_test("F2"),
    ev.SandboxTornDown(sandbox_id="sbx-1", reason="done"),
    ev.BoutCompensated(reason="boom", failed_step="attack"),
    ev.BoutCancelled(reason="superseded"),
    *(verdict(v) for v in Verdict),
]


@settings(max_examples=300, deadline=None)
@given(st.data())
def test_any_event_sequence_keeps_the_invariants(data):
    """Walk the state machine with mostly legal moves so deep states get explored, plus illegal ones."""
    bout = Bout("bout-1")
    for _ in range(40):
        legal = [event for event in POOL if bout.can_apply(event)]
        forward = [e for e in legal if not isinstance(e, ev.BoutCancelled | ev.BoutCompensated)]
        roll = data.draw(st.integers(0, 19))
        choices = forward if forward and roll < 16 else legal if legal and roll < 18 else POOL
        event = data.draw(st.sampled_from(choices))
        before = copy.deepcopy(bout)
        try:
            bout.apply(event)
        except IllegalTransition:
            assert event not in legal
            assert bout == before, "a refused event must not change the aggregate"
            continue
        assert event in legal
        assert bout.version == before.version + 1
        if before.state in TERMINAL:
            assert bout.state == before.state, "terminal states are final"
        if bout.verdict is Verdict.PASS:
            assert not bout.findings
        if bout.verdict is Verdict.FIXED:
            assert bout.findings and all(f.status is FindingStatus.FIXED for f in bout.findings.values())
        if bout.verdict is Verdict.BLOCKED:
            assert bout.findings and not bout.open_findings
        for progress in bout.findings.values():
            assert progress.rounds <= bout.max_rounds
