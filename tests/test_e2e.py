import asyncio
import subprocess
import sys
from collections import Counter

import pytest
from helpers import SCENARIOS

from sparring.demo import Benchmark
from sparring.policy.attest import verify_envelope


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_every_scenario_gets_its_expected_verdict(bouts, scenario):
    _, runs = bouts
    run = runs[scenario]
    assert run.verdict == run.scenario.expect
    assert run.detected == set(run.scenario.seeded)
    assert run.false_positives == []


def test_agent_pr_findings_are_fixed_and_ratcheted(bouts):
    _, runs = bouts
    reports = {r.finding.cwe: r for r in runs["01-agent-search"].outcome.findings}
    assert set(reports) == {"CWE-89", "CWE-639"}
    assert reports["CWE-89"].rounds == 2, "the input filter must be bypassed before parameterizing wins"
    assert reports["CWE-639"].rounds == 1
    for report in reports.values():
        assert report.status == "fixed"
        assert report.test.failed_before and report.test.passed_after


def test_suggested_patch_applies_to_the_pr_head(bouts, tmp_path):
    services, runs = bouts
    run = runs["01-agent-search"]
    head = asyncio.run(services.scm.checkout(run.scenario.request(), tmp_path)).head
    patch = tmp_path / "suggested.patch"
    patch.write_text(run.outcome.suggested_patch)
    result = subprocess.run(["git", "apply", "--check", str(patch)], cwd=head, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_unfixable_finding_blocks_the_merge(bouts):
    _, runs = bouts
    run = runs["05-share-preview"]
    [report] = run.outcome.findings
    assert report.status == "escalated"
    assert run.outcome.conclusion == "failure"
    assert "escalated, no candidate fix" in run.outcome.comment


def test_decoy_pr_passes_with_advisory_leads(bouts):
    _, runs = bouts
    run = runs["03-status-filter"]
    assert run.outcome.findings == []
    assert run.unproven_leads
    assert "Static leads not proven (advisory, not blocking)" in run.outcome.comment


def test_event_log_is_intact_and_consistent(bouts):
    services, runs = bouts
    assert services.store.verify_chain().ok
    for run in runs.values():
        counts = Counter(record.name for record in run.events)
        assert counts["VerdictIssued"] == 1
        assert counts["AttackAttempted"] == run.requests
        assert counts["SandboxReady"] == counts["SandboxTornDown"]
        assert all(r.data["egress"] == "denied" for r in run.events if r.name == "SandboxReady")


def test_read_model_rebuilds_identically(bouts):
    services, _ = bouts
    before = services.projector.bouts(), services.projector.ratchet()
    services.projector.rebuild(services.store)
    assert (services.projector.bouts(), services.projector.ratchet()) == before


def test_attestations_verify_and_match_the_outcome(bouts):
    services, runs = bouts
    for run in runs.values():
        statement = verify_envelope(run.outcome.attestation, services.attestor.public_key_pem)
        predicate = statement["predicate"]
        assert predicate["verdict"] == run.verdict
        assert [f["id"] for f in predicate["findings"]] == [r.finding.id for r in run.outcome.findings]


def test_sandboxes_and_workspaces_are_cleaned_up(bouts):
    services, _ = bouts
    assert not any(name.startswith("_sparring_") for name in sys.modules)
    assert not any(services.settings.scratch.iterdir())
    assert not any(services.settings.workspaces.iterdir())


def test_evidence_bundle(bouts):
    _, runs = bouts
    artifacts = runs["01-agent-search"].artifacts
    for name in ("comment", "check", "attestation", "public_key", "events", "patch", "replay F1", "test F1"):
        assert artifacts[name].is_file(), name
    assert "def test_sp_sqli_search_invoices" in artifacts["test F1"].read_text()


def test_benchmark_metrics(bouts):
    _, runs = bouts
    metrics = Benchmark(list(runs.values())).metrics()
    assert metrics["verdict_accuracy"] == 1.0
    assert metrics["detection_rate"] == 1.0
    assert metrics["false_positive_findings"] == 0
    assert metrics["verified_fix_rate"] == 0.75
    assert metrics["ratchet_rate"] == 1.0
    assert metrics["static_leads"] > metrics["static_leads_not_proven"] > 0
