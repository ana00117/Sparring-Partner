"""Runs the local PR scenarios end to end and scores them. Shared by the CLI and the Streamlit app."""

import json
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from sparring.container import Container
from sparring.domain.manifest import load_manifest
from sparring.eventstore.store import StoredEvent
from sparring.orchestrator.saga import BoutOutcome
from sparring.ratchet.templates import CurlReplay
from sparring.scm.local import Scenario
from sparring.workspace import unified_diff


@dataclass
class ScenarioRun:
    scenario: Scenario
    outcome: BoutOutcome
    events: list[StoredEvent]
    seconds: float
    artifacts: dict[str, Path] = field(default_factory=dict)

    def _data(self, name: str) -> list[dict]:
        return [record.data for record in self.events if record.name == name]

    @property
    def verdict(self) -> str:
        return self.outcome.verdict.value

    @property
    def matches_expectation(self) -> bool:
        return self.verdict == self.scenario.expect

    @property
    def leads(self) -> list[dict]:
        return [lead for recon in self._data("ReconCompleted") for lead in recon["leads"]]

    @property
    def unproven_leads(self) -> list[dict]:
        hypotheses = {h["id"]: h for recon in self._data("ReconCompleted") for h in recon["hypotheses"]}
        proven = {key for r in self.outcome.findings for key in hypotheses[r.finding.hypothesis_id]["leads"]}
        return [lead for lead in self.leads if f"{lead['rule']}@{lead['file']}:{lead['line']}" not in proven]

    @property
    def requests(self) -> int:
        return sum(round_["attempts"] for round_ in self._data("AttackRoundCompleted"))

    @property
    def detected(self) -> set[str]:
        return {report.finding.cwe for report in self.outcome.findings} & set(self.scenario.seeded)

    @property
    def false_positives(self) -> list[str]:
        return [r.finding.id for r in self.outcome.findings if r.finding.cwe not in self.scenario.seeded]


async def scenario_diff(container: Container, scenario_id: str) -> str:
    """The pull request as a reviewer sees it."""
    with tempfile.TemporaryDirectory() as scratch:
        checkout = await container.scm.checkout(container.scm.scenario(scenario_id).request(), Path(scratch))
        return unified_diff(checkout.base, checkout.head)


async def run_scenario(
    container: Container, scenario_id: str, on_event: Callable[[StoredEvent], None] | None = None
) -> ScenarioRun:
    scenario = container.scm.scenario(scenario_id)
    listener = f"listener-{scenario_id}"
    if on_event:
        container.bus.subscribe(listener, on_event)
    started = time.perf_counter()
    try:
        outcome = await container.saga().run(scenario.request(container.settings.max_rounds))
    finally:
        container.bus.unsubscribe(listener)
    run = ScenarioRun(scenario, outcome, container.store.read_stream(outcome.bout_id), time.perf_counter() - started)
    run.artifacts = write_artifacts(container, run)
    return run


def write_artifacts(container: Container, run: ScenarioRun) -> dict[str, Path]:
    """The evidence bundle a reviewer gets next to the PR comment."""
    folder = container.scm.pr_dir(run.scenario.request())
    manifest = load_manifest(run.scenario.repo)
    files = {"comment": folder / "comment.md", "check": folder / "check.json"}

    files["attestation"] = folder / "attestation.json"
    files["attestation"].write_text(json.dumps(run.outcome.attestation, indent=2) + "\n")
    files["public_key"] = folder / "attestation.pub.pem"
    files["public_key"].write_text(container.attestor.public_key_pem)
    files["events"] = folder / "events.jsonl"
    files["events"].write_text("".join(json.dumps(record.cloudevent()) + "\n" for record in run.events))

    if run.outcome.suggested_patch:
        files["patch"] = folder / "suggested.patch"
        files["patch"].write_text(run.outcome.suggested_patch)
    replay = CurlReplay()
    for report in run.outcome.findings:
        finding = report.finding
        script = folder / replay.path(finding, manifest)
        script.write_text(replay.render(finding, manifest))
        files[f"replay {finding.id}"] = script
        if report.test and report.test.ratcheted:
            test = folder / "regression" / Path(report.test.path).name
            test.parent.mkdir(exist_ok=True)
            test.write_text(report.test.source)
            files[f"test {finding.id}"] = test
    return {name: path for name, path in files.items() if path.is_file()}


@dataclass
class Benchmark:
    runs: list[ScenarioRun]

    def rows(self) -> list[dict]:
        return [
            {
                "scenario": run.scenario.id,
                "author": run.scenario.author_kind.value,
                "expected": run.scenario.expect,
                "verdict": run.verdict,
                "correct": run.matches_expectation,
                "proven": [f"{r.finding.id} {r.finding.cwe}" for r in run.outcome.findings],
                "fixed": sum(r.status == "fixed" for r in run.outcome.findings),
                "ratcheted": sum(bool(r.test and r.test.ratcheted) for r in run.outcome.findings),
                "static_leads": len(run.leads),
                "requests": run.requests,
                "seconds": round(run.seconds, 2),
            }
            for run in self.runs
        ]

    def metrics(self) -> dict:
        findings = [r for run in self.runs for r in run.outcome.findings]
        fixed = [r for r in findings if r.status == "fixed"]
        seeded = sum(len(run.scenario.seeded) for run in self.runs)
        return {
            "scenarios": len(self.runs),
            "verdict_accuracy": _ratio(sum(run.matches_expectation for run in self.runs), len(self.runs)),
            "seeded_vulnerabilities": seeded,
            "detection_rate": _ratio(sum(len(run.detected) for run in self.runs), seeded),
            "false_positive_findings": sum(len(run.false_positives) for run in self.runs),
            "verified_fix_rate": _ratio(len(fixed), len(findings)),
            "ratchet_rate": _ratio(sum(bool(r.test and r.test.ratcheted) for r in fixed), len(fixed)),
            "static_leads": sum(len(run.leads) for run in self.runs),
            "static_leads_not_proven": sum(len(run.unproven_leads) for run in self.runs),
            "requests": sum(run.requests for run in self.runs),
            "total_seconds": round(sum(run.seconds for run in self.runs), 2),
            "slowest_seconds": round(max((run.seconds for run in self.runs), default=0.0), 2),
        }

    def to_json(self) -> str:
        return json.dumps({"metrics": self.metrics(), "scenarios": self.rows()}, indent=2) + "\n"


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 3) if whole else None


async def run_benchmark(container: Container, on_run: Callable[[ScenarioRun], None] | None = None) -> Benchmark:
    runs = []
    for scenario in container.scm.scenarios():
        run = await run_scenario(container, scenario.id)
        runs.append(run)
        if on_run:
            on_run(run)
    return Benchmark(runs)
