import argparse
import asyncio
import json
import logging
import os
import sys
import uuid
from pathlib import Path

from sparring.config import Settings
from sparring.container import build
from sparring.demo import Benchmark, ScenarioRun, run_benchmark, run_scenario
from sparring.eventstore.store import StoredEvent
from sparring.policy.attest import AttestationError, verify_envelope
from sparring.scm.local import Scenario, load_scenarios
from sparring.service.webhook import signature
from sparring.timeline import BLUE, RED, REFEREE, SYSTEM, describe

DEFAULT_SCENARIO = "01-agent-search"
COLORS = {RED: "31", BLUE: "34", REFEREE: "33", SYSTEM: "2"}


class Printer:
    def __init__(self, color: bool, verbose: bool):
        self.color = color
        self.verbose = verbose

    def paint(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def event(self, record: StoredEvent) -> None:
        if record.name == "AttackAttempted" and not self.verbose:
            return
        entry = describe(record)
        code = COLORS[entry.corner] + (";1" if entry.highlight else "")
        print(f"  {self.paint(entry.corner.upper().ljust(8), code)} {self.paint(entry.title, code)}")
        if entry.detail:
            print(f"  {' ' * 8} {entry.detail}")


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _settings(args: argparse.Namespace) -> Settings:
    settings = Settings()
    if args.data:
        settings = settings.with_(data_dir=Path(args.data))
    if getattr(args, "llm", None):
        settings = settings.with_(llm=args.llm)
    return settings


def _printer(args: argparse.Namespace) -> Printer:
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ and not args.plain
    return Printer(color, args.verbose)


def cmd_demo(args: argparse.Namespace) -> int:
    settings = _settings(args)
    known = [s.id for s in load_scenarios(settings.targets_dir)]
    if args.scenario not in known:
        print(f"Unknown scenario {args.scenario!r}. Pick one of: {', '.join(known)}")
        return 2
    container = build(settings)
    scenario = container.scm.scenario(args.scenario)
    printer = _printer(args)
    mode = "Claude" if container.llm.enabled else "offline (deterministic red and blue agents)"
    print(f"Sparring Partner vs {scenario.repo_name} PR #{scenario.number}: {scenario.title}")
    print(f"Agents: {mode}. Policy: {container.policy.name} {container.policy.version}.\n")
    run = asyncio.run(run_scenario(container, scenario.id, printer.event))
    print(f"\nVerdict {run.verdict} ({run.outcome.conclusion}) in {run.seconds:.1f}s, expected {scenario.expect}.")
    print("Evidence bundle:")
    for name, path in run.artifacts.items():
        print(f"  {name.ljust(12)} {path}")
    print(
        f"\nCheck the signature: sparring verify-attestation {run.artifacts['attestation']}"
        f" --key {run.artifacts['public_key']}"
    )
    return 0 if run.matches_expectation else 1


def cmd_bench(args: argparse.Namespace) -> int:
    container = build(_settings(args))

    def progress(run: ScenarioRun) -> None:
        mark = "ok " if run.matches_expectation else "BAD"
        print(
            f"  {mark} {run.scenario.id.ljust(18)} {run.verdict.ljust(9)} expected {run.scenario.expect.ljust(9)}"
            f" {len(run.outcome.findings)} proven, {_count(len(run.leads), 'static lead')}, {run.seconds:.1f}s"
        )

    print(f"Running {len(container.scm.scenarios())} scenarios\n")
    bench = asyncio.run(run_benchmark(container, progress))
    print()
    for name, value in bench.metrics().items():
        print(f"  {name.replace('_', ' ').ljust(26)} {_format(name, value)}")
    target = Path(args.json) if args.json else container.settings.out_dir / "bench.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(bench.to_json())
    print(f"\nWrote {target}")
    return 0 if _all_correct(bench) else 1


def _format(name: str, value) -> str:
    if value is None:
        return "n/a"
    if name.endswith(("_rate", "_accuracy")):
        return f"{value:.0%}"
    return str(value)


def _all_correct(bench: Benchmark) -> bool:
    return all(run.matches_expectation for run in bench.runs)


def cmd_scenarios(args: argparse.Namespace) -> int:
    for scenario in load_scenarios(_settings(args).targets_dir):
        seeded = ", ".join(scenario.seeded) or "none"
        print(f"{scenario.id.ljust(18)} PR #{scenario.number} by {scenario.author} ({scenario.author_kind.value})")
        print(f"{' ' * 18} {scenario.title}. Expect {scenario.expect}, seeded: {seeded}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    if args.data:
        os.environ["SPARRING_DATA"] = args.data
    uvicorn.run("sparring.service.app:create_app", factory=True, host=args.host, port=args.port)
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    settings = _settings(args)
    if not settings.events_db.is_file():
        print(f"No event log at {settings.events_db}")
        return 1
    container = build(settings, llm=None)
    report = container.store.verify_chain()
    if not report.ok:
        print(f"Hash chain BROKEN at event {report.broken_at} of {report.events}")
        return 1
    bouts = _count(len(container.store.streams()), "bout")
    print(f"Hash chain intact: {_count(report.events, 'event')}, {bouts}, head {report.head}")
    return 0


def cmd_verify_attestation(args: argparse.Namespace) -> int:
    envelope = json.loads(Path(args.file).read_text())
    try:
        statement = verify_envelope(envelope, Path(args.key).read_text())
    except AttestationError as exc:
        print(f"INVALID: {exc}")
        return 1
    predicate = statement["predicate"]
    subject = statement["subject"][0]
    print(f"Valid signature over {subject['name']} at {subject['digest']['sha1'][:12]}")
    print(f"Verdict {predicate['verdict']} by policy {predicate['policy']}, bout {predicate['bout']}")
    for finding in predicate["findings"]:
        test = finding["regressionTest"] or "no regression test"
        print(f"  {finding['id']} {finding['cwe']} {finding['route']}: {finding['status']}, {test}")
    return 0


def webhook_payload(scenario: Scenario, action: str = "opened") -> dict:
    request = scenario.request()
    user_type = "Bot" if scenario.author_kind.value == "agent" else "User"
    return {
        "action": action,
        "installation": {"id": "local"},
        "repository": {"full_name": request.repo},
        "pull_request": {
            "number": request.pr_number,
            "title": request.title,
            "draft": False,
            "user": {"login": request.author, "type": user_type},
            "head": {"ref": request.head_ref, "sha": request.head_sha},
            "base": {"sha": request.base_sha},
        },
    }


def cmd_webhook(args: argparse.Namespace) -> int:
    import httpx2

    secret = args.secret or os.environ.get("SPARRING_WEBHOOK_SECRET", "")
    if not secret:
        print("Pass --secret or set SPARRING_WEBHOOK_SECRET to the server's secret")
        return 2
    scenario = next((s for s in load_scenarios(_settings(args).targets_dir) if s.id == args.scenario), None)
    if scenario is None:
        print(f"Unknown scenario {args.scenario!r}")
        return 2
    body = json.dumps(webhook_payload(scenario)).encode()
    headers = {
        "Content-Type": "application/json",
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": str(uuid.uuid4()),
        "X-Hub-Signature-256": signature(secret, body),
    }
    response = httpx2.post(args.url.rstrip("/") + "/webhooks/github", content=body, headers=headers, timeout=30)
    print(response.status_code, response.text)
    return 0 if response.is_success else 1


def parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--data", help="state directory (default .sparring or $SPARRING_DATA)")
    root = argparse.ArgumentParser(prog="sparring", description="Proof-gated merge referee for pull requests.")
    sub = root.add_subparsers(dest="command", required=True)

    def command(name: str, help: str, handler) -> argparse.ArgumentParser:
        child = sub.add_parser(name, help=help, parents=[common])
        child.set_defaults(handler=handler)
        return child

    demo = command("demo", "run one PR scenario with a live timeline", cmd_demo)
    demo.add_argument("scenario", nargs="?", default=DEFAULT_SCENARIO)
    demo.add_argument("-v", "--verbose", action="store_true", help="show every attack request")
    demo.add_argument("--plain", action="store_true", help="no colors")

    bench = command("bench", "run every scenario and score the results", cmd_bench)
    bench.add_argument("--json", help="where to write the results (default <data>/out/bench.json)")

    for child in (demo, bench):
        child.add_argument("--llm", choices=["auto", "claude", "off"], help="agent mode (default $SPARRING_LLM)")

    command("scenarios", "list the PR scenarios", cmd_scenarios)

    serve = command("serve", "run the webhook service and JSON API", cmd_serve)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)

    command("audit", "verify the event log hash chain", cmd_audit)

    verify = command("verify-attestation", "check a bout attestation", cmd_verify_attestation)
    verify.add_argument("file")
    verify.add_argument("--key", required=True, help="PEM public key")

    webhook = command("webhook", "send a signed pull_request webhook for a scenario", cmd_webhook)
    webhook.add_argument("scenario")
    webhook.add_argument("--url", default="http://127.0.0.1:8000")
    webhook.add_argument("--secret")
    return root


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    args = parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
