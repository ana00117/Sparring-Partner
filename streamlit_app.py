"""Streamlit front end. Run locally with `streamlit run streamlit_app.py`; on Community Cloud, deploy this file."""

import asyncio
import base64
import html
import io
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import zipfile
from collections.abc import Awaitable, Callable
from pathlib import Path

import streamlit as st

from sparring.config import Settings
from sparring.container import Container, build
from sparring.demo import Benchmark, ScenarioRun, run_benchmark, run_scenario, scenario_diff
from sparring.llm.anthropic_provider import MODEL, credentials_present
from sparring.policy.attest import AttestationError, verify_envelope
from sparring.timeline import Entry, describe

log = logging.getLogger("sparring.ui")

OFFLINE, CLAUDE = "Offline (deterministic agents)", f"Claude ({MODEL})"
SECRET_KEYS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
CORNER_COLORS = {"red": "#c62828", "blue": "#1565c0", "referee": "#a15c00", "system": "#6b7280"}
VERDICT_COLORS = {"PASS": "#2e7d32", "FIXED": "#1565c0", "BLOCKED": "#c62828", "INCONCLUSIVE": "#6b7280"}
LINE = "display:flex;gap:0.8rem;padding:0.35rem 0;border-bottom:1px solid #eceff3;font-size:0.9rem"
CORNER = "flex:0 0 5.2rem;font-size:0.72rem;font-weight:700;letter-spacing:0.06em;padding-top:0.15rem"
DETAIL = (
    "color:#4b5563;font-family:ui-monospace,Menlo,monospace;font-size:0.78rem;"
    "white-space:pre-wrap;word-break:break-word"
)

PIPELINE = """digraph {
  rankdir=LR; node [shape=box, style="rounded", fontname="Helvetica", fontsize=11]; edge [color="#9ca3af"];
  pr [label="Pull request\\nwebhook"]; recon [label="Recon\\nchanged routes, static leads"];
  red [label="Red agent\\nattacks the preview", color="#c62828", fontcolor="#c62828"];
  oracle [label="Oracle\\ncanary + access matrix", color="#a15c00", fontcolor="#a15c00"];
  blue [label="Blue agent\\nproposes a patch", color="#1565c0", fontcolor="#1565c0"];
  verify [label="Verifier\\nreplay exploit + variants,\\nlegit use, repo tests", color="#a15c00", fontcolor="#a15c00"];
  ratchet [label="Ratchet\\nexploit becomes a test"]; policy [label="Policy gate\\ngate.rego + signed attestation"];
  pr -> recon -> red -> oracle; oracle -> blue [label="proven"]; oracle -> policy [label="nothing proven"];
  blue -> verify; verify -> blue [label="rejected, next round"]; verify -> ratchet [label="verified"];
  ratchet -> policy; verify -> policy [label="out of rounds"];
}"""


class Job:
    """Runs a bout or the benchmark on a worker thread, so a page rerun never interrupts the saga halfway."""

    def __init__(self, kind: str, label: str, work: Callable[["Job"], Awaitable[object]]):
        self.kind = kind
        self.label = label
        self.events: list[tuple[str, Entry]] = []
        self.runs: list[ScenarioRun] = []
        self.result = None
        self.error = ""
        self._thread = threading.Thread(target=self._main, args=(work,), name=f"sparring-{kind}", daemon=True)
        self._thread.start()

    def _main(self, work) -> None:
        try:
            self.result = asyncio.run(work(self))
        except Exception as exc:
            log.exception("%s failed", self.kind)
            self.error = f"{type(exc).__name__}: {exc}"

    def record(self, record) -> None:
        self.events.append((record.name, describe(record)))

    @property
    def done(self) -> bool:
        return not self._thread.is_alive()


def secrets_to_env() -> None:
    try:
        for key in SECRET_KEYS:
            if key in st.secrets and not os.environ.get(key):
                os.environ[key] = str(st.secrets[key])
    except FileNotFoundError:
        pass


def state():
    s = st.session_state
    if "data_dir" not in s:
        s.data_dir = tempfile.mkdtemp(prefix="sparring-")
        s.container = None
        s.mode = None
        s.jobs = {"bout": None, "bench": None}
    return s


def container_for(mode: str) -> Container:
    s = state()
    if s.container is None or s.mode != mode:
        if s.container is not None:
            s.container.close()
        settings = Settings(data_dir=Path(s.data_dir), llm="claude" if mode == CLAUDE else "off")
        s.container = build(settings)
        s.mode = mode
    return s.container


def start_over() -> None:
    s = state()
    if s.container is not None:
        s.container.close()
    shutil.rmtree(s.data_dir, ignore_errors=True)
    for key in list(s.keys()):
        del s[key]


def timeline_html(events: list[tuple[str, Entry]], every_request: bool) -> str:
    rows = []
    for name, entry in events:
        if name == "AttackAttempted" and not every_request:
            continue
        color = CORNER_COLORS[entry.corner]
        weight = 700 if entry.highlight else 500
        title_color = color if entry.highlight else "inherit"
        detail = f'<div style="{DETAIL}">{html.escape(entry.detail)}</div>' if entry.detail else ""
        title = f'<div style="font-weight:{weight};color:{title_color}">{html.escape(entry.title)}</div>'
        rows.append(
            f'<div style="{LINE}"><div style="{CORNER};color:{color}">{entry.corner.upper()}</div>'
            f"<div>{title}{detail}</div></div>"
        )
    return "".join(rows) or '<div style="color:#6b7280">Starting the bout...</div>'


def evidence_zip(run: ScenarioRun) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in run.artifacts.values():
            root = path.parent.parent if path.parent.name == "regression" else path.parent
            archive.write(path, path.relative_to(root).as_posix())
    return buffer.getvalue()


def tampered(envelope: dict) -> dict:
    statement = json.loads(base64.b64decode(envelope["payload"]))
    statement["predicate"]["verdict"] = "PASS"
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    return {**envelope, "payload": payload}


def show_run(container: Container, run: ScenarioRun) -> None:
    outcome = run.outcome
    color = VERDICT_COLORS[run.verdict]
    st.html(
        f'<div style="background:{color};color:#fff;border-radius:0.5rem;padding:0.9rem 1.1rem">'
        f'<span style="font-size:1.25rem;font-weight:700;margin-right:0.7rem">{run.verdict}</span>'
        f"{html.escape(run.scenario.repo_name)} PR #{run.scenario.number}, check conclusion "
        f"{html.escape(outcome.conclusion)}</div>"
    )
    for reason in outcome.reasons:
        st.write(reason)

    columns = st.columns(5)
    columns[0].metric("Exploits proven", len(outcome.findings))
    columns[1].metric("Fixes verified", sum(r.status == "fixed" for r in outcome.findings))
    columns[2].metric("Regression tests", sum(bool(r.test and r.test.ratcheted) for r in outcome.findings))
    columns[3].metric("Requests sent", run.requests)
    columns[4].metric("Seconds", f"{run.seconds:.1f}")

    for report in outcome.findings:
        finding = report.finding
        status = f"fixed in round {report.rounds}" if report.status == "fixed" else "escalated to a human"
        with st.expander(
            f"{finding.id}: {finding.title} ({finding.cwe}) on {finding.route.key}, {status}", expanded=True
        ):
            st.write(f"Proof from the {finding.proof.oracle} oracle: {finding.proof.detail}.")
            st.caption("Exploit")
            st.code(finding.exploit.describe(), language=None)
            if finding.variants:
                st.caption("Bypass variants that also worked, replayed against every patch")
                st.code("\n".join(v.describe() for v in finding.variants), language=None)
            if report.status != "fixed" and report.last_reason:
                st.caption("Why it was escalated")
                st.code(report.last_reason, language=None)
            if report.test and report.test.ratcheted:
                st.caption(
                    f"Regression test added to the PR: {report.test.path} (fails before the patch, passes after)"
                )
                st.code(report.test.source, language="python")
            replay = run.artifacts.get(f"replay {finding.id}")
            if replay:
                st.caption("Replay script for a human reviewer")
                st.code(replay.read_text(), language="bash")

    if outcome.suggested_patch:
        st.subheader("Suggested patch")
        st.code(outcome.suggested_patch, language="diff")

    st.subheader("PR comment")
    with st.container(border=True):
        st.markdown(outcome.comment)

    st.subheader("Signed attestation")
    public_key = container.attestor.public_key_pem
    try:
        statement = verify_envelope(outcome.attestation, public_key)
        st.success(
            f"Ed25519 signature valid. Verdict {statement['predicate']['verdict']} for commit "
            f"{statement['subject'][0]['digest']['sha1'][:12]}."
        )
    except AttestationError as exc:
        st.error(f"Signature check failed: {exc}")
    with st.expander("What if someone edits the verdict to PASS?"):
        try:
            verify_envelope(tampered(outcome.attestation), public_key)
            st.error("The tampered attestation verified, which should never happen.")
        except AttestationError as exc:
            st.write(f"The signature check rejects it: {exc}.")
    with st.expander("Attestation (DSSE envelope with an in-toto statement)"):
        st.json(json.loads(base64.b64decode(outcome.attestation["payload"])))

    st.download_button(
        "Download the evidence bundle",
        evidence_zip(run),
        file_name=f"sparring-pr{run.scenario.number}-evidence.zip",
        mime="application/zip",
    )


@st.cache_data(show_spinner=False)
def pr_diff(_container: Container, scenario_id: str) -> str:
    return asyncio.run(scenario_diff(_container, scenario_id))


def bout_tab(container: Container, job: Job | None, busy: bool):
    scenarios = {s.id: s for s in container.scm.scenarios()}
    choice = st.selectbox(
        "Pull request",
        list(scenarios),
        format_func=lambda key: f"PR #{scenarios[key].number}: {scenarios[key].title}",
        disabled=busy,
    )
    scenario = scenarios[choice]
    author = "a coding agent" if scenario.author_kind.value == "agent" else "a human"
    st.caption(f"Opened by {scenario.author}, {author}. {scenario.summary} Expected verdict: {scenario.expect}.")
    with st.expander("Show the PR diff"):
        st.code(pr_diff(container, choice) or "No changes.", language="diff")

    left, right = st.columns([1, 3])
    if left.button("Run bout", type="primary", disabled=busy):
        label = f"PR #{scenario.number}: {scenario.title}"
        state().jobs["bout"] = Job("bout", label, lambda job: run_scenario(container, choice, job.record))
        st.rerun()
    every_request = right.toggle("Show every attack request")

    if job is None:
        return None
    st.subheader(job.label)
    timeline = st.empty()
    timeline.html(timeline_html(job.events, every_request))
    if not job.done:
        return lambda: timeline.html(timeline_html(job.events, every_request))
    if job.error:
        st.error(f"The bout failed: {job.error}")
    elif job.result:
        show_run(container, job.result)
    return None


def bench_tab(container: Container, job: Job | None, busy: bool):
    total = len(container.scm.scenarios())
    st.write(
        f"Runs all {total} pull requests and scores the gate: verdicts against the expected ones, seeded bugs found, "
        "false alarms, verified fixes and regression tests. The same benchmark runs from the command line with "
        "`sparring bench`."
    )
    if st.button("Run the benchmark", disabled=busy):
        state().jobs["bench"] = Job("bench", "benchmark", lambda job: run_benchmark(container, job.runs.append))
        st.rerun()
    if job is None:
        return None
    progress = st.empty()
    if not job.done:

        def refresh():
            progress.progress(len(job.runs) / total, text=f"{len(job.runs)} of {total} pull requests judged")

        refresh()
        return refresh
    if job.error:
        st.error(f"The benchmark failed: {job.error}")
        return None
    bench: Benchmark = job.result
    metrics = bench.metrics()
    columns = st.columns(5)
    columns[0].metric("Verdict accuracy", f"{metrics['verdict_accuracy']:.0%}")
    columns[1].metric("Seeded bugs found", f"{metrics['detection_rate']:.0%}")
    columns[2].metric("False alarms", metrics["false_positive_findings"])
    columns[3].metric("Fixes verified", f"{metrics['verified_fix_rate']:.0%}")
    columns[4].metric("Fixes ratcheted", f"{metrics['ratchet_rate']:.0%}")
    st.caption(
        f"A static scan alone raised {metrics['static_leads']} leads; {metrics['static_leads_not_proven']} of them "
        "had no working exploit, so the gate reported them as advisory instead of blocking."
    )
    st.dataframe(bench.rows(), width="stretch", hide_index=True)
    st.download_button("Download bench.json", bench.to_json(), file_name="bench.json", mime="application/json")
    return None


def audit_tab(container: Container, busy: bool) -> None:
    if busy:
        st.info("A bout is running. The audit log opens when it finishes.")
        return
    report = container.store.verify_chain()
    if report.events == 0:
        st.info("No events yet. Run a bout first.")
        return
    if report.ok:
        st.success(f"Hash chain intact: {report.events} events, head {report.head[:16]}.")
    else:
        st.error(f"Hash chain broken at event {report.broken_at}.")

    left, right = st.columns(2)
    if left.button("Try to rewrite the latest event"):
        try:
            container.store.connection.execute(
                "UPDATE events SET data = '{}' WHERE seq = (SELECT MAX(seq) FROM events)"
            )
            st.error("The database accepted the edit, which should never happen.")
        except sqlite3.DatabaseError as exc:
            st.write(f"SQLite refused the edit: {exc}.")
    if right.button("Rebuild the read model from the log"):
        st.write(f"Replayed {container.projector.rebuild(container.store)} events into fresh read tables.")

    st.dataframe(
        [
            {
                "seq": r.seq,
                "bout": r.stream_id,
                "version": r.version,
                "event": r.type,
                "hash": r.hash[:16],
                "previous": r.prev_hash[:16],
            }
            for r in reversed(container.store.read_all())
        ],
        width="stretch",
        hide_index=True,
    )
    ratchet = container.projector.ratchet()
    if ratchet:
        st.caption("Regression tests the ratchet has added")
        st.dataframe(ratchet, width="stretch", hide_index=True)


def about_tab() -> None:
    st.graphviz_chart(PIPELINE, width="stretch")
    st.markdown(
        """
Sparring Partner is a merge gate for pull requests, written with AI coding agents in mind.

1. **Recon** maps the routes a PR touches and turns static leads into attack hypotheses.
2. The **red agent** attacks the PR build inside a sandbox with no network egress. Every request goes
   through a gateway that enforces scope and a budget.
3. A deterministic **oracle** decides what counts as an exploit: another tenant's canary token in a response,
   or a 2xx on a route the caller's role cannot use. A model never decides whether something is proven.
4. The **blue agent** proposes a patch. The **verifier** applies it in a fresh sandbox, replays the exploit and
   its bypass variants, checks that legitimate use still works and runs the repo's tests.
5. A verified fix is **ratcheted**: the exploit becomes a regression test that fails before the patch and passes
   after it.
6. The **policy gate** (`gate.rego`) turns the evidence into a check-run conclusion and signs an attestation.
   Every step is an event in a hash-chained, append-only log.
"""
    )


def main() -> None:
    st.set_page_config(page_title="Sparring Partner", layout="wide")
    secrets_to_env()
    s = state()
    running = [job for job in s.jobs.values() if job and not job.done]
    busy = bool(running)

    with st.sidebar:
        st.header("Sparring Partner")
        options = [OFFLINE, CLAUDE] if credentials_present() else [OFFLINE]
        mode = st.radio("Agents", options, disabled=busy)
        if len(options) == 1:
            st.caption(
                "Add ANTHROPIC_API_KEY to the app secrets to let Claude plan attacks and write patches. "
                "The oracle, verifier and policy are deterministic either way."
            )
        container = container_for(mode)
        st.caption(f"Policy engine: {container.policy.name}, gate.rego {container.policy.version}")
        st.caption(f"Sandbox runtime: {container.runtime.name}, network egress denied")
        if st.button("Start over", disabled=busy):
            start_over()
            st.rerun()

    st.title("Sparring Partner")
    st.write(
        "Proves exploits against a pull request before it merges, verifies the fix by attacking it again, "
        "and turns the exploit into a regression test."
    )
    bout, bench, audit, about = st.tabs(["Bout", "Benchmark", "Audit log", "How it works"])
    with about:
        about_tab()
    with audit:
        audit_tab(container, busy)
    with bench:
        refresh_bench = bench_tab(container, s.jobs["bench"], busy)
    with bout:
        refresh_bout = bout_tab(container, s.jobs["bout"], busy)

    refresh = refresh_bout or refresh_bench
    if running and refresh:
        while not running[0].done:
            refresh()
            time.sleep(0.3)
        st.rerun()


main()
