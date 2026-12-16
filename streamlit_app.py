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
DIAGRAM = Path(__file__).parent / "docs" / "architecture-dark.png"
CORNER_COLORS = {"red": "#f87171", "blue": "#60a5fa", "referee": "#fbbf24", "system": "#8b9bb0"}
VERDICT_COLORS = {"PASS": "#4ade80", "FIXED": "#60a5fa", "BLOCKED": "#f87171", "INCONCLUSIVE": "#94a3b8"}
MONO = '"JetBrains Mono", ui-monospace, monospace'
CSS = f"""<style>
[data-testid="stHeader"] {{ background: transparent; }}
[data-testid="stMainBlockContainer"] {{ padding-top: 2.6rem; max-width: 1320px; }}
[data-testid="stBaseButton-primary"], [data-testid="stBaseButton-primary"]:hover {{ color: #04161c; font-weight: 600; }}
.sp-head {{ display: flex; justify-content: space-between; align-items: center; gap: 1.2rem; flex-wrap: wrap;
  padding: 1rem 1.25rem; border: 1px solid #1f2b3a; border-radius: 10px;
  background: linear-gradient(120deg, #111b26 0%, #0c131b 100%); }}
.sp-brand {{ display: flex; align-items: center; gap: 0.9rem; }}
.sp-mark {{ width: 42px; height: 42px; border-radius: 9px; display: grid; place-items: center;
  font: 700 15px {MONO}; color: #22d3ee; border: 1px solid rgba(34, 211, 238, 0.45);
  background: rgba(34, 211, 238, 0.08); }}
.sp-name {{ font-size: 1.3rem; font-weight: 700; letter-spacing: -0.01em; color: #e3eaf3; }}
.sp-tag {{ font-size: 0.86rem; color: #8b9bb0; }}
.sp-chips {{ display: flex; gap: 0.5rem; flex-wrap: wrap; }}
.sp-chip {{ font: 500 0.74rem {MONO}; color: #c4cfdc; padding: 0.32rem 0.6rem; border: 1px solid #24324a;
  border-radius: 6px; background: #0d151e; white-space: nowrap; }}
.sp-chip b {{ color: #6f8196; font-weight: 600; margin-right: 0.4rem; }}
.sp-dot {{ display: inline-block; width: 7px; height: 7px; border-radius: 50%; margin-right: 0.45rem;
  vertical-align: 1px; }}
.sp-label {{ font: 600 0.72rem {MONO}; letter-spacing: 0.1em; text-transform: uppercase; color: #8b9bb0;
  margin: 0.4rem 0 0.1rem; }}
.sp-meta {{ display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap; color: #9fb0c3; font-size: 0.88rem; }}
.sp-tagline {{ font: 700 0.68rem {MONO}; letter-spacing: 0.08em; padding: 0.18rem 0.45rem; border-radius: 4px;
  border: 1px solid; }}
.sp-console {{ border: 1px solid #1f2b3a; border-radius: 10px; background: #0a0f15; overflow: hidden; }}
.sp-console-head {{ display: flex; justify-content: space-between; padding: 0.55rem 0.9rem;
  border-bottom: 1px solid #1f2b3a; background: #101923; font: 600 0.72rem {MONO}; letter-spacing: 0.08em;
  text-transform: uppercase; color: #8b9bb0; }}
.sp-row {{ display: flex; gap: 0.9rem; padding: 0.45rem 0.9rem; border-bottom: 1px solid #141e29; font-size: 0.88rem; }}
.sp-row:last-child {{ border-bottom: none; }}
.sp-time {{ flex: 0 0 3.8rem; font: 0.75rem {MONO}; color: #5d6e82; padding-top: 0.12rem; }}
.sp-corner {{ flex: 0 0 4.8rem; font: 700 0.68rem {MONO}; letter-spacing: 0.08em; padding-top: 0.16rem; }}
.sp-title {{ color: #d5dee9; }}
.sp-detail {{ color: #8b9bb0; font: 0.76rem {MONO}; white-space: pre-wrap; word-break: break-word;
  margin-top: 0.1rem; }}
.sp-empty {{ padding: 0.8rem 0.9rem; color: #6f8196; font: 0.8rem {MONO}; }}
.sp-verdict {{ border: 1px solid #1f2b3a; border-left: 4px solid; border-radius: 10px; background: #101923;
  padding: 1rem 1.2rem; }}
.sp-verdict-top {{ display: flex; align-items: center; gap: 0.9rem; flex-wrap: wrap; }}
.sp-verdict-name {{ font: 700 1.55rem {MONO}; letter-spacing: 0.05em; }}
.sp-pill {{ font: 600 0.72rem {MONO}; padding: 0.22rem 0.6rem; border-radius: 999px; border: 1px solid #2b3b4f;
  color: #c4cfdc; }}
.sp-verdict-pr {{ color: #8b9bb0; font-size: 0.9rem; }}
.sp-reasons {{ margin: 0.65rem 0 0 1.1rem; padding: 0; color: #c4cfdc; font-size: 0.9rem; }}
</style>"""


class Job:
    """Runs a bout or the benchmark on a worker thread, so a page rerun never interrupts the saga halfway."""

    def __init__(self, kind: str, label: str, work: Callable[["Job"], Awaitable[object]]):
        self.kind = kind
        self.label = label
        self.events: list[tuple[str, Entry, float]] = []
        self.started = time.monotonic()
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
        self.events.append((record.name, describe(record), time.monotonic() - self.started))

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


def label(text: str) -> None:
    st.html(f'<div class="sp-label">{html.escape(text)}</div>')


def header(container: Container, mode: str, busy: bool) -> None:
    agents = "Claude" if mode == CLAUDE else "offline, deterministic"
    if busy:
        ledger, dot = "recording", "#22d3ee"
    else:
        report = container.store.verify_chain()
        ledger = f"{report.events} events, chain intact" if report.ok else f"chain broken at event {report.broken_at}"
        dot = "#4ade80" if report.ok else "#f87171"
    chips = [
        ("AGENTS", agents),
        ("POLICY", f"gate.rego {container.policy.version} via {container.policy.name}"),
        ("SANDBOX", f"{container.runtime.name}, egress denied"),
    ]
    rendered = "".join(f'<span class="sp-chip"><b>{k}</b>{html.escape(v)}</span>' for k, v in chips)
    status = f'<span class="sp-dot" style="background:{dot}"></span>{ledger}'
    rendered += f'<span class="sp-chip"><b>LEDGER</b>{status}</span>'
    st.html(
        '<div class="sp-head"><div class="sp-brand"><div class="sp-mark">SP</div><div>'
        '<div class="sp-name">Sparring Partner</div>'
        '<div class="sp-tag">Proof-gated merge referee for pull requests</div></div></div>'
        f'<div class="sp-chips">{rendered}</div></div>'
    )


def timeline_html(events: list[tuple[str, Entry, float]], every_request: bool, live: bool) -> str:
    rows = []
    for name, entry, at in events:
        if name == "AttackAttempted" and not every_request:
            continue
        color = CORNER_COLORS[entry.corner]
        title_style = f"color:{color};font-weight:700" if entry.highlight else ""
        detail = f'<div class="sp-detail">{html.escape(entry.detail)}</div>' if entry.detail else ""
        rows.append(
            f'<div class="sp-row"><span class="sp-time">+{at:.1f}s</span>'
            f'<span class="sp-corner" style="color:{color}">{entry.corner.upper()}</span>'
            f'<div><div class="sp-title" style="{title_style}">{html.escape(entry.title)}</div>{detail}</div></div>'
        )
    status = '<span style="color:#22d3ee">Live</span>' if live else '<span style="color:#4ade80">Complete</span>'
    body = "".join(rows) or '<div class="sp-empty">Starting the bout...</div>'
    return f'<div class="sp-console"><div class="sp-console-head"><span>Bout timeline</span>{status}</div>{body}</div>'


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
    reasons = "".join(f"<li>{html.escape(reason)}</li>" for reason in outcome.reasons)
    st.html(
        f'<div class="sp-verdict" style="border-left-color:{color}"><div class="sp-verdict-top">'
        f'<span class="sp-verdict-name" style="color:{color}">{run.verdict}</span>'
        f'<span class="sp-pill">check run: {html.escape(outcome.conclusion)}</span>'
        f'<span class="sp-verdict-pr">{html.escape(run.scenario.repo_name)} PR #{run.scenario.number}</span>'
        f'</div><ul class="sp-reasons">{reasons}</ul></div>'
    )

    columns = st.columns(5)
    columns[0].metric("Exploits proven", len(outcome.findings), border=True)
    columns[1].metric("Fixes verified", sum(r.status == "fixed" for r in outcome.findings), border=True)
    regression_tests = sum(bool(r.test and r.test.ratcheted) for r in outcome.findings)
    columns[2].metric("Regression tests", regression_tests, border=True)
    columns[3].metric("Requests sent", run.requests, border=True)
    columns[4].metric("Seconds", f"{run.seconds:.1f}", border=True)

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
        label("Suggested patch")
        st.code(outcome.suggested_patch, language="diff")

    label("PR comment")
    with st.container(border=True):
        st.markdown(outcome.comment)

    label("Signed attestation")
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
    agent = scenario.author_kind.value == "agent"
    kind, kind_color = ("CODING AGENT", "#c4b5fd") if agent else ("HUMAN", "#9fb0c3")
    expect_color = VERDICT_COLORS.get(scenario.expect, "#9fb0c3")
    st.html(
        f'<div class="sp-meta"><span class="sp-tagline" style="color:{kind_color}">{kind}</span>'
        f'<span class="sp-tagline" style="color:{expect_color}">EXPECTED {html.escape(scenario.expect)}</span>'
        f"<span>{html.escape(scenario.author)}: {html.escape(scenario.summary)}</span></div>"
    )
    with st.expander("Show the PR diff"):
        st.code(pr_diff(container, choice) or "No changes.", language="diff")

    left, right = st.columns([1, 3])
    if left.button("Run bout", type="primary", disabled=busy):
        title = f"PR #{scenario.number}: {scenario.title}"
        state().jobs["bout"] = Job("bout", title, lambda job: run_scenario(container, choice, job.record))
        st.rerun()
    every_request = right.toggle("Show every attack request")

    if job is None:
        return None
    label(job.label)
    timeline = st.empty()
    timeline.html(timeline_html(job.events, every_request, not job.done))
    if not job.done:
        return lambda: timeline.html(timeline_html(job.events, every_request, True))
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
    columns[0].metric("Verdict accuracy", f"{metrics['verdict_accuracy']:.0%}", border=True)
    columns[1].metric("Seeded bugs found", f"{metrics['detection_rate']:.0%}", border=True)
    columns[2].metric("False alarms", metrics["false_positive_findings"], border=True)
    columns[3].metric("Fixes verified", f"{metrics['verified_fix_rate']:.0%}", border=True)
    columns[4].metric("Fixes ratcheted", f"{metrics['ratchet_rate']:.0%}", border=True)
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


def architecture_tab() -> None:
    st.image(str(DIAGRAM), width="stretch")
    st.markdown(
        """
The numbers match the steps in the diagram.

1. **Recon (1)** maps the routes a PR touches and turns static leads into attack hypotheses.
2. The **red agent (2)** attacks the PR build in a **sandbox (4)** with no network egress. Every request goes
   through the **tool gateway (3)**, which enforces scope, identities and a budget.
3. A deterministic **oracle (5)** decides what counts as an exploit: another tenant's canary token in a response,
   or a 2xx on a route the caller's role cannot use. A model never decides whether something is proven.
4. The **blue agent (6)** proposes a patch. The **verifier (7)** applies it in a fresh sandbox, replays the exploit
   and its bypass variants, checks that legitimate use still works and runs the repo's tests.
5. A verified fix is **ratcheted (8)**: the exploit becomes a regression test that fails before the patch and
   passes after it.
6. The **policy gate (9)**, `gate.rego`, turns the evidence into a check-run conclusion and signs an attestation.
   Every step is an event in a hash-chained, append-only log.
"""
    )


def main() -> None:
    st.set_page_config(page_title="Sparring Partner", layout="wide")
    st.html(CSS)
    secrets_to_env()
    s = state()
    running = [job for job in s.jobs.values() if job and not job.done]
    busy = bool(running)

    with st.sidebar:
        label("Control panel")
        options = [OFFLINE, CLAUDE] if credentials_present() else [OFFLINE]
        mode = st.radio("Agents", options, disabled=busy)
        if len(options) == 1:
            st.caption(
                "Add ANTHROPIC_API_KEY to the app secrets to let Claude plan attacks and write patches. "
                "The oracle, verifier and policy are deterministic either way."
            )
        container = container_for(mode)
        st.caption("This browser session has its own event log, signing key and sandboxes.")
        if st.button("Start over", disabled=busy):
            start_over()
            st.rerun()

    header(container, mode, busy)
    bout, bench, audit, architecture = st.tabs(["Bout", "Benchmark", "Audit log", "Architecture"])
    with architecture:
        architecture_tab()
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
