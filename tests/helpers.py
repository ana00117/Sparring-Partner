from pathlib import Path

from sparring.config import PROJECT_ROOT, Settings
from sparring.domain import events as ev
from sparring.domain.manifest import load_manifest
from sparring.domain.model import (
    AttackRequest,
    AttackResponse,
    AuthorKind,
    Finding,
    Identity,
    Param,
    Patch,
    Proof,
    RegressionTest,
    Route,
    StepResult,
    Verdict,
    World,
)

TARGETS = PROJECT_ROOT / "targets"
REPO = TARGETS / "invoicely" / "repo"
SCENARIOS = ["01-agent-search", "02-admin-export", "03-status-filter", "04-docs-only", "05-share-preview"]
MANIFEST = load_manifest(REPO)


def make_settings(root: Path, **changes) -> Settings:
    return Settings(data_dir=root, targets_dir=TARGETS, llm="off", policy="builtin").with_(**changes)


def world() -> World:
    return World(
        nonce="n0nce",
        identities={
            "victim": Identity(token="tok-victim", tenant="acme", role="member"),
            "admin": Identity(token="tok-admin", tenant="acme", role="admin"),
            "attacker": Identity(token="tok-attacker", tenant="globex", role="member"),
        },
        canaries={"acme": ("SP-n0nce-acme-1", "SP-n0nce-acme-2"), "globex": ("SP-n0nce-globex-1",)},
    )


def route(path: str = "/invoices/{invoice_id}", method: str = "GET", handler: str = "get_invoice") -> Route:
    params = (Param(name="invoice_id", location="path", type="int"),) if "{invoice_id}" in path else ()
    return Route(
        method=method, path=path, handler=handler, file="invoicely/app.py", line=10, end_line=20, params=params
    )


def request(path: str = "/invoices/1", identity: str = "attacker", **changes) -> AttackRequest:
    return AttackRequest(method="GET", path=path, identity=identity, **changes)


def response(body: str = "", status: int = 200) -> AttackResponse:
    return AttackResponse(status=status, body=body, elapsed_ms=1.0)


def finding(finding_id: str = "F1", strategy: str = "idor") -> Finding:
    return Finding(
        id=finding_id,
        hypothesis_id="H1",
        strategy=strategy,
        cwe="CWE-639",
        title="Broken object level authorization (IDOR)",
        severity="high",
        route=route(),
        exploit=request(),
        proof=Proof(oracle="canary", nonce="n0nce", detail="attacker (globex) received 1 canary token owned by acme"),
    )


def bout_requested(max_rounds: int = 2) -> ev.BoutRequested:
    return ev.BoutRequested(
        repo="local/invoicely",
        pr_number=7,
        head_ref="feature",
        head_sha="a" * 40,
        base_sha="b" * 40,
        title="Add a thing",
        author="codegen-agent[bot]",
        author_kind=AuthorKind.AGENT,
        installation="local",
        max_rounds=max_rounds,
    )


def recon(skipped: bool = False) -> ev.ReconCompleted:
    return ev.ReconCompleted(
        changed_files=("invoicely/app.py",),
        routes=() if skipped else (route(),),
        hypotheses=(),
        leads=(),
        skipped=skipped,
        reason="No HTTP route reaches the changed code." if skipped else "",
    )


def sandbox_ready() -> ev.SandboxReady:
    return ev.SandboxReady(
        sandbox_id="sbx-1",
        runtime="in-process",
        purpose="attack",
        egress="denied",
        nonce="n0nce",
        identities=("victim", "attacker"),
    )


def patch_proposed(finding_id: str = "F1", round_: int = 1) -> ev.PatchProposed:
    patch = Patch(finding_id=finding_id, round=round_, author="blue:rules", approach="scope the query", edits=())
    return ev.PatchProposed(patch=patch, diff="", diff_hash="0" * 64)


def verified(finding_id: str = "F1", round_: int = 1) -> ev.PatchVerified:
    return ev.PatchVerified(finding_id=finding_id, round=round_, steps=(StepResult(step="replay", ok=True, detail=""),))


def rejected(finding_id: str = "F1", round_: int = 1) -> ev.PatchRejected:
    return ev.PatchRejected(
        finding_id=finding_id, round=round_, failed_step="replay exploit", reason="still leaks", steps=()
    )


def regression_test(finding_id: str = "F1", ratcheted: bool = True) -> ev.RegressionTestSynthesized:
    test = RegressionTest(
        finding_id=finding_id,
        path="tests/security/test_sp.py",
        framework="pytest",
        source="",
        failed_before=ratcheted,
        passed_after=True,
    )
    return ev.RegressionTestSynthesized(test=test)


def verdict(value: Verdict) -> ev.VerdictIssued:
    return ev.VerdictIssued(
        verdict=value,
        conclusion="success",
        reasons=(),
        policy_engine="builtin",
        policy_version="test",
        attestation_digest="sha256:0",
    )
