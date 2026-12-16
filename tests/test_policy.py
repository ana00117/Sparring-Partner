import itertools
import json
import os
import shutil
import stat
import subprocess

import pytest
from helpers import MANIFEST, finding

from sparring.policy.attest import AttestationError, Attestor, envelope_digest, verify_envelope
from sparring.policy.engine import REGO_DIR, BuiltinPolicy
from sparring.ratchet.templates import CurlReplay, PytestRegression

OPA = os.environ.get("SPARRING_OPA") or shutil.which("opa")
FINDING_SETS = {
    "none": [],
    "fixed": [{"id": "F1", "cwe": "CWE-639", "status": "fixed", "ratcheted": True}],
    "fixed, no ratchet": [{"id": "F1", "cwe": "CWE-639", "status": "fixed", "ratcheted": False}],
    "escalated": [{"id": "F1", "cwe": "CWE-89", "status": "escalated", "ratcheted": False}],
    "mixed": [
        {"id": "F1", "cwe": "CWE-639", "status": "fixed", "ratcheted": True},
        {"id": "F2", "cwe": "CWE-89", "status": "escalated", "ratcheted": False},
    ],
}


def document(
    status="completed",
    coverage="complete",
    author="human",
    skipped=False,
    findings="none",
    fail_mode="closed",
    auto_commit=False,
    require_ratchet=True,
) -> dict:
    return {
        "bout": {"status": status, "coverage": coverage, "author_kind": author, "skipped": skipped},
        "findings": FINDING_SETS[findings],
        "config": {"fail_mode": fail_mode, "auto_commit": auto_commit, "require_ratchet": require_ratchet},
    }


def all_documents() -> list[dict]:
    axes = itertools.product(
        ["completed", "inconclusive"],
        ["complete", "partial"],
        ["human", "agent"],
        [False, True],
        FINDING_SETS,
        ["closed", "open"],
        [False, True],
        [False, True],
    )
    return [document(*values) for values in axes]


@pytest.mark.parametrize(
    ("changes", "verdict", "conclusion"),
    [
        ({}, "PASS", "success"),
        ({"skipped": True}, "PASS", "success"),
        ({"findings": "fixed"}, "FIXED", "action_required"),
        ({"findings": "fixed", "auto_commit": True}, "FIXED", "success"),
        ({"findings": "fixed", "auto_commit": True, "author": "agent"}, "FIXED", "action_required"),
        ({"findings": "fixed, no ratchet"}, "BLOCKED", "failure"),
        ({"findings": "fixed, no ratchet", "require_ratchet": False}, "FIXED", "action_required"),
        ({"findings": "escalated"}, "BLOCKED", "failure"),
        ({"findings": "mixed"}, "BLOCKED", "failure"),
        ({"coverage": "partial"}, "INCONCLUSIVE", "failure"),
        ({"coverage": "partial", "fail_mode": "open"}, "INCONCLUSIVE", "neutral"),
        ({"coverage": "partial", "findings": "escalated"}, "BLOCKED", "failure"),
        ({"status": "inconclusive", "findings": "fixed"}, "INCONCLUSIVE", "failure"),
    ],
)
def test_builtin_gate(changes, verdict, conclusion):
    decision = BuiltinPolicy().decide(document(**changes))
    assert (decision.verdict, decision.conclusion) == (verdict, conclusion)
    assert decision.reasons == tuple(sorted(decision.reasons))


def test_agent_authored_fix_needs_a_human():
    decision = BuiltinPolicy().decide(document(findings="fixed", auto_commit=True, author="agent"))
    assert "Agent-authored PR, so a human must accept the patch." in decision.reasons


@pytest.mark.opa
@pytest.mark.skipif(OPA is None, reason="opa is not installed")
def test_builtin_mirror_matches_gate_rego_on_every_input(tmp_path):
    documents = all_documents()
    cases = tmp_path / "cases.json"
    cases.write_text(json.dumps({"cases": documents}))
    query = "[d | some c in data.cases; d := data.sparring.gate.decision with input as c]"
    result = subprocess.run(
        [OPA, "eval", "--format", "json", "--data", str(REGO_DIR / "gate.rego"), "--data", str(cases), query],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    from_opa = json.loads(result.stdout)["result"][0]["expressions"][0]["value"]
    builtin = BuiltinPolicy()
    assert len(from_opa) == len(documents) == 640
    for doc, expected in zip(documents, from_opa, strict=True):
        decision = builtin.decide(doc)
        assert [decision.verdict, decision.conclusion, list(decision.reasons)] == [
            expected["verdict"],
            expected["conclusion"],
            expected["reasons"],
        ], doc


@pytest.mark.opa
@pytest.mark.skipif(OPA is None, reason="opa is not installed")
def test_rego_unit_tests_pass():
    result = subprocess.run([OPA, "test", str(REGO_DIR)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr


def test_attestation_round_trip(tmp_path):
    attestor = Attestor(tmp_path / "keys" / "attestation.pem")
    envelope = attestor.attest("local/invoicely#7", "a" * 40, {"verdict": "FIXED"})
    statement = verify_envelope(envelope, attestor.public_key_pem)
    assert statement["subject"] == [{"name": "local/invoicely#7", "digest": {"sha1": "a" * 40}}]
    assert statement["predicate"] == {"verdict": "FIXED"}
    assert envelope_digest(envelope).startswith("sha256:")
    assert stat.S_IMODE((tmp_path / "keys" / "attestation.pem").stat().st_mode) == 0o600


def test_attestation_key_survives_a_restart(tmp_path):
    first = Attestor(tmp_path / "key.pem")
    second = Attestor(tmp_path / "key.pem")
    assert first.public_key_pem == second.public_key_pem


def test_tampered_or_foreign_attestations_are_rejected(tmp_path):
    attestor = Attestor(tmp_path / "key.pem")
    envelope = attestor.attest("local/invoicely#7", "a" * 40, {"verdict": "BLOCKED"})
    forged = dict(envelope, payload=envelope["payload"][:-4] + "AAAA")
    with pytest.raises(AttestationError):
        verify_envelope(forged, attestor.public_key_pem)
    with pytest.raises(AttestationError, match="no signature from this key"):
        verify_envelope(envelope, Attestor(tmp_path / "other.pem").public_key_pem)


def test_pytest_regression_template_renders_valid_python():
    template = PytestRegression()
    source = template.render(finding(), MANIFEST)
    compile(source, "test_sp.py", "exec")
    assert template.path(finding(), MANIFEST) == "tests/security/test_sp_idor_get_invoice.py"
    assert "from invoicely.app import create_app" in source
    assert "another tenant's data leaked" in source


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_curl_replay_is_valid_shell(tmp_path):
    sqli = finding().model_copy(
        update={"exploit": finding().exploit.model_copy(update={"path": "/search", "query": {"q": "' OR '1'='1"}})}
    )
    script = tmp_path / "replay.sh"
    script.write_text(CurlReplay().render(sqli, MANIFEST))
    assert subprocess.run(["sh", "-n", str(script)], capture_output=True).returncode == 0
    assert "q=%27+OR+%271%27%3D%271" in script.read_text()
    assert '"Authorization: Bearer $SP_TOKEN"' in script.read_text()
