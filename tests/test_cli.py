import json

from helpers import TARGETS

from sparring.cli import main, webhook_payload
from sparring.scm.local import load_scenarios
from sparring.service.webhook import to_bout_request


def test_scenarios(capsys):
    assert main(["scenarios"]) == 0
    assert "05-share-preview   PR #45" in capsys.readouterr().out


def test_demo_writes_a_verifiable_evidence_bundle(tmp_path, capsys):
    data = str(tmp_path / "data")
    assert main(["demo", "02-admin-export", "--data", data, "--llm", "off", "--plain"]) == 0
    out = capsys.readouterr().out
    assert "EXPLOIT CONFIRMED F1: Missing function level authorization (CWE-862)" in out
    assert "Verdict FIXED (action_required)" in out
    bundle = tmp_path / "data" / "out" / "local-invoicely-pr42"
    attestation, key = bundle / "attestation.json", bundle / "attestation.pub.pem"
    assert main(["verify-attestation", str(attestation), "--key", str(key)]) == 0
    assert main(["audit", "--data", data]) == 0

    envelope = json.loads(attestation.read_text())
    envelope["signatures"][0]["sig"] = "A" * 88
    attestation.write_text(json.dumps(envelope))
    assert main(["verify-attestation", str(attestation), "--key", str(key)]) == 1


def test_unknown_scenario(tmp_path, capsys):
    assert main(["demo", "99-nope", "--data", str(tmp_path)]) == 2
    assert "Pick one of" in capsys.readouterr().out


def test_audit_without_a_log(tmp_path):
    assert main(["audit", "--data", str(tmp_path)]) == 1


def test_fake_webhook_payload_round_trips():
    for scenario in load_scenarios(TARGETS):
        request = to_bout_request(webhook_payload(scenario))
        assert request == scenario.request().model_copy(update={"installation": "local"})
