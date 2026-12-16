import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from sparring.domain.ports import Decision, PolicyEngine

REGO_DIR = Path(__file__).parent / "rego"
GATE = REGO_DIR / "gate.rego"


def rego_version() -> str:
    match = re.search(r'policy_version := "([^"]+)"', GATE.read_text())
    return match.group(1) if match else "unknown"


class OpaPolicy:
    """Evaluates gate.rego with the opa binary."""

    name = "opa"

    def __init__(self, binary: str, policy_dir: Path = REGO_DIR):
        self._binary = binary
        self._policy_dir = policy_dir
        self.version = rego_version()

    def decide(self, document: dict) -> Decision:
        result = subprocess.run(
            [
                self._binary,
                "eval",
                "--format",
                "json",
                "--stdin-input",
                "--data",
                str(self._policy_dir / "gate.rego"),
                "data.sparring.gate.decision",
            ],
            input=json.dumps(document),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        value = json.loads(result.stdout)["result"][0]["expressions"][0]["value"]
        return Decision(verdict=value["verdict"], conclusion=value["conclusion"], reasons=tuple(value["reasons"]))


class BuiltinPolicy:
    """A line-for-line mirror of gate.rego for machines without opa. A parity test runs both on every input
    combination whenever opa is installed, so the two cannot drift silently."""

    name = "builtin"

    def __init__(self):
        self.version = rego_version()

    def decide(self, document: dict) -> Decision:
        bout, findings, config = document["bout"], document["findings"], document["config"]

        def ratchet_satisfied(finding: dict) -> bool:
            return not config.get("require_ratchet") or bool(finding.get("ratcheted"))

        def verified(finding: dict) -> bool:
            return finding["status"] == "fixed" and ratchet_satisfied(finding)

        if bout["status"] == "inconclusive":
            verdict = "INCONCLUSIVE"
        elif any(not verified(f) for f in findings):
            verdict = "BLOCKED"
        elif findings:
            verdict = "FIXED"
        elif bout.get("coverage") == "partial":
            verdict = "INCONCLUSIVE"
        else:
            verdict = "PASS"

        auto_commit = bool(config.get("auto_commit")) and bout.get("author_kind") != "agent"
        if verdict == "PASS":
            conclusion = "success"
        elif verdict == "FIXED":
            conclusion = "success" if auto_commit else "action_required"
        elif verdict == "BLOCKED":
            conclusion = "failure"
        else:
            conclusion = "neutral" if config.get("fail_mode") == "open" else "failure"

        reasons = set()
        if bout.get("skipped"):
            reasons.add("Recon found no attack surface in this diff.")
        if verdict == "PASS" and not bout.get("skipped"):
            reasons.add("No exploit was proven within budget.")
        if bout.get("coverage") == "partial":
            reasons.add("The request budget ran out before every hypothesis was attacked.")
        if bout["status"] == "inconclusive":
            reasons.add("The bout did not finish.")
        for finding in findings:
            if finding["status"] != "fixed":
                reasons.add(f"{finding['id']} is proven and has no verified fix.")
            elif not ratchet_satisfied(finding):
                reasons.add(
                    f"{finding['id']} is fixed, but its regression test did not fail before and pass after the patch."
                )
            else:
                reasons.add(f"{finding['id']} is proven, patched, re-attacked and saved as a regression test.")
        if verdict == "FIXED" and config.get("auto_commit") and bout.get("author_kind") == "agent":
            reasons.add("Agent-authored PR, so a human must accept the patch.")
        return Decision(verdict=verdict, conclusion=conclusion, reasons=tuple(sorted(reasons)))


def select_policy(mode: str = "auto") -> PolicyEngine:
    binary = os.environ.get("SPARRING_OPA") or shutil.which("opa")
    if mode == "opa" or (mode == "auto" and binary):
        if not binary:
            raise RuntimeError("SPARRING_POLICY=opa but no opa binary was found")
        return OpaPolicy(binary)
    return BuiltinPolicy()
