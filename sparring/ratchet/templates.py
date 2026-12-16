"""Turns a confirmed exploit into artifacts that live in the customer's repo.

Template method: the skeleton is always the same (header, setup, replay the exploit, assert the oracle stays
silent) and each artifact fills in the steps for its own format.
"""

import json
import shlex
from abc import ABC, abstractmethod
from typing import ClassVar
from urllib.parse import urlencode

from sparring.domain.manifest import Manifest
from sparring.domain.model import Finding


class ExploitTemplate(ABC):
    framework: ClassVar[str]

    def render(self, finding: Finding, manifest: Manifest) -> str:
        parts = [
            self.header(finding),
            self.setup(finding, manifest),
            self.replay(finding),
            self.check(finding, manifest),
        ]
        return "\n".join(part for part in parts if part).rstrip() + "\n"

    @abstractmethod
    def path(self, finding: Finding, manifest: Manifest) -> str: ...

    @abstractmethod
    def header(self, finding: Finding) -> str: ...

    @abstractmethod
    def setup(self, finding: Finding, manifest: Manifest) -> str: ...

    @abstractmethod
    def replay(self, finding: Finding) -> str: ...

    @abstractmethod
    def check(self, finding: Finding, manifest: Manifest) -> str: ...


def literal(value: str | dict) -> str:
    """Render a string or a str-to-str dict as a double-quoted Python literal."""
    return json.dumps(value)


def _import(reference: str) -> tuple[str, str]:
    module, _, name = reference.partition(":")
    return module, name


class PytestRegression(ExploitTemplate):
    framework = "pytest"

    def path(self, finding: Finding, manifest: Manifest) -> str:
        return f"{manifest.tests.rstrip('/')}/security/{self._test_name(finding)}.py"

    def header(self, finding: Finding) -> str:
        return (
            f'"""Regression test from Sparring Partner finding {finding.id}: {finding.title} ({finding.cwe}).\n\n'
            f"Before the fix this request was proven to work: {finding.proof.detail}.\n"
            'It must keep failing."""\n'
        )

    def setup(self, finding: Finding, manifest: Manifest) -> str:
        factory_module, factory = _import(manifest.factory)
        seed_module, seed = _import(manifest.seed)
        return (
            "from fastapi.testclient import TestClient\n\n"
            f"from {factory_module} import {factory}\n"
            f"from {seed_module} import {seed}\n\n\n"
            f"def {self._test_name(finding)}(tmp_path):\n"
            '    db_path = str(tmp_path / "regression.db")\n'
            f'    world = {seed}(db_path, "regression")\n'
            f"    client = TestClient({factory}(db_path))\n"
            f'    identity = world["identities"].get({literal(finding.exploit.identity)})\n'
            f"    headers = {literal(dict(finding.exploit.headers))}\n"
            "    if identity:\n"
            '        headers["Authorization"] = f"Bearer {identity[\'token\']}"'
        )

    def replay(self, finding: Finding) -> str:
        exploit = finding.exploit
        return (
            f"    response = client.request(\n"
            f"        {literal(exploit.method)},\n"
            f"        {literal(exploit.path)},\n"
            f"        params={literal(dict(exploit.query))},\n"
            "        headers=headers,\n"
            "    )"
        )

    def check(self, finding: Finding, manifest: Manifest) -> str:
        if finding.proof.oracle == "access-matrix":
            rule = manifest.protected_by(finding.route.path)
            roles = ", ".join(rule.roles) if rule else "privileged roles"
            message = f"{finding.exploit.identity} reached {finding.route.path}, which is limited to {roles}"
            return f"    assert not 200 <= response.status_code < 300, {literal(message)}"
        return (
            '    own_tenant = identity["tenant"] if identity else None\n'
            "    leaked = [\n"
            "        token\n"
            '        for tenant, tokens in world["canaries"].items()\n'
            "        if tenant != own_tenant\n"
            "        for token in tokens\n"
            "        if token in response.text\n"
            "    ]\n"
            '    assert not leaked, f"another tenant\'s data leaked: {leaked}"'
        )

    @staticmethod
    def _test_name(finding: Finding) -> str:
        return f"test_sp_{finding.strategy.replace('-', '_')}_{finding.route.handler}"


class CurlReplay(ExploitTemplate):
    """Shell replay for the evidence bundle, so a human can reproduce the exploit against any deploy."""

    framework = "curl"

    def path(self, finding: Finding, manifest: Manifest) -> str:
        return f"replay_{finding.id.lower()}.sh"

    def header(self, finding: Finding) -> str:
        return (
            "#!/bin/sh\n"
            f"# Replay of Sparring Partner finding {finding.id}: {finding.title} ({finding.cwe}).\n"
            f"# Proof at the time: {finding.proof.detail}.\n"
            "# Usage: SP_TARGET=https://preview.example.com SP_TOKEN=<token of the caller> sh this-file\n"
            "set -eu"
        )

    def setup(self, finding: Finding, manifest: Manifest) -> str:
        return ""

    def replay(self, finding: Finding) -> str:
        exploit = finding.exploit
        query = f"?{urlencode(exploit.query)}" if exploit.query else ""
        parts = ["curl", "-sS", "-X", exploit.method]
        if exploit.identity != "anonymous":
            parts += ["-H", '"Authorization: Bearer $SP_TOKEN"']
        for name, value in exploit.headers.items():
            parts += ["-H", shlex.quote(f"{name}: {value}")]
        parts.append(f'"$SP_TARGET"{shlex.quote(exploit.path + query)}')
        return " ".join(parts)

    def check(self, finding: Finding, manifest: Manifest) -> str:
        if finding.proof.oracle == "canary":
            return "# Before the fix the body contained canary tokens owned by another tenant."
        return "# Before the fix this returned 2xx to a caller without the required role."
