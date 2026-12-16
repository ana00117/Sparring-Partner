"""Contracts other code depends on: event schemas, the hexagonal boundary of the domain, and the gate's inputs."""

import ast
import hashlib
import json
import sys
from pathlib import Path

from sparring.config import PROJECT_ROOT
from sparring.domain.events import REGISTRY

SNAPSHOT = Path(__file__).parent / "snapshots" / "event_schemas.json"


def schema_fingerprints() -> dict[str, str]:
    return {
        key: hashlib.sha256(json.dumps(cls.model_json_schema(), sort_keys=True).encode()).hexdigest()[:16]
        for key, cls in sorted(REGISTRY.items())
    }


def test_event_schemas_only_change_with_a_version_bump():
    expected = json.loads(SNAPSHOT.read_text())
    current = schema_fingerprints()
    for key, fingerprint in expected.items():
        assert current.get(key) == fingerprint, (
            f"{key} changed shape. Stored events would no longer parse: add a new version of the event and an "
            "upcaster instead of editing this one."
        )
    added = sorted(set(current) - set(expected))
    assert not added, f"new event types {added}: add them to {SNAPSHOT.name}"


def test_domain_has_no_infrastructure_imports():
    allowed_third_party = {"pydantic"}
    for path in sorted((PROJECT_ROOT / "sparring" / "domain").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                modules = [node.module]
            else:
                continue
            for module in modules:
                root = module.split(".")[0]
                if root == "sparring":
                    assert module.startswith("sparring.domain"), f"{path.name} imports {module}"
                else:
                    assert root in sys.stdlib_module_names or root in allowed_third_party, (
                        f"{path.name} imports {module}"
                    )
                assert root not in {"sqlite3", "subprocess", "socket"}, f"{path.name} imports {module}"
