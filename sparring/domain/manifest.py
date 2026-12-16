import fnmatch
import tomllib
from pathlib import Path

from pydantic import Field

from .model import Value

MANIFEST_FILE = ".sparring.toml"


class AccessRule(Value):
    path: str
    roles: tuple[str, ...]

    def covers(self, path: str) -> bool:
        return fnmatch.fnmatchcase(path, self.path)


class Tenancy(Value):
    column: str = "tenant_id"
    principal: str = "user.tenant_id"
    tables: tuple[str, ...] = ()


class GatePolicy(Value):
    fail_mode: str = "closed"
    auto_commit: bool = False
    require_ratchet: bool = True


class Manifest(Value):
    package: str
    factory: str
    seed: str
    tests: str = "tests"
    admin_dependency: str = "require_admin"
    tenancy: Tenancy = Field(default_factory=Tenancy)
    access: tuple[AccessRule, ...] = ()
    policy: GatePolicy = Field(default_factory=GatePolicy)

    def protected_by(self, path: str) -> AccessRule | None:
        return next((rule for rule in self.access if rule.covers(path)), None)


def load_manifest(repo: Path) -> Manifest:
    path = repo / MANIFEST_FILE
    if not path.is_file():
        raise FileNotFoundError(f"{MANIFEST_FILE} not found in {repo}")
    raw = tomllib.loads(path.read_text())
    app = raw.get("app", {})
    return Manifest(
        package=app["package"],
        factory=app["factory"],
        seed=app["seed"],
        tests=raw.get("tests", {}).get("path", "tests"),
        admin_dependency=raw.get("auth", {}).get("admin_dependency", "require_admin"),
        tenancy=Tenancy(**raw.get("tenancy", {})),
        access=tuple(AccessRule(**rule) for rule in raw.get("access", [])),
        policy=GatePolicy(**raw.get("policy", {})),
    )
