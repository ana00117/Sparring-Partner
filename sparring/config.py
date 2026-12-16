import os
from dataclasses import dataclass, field, replace
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _float(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("SPARRING_DATA", ".sparring")))
    targets_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("SPARRING_TARGETS", PROJECT_ROOT / "targets"))
    )
    max_rounds: int = field(default_factory=lambda: _int("SPARRING_MAX_ROUNDS", 3))
    max_requests: int = field(default_factory=lambda: _int("SPARRING_MAX_REQUESTS", 400))
    token_budget: int = field(default_factory=lambda: _int("SPARRING_TOKEN_BUDGET", 400_000))
    bout_timeout: float = field(default_factory=lambda: _float("SPARRING_BOUT_TIMEOUT", 900))
    step_timeout: float = field(default_factory=lambda: _float("SPARRING_STEP_TIMEOUT", 60))
    test_timeout: float = field(default_factory=lambda: _float("SPARRING_TEST_TIMEOUT", 120))
    llm: str = field(default_factory=lambda: os.environ.get("SPARRING_LLM", "auto"))
    policy: str = field(default_factory=lambda: os.environ.get("SPARRING_POLICY", "auto"))
    webhook_secret: str = field(default_factory=lambda: os.environ.get("SPARRING_WEBHOOK_SECRET", ""))
    workers: int = field(default_factory=lambda: _int("SPARRING_WORKERS", 4))
    per_installation: int = field(default_factory=lambda: _int("SPARRING_PER_INSTALLATION", 2))
    keep_workspaces: bool = field(default_factory=lambda: os.environ.get("SPARRING_KEEP_WORKSPACES") == "1")

    def with_(self, **changes) -> "Settings":
        return replace(self, **changes)

    @property
    def events_db(self) -> Path:
        return self.data_dir / "events.db"

    @property
    def read_db(self) -> Path:
        return self.data_dir / "read.db"

    @property
    def workspaces(self) -> Path:
        return self.data_dir / "workspaces"

    @property
    def scratch(self) -> Path:
        return self.data_dir / "sandboxes"

    @property
    def out_dir(self) -> Path:
        return self.data_dir / "out"

    @property
    def key_path(self) -> Path:
        return self.data_dir / "keys" / "attestation.pem"
