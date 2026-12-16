import hashlib
import json
import shutil
import tomllib
from dataclasses import dataclass
from pathlib import Path

from sparring.domain.events import BoutRequested
from sparring.domain.model import AuthorKind
from sparring.domain.ports import Checkout
from sparring.workspace import fork, safe_path, tree_digest


@dataclass(frozen=True)
class Scenario:
    """A pull request kept on disk as an overlay of whole files on top of a target repo."""

    id: str
    target: str
    number: int
    title: str
    author: str
    author_kind: AuthorKind
    summary: str
    expect: str
    seeded: tuple[str, ...]
    deleted: tuple[str, ...]
    files: Path
    repo: Path

    @property
    def repo_name(self) -> str:
        return f"local/{self.target}"

    def head_sha(self) -> str:
        digest = hashlib.sha1(tree_digest(self.repo).encode())
        if self.files.is_dir():
            for path in sorted(p for p in self.files.rglob("*") if p.is_file()):
                digest.update(path.relative_to(self.files).as_posix().encode() + path.read_bytes())
        for name in self.deleted:
            digest.update(b"deleted:" + name.encode())
        return digest.hexdigest()

    def request(self, max_rounds: int = 3) -> BoutRequested:
        return BoutRequested(
            repo=self.repo_name,
            pr_number=self.number,
            head_ref=self.id,
            head_sha=self.head_sha(),
            base_sha=tree_digest(self.repo),
            title=self.title,
            author=self.author,
            author_kind=self.author_kind,
            installation="local",
            max_rounds=max_rounds,
        )


def load_scenarios(targets: Path) -> list[Scenario]:
    scenarios = []
    for meta in sorted(targets.glob("*/prs/*/pr.toml")):
        raw = tomllib.loads(meta.read_text())
        target_dir = meta.parents[2]
        scenarios.append(
            Scenario(
                id=meta.parent.name,
                target=target_dir.name,
                number=raw["number"],
                title=raw["title"],
                author=raw["author"],
                author_kind=AuthorKind(raw.get("author_kind", "human")),
                summary=raw.get("summary", ""),
                expect=raw.get("expect", ""),
                seeded=tuple(raw.get("seeded", [])),
                deleted=tuple(raw.get("delete", [])),
                files=meta.parent / "files",
                repo=target_dir / "repo",
            )
        )
    return scenarios


class LocalScm:
    """SCM adapter for offline demos. Check runs and PR comments are written to disk instead of GitHub."""

    def __init__(self, targets: Path, out_dir: Path):
        self.out_dir = out_dir
        self._scenarios = {s.id: s for s in load_scenarios(targets)}
        self.checks: dict[str, dict] = {}
        self.comments: dict[str, str] = {}

    def scenarios(self) -> list[Scenario]:
        return list(self._scenarios.values())

    def scenario(self, scenario_id: str) -> Scenario:
        try:
            return self._scenarios[scenario_id]
        except KeyError:
            raise KeyError(f"unknown scenario {scenario_id!r}") from None

    async def checkout(self, request: BoutRequested, into: Path) -> Checkout:
        scenario = self.scenario(request.head_ref)
        base = fork(scenario.repo, into / "base")
        head = fork(scenario.repo, into / "head")
        if scenario.files.is_dir():
            shutil.copytree(scenario.files, head, dirs_exist_ok=True)
        for name in scenario.deleted:
            safe_path(head, name).unlink(missing_ok=True)
        return Checkout(base=base, head=head)

    def pr_dir(self, request: BoutRequested) -> Path:
        path = self.out_dir / f"{request.repo.replace('/', '-')}-pr{request.pr_number}"
        path.mkdir(parents=True, exist_ok=True)
        return path

    async def start_check(self, request: BoutRequested) -> str:
        check_id = f"local-{request.pr_number}-{request.head_sha[:8]}"
        self.checks[check_id] = {"name": "sparring/bout", "head_sha": request.head_sha, "status": "in_progress"}
        self._write_check(request, check_id)
        return check_id

    async def complete_check(
        self, request: BoutRequested, check_id: str, conclusion: str, title: str, summary: str
    ) -> None:
        self.checks[check_id].update(status="completed", conclusion=conclusion, title=title, summary=summary)
        self._write_check(request, check_id)

    async def post_comment(self, request: BoutRequested, body: str) -> None:
        self.comments[f"{request.repo}#{request.pr_number}"] = body
        (self.pr_dir(request) / "comment.md").write_text(body)

    def _write_check(self, request: BoutRequested, check_id: str) -> None:
        (self.pr_dir(request) / "check.json").write_text(json.dumps(self.checks[check_id], indent=2))
