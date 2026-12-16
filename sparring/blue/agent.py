from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from sparring.domain.manifest import Manifest
from sparring.domain.model import FileEdit, Finding, Patch
from sparring.llm.gateway import LlmSession

from .fixers import FixerRegistry

SYSTEM = """You are the blue agent in Sparring Partner, an automated merge gate. A deterministic oracle has \
proven an exploit against a pull request's preview build. Write the smallest patch that closes the hole for \
every variant of the attack, keeps legitimate use working and keeps the existing tests passing. Only edit \
application code, never tests, CI or dependency files, and do not add imports of network or process modules. \
Each edit replaces one exact, unique snippet of the current file. Your patch will be rebuilt and re-attacked \
with the exploit and its bypass variants, so a filter that only blocks the exact payload will be rejected."""

PATCH_SCHEMA = {
    "type": "object",
    "properties": {
        "approach": {"type": "string"},
        "edits": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"path": {"type": "string"}, "old": {"type": "string"}, "new": {"type": "string"}},
                "required": ["path", "old", "new"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["approach", "edits"],
    "additionalProperties": False,
}


@dataclass(frozen=True)
class PriorAttempt:
    author: str
    approach: str
    reason: str


class BlueAgent:
    """Writes patches. Claude goes first when a key is configured; the rule-based fix ladder is the fallback."""

    def __init__(self, fixers: FixerRegistry, llm: LlmSession | None = None):
        self._fixers = fixers
        self._llm = llm

    async def propose(
        self,
        finding: Finding,
        workspace: Path,
        manifest: Manifest,
        round_: int,
        history: list[PriorAttempt],
        editable: list[str],
    ) -> Patch | None:
        if self._llm and self._llm.enabled:
            patch = await self._ask_claude(finding, workspace, round_, history, editable)
            if patch:
                return patch
        return self._from_ladder(finding, workspace, manifest, round_, history)

    def _from_ladder(
        self, finding: Finding, workspace: Path, manifest: Manifest, round_: int, history: list[PriorAttempt]
    ) -> Patch | None:
        fixer = self._fixers.get(finding.strategy)
        if fixer is None:
            return None
        rung = sum(1 for attempt in history if attempt.author == "blue:rules")
        ladder = fixer.candidates(finding, workspace, manifest)
        if rung >= len(ladder):
            return None
        candidate = ladder[rung]
        return Patch(
            finding_id=finding.id, round=round_, author="blue:rules", approach=candidate.approach, edits=candidate.edits
        )

    async def _ask_claude(
        self, finding: Finding, workspace: Path, round_: int, history: list[PriorAttempt], editable: list[str]
    ) -> Patch | None:
        files = "\n\n".join(f"--- {name}\n{(workspace / name).read_text()}" for name in editable)
        previous = "\n".join(f"- {a.approach}: rejected because {a.reason}" for a in history) or "- none"
        variants = "\n".join(f"- {v.describe()}" for v in finding.variants) or "- none"
        prompt = f"""Finding {finding.id}: {finding.title} ({finding.cwe}) on {finding.route.key}, \
handler {finding.route.handler} in {finding.route.file}.
Exploit: {finding.exploit.describe()}
Oracle proof: {finding.proof.detail}
Variants that also worked before the fix:
{variants}
Earlier patch attempts:
{previous}

Files you may edit:
{files}

Return the patch as JSON edits."""
        data = await self._llm.complete_json(f"blue patch {finding.id} round {round_}", SYSTEM, prompt, PATCH_SCHEMA)
        if not data:
            return None
        try:
            edits = tuple(FileEdit(**edit) for edit in data["edits"])
            return Patch(
                finding_id=finding.id, round=round_, author="blue:claude", approach=data["approach"], edits=edits
            )
        except (KeyError, TypeError, ValidationError):
            return None
