import asyncio

import pytest
from helpers import MANIFEST

from sparring.blue.agent import BlueAgent, PriorAttempt
from sparring.blue.fixers import default_fixers
from sparring.blue.rules import MAX_CHANGED_LINES, check_patch
from sparring.domain.model import FileEdit, Patch
from sparring.workspace import PatchError, apply_edits, fork


@pytest.fixture
def head(container, tmp_path):
    def checkout(scenario_id: str):
        request = container.scm.scenario(scenario_id).request()
        return asyncio.run(container.scm.checkout(request, tmp_path / scenario_id)).head

    return checkout


def proven(bouts, scenario_id: str, strategy: str):
    _, runs = bouts
    return next(r.finding for r in runs[scenario_id].outcome.findings if r.finding.strategy == strategy)


def patched_source(workspace, candidate, tmp_path):
    tree = fork(workspace, tmp_path / "candidate")
    apply_edits(tree, candidate.edits)
    return (tree / candidate.edits[0].path).read_text()


def test_sqli_ladder_starts_with_a_filter_then_binds_parameters(bouts, head, tmp_path):
    sqli = proven(bouts, "01-agent-search", "sqli")
    workspace = head("01-agent-search")
    ladder = default_fixers().get("sqli").candidates(sqli, workspace, MANIFEST)
    assert [c.approach for c in ladder] == [
        "Reject q values that look like SQL injection",
        "Bind user input as query parameters instead of formatting it into SQL",
    ]
    assert 'raise HTTPException(status_code=400, detail="Invalid query")' in patched_source(
        workspace, ladder[0], tmp_path
    )
    bound = ladder[1].edits[0].new
    assert "customer LIKE ?" in bound
    assert "'%{q}%'" not in bound
    assert 'f"%{q}%"' in bound


def test_tenant_scope_fix(bouts, head):
    idor = proven(bouts, "01-agent-search", "idor")
    [candidate] = default_fixers().get("idor").candidates(idor, head("01-agent-search"), MANIFEST)
    edit = candidate.edits[0]
    assert "AND tenant_id = ?" in edit.new
    assert "user.tenant_id" in edit.new
    assert edit.path == "invoicely/app.py"


def test_require_role_fix(bouts, head):
    authz = proven(bouts, "02-admin-export", "missing-authz")
    [candidate] = default_fixers().get("missing-authz").candidates(authz, head("02-admin-export"), MANIFEST)
    assert "dependencies=[Depends(require_admin)]" in candidate.edits[0].new


def test_no_candidate_for_an_unfamiliar_code_shape(bouts, head):
    idor = proven(bouts, "05-share-preview", "idor")
    agent = BlueAgent(default_fixers())
    patch = asyncio.run(agent.propose(idor, head("05-share-preview"), MANIFEST, 1, [], ["invoicely/app.py"]))
    assert patch is None


def test_ladder_climbs_one_rung_per_rejected_round(bouts, head):
    sqli = proven(bouts, "01-agent-search", "sqli")
    workspace = head("01-agent-search")
    agent = BlueAgent(default_fixers())
    first = asyncio.run(agent.propose(sqli, workspace, MANIFEST, 1, [], []))
    assert first.author == "blue:rules" and first.finding_id == sqli.id
    history = [PriorAttempt("blue:rules", first.approach, "bypass variants: variant 1 of 3 bypassed the patch")]
    second = asyncio.run(agent.propose(sqli, workspace, MANIFEST, 2, history, []))
    history.append(PriorAttempt("blue:rules", second.approach, "rejected"))
    assert first.approach != second.approach
    assert asyncio.run(agent.propose(sqli, workspace, MANIFEST, 3, history, [])) is None


def edit(path: str = "invoicely/app.py", old: str = "x = 1\n", new: str = "x = 2\n") -> FileEdit:
    return FileEdit(path=path, old=old, new=new)


def patch(*edits: FileEdit) -> Patch:
    return Patch(finding_id="F1", round=1, author="blue:claude", approach="test", edits=edits)


ALLOWED = {"invoicely/app.py", "invoicely/db.py"}


def test_patch_rules_accept_a_small_scoped_fix():
    assert check_patch(patch(edit()), ALLOWED, "tests") == []


@pytest.mark.parametrize(
    ("bad", "problem"),
    [
        (edit(path="invoicely/billing.py"), "outside the blast radius"),
        (edit(path="tests/test_invoices.py"), "blue may not edit tests"),
        (edit(path=".github/workflows/ci.yml"), "CI, dependency or gate config"),
        (edit(new="import subprocess\n"), "imports subprocess"),
        (edit(new="from os import system\n"), "imports os"),
        (edit(new="value = eval(q)\n"), "dynamic call"),
        (edit(new="data = getattr(user, field)\n"), "dynamic call"),
        (edit(new="".join(f"line_{n} = {n}\n" for n in range(MAX_CHANGED_LINES))), "more than the limit"),
    ],
)
def test_patch_rules_reject_risky_patches(bad, problem):
    problems = check_patch(patch(bad), ALLOWED, "tests")
    assert any(problem in p for p in problems), problems


def test_patch_rules_reject_an_empty_patch():
    assert check_patch(patch(), ALLOWED, "tests") == ["the patch is empty"]


def test_apply_edits_needs_exactly_one_match(tmp_path):
    (tmp_path / "invoicely").mkdir()
    target = tmp_path / "invoicely" / "app.py"
    target.write_text("x = 1\nx = 1\n")
    with pytest.raises(PatchError):
        apply_edits(tmp_path, (edit(),))
    target.write_text("y = 0\n")
    with pytest.raises(PatchError):
        apply_edits(tmp_path, (edit(),))
    with pytest.raises(PatchError):
        apply_edits(tmp_path, (edit(path="../outside.py"),))
