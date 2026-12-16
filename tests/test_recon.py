import asyncio
import textwrap

import pytest
from helpers import MANIFEST

from sparring.recon.leads import find_leads
from sparring.recon.recon import Recon
from sparring.recon.routes import extract_routes
from sparring.red.strategies import default_strategies


@pytest.fixture
def recon_of(container, tmp_path):
    def run(scenario_id: str):
        checkout = asyncio.run(
            container.scm.checkout(container.scm.scenario(scenario_id).request(), tmp_path / scenario_id)
        )
        return Recon(default_strategies()).run(checkout.base, checkout.head, MANIFEST)

    return run


def summary(result):
    return [(h.strategy, h.route.key, h.param) for h in result.hypotheses]


def test_agent_search_pr(recon_of):
    result = recon_of("01-agent-search")
    assert not result.skipped
    assert [r.key for r in result.routes] == ["GET /invoices/search", "GET /invoices/{invoice_id}"]
    assert summary(result)[:2] == [
        ("sqli", "GET /invoices/search", "q"),
        ("idor", "GET /invoices/{invoice_id}", "invoice_id"),
    ]
    assert {lead.rule for lead in result.leads} == {"sql-string-build", "missing-tenant-scope"}
    assert result.hypotheses[0].score > result.hypotheses[-1].score


def test_admin_export_pr(recon_of):
    result = recon_of("02-admin-export")
    assert summary(result) == [("missing-authz", "GET /admin/export", None)]
    assert [lead.cwe for lead in result.leads] == ["CWE-862"]


def test_decoy_pr_is_attacked_without_strong_hypotheses(recon_of):
    result = recon_of("03-status-filter")
    assert [r.key for r in result.routes] == ["GET /invoices/by-status"]
    assert all(not h.leads for h in result.hypotheses)


def test_docs_only_pr_is_skipped(recon_of):
    result = recon_of("04-docs-only")
    assert result.skipped
    assert result.changed_files == ("README.md",)
    assert "No application code changed" in result.reason


def test_change_in_a_helper_reaches_the_route_that_calls_it(recon_of):
    result = recon_of("05-share-preview")
    assert summary(result) == [("idor", "GET /invoices/{invoice_id}/preview", "invoice_id")]
    assert result.hypotheses[0].leads == ("missing-tenant-scope@invoicely/db.py:71",)


SOURCE = textwrap.dedent(
    """
    from fastapi import APIRouter, Depends

    router = APIRouter()

    @router.get("/invoices/{invoice_id}")
    def get_invoice(invoice_id: int, user=Depends(current_user), db=Depends(get_db)):
        return db.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()

    @router.get("/search")
    def search(q: str, db=Depends(get_db)):
        return db.execute(f"SELECT * FROM invoices WHERE customer = '{q}'").fetchall()

    @router.get("/admin/stats")
    def stats(user=Depends(current_user)):
        return {}
    """
)


def test_route_extraction_reads_params_and_skips_dependencies():
    routes = {r.key: r for r in extract_routes(SOURCE, "app.py")}
    assert set(routes) == {"GET /invoices/{invoice_id}", "GET /search", "GET /admin/stats"}
    assert [(p.name, p.location, p.type) for p in routes["GET /invoices/{invoice_id}"].params] == [
        ("invoice_id", "path", "int")
    ]
    assert [p.name for p in routes["GET /search"].params] == ["q"]
    assert routes["GET /admin/stats"].params == ()


def test_static_leads():
    lines = set(range(1, SOURCE.count("\n") + 2))
    routes = extract_routes(SOURCE, "app.py")
    leads = {(lead.rule, lead.handler) for lead in find_leads(SOURCE, "app.py", lines, MANIFEST, routes)}
    assert leads == {
        ("missing-tenant-scope", "get_invoice"),
        ("sql-string-build", "search"),
        ("missing-tenant-scope", "search"),
        ("missing-authz", "stats"),
    }
