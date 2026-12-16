"""Regression test from Sparring Partner finding F1: SQL injection (CWE-89).

Before the fix this request was proven to work: attacker (globex) received 3 canary tokens owned by acme.
It must keep failing."""

from fastapi.testclient import TestClient

from invoicely.app import create_app
from invoicely.seed import seed


def test_sp_sqli_search_invoices(tmp_path):
    db_path = str(tmp_path / "regression.db")
    world = seed(db_path, "regression")
    client = TestClient(create_app(db_path))
    identity = world["identities"].get("attacker")
    headers = {}
    if identity:
        headers["Authorization"] = f"Bearer {identity['token']}"
    response = client.request(
        "GET",
        "/invoices/search",
        params={"q": "%' OR 1=1 --"},
        headers=headers,
    )
    own_tenant = identity["tenant"] if identity else None
    leaked = [
        token
        for tenant, tokens in world["canaries"].items()
        if tenant != own_tenant
        for token in tokens
        if token in response.text
    ]
    assert not leaked, f"another tenant's data leaked: {leaked}"
