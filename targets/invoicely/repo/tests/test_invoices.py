from conftest import auth


def test_health(world):
    client, _ = world
    assert client.get("/health").json() == {"status": "ok"}


def test_requires_token(world):
    client, _ = world
    assert client.get("/invoices").status_code == 401


def test_lists_own_invoices(world):
    client, users = world
    numbers = [row["number"] for row in client.get("/invoices", headers=auth(users["victim"])).json()]
    assert numbers == ["INV-1001", "INV-1002", "INV-1003"]


def test_reads_own_invoice(world):
    client, users = world
    response = client.get("/invoices/1", headers=auth(users["victim"]))
    assert response.status_code == 200
    assert response.json()["number"] == "INV-1001"


def test_creates_invoice(world):
    client, users = world
    payload = {"number": "INV-1004", "customer": "Litware", "amount_cents": 5000}
    response = client.post("/invoices", json=payload, headers=auth(users["victim"]))
    assert response.status_code == 201
    assert client.get(f"/invoices/{response.json()['id']}", headers=auth(users["victim"])).status_code == 200


def test_admin_routes_need_admin(world):
    client, users = world
    assert client.get("/admin/tenants", headers=auth(users["victim"])).status_code == 403
    assert client.get("/admin/tenants", headers=auth(users["admin"])).status_code == 200
