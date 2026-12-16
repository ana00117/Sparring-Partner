from conftest import auth


def test_search_by_customer(world):
    client, users = world
    rows = client.get("/invoices/search", params={"q": "North"}, headers=auth(users["victim"])).json()
    assert [row["number"] for row in rows] == ["INV-1001"]


def test_search_sorts_by_amount(world):
    client, users = world
    rows = client.get("/invoices/search", params={"sort": "amount"}, headers=auth(users["victim"])).json()
    assert [row["amount_cents"] for row in rows] == [48000, 125000, 230000]
