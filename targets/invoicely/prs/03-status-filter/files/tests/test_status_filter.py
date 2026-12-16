from conftest import auth


def test_filters_by_status(world):
    client, users = world
    rows = client.get("/invoices/by-status", params={"status": "draft"}, headers=auth(users["victim"])).json()
    assert [row["number"] for row in rows] == ["INV-1002"]
