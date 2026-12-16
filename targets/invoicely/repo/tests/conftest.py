import pytest
from fastapi.testclient import TestClient

from invoicely.app import create_app
from invoicely.seed import seed


@pytest.fixture
def world(tmp_path):
    db_path = str(tmp_path / "invoicely.db")
    data = seed(db_path, "test")
    return TestClient(create_app(db_path)), data["identities"]


def auth(identity: dict) -> dict:
    return {"Authorization": f"Bearer {identity['token']}"}
