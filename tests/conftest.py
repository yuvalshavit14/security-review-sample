import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

PASSWORD = "correct-horse-battery"


@pytest.fixture
def settings(tmp_path):
    return Settings(data_dir=tmp_path, llm_api_key="test-llm-key-5b1f0c9a")


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings)) as c:
        yield c


def register(client: TestClient, username: str, password: str = PASSWORD) -> dict[str, str]:
    """Create a user and return auth headers for it."""
    creds = {"username": username, "password": password}
    assert client.post("/auth/register", json=creds).status_code == 201
    response = client.post("/auth/login", json=creds)
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def create_note(client: TestClient, headers: dict, title: str = "private", body: str = "") -> int:
    response = client.post("/notes", json={"title": title, "body": body}, headers=headers)
    assert response.status_code == 201
    return response.json()["id"]


@pytest.fixture
def alice(client):
    return register(client, "alice")


@pytest.fixture
def bob(client):
    return register(client, "bob")
