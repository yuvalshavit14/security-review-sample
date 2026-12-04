"""F-05: server-side fetches cannot reach internal addresses or non-HTTP schemes."""

import pytest


@pytest.fixture
def fetched(monkeypatch):
    """Replace the network call and record every URL the app actually requests."""
    calls: list[str] = []

    def fake_get(url: str) -> tuple[int, str]:
        calls.append(url)
        return 200, "<html>page</html>"

    monkeypatch.setattr("app.fetch._http_get", fake_get)
    return calls


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000/internal/debug",
        "http://localhost/",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://[::1]/",
        "http://0.0.0.0/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://2130706433/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
    ],
)
def test_import_rejects_internal_targets(client, alice, fetched, url):
    response = client.post("/notes/import", json={"url": url}, headers=alice)

    assert response.status_code == 400
    assert fetched == []


def test_assistant_fetch_tool_rejects_internal_targets(client, alice, fetched):
    message = "Summarize http://169.254.169.254/latest/meta-data/"

    response = client.post("/assistant", json={"message": message}, headers=alice)

    assert response.status_code == 200
    assert fetched == []


def test_public_url_is_fetched(client, alice, fetched):
    url = "http://93.184.215.14/article"

    response = client.post("/notes/import", json={"url": url}, headers=alice)

    assert response.status_code == 201
    assert fetched == [url]
