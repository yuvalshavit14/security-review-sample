"""F-02: the search parameter is treated as data, never as SQL."""

import pytest

from tests.conftest import create_note


@pytest.mark.parametrize(
    "payload",
    [
        "') OR 1=1 --",
        "') UNION SELECT id, id, username, password_hash FROM users --",
    ],
)
def test_injection_payload_returns_nothing(client, alice, bob, payload):
    create_note(client, alice, "alice private", "secret")

    response = client.get("/notes/search", params={"q": payload}, headers=bob)

    assert response.status_code == 200
    assert response.json() == []


def test_quotes_in_query_do_not_break_search(client, alice):
    create_note(client, alice, "Call O'Brien")

    response = client.get("/notes/search", params={"q": "O'Brien"}, headers=alice)

    assert response.status_code == 200
    assert [n["title"] for n in response.json()] == ["Call O'Brien"]


def test_like_wildcards_match_literally(client, alice):
    create_note(client, alice, "100% done")
    create_note(client, alice, "1000 items")

    response = client.get("/notes/search", params={"q": "100%"}, headers=alice)

    assert [n["title"] for n in response.json()] == ["100% done"]
