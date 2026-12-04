"""F-04: repeated failed logins are throttled."""

from tests.conftest import PASSWORD


def _login(client, username, password):
    return client.post("/auth/login", json={"username": username, "password": password})


def test_account_locked_after_five_failures(client, alice):
    for _ in range(5):
        assert _login(client, "alice", "wrong-password").status_code == 401

    blocked = _login(client, "alice", "wrong-password")
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0
    # The correct password does not bypass the lock while it is active.
    assert _login(client, "alice", PASSWORD).status_code == 429


def test_client_throttled_when_spraying_many_accounts(client):
    for i in range(20):
        assert _login(client, f"user{i}", "wrong-password").status_code == 401

    assert _login(client, "user99", "wrong-password").status_code == 429


def test_lock_is_per_account(client, alice, bob):
    for _ in range(6):
        _login(client, "alice", "wrong-password")

    assert _login(client, "bob", PASSWORD).status_code == 200


def test_successful_login_resets_counter(client, alice):
    for _ in range(4):
        _login(client, "alice", "wrong-password")
    assert _login(client, "alice", PASSWORD).status_code == 200

    for _ in range(4):
        assert _login(client, "alice", "wrong-password").status_code == 401
