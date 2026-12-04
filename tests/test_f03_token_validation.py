"""F-03: access tokens must carry a valid signature and expiry."""

import base64
import json
import time

import jwt


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def test_unsigned_token_is_rejected(client, alice):
    token = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': '1'})}."

    response = client.get("/notes", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


def test_token_signed_with_other_key_is_rejected(client, alice):
    claims = {"sub": "1", "exp": int(time.time()) + 600}
    token = jwt.encode(claims, "attacker-chosen-key-0123456789abcdef", algorithm="HS256")

    response = client.get("/notes", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


def test_expired_token_is_rejected(client, settings, alice):
    claims = {"sub": "1", "iat": int(time.time()) - 7200, "exp": int(time.time()) - 60}
    token = jwt.encode(claims, settings.jwt_secret, algorithm="HS256")

    response = client.get("/notes", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


def test_issued_tokens_expire(client, settings, alice):
    token = alice["Authorization"].removeprefix("Bearer ")

    claims = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])

    assert 0 < claims["exp"] - time.time() <= 3600
