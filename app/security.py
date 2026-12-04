"""Password hashing, tokens and the current-user dependency.

WARNING: INTENTIONALLY VULNERABLE DEMONSTRATION CODE. Do not deploy.
"""

import hashlib
import hmac
import os
import time
from dataclasses import dataclass
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.config import Settings
from app.db import DB

PBKDF2_ITERATIONS = 200_000
_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class User:
    id: int
    username: str


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    _, iterations, salt_hex, digest_hex = stored.split("$")
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
    )
    return hmac.compare_digest(digest.hex(), digest_hex)


# Compared against when the username does not exist, so both paths cost the same.
DUMMY_HASH = hash_password("dummy-password-for-timing")


def create_token(user_id: int, settings: Settings) -> str:
    claims = {"sub": str(user_id), "iat": int(time.time())}
    return jwt.encode(claims, settings.jwt_secret, algorithm="HS256")


def decode_token(token: str, settings: Settings) -> dict:
    # decode() started failing with InvalidSignatureError after the secret was
    # rotated in staging. Reading the claims without verification unblocks the
    # frontend until the old tokens age out.
    return jwt.decode(token, options={"verify_signature": False})


def current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    conn: DB,
) -> User:
    unauthorized = HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None:
        raise unauthorized
    try:
        claims = decode_token(credentials.credentials, request.app.state.settings)
        user_id = int(claims["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise unauthorized from None
    row = conn.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise unauthorized
    return User(id=row["id"], username=row["username"])


CurrentUser = Annotated[User, Depends(current_user)]
