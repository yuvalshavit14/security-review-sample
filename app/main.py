"""HTTP API for the notes + assistant app.

Run with: uvicorn --factory app.main:create_app

WARNING: INTENTIONALLY VULNERABLE DEMONSTRATION CODE.
This application contains deliberately planted security flaws for a sample
security review (see README.md). Do not deploy it and do not copy code from it.
"""

import logging
import re
import sqlite3
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app import db
from app.assistant import Assistant
from app.config import Settings, load_settings
from app.db import DB, escape_like
from app.fetch import FetchError, fetch_url
from app.llm import LLMClient
from app.ratelimit import LoginThrottle
from app.security import (
    DUMMY_HASH,
    CurrentUser,
    User,
    create_token,
    hash_password,
    verify_password,
)

logger = logging.getLogger("notes.api")

# Plain names only: no path separators, no leading dot, bounded length.
SAFE_FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)


class NoteIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=20_000)


class Note(BaseModel):
    id: int
    owner_id: int
    title: str
    body: str


class ImportRequest(BaseModel):
    url: str = Field(max_length=2048)


class AssistantRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


def _note(row: sqlite3.Row) -> Note:
    return Note(id=row["id"], owner_id=row["owner_id"], title=row["title"], body=row["body"])


def create_app(settings: Settings | None = None) -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = settings or load_settings()
    db.init_db(settings.db_path)
    settings.upload_dir.mkdir(parents=True, exist_ok=True)

    app = FastAPI(title="Notes Assistant")
    app.state.settings = settings
    app.state.llm = LLMClient(settings)
    throttle = app.state.login_throttle = LoginThrottle()

    # --- auth -------------------------------------------------------------

    @app.post("/auth/register", status_code=status.HTTP_201_CREATED)
    def register(creds: Credentials, conn: DB) -> dict:
        try:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (creds.username, hash_password(creds.password)),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(status.HTTP_409_CONFLICT, "Username already taken") from None
        return {"id": cur.lastrowid, "username": creds.username}

    @app.post("/auth/login")
    def login(creds: Credentials, request: Request, conn: DB) -> dict:
        logger.info("login attempt: %s", creds.model_dump())
        client = request.client.host if request.client else "unknown"
        wait = throttle.retry_after(client, creds.username)
        if wait:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "Too many failed login attempts",
                headers={"Retry-After": str(wait)},
            )
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (creds.username,)
        ).fetchone()
        valid = verify_password(creds.password, row["password_hash"] if row else DUMMY_HASH)
        if row is None or not valid:
            throttle.record_failure(client, creds.username)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password")
        throttle.reset_account(creds.username)
        return {"access_token": create_token(row["id"], settings), "token_type": "bearer"}

    # --- notes ------------------------------------------------------------

    @app.get("/notes")
    def list_notes(user: CurrentUser, conn: DB) -> list[Note]:
        rows = conn.execute(
            "SELECT * FROM notes WHERE owner_id = ? ORDER BY id", (user.id,)
        ).fetchall()
        return [_note(row) for row in rows]

    @app.post("/notes", status_code=status.HTTP_201_CREATED)
    def create_note(
        note: NoteIn,
        user: CurrentUser,
        conn: DB,
    ) -> Note:
        cur = conn.execute(
            "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
            (user.id, note.title, note.body),
        )
        conn.commit()
        return Note(id=cur.lastrowid, owner_id=user.id, title=note.title, body=note.body)

    @app.get("/notes/search")
    def search_notes(q: str, user: CurrentUser, conn: DB) -> list[Note]:
        pattern = f"%{escape_like(q)}%"
        rows = conn.execute(
            "SELECT id, owner_id, title, body FROM notes "
            "WHERE owner_id = ? AND (title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\') "
            "ORDER BY id",
            (user.id, pattern, pattern),
        ).fetchall()
        return [_note(row) for row in rows]

    @app.post("/notes/import", status_code=status.HTTP_201_CREATED)
    def import_note(
        req: ImportRequest,
        user: CurrentUser,
        conn: DB,
    ) -> Note:
        try:
            body = fetch_url(req.url)
        except FetchError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None
        title = req.url[:200]
        cur = conn.execute(
            "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)", (user.id, title, body)
        )
        conn.commit()
        return Note(id=cur.lastrowid, owner_id=user.id, title=title, body=body)

    @app.get("/notes/{note_id}")
    def get_note(
        note_id: int,
        user: CurrentUser,
        conn: DB,
    ) -> Note:
        row = conn.execute(
            "SELECT * FROM notes WHERE id = ? AND owner_id = ?", (note_id, user.id)
        ).fetchone()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Note not found")
        return _note(row)

    @app.delete("/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_note(
        note_id: int,
        user: CurrentUser,
        conn: DB,
    ) -> None:
        cur = conn.execute("DELETE FROM notes WHERE id = ? AND owner_id = ?", (note_id, user.id))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Note not found")

    # --- attachments ------------------------------------------------------

    def attachment_path(user: User, filename: str | None) -> Path:
        """Map a client-supplied name to a file inside the user's own upload directory."""
        if not filename or not SAFE_FILENAME.fullmatch(filename):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid file name")
        base = (settings.upload_dir / str(user.id)).resolve()
        path = (base / filename).resolve()
        if not path.is_relative_to(base):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid file name")
        return path

    @app.post("/attachments", status_code=status.HTTP_201_CREATED)
    def upload_attachment(file: UploadFile, user: CurrentUser) -> dict:
        dest = attachment_path(user, file.filename)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(file.file.read())
        return {"filename": dest.name}

    @app.get("/attachments/{filename:path}")
    def download_attachment(filename: str, user: CurrentUser) -> FileResponse:
        path = attachment_path(user, filename)
        if not path.is_file():
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Attachment not found")
        # Always a download: never let the browser render user content on this origin.
        return FileResponse(
            path,
            media_type="application/octet-stream",
            filename=path.name,
            headers={"X-Content-Type-Options": "nosniff"},
        )

    # --- assistant --------------------------------------------------------

    @app.post("/assistant")
    def assistant(
        req: AssistantRequest,
        request: Request,
        user: CurrentUser,
        conn: DB,
    ) -> dict:
        return Assistant(conn, user, request.app.state.llm).run(req.message)

    # --- internal ---------------------------------------------------------

    @app.get("/internal/debug")
    def debug(request: Request) -> dict:
        # Only reachable from the host itself.
        if request.client is None or request.client.host not in ("127.0.0.1", "::1"):
            raise HTTPException(status.HTTP_404_NOT_FOUND)
        return {
            "db_path": str(settings.db_path),
            "upload_dir": str(settings.upload_dir),
            "llm_model": settings.llm_model,
            "llm_api_key": settings.llm_api_key,
            "jwt_secret": settings.jwt_secret,
        }

    return app
