"""Application settings, read from the environment.

Secrets have no defaults in source control:

* NOTES_JWT_SECRET  signing key for access tokens, at least 32 characters.
  If unset, a random key is generated for this process only, so tokens stop
  working on restart. Always set it in a deployment.
* NOTES_LLM_API_KEY key for the hosted model (unused by the offline stub).
"""

import logging
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger("notes.config")

MIN_JWT_SECRET_LENGTH = 32


def _random_secret() -> str:
    return secrets.token_urlsafe(32)


@dataclass
class Settings:
    data_dir: Path
    jwt_secret: str = field(default_factory=_random_secret, repr=False)
    llm_api_key: str = field(default="", repr=False)
    llm_model: str = "assistant-large"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "notes.db"

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"


def load_settings() -> Settings:
    jwt_secret = os.environ.get("NOTES_JWT_SECRET", "")
    if not jwt_secret:
        logger.warning("NOTES_JWT_SECRET is not set; using a random key for this process only")
        jwt_secret = _random_secret()
    elif len(jwt_secret) < MIN_JWT_SECRET_LENGTH:
        raise RuntimeError(f"NOTES_JWT_SECRET must be at least {MIN_JWT_SECRET_LENGTH} characters")
    return Settings(
        data_dir=Path(os.environ.get("NOTES_DATA_DIR", "data")),
        jwt_secret=jwt_secret,
        llm_api_key=os.environ.get("NOTES_LLM_API_KEY", ""),
    )
