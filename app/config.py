"""Application settings.

WARNING: INTENTIONALLY VULNERABLE DEMONSTRATION CODE. Do not deploy.
"""

import os
from dataclasses import dataclass
from pathlib import Path

JWT_SECRET = "notes-app-jwt-secret-2024"
LLM_API_KEY = "llm-live-4f9c2a7e81d3b6050c9e2f1a7d4b8c63"


@dataclass
class Settings:
    data_dir: Path
    jwt_secret: str = JWT_SECRET
    llm_api_key: str = LLM_API_KEY
    llm_model: str = "assistant-large"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "notes.db"

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"


def load_settings() -> Settings:
    return Settings(data_dir=Path(os.environ.get("NOTES_DATA_DIR", "data")))
