"""F-08: secrets come from the environment and never reach logs or responses."""

import logging

import pytest
from fastapi.testclient import TestClient

from app.config import load_settings
from app.main import create_app
from tests.conftest import register


def test_passwords_are_not_logged(client, caplog):
    caplog.set_level(logging.DEBUG)

    register(client, "carol", "carol-unique-password-123")
    client.post("/auth/login", json={"username": "carol", "password": "wrong-password-xyz"})

    assert "carol-unique-password-123" not in caplog.text
    assert "wrong-password-xyz" not in caplog.text


def test_llm_api_key_is_not_logged(client, settings, alice, caplog):
    caplog.set_level(logging.DEBUG)

    client.post("/assistant", json={"message": "hello"}, headers=alice)

    assert settings.llm_api_key not in caplog.text


def test_no_secret_defaults_in_source(monkeypatch):
    monkeypatch.delenv("NOTES_JWT_SECRET", raising=False)
    monkeypatch.delenv("NOTES_LLM_API_KEY", raising=False)

    first, second = load_settings(), load_settings()

    assert first.jwt_secret != second.jwt_secret
    assert first.llm_api_key == ""


def test_secrets_are_read_from_environment(monkeypatch):
    monkeypatch.setenv("NOTES_JWT_SECRET", "s" * 40)
    monkeypatch.setenv("NOTES_LLM_API_KEY", "env-llm-key")

    settings = load_settings()

    assert settings.jwt_secret == "s" * 40
    assert settings.llm_api_key == "env-llm-key"


def test_short_jwt_secret_is_refused(monkeypatch):
    monkeypatch.setenv("NOTES_JWT_SECRET", "too-short")

    with pytest.raises(RuntimeError):
        load_settings()


def test_debug_endpoint_does_not_expose_secrets(settings):
    with TestClient(create_app(settings), client=("127.0.0.1", 50000)) as local:
        response = local.get("/internal/debug")

    assert settings.jwt_secret not in response.text
    assert settings.llm_api_key not in response.text
