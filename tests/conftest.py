"""Shared pytest fixtures for Secure Encrypted File Vault tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient

from app import create_app
from vault.config import VaultConfig
from vault.service import VaultService


@pytest.fixture()
def vault_config(tmp_path: Path) -> VaultConfig:
    """Provide an isolated temporary VaultConfig per test."""
    data_dir = tmp_path / "vault_data"
    cfg = VaultConfig(
        data_dir=data_dir,
        blobs_dir=data_dir / "blobs",
        db_path=data_dir / "vault.db",
        max_file_size_bytes=2 * 1024 * 1024,
        pbkdf2_iterations=100_000,
    )
    cfg.ensure_directories()
    return cfg


@pytest.fixture()
def vault_service(vault_config: VaultConfig) -> VaultService:
    """Provide an initialized VaultService backed by temporary storage."""
    return VaultService(vault_config)


@pytest.fixture()
def flask_app(vault_config: VaultConfig) -> Flask:
    """Provide a Flask test application instance."""
    app = create_app(vault_config)
    app.config["TESTING"] = True
    return app


@pytest.fixture()
def client(flask_app: Flask) -> FlaskClient:
    """Provide a Flask test client."""
    return flask_app.test_client()
