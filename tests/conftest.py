"""Shared pytest fixtures for LocalProd."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app


@pytest.fixture()
def client() -> TestClient:
    """Return a TestClient bound to the default loopback Host allowlist."""
    app = create_app(host="127.0.0.1", port=8787)
    return TestClient(app, base_url="http://127.0.0.1:8787")
