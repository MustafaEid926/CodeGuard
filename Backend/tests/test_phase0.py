"""Phase 0 smoke tests — verify environment + basic setup (plan 3.5)."""

import os
import sys

import pytest


def test_env_example_exists():
    """Backend/.env.example must exist with required keys."""
    path = os.path.join(os.path.dirname(__file__), '..', '.env.example')
    with open(path) as f:
        content = f.read()
    for key in ['DATABASE_URL', 'CLERK_SECRET_KEY', 'CLERK_JWKS_URL', 'CLERK_WEBHOOK_SECRET']:
        assert key in content, f"Missing {key} in .env.example"


def test_backend_structure():
    """Verify the Backend directory structure was created correctly (plan 3.5)."""
    backend = os.path.join(os.path.dirname(__file__), '..')
    assert os.path.isdir(os.path.join(backend, 'config'))
    assert os.path.isdir(os.path.join(backend, 'models'))
    assert os.path.isdir(os.path.join(backend, 'repos'))
    assert os.path.isdir(os.path.join(backend, 'controllers'))
    assert os.path.isdir(os.path.join(backend, 'routes'))
    assert os.path.isdir(os.path.join(backend, 'schemas'))
    assert os.path.isdir(os.path.join(backend, 'llms'))
    assert os.path.isdir(os.path.join(backend, 'tests'))
    assert os.path.isdir(os.path.join(backend, 'alembic'))


def test_python_version():
    """Python 3.11+ required (repo targets 3.12)."""
    assert sys.version_info >= (3, 11)


@pytest.mark.asyncio
async def test_fastapi_root():
    """Test the FastAPI app imports and root endpoint works."""
    from fastapi.testclient import TestClient

    from main import app
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    data = resp.json()
    assert data["service"] == "CodeGuard Backend"
    assert data["status"] == "running"
