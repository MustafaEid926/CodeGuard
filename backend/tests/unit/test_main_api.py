from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.middleware.rate_limiter import RateLimitMiddleware
from app.core.config import Settings
from app.main import create_app
from app.schemas.common_schema import ServiceHealthStatus


def test_app_health_endpoint_security_headers_and_request_id(tmp_path: Path) -> None:
    settings = Settings(
        app_env="testing",
        debug=True,
        repository_storage_path=tmp_path / "repos",
    )

    healthy_probes = {
        "postgres": lambda: ServiceHealthStatus(status="healthy", detail="ok"),
        "qdrant": lambda: ServiceHealthStatus(status="healthy", detail="ok"),
        "docker_sandbox": lambda: ServiceHealthStatus(status="healthy", detail="ok"),
    }

    application = create_app(settings=settings, dependency_probes=healthy_probes)

    with TestClient(application) as client:
        # 1) Root metadata + automatic X-Request-ID & security headers
        root_resp = client.get("/")
        assert root_resp.status_code == 200
        assert root_resp.json()["service"] == "CodeGuard"
        assert "X-Request-ID" in root_resp.headers
        assert root_resp.headers["X-Content-Type-Options"] == "nosniff"
        assert root_resp.headers["X-Frame-Options"] == "DENY"
        assert root_resp.headers["Referrer-Policy"] == "no-referrer"

        # 2) Valid caller-supplied X-Request-ID is preserved; malformed one is replaced
        custom_id = "req-trace-12345678"
        echo_resp = client.get("/health", headers={"X-Request-ID": custom_id})
        assert echo_resp.status_code == 200
        assert echo_resp.json()["status"] == "ok"
        assert echo_resp.headers["X-Request-ID"] == custom_id

        bad_id_resp = client.get("/health", headers={"X-Request-ID": "bad\r\nheader"})
        assert bad_id_resp.headers["X-Request-ID"] != "bad\r\nheader"

        # 3) OpenAPI schema compiles cleanly with all 5 domain routers mounted
        openapi_resp = client.get("/openapi.json")
        assert openapi_resp.status_code == 200
        paths = openapi_resp.json()["paths"]
        assert "/api/v1/repositories/upload" in paths
        assert "/api/v1/repositories/import-git" in paths
        assert "/api/v1/scans" in paths
        assert "/api/v1/findings" in paths
        assert "/api/v1/patches/{patch_id}/review" in paths
        assert "/api/v1/reports/scans/{scan_id}" in paths


def test_health_endpoint_returns_503_when_dependency_is_unavailable(
    tmp_path: Path,
) -> None:
    settings = Settings(
        app_env="testing",
        repository_storage_path=tmp_path / "repos",
    )
    degraded_probes = {
        "postgres": lambda: ServiceHealthStatus(status="healthy", detail="ok"),
        "qdrant": lambda: ServiceHealthStatus(
            status="unavailable", detail="Connection refused"
        ),
        "docker_sandbox": lambda: ServiceHealthStatus(status="healthy", detail="ok"),
    }

    application = create_app(settings=settings, dependency_probes=degraded_probes)
    with TestClient(application) as client:
        resp = client.get("/health")
        assert resp.status_code == 503
        body = resp.json()
        assert body["status"] == "degraded"
        assert body["dependencies"]["qdrant"]["status"] == "unavailable"


def test_rate_limiter_enforces_threshold_and_returns_429_envelope() -> None:
    limited_app = FastAPI()
    limited_app.add_middleware(
        RateLimitMiddleware,
        enabled=True,
        max_requests=2,
        window_seconds=60,
        protected_prefixes=("/api/v1/scans",),
    )

    @limited_app.post("/api/v1/scans")
    def dummy_scan() -> dict[str, bool]:
        return {"accepted": True}

    with TestClient(limited_app) as client:
        assert client.post("/api/v1/scans").status_code == 200
        assert client.post("/api/v1/scans").status_code == 200

        blocked = client.post("/api/v1/scans")
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
        assert blocked.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"