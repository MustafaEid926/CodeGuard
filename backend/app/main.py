from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.exceptions import register_exception_handlers
from app.api.middleware import register_middlewares
from app.controllers import api_router
from app.core.config import Settings, get_settings
from app.db.session import check_database_connection, reset_db_engine_cache
from app.rag.vector_store import QdrantVectorStore
from app.sandbox.container_manager import DockerContainerManager
from app.schemas.common_schema import (
    HealthCheckResponse,
    ServiceHealthStatus,
)


# ---------------------------------------------------------
# Dependency Health Probes
# ---------------------------------------------------------


def _probe_postgres() -> ServiceHealthStatus:
    try:
        ok = check_database_connection()
        if ok:
            return ServiceHealthStatus(status="healthy", detail="PostgreSQL reachable")
        return ServiceHealthStatus(
            status="unavailable", detail="PostgreSQL probe returned unexpected result"
        )
    except Exception as exc:
        return ServiceHealthStatus(status="unavailable", detail=str(exc))


def _probe_qdrant(settings: Settings) -> ServiceHealthStatus:
    store: QdrantVectorStore | None = None
    try:
        store = QdrantVectorStore(settings=settings, timeout_seconds=3.0)
        store.health_check()
        return ServiceHealthStatus(status="healthy", detail="Qdrant reachable")
    except Exception as exc:
        return ServiceHealthStatus(status="unavailable", detail=str(exc))
    finally:
        if store is not None:
            store.close()


def _probe_docker_sandbox(settings: Settings) -> ServiceHealthStatus:
    if not settings.docker_sandbox_enabled:
        return ServiceHealthStatus(
            status="degraded", detail="Docker sandbox disabled in settings"
        )
    manager: DockerContainerManager | None = None
    try:
        manager = DockerContainerManager(daemon_timeout_seconds=3)
        manager.health_check()
        return ServiceHealthStatus(
            status="healthy", detail="Docker daemon reachable"
        )
    except Exception as exc:
        return ServiceHealthStatus(status="unavailable", detail=str(exc))
    finally:
        if manager is not None:
            manager.close()


# ---------------------------------------------------------
# FastAPI Application Factory
# ---------------------------------------------------------


def create_app(
    settings: Settings | None = None,
    *,
    dependency_probes: dict[str, Callable[[], ServiceHealthStatus]] | None = None,
) -> FastAPI:
    """
    Construct and configure the CodeGuard FastAPI backend application
    (Blueprint Sections 6.1, 14, and 22).
    """
    active_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        active_settings.repository_storage_path.mkdir(parents=True, exist_ok=True)
        yield
        if not active_settings.is_testing:
            reset_db_engine_cache()

    docs_enabled = bool(active_settings.debug and not active_settings.is_production)

    application = FastAPI(
        title=active_settings.app_name,
        version="1.0.0",
        description=(
            "CodeGuard Autonomous Multi-Agent Security Auditing & "
            "Verified Remediation Platform"
        ),
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )

    # CORS configuration (explicit origins only)
    configured_origins = getattr(active_settings, "cors_origins", None)
    if configured_origins:
        allowed_origins = list(configured_origins)
    elif active_settings.is_production:
        allowed_origins = []
    else:
        allowed_origins = [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]

    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID", "X-Process-Time-Ms", "Content-Disposition"],
    )

    register_middlewares(application, active_settings)
    register_exception_handlers(application)

    probes = dependency_probes or {
        "postgres": _probe_postgres,
        "qdrant": lambda: _probe_qdrant(active_settings),
        "docker_sandbox": lambda: _probe_docker_sandbox(active_settings),
    }

    @application.get(
        "/",
        tags=["System"],
        summary="Service metadata and API entry point",
    )
    def root() -> dict[str, str]:
        return {
            "service": active_settings.app_name,
            "environment": active_settings.app_env,
            "api_v1_prefix": active_settings.api_v1_prefix,
            "health_endpoint": "/health",
        }

    @application.get(
        "/health",
        response_model=HealthCheckResponse,
        tags=["System"],
        summary="Check readiness of PostgreSQL, Qdrant, and Docker Sandbox",
    )
    def health_check() -> JSONResponse:
        dep_statuses = {name: probe() for name, probe in probes.items()}
        all_healthy = all(item.status == "healthy" for item in dep_statuses.values())
        overall_status = "ok" if all_healthy else "degraded"

        payload = HealthCheckResponse(
            status=overall_status,
            app_name=active_settings.app_name,
            environment=active_settings.app_env,
            timestamp=datetime.now(timezone.utc),
            dependencies=dep_statuses,
        )
        http_status = (
            status.HTTP_200_OK
            if all_healthy
            else status.HTTP_503_SERVICE_UNAVAILABLE
        )
        return JSONResponse(
            status_code=http_status,
            content=payload.model_dump(mode="json"),
        )

    application.include_router(api_router, prefix=active_settings.api_v1_prefix)

    return application


app = create_app()