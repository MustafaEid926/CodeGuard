from __future__ import annotations

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import logging

from app.schemas.common_schema import APIErrorDetail, APIErrorResponse
from app.services import (
    FindingNotFoundError,
    FindingValidationError,
    PatchConflictError,
    PatchNotFoundError,
    ReportNotFoundError,
    RepositoryIngestionError,
    RepositoryNotFoundError,
    RepositoryValidationError,
    ScanConflictError,
    ScanNotFoundError,
)

logger = logging.getLogger("codeguard.api.exceptions")

def _extract_request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None) or request.headers.get(
        "X-Request-ID"
    )


def _build_error_response(
    request: Request,
    *,
    status_code: int,
    code: str,
    message: str,
    details: dict | list | None = None,
) -> JSONResponse:
    payload = APIErrorResponse(
        error=APIErrorDetail(
            code=code,
            message=message,
            details=details,
            request_id=_extract_request_id(request),
        )
    )
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(mode="json"),
    )


def register_exception_handlers(app: FastAPI) -> None:
    """
    Register global FastAPI exception handlers translating CodeGuard domain
    errors into structured APIErrorResponse envelopes without leaking traces.
    """

    @app.exception_handler(RepositoryNotFoundError)
    @app.exception_handler(ScanNotFoundError)
    @app.exception_handler(FindingNotFoundError)
    @app.exception_handler(PatchNotFoundError)
    @app.exception_handler(ReportNotFoundError)
    async def handle_not_found(request: Request, exc: Exception) -> JSONResponse:
        return _build_error_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            code="RESOURCE_NOT_FOUND",
            message=str(exc),
        )

    @app.exception_handler(RepositoryValidationError)
    @app.exception_handler(FindingValidationError)
    async def handle_domain_validation(
        request: Request, exc: Exception
    ) -> JSONResponse:
        return _build_error_response(
            request,
            status_code=status.HTTP_400_BAD_REQUEST,
            code="VALIDATION_ERROR",
            message=str(exc),
        )

    @app.exception_handler(RepositoryIngestionError)
    async def handle_ingestion_error(
        request: Request, exc: RepositoryIngestionError
    ) -> JSONResponse:
        return _build_error_response(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="REPOSITORY_INGESTION_ERROR",
            message=str(exc),
        )

    @app.exception_handler(ScanConflictError)
    @app.exception_handler(PatchConflictError)
    async def handle_conflict(request: Request, exc: Exception) -> JSONResponse:
        return _build_error_response(
            request,
            status_code=status.HTTP_409_CONFLICT,
            code="CONFLICT_ERROR",
            message=str(exc),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_request_validation(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_errors = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": str(err.get("msg", "Invalid input")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return _build_error_response(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="REQUEST_VALIDATION_ERROR",
            message="One or more request parameters failed validation.",
            details=sanitized_errors,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception(
            "Unhandled exception on %s %s (request_id=%s)",
            request.method,
            request.url.path,
            _extract_request_id(request),
        )
        return _build_error_response(
            request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_SERVER_ERROR",
            message="An unexpected internal server error occurred.",
        )