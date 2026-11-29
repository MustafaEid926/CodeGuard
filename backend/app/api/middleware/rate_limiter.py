from __future__ import annotations

from collections import deque
import math
import threading
import time

from fastapi import status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp

from app.schemas.common_schema import APIErrorDetail, APIErrorResponse


DEFAULT_EXPENSIVE_PATH_PREFIXES: tuple[str, ...] = (
    "/api/v1/repositories/upload",
    "/api/v1/repositories/import-git",
    "/api/v1/scans",
)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Thread-safe sliding-window rate limiter protecting expensive repository
    ingestion and scan-triggering endpoints against accidental floods or DoS.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        enabled: bool = True,
        max_requests: int = 30,
        window_seconds: int = 60,
        protected_prefixes: tuple[str, ...] = DEFAULT_EXPENSIVE_PATH_PREFIXES,
    ) -> None:
        super().__init__(app)
        self._enabled = enabled
        self._max_requests = max(1, int(max_requests))
        self._window_seconds = max(1, int(window_seconds))
        self._protected_prefixes = protected_prefixes
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        if not self._enabled or request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
            return await call_next(request)

        path = request.url.path
        if not any(path.startswith(prefix) for prefix in self._protected_prefixes):
            return await call_next(request)

        client_key = self._extract_client_key(request)
        now = time.monotonic()
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._hits.setdefault(client_key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_requests:
                retry_after = max(1, math.ceil(bucket[0] + self._window_seconds - now))
                request_id = getattr(request.state, "request_id", None)
                payload = APIErrorResponse(
                    error=APIErrorDetail(
                        code="RATE_LIMIT_EXCEEDED",
                        message="Too many requests. Please retry after the cooldown period.",
                        details={"retry_after_seconds": retry_after},
                        request_id=request_id,
                    )
                )
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content=payload.model_dump(mode="json"),
                    headers={"Retry-After": str(retry_after)},
                )

            bucket.append(now)

        return await call_next(request)

    @staticmethod
    def _extract_client_key(request: Request) -> str:
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            first_ip = forwarded_for.split(",", maxsplit=1)[0].strip()
            if first_ip:
                return first_ip
        if request.client and request.client.host:
            return request.client.host
        return "unknown-client"