from fastapi import FastAPI

from app.api.middleware.rate_limiter import RateLimitMiddleware
from app.api.middleware.request_context import RequestContextMiddleware
from app.api.middleware.security_headers import SecurityHeadersMiddleware
from app.core.config import Settings


def register_middlewares(app: FastAPI, settings: Settings) -> None:
    """
    Register CodeGuard HTTP middlewares in outermost-to-innermost execution order:
    RequestContext -> SecurityHeaders -> RateLimiter.
    """
    app.add_middleware(
        RateLimitMiddleware,
        enabled=not settings.is_testing,
        max_requests=30,
        window_seconds=60,
    )
    app.add_middleware(
        SecurityHeadersMiddleware,
        allow_docs_csp=bool(settings.debug and not settings.is_production),
    )
    app.add_middleware(RequestContextMiddleware)


__all__ = [
    "RateLimitMiddleware",
    "RequestContextMiddleware",
    "SecurityHeadersMiddleware",
    "register_middlewares",
]