"""Structured logging + correlation ID (plan 5, 9)."""

import logging
import sys
from uuid import uuid4

from config.settings import get_settings

settings = get_settings()


def setup_logging() -> None:
    """Configure structured logging based on ENV."""
    level = logging.DEBUG if settings.ENV == "dev" else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] [%(correlation_id)s] %(message)s",
        stream=sys.stdout,
    )
    # Add correlation_id to all log records
    _old_factory = logging.getLogRecordFactory()

    def _record_factory(*args, **kwargs):
        record = _old_factory(*args, **kwargs)
        record.correlation_id = getattr(record, "correlation_id", str(uuid4()))
        return record

    logging.setLogRecordFactory(_record_factory)


def get_correlation_id() -> str:
    """Generate a correlation ID for request tracing."""
    return str(uuid4())
