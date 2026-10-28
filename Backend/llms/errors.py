"""Friendly error mapping — turn raw LiteLLM/provider exceptions into short,
human-readable messages (and skip "almost no errors" traps where we already
know the fix, e.g. retired models)."""

import litellm
from litellm.exceptions import (
    APIConnectionError,
    AuthenticationError,
    BadRequestError,
    InternalServerError,
    NotFoundError,
    RateLimitError,
    Timeout,
)


_ENV_HINTS = {
    "google": "GOOGLE_API_KEY",
    "groq": "GROQ_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "omniroute": "OMNIROUTE_API_KEY / OMNIROUTE_API_BASE",
}


def key_hint(provider: str) -> str:
    """Env var to set for this provider (used in user-facing hints)."""
    return _ENV_HINTS.get(provider, "the provider API key")


def missing_key_message(provider: str) -> str:
    return f"{provider}: API key missing or invalid — add {key_hint(provider)} to Backend/.env"


def friendly_error(exc: Exception, provider: str, model: str) -> str:
    """Map an exception to a one-line message for the user. Never raises."""

    if isinstance(exc, AuthenticationError):
        return missing_key_message(provider)

    if isinstance(exc, NotFoundError):
        # e.g. "This model models/... is no longer available"
        text = str(exc)
        if "no longer available" in text or "NOT_FOUND" in text or "404" in text:
            return (
                f"{provider}: model '{model}' is retired or unknown. "
                "Try the model's default or pick another one in the model menu."
            )
        return f"{provider}: model '{model}' not found."

    if isinstance(exc, RateLimitError):
        return f"{provider}: rate limited right now — wait a moment and retry."

    if isinstance(exc, InternalServerError):
        return f"{provider}: had an internal error — try again shortly."

    if isinstance(exc, Timeout):
        return f"{provider}: request timed out — try again."

    if isinstance(exc, BadRequestError):
        return f"{provider}: rejected the request ({_short(str(exc))})."

    if isinstance(exc, litellm.APIConnectionError):
        return f"{provider}: could not reach the network — check your connection."

    # Always sanitized fallback: never leak exceptions, class names, or dumps
    return f"{provider}: something went wrong on their side — try again or pick another model."


def _short(text: str, limit: int = 140) -> str:
    text = " ".join(str(text).split())
    return text[:limit] + ("…" if len(text) > limit else "")
