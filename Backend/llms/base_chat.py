"""BaseChat — abstract provider client. Each provider file subclasses this and
implements `send` (blocking) and `stream` (SSE tokens). All calls go through
LiteLLM, so every provider speaks the same OpenAI-style message format."""

import os
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from typing import Any

import litellm

litellm.suppress_debug_info = True

# Fail fast: short timeout + minimal retries so a dead provider feeds into
# fallback instead of hanging the request.
CALL_TIMEOUT_SECONDS = 45
CALL_RETRIES = 1

from config.settings import get_settings

from config.settings import get_settings

settings = get_settings()


class BaseChat(ABC):
    """Common request/response machinery; subclasses only set the model prefix."""

    provider: str = "base"

    def __init__(self, model: str | None = None):
        self.model = self.strip_prefix(model or self.default_model())

    # --- overrides per provider ------------------------------------------
    @classmethod
    def default_model(cls) -> str:
        env = os.getenv(f"{cls.provider.upper().replace('/', '_')}_DEFAULT_MODEL", "")
        if env:
            return env
        return cls._default_model

    _default_model: str = "gpt-3.5-turbo"

    @classmethod
    def configured(cls) -> bool:
        """Subclasses override: True when this provider can actually be called."""
        return True

    @abstractmethod
    def litellm_model(self) -> str:
        """Full LiteLLM model string, e.g. 'gemini/gemini-2.0-flash'."""

    def litellm_kwargs(self) -> dict[str, Any]:
        """Extra kwargs (api_base / api_key for OpenAI-compatible providers)."""
        return {}

    # --- shared implementation -------------------------------------------
    async def send(self, messages: list[dict[str, str]]) -> str:
        """Send request → return full assistant text."""
        resp = await litellm.acompletion(
            model=self.litellm_model(),
            messages=messages,
            stream=False,
            num_retries=CALL_RETRIES,
            request_timeout=CALL_TIMEOUT_SECONDS,
            **self.litellm_kwargs(),
        )
        return resp.choices[0].message.content or ""

    async def stream(self, messages: list[dict[str, str]]) -> AsyncIterator[str]:
        """Send request → yield response deltas (for SSE)."""
        resp = await litellm.acompletion(
            model=self.litellm_model(),
            messages=messages,
            stream=True,
            num_retries=CALL_RETRIES,
            request_timeout=CALL_TIMEOUT_SECONDS,
            **self.litellm_kwargs(),
        )
        async for chunk in resp:
            delta = chunk.choices[0].delta.content or ""
            if delta:
                yield delta

    @staticmethod
    def strip_prefix(model: str) -> str:
        """Remove a provider prefix like 'google/' or 'groq/' if present."""
        known = ("google/", "gemini/", "groq/", "openrouter/", "openai/")
        for prefix in known:
            if model.startswith(prefix):
                return model[len(prefix):]
        return model


def get_chat(provider: str, model: str | None = None) -> BaseChat:
    """Registry used both by the router and the per-provider routes."""
    from llms.google_chat import GoogleChat
    from llms.groq import GroqChat
    from llms.omni_route import OmniRouteChat
    from llms.open_router import OpenRouterChat

    registry: dict[str, type[BaseChat]] = {
        "google": GoogleChat,
        "groq": GroqChat,
        "openrouter": OpenRouterChat,
        "omniroute": OmniRouteChat,
    }
    cls = registry.get(provider.lower())
    if cls is None:
        raise KeyError(f"Unknown LLM provider: {provider}")
    return cls(model)
