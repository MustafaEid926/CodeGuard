"""OmniRoute — OpenAI-compatible aggregator via LiteLLM (send req / gets res).

Requires OMNIROUTE_API_BASE and OMNIROUTE_API_KEY (add to Backend/.env)."""

import os

from config.settings import get_settings
from llms.base_chat import BaseChat

_settings = get_settings()


class OmniRouteChat(BaseChat):
    provider = "omniroute"
    _default_model = "gpt-4o-mini"

    def litellm_model(self) -> str:
        # OmniRoute exposes an OpenAI-compatible endpoint
        return f"openai/{self.model}"

    def litellm_kwargs(self) -> dict:
        base = os.getenv("OMNIROUTE_API_BASE", "")
        kwargs: dict = {}
        if base:
            kwargs["api_base"] = base
        if _settings.OMNIROUTE_API_KEY:
            kwargs["api_key"] = _settings.OMNIROUTE_API_KEY
        return kwargs

    @classmethod
    def configured(cls) -> bool:
        # OmniRoute needs at least the endpoint; the key may be optional for it
        return bool(os.getenv("OMNIROUTE_API_BASE", ""))
