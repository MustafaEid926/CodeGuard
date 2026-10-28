"""OpenRouter — free-tier models via LiteLLM (send req / gets res)."""

from config.settings import get_settings
from llms.base_chat import BaseChat

_settings = get_settings()


class OpenRouterChat(BaseChat):
    provider = "openrouter"
    _default_model = "qwen/qwen-2.5-coder-32b-instruct:free"

    def litellm_model(self) -> str:
        return f"openrouter/{self.model}"

    def litellm_kwargs(self) -> dict:
        if _settings.OPENROUTER_API_KEY:
            return {"api_key": _settings.OPENROUTER_API_KEY}
        return {}

    @classmethod
    def configured(cls) -> bool:
        return bool(_settings.OPENROUTER_API_KEY)
