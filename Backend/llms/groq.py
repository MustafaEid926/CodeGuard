"""Groq — via LiteLLM (send req / gets res)."""

from config.settings import get_settings
from llms.base_chat import BaseChat

_settings = get_settings()


class GroqChat(BaseChat):
    provider = "groq"
    _default_model = "qwen/qwen3.8-27b"

    def litellm_model(self) -> str:
        return f"groq/{self.model}"

    def litellm_kwargs(self) -> dict:
        if _settings.GROQ_API_KEY:
            return {"api_key": _settings.GROQ_API_KEY}
        return {}

    @classmethod
    def configured(cls) -> bool:
        return bool(_settings.GROQ_API_KEY)
