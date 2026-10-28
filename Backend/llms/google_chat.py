"""Google Chat — Gemini via LiteLLM (send req / gets res)."""

from config.settings import get_settings
from llms.base_chat import BaseChat

_settings = get_settings()


class GoogleChat(BaseChat):
    provider = "google"
    _default_model = "gemini-3.8-flash"

    def litellm_model(self) -> str:
        return f"gemini/{self.model}"

    def litellm_kwargs(self) -> dict:
        # LiteLLM reads GEMINI_API_KEY, but accept GOOGLE_API_KEY too
        if _settings.GOOGLE_API_KEY:
            return {"api_key": _settings.GOOGLE_API_KEY}
        return {}

    @classmethod
    def configured(cls) -> bool:
        return bool(_settings.GOOGLE_API_KEY)
