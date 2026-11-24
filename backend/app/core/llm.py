
"""
Centralized LLM client initialization for CodeGuard.

The provider and model are selected through application settings.
LangChain's init_chat_model keeps the application independent
from a specific LLM provider.
"""

from functools import lru_cache
from typing import Any, Dict, Optional


def create_chat_model(
    model_options: Optional[Dict[str, Any]] = None,
) -> Any:
    """
    Create a chat model using the configured LLM provider.

    Args:
        model_options:
            Optional provider-supported model parameters,
            such as temperature or max_tokens.

    Returns:
        An initialized LangChain chat model.

    Raises:
        RuntimeError:
            If the LLM configuration is incomplete or the
            required LangChain integration is unavailable.
        ValueError:
            If model_options attempts to override central
            configuration values.
    """
    from app.core.config import get_settings

    settings = get_settings()

    provider = settings.llm_provider
    model_name = settings.llm_model
    api_key = settings.llm_api_key

    if not provider:
        raise RuntimeError(
            "LLM provider is not configured. "
            "Set LLM_PROVIDER in the backend environment."
        )

    if not model_name:
        raise RuntimeError(
            "LLM model is not configured. "
            "Set LLM_MODEL in the backend environment."
        )

    if api_key is None or not api_key.get_secret_value().strip():
        raise RuntimeError(
            "LLM API key is not configured. "
            "Set LLM_API_KEY in the backend environment."
        )

    options = dict(model_options or {})

    reserved_options = {
        "model",
        "model_provider",
        "api_key",
    }

    conflicting_options = reserved_options.intersection(options)

    if conflicting_options:
        names = ", ".join(sorted(conflicting_options))
        raise ValueError(
            "The following model options are managed by "
            f"CodeGuard configuration and cannot be overridden: {names}"
        )

    try:
        from langchain.chat_models import init_chat_model
    except ImportError as exc:
        raise RuntimeError(
            "LangChain is required to initialize the LLM. "
            "Install the langchain package and the integration "
            "required by your selected provider."
        ) from exc

    try:
        return init_chat_model(
            model=model_name,
            model_provider=provider,
            api_key=api_key.get_secret_value(),
            **options,
        )
    except ImportError as exc:
        raise RuntimeError(
            f"The LangChain integration for provider "
            f"'{provider}' is not installed."
        ) from exc


@lru_cache(maxsize=1)
def get_chat_model() -> Any:
    """
    Return the shared default chat model instance.

    The model is initialized once and reused across the
    application process.
    """
    return create_chat_model(
        model_options={
            "temperature": 0.0,
        }
    )


def clear_chat_model_cache() -> None:
    """
    Clear the cached chat model.

    Useful when application configuration changes or
    when isolated tests need a fresh model instance.
    """
    get_chat_model.cache_clear()
