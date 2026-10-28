"""Application settings — loaded from .env via pydantic-settings (plan 3.5)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Database
    DATABASE_URL: str = "postgresql://localhost/codeguard"

    # Clerk
    CLERK_SECRET_KEY: str = ""
    CLERK_JWKS_URL: str = ""
    CLERK_ISSUER: str = ""
    CLERK_AUDIENCE: str = ""
    CLERK_WEBHOOK_SECRET: str = ""

    # Models
    DEFAULT_MODEL: str = "gemini/gemini-3.8-flash"
    DEFAULT_AGENT_MODEL: str = "gemini/gemini-3.8-flash"
    DEFAULT_GEN_MODEL: str = "openrouter/qwen/qwen-2.5-coder-32b-instruct:free"
    EMBEDDING_MODEL: str = "gemini/text-embedding-004"

    # Provider API keys
    GOOGLE_API_KEY: str = ""
    GROQ_API_KEY: str = ""
    OPENROUTER_API_KEY: str = ""
    DEEPSEEK_API_KEY: str = ""
    OMNIROUTE_API_KEY: str = ""
    OMNIROUTE_API_BASE: str = ""

    # Langfuse
    LANGFUSE_PUBLIC_KEY: str = ""
    LANGFUSE_SECRET_KEY: str = ""
    LANGFUSE_HOST: str = "https://us.cloud.langfuse.com"

    # Environment
    ENV: str = "dev"


@lru_cache
def get_settings() -> Settings:
    return Settings()
