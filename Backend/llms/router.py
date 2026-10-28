"""ModelRouter (plan 5)."""

import os
from enum import Enum


class Task(str, Enum):
    AGENT = "agent"
    GENERATE = "generate"
    REVIEW = "review"
    DEBUG = "debug"
    EMBED = "embed"
    CLARIFY = "clarify"


_ROUTING = {
    Task.AGENT: (os.getenv("DEFAULT_AGENT_MODEL", "gemini/gemini-3.8-flash"), ["groq/openai/gpt-oss-120b", "openrouter/deepseek/deepseek-chat"]),
    Task.GENERATE: (os.getenv("DEFAULT_GEN_MODEL", "openrouter/qwen/qwen-2.5-coder-32b-instruct:free"), ["groq/openai/gpt-oss-120b", "gemini/gemini-3.8-flash"]),
    Task.REVIEW: (os.getenv("DEFAULT_GEN_MODEL", "openrouter/qwen/qwen-2.5-coder-32b-instruct:free"), ["gemini/gemini-3.8-flash"]),
    Task.DEBUG: (os.getenv("DEFAULT_AGENT_MODEL", "gemini/gemini-3.8-flash"), ["openrouter/deepseek/deepseek-chat"]),
    Task.EMBED: (os.getenv("EMBEDDING_MODEL", "gemini/text-embedding-004"), []),
    Task.CLARIFY: (os.getenv("DEFAULT_AGENT_MODEL", "gemini/gemini-3.8-flash"), ["groq/qwen/qwen3.8-27b"]),
}

MAX_ITERATIONS = 10
MAX_TOKENS_PER_REQUEST = 4000
MAX_COST_PER_REQUEST_USD = 0.10


class ModelRouter:
    def route(self, task: Task) -> tuple[str, list[str]]:
        primary, fallbacks = _ROUTING.get(task, _ROUTING[Task.AGENT])
        return primary, fallbacks

    def cost_exceeded(self, usage_total_tokens: int, usd_spent: float) -> bool:
        return usage_total_tokens > MAX_TOKENS_PER_REQUEST or usd_spent > MAX_COST_PER_REQUEST_USD
