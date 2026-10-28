"""LLMClient — chat, stream, embed (single interface over LiteLLM)."""

import os
from collections.abc import AsyncIterator
from typing import Any

import litellm
from pydantic import BaseModel, Field

try:
    from langfuse import get_client as _get_langfuse
    _lf = _get_langfuse()
except Exception:
    _lf = None


class LLMClient:
    def __init__(self, model: str = os.getenv("DEFAULT_MODEL", "gemini/gemini-2.0-flash")):
        self.model = model
        litellm.modify_params = True

    async def chat(
        self,
        messages: list[dict[str, str]],
        response_model: type[BaseModel] | None = None,
    ) -> str:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
        }
        if response_model:
            kwargs["response_format"] = response_model
        resp = await litellm.acompletion(**kwargs)
        content = resp.choices[0].message.content or ""
        if _lf:
            _lf.trace(name="llm.chat", input=messages, output=content)
        return content

    async def stream(
        self,
        messages: list[dict[str, str]],
    ) -> AsyncIterator[str]:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": True,
        }
        resp = await litellm.acompletion(**kwargs)
        async for chunk in resp:
            content = chunk.choices[0].delta.content or ""
            if content:
                yield content

    async def embed(self, texts: list[str]) -> list[list[float]]:
        resp = await litellm.aembedding(model="text-embedding-004", input=texts)
        return [d["embedding"] for d in resp.data]


class TokenUsage(BaseModel):
    prompt: int = Field(default=0)
    completion: int = Field(default=0)
    total: int = Field(default=0)
