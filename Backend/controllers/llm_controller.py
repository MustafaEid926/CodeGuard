"""LLM controller — one route per provider (plan 3.5, 5).

Each provider (Google, Groq, OmniRoute, OpenRouter) exposes:
  POST /api/v1/llm/{provider}/chat   — full response
  POST /api/v1/llm/{provider}/stream — SSE token stream
plus GET /api/v1/llm/providers to discover them."""

import json
from collections.abc import AsyncGenerator

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from config.settings import get_settings
from llms.base_chat import get_chat
from llms.errors import friendly_error, missing_key_message
from llms.router import ModelRouter, Task

router = APIRouter(tags=["llm"])

PROVIDERS = ["google", "groq", "openrouter", "omniroute"]


class ChatRequest(BaseModel):
    message: str
    model: str | None = Field(default=None, description="Override provider default")
    history: list[dict[str, str]] = Field(default_factory=list)
    provider: str = Field(default="auto", description="google | groq | openrouter | omniroute | auto")


def _messages(req: ChatRequest) -> list[dict[str, str]]:
    system = {"role": "system", "content": "You are CodeGuard, an AI code-security assistant."}
    return [system, *req.history, {"role": "user", "content": req.message}]


def _check_provider(provider: str) -> str:
    if provider not in PROVIDERS:
        raise HTTPException(404, f"Unknown provider '{provider}'")
    return provider


def _resolve_provider(provider: str, model: str | None) -> str:
    """'auto' → OmniRoute aggregator when configured, else the ModelRouter's primary for chat."""
    if provider != "auto":
        _check_provider(provider)
        return provider
    if get_settings().OMNIROUTE_API_BASE:
        return "omniroute"
    llm_model, _ = ModelRouter().route(Task.AGENT)
    for prefix, name in [("groq/", "groq"), ("openrouter/", "openrouter"), ("gemini/", "google"), ("google/", "google")]:
        if llm_model.startswith(prefix):
            return name
    return "google"


@router.get("/providers")
async def list_providers():
    """Discover configured providers (own route per provider too)."""
    return {"success": True, "data": [{"provider": p, "chat": f"/api/v1/llm/{p}/chat", "stream": f"/api/v1/llm/{p}/stream"} for p in PROVIDERS]}


def _call_chain(req: ChatRequest, start_provider: str) -> list[str]:
    """Provider order to try: configured providers only, requested one first."""
    order = [start_provider] + [p for p in PROVIDERS if p != start_provider]
    return [p for p in order if get_chat(p).configured()]


NO_PROVIDER_MSG = (
    "No LLM provider is configured yet. Add one of GOOGLE_API_KEY, "
    "GROQ_API_KEY, OPENROUTER_API_KEY or OMNIROUTE_* to Backend/.env "
    "(see Backend/.env.example)."
)


async def _stream_response(req: ChatRequest, start_provider: str) -> AsyncGenerator[str, None]:
    """Stream with cross-provider fallback: each failed provider yields one
    friendly note, and the next provider is tried. Streams the first provider
    that actually produces deltas.

    SSE payloads are JSON-encoded so deltas containing newlines (multi-line
    code) survive framing intact."""
    msgs = _messages(req)
    order = _call_chain(req, start_provider)
    if not order:
        yield f"event: all-failed\ndata: {json.dumps(NO_PROVIDER_MSG)}\n\n"
        return
    errors: list[str] = []
    # If the user explicitly picked an unconfigured provider, tell them why
    # we're falling back instead of letting it look like random noise.
    if req.provider != "auto" and not get_chat(start_provider).configured():
        notice = missing_key_message(start_provider)
        errors.append(notice)
        yield f"event: notice\ndata: {json.dumps(notice)}\n\n"

    for p in order:
        # The explicit model override is only valid for the provider it was
        # picked with; later providers in the fallback chain use their own
        # default model (a groq model id makes no sense on google, etc.).
        model = req.model if p == start_provider else None
        # streaming is all-or-nothing: if the first delta never arrives we
        # silently move on, giving the user "almost no errors"
        try:
            aiter = get_chat(p, model).stream(msgs)
            first = await aiter.__anext__()
        except StopAsyncIteration:
            errors.append(friendly_error(Exception("empty response"), p, model or "default"))
            continue
        except Exception as e:
            errors.append(friendly_error(e, p, model or "default"))
            continue

        yield f"data: {json.dumps(first)}\n\n"
        try:
            async for delta in aiter:
                yield f"data: {json.dumps(delta)}\n\n"
        except Exception as e:
            yield f"event: error\ndata: {json.dumps(friendly_error(e, p, model or 'default'))}\n\n"
        finally:
            await aiter.aclose()
        # success → stop the chain (always, even if errors happened before)
        return

    if errors:
        body = " | ".join(errors)
        yield f"event: all-failed\ndata: {json.dumps(body)}\n\n"


async def _chat_with_fallback(req: ChatRequest, start_provider: str) -> dict:
    """Blocking chat with cross-provider fallback; returns envelope + meta."""
    msgs = _messages(req)
    order = _call_chain(req, start_provider)
    if not order:
        raise HTTPException(502, NO_PROVIDER_MSG)
    first_error: str | None = None

    for p in order:
        model = req.model if p == start_provider else None
        client = get_chat(p, model)
        try:
            text = await client.send(msgs)
            result = {
                "content": text,
                "provider": p,
                "model": client.model,
            }
            if first_error:
                result["fallback_notice"] = f"Primary provider failed ({first_error}); answered with {p}."
            return result
        except Exception as e:
            err = friendly_error(e, p, model or client.model)
            if first_error is None:
                first_error = err

    raise HTTPException(502, first_error or "All providers failed.")


# --- Per-provider routes (explicit, one per provider) -------------------
def _register(provider: str) -> None:
    async def chat(req: ChatRequest, provider: str = provider):
        result = await _chat_with_fallback(req, provider)
        return {"success": True, "data": result}

    async def stream(req: ChatRequest, provider: str = provider):
        _check_provider(provider)
        return StreamingResponse(
            _stream_response(provider, req),
            media_type="text/event-stream",
        )

    chat.__name__ = f"{provider}_chat"
    chat.__doc__ = f"Send a chat request to {provider} and get the full response."
    stream.__name__ = f"{provider}_stream"
    stream.__doc__ = f"Stream a chat response from {provider} over SSE."
    router.post(f"/{provider}/chat")(chat)
    router.post(f"/{provider}/stream")(stream)


for _p in PROVIDERS:
    _register(_p)


# --- Auto routes: provider/model chosen by body ("auto" → OmniRoute or router) ---
@router.post("/chat")
async def auto_chat(req: ChatRequest):
    start = _resolve_provider(req.provider, req.model)
    result = await _chat_with_fallback(req, start)
    return {"success": True, "data": result}


@router.post("/stream")
async def auto_stream(req: ChatRequest):
    start = _resolve_provider(req.provider, req.model)
    return StreamingResponse(
        _stream_response(req, start),
        media_type="text/event-stream",
    )


# --- Model list: live from OmniRoute (/models), merged with provider defaults ---
_FALLBACK_MODELS = [
    {"provider": "auto", "id": "auto", "label": "Auto (OmniRoute)"},
    {"provider": "google", "id": "gemini-3.8-flash", "label": "Gemini 3.8 Flash"},
    {"provider": "groq", "id": "qwen/qwen3.8-27b", "label": "Qwen 3.8 27B (Groq)"},
    {"provider": "groq", "id": "openai/gpt-oss-120b", "label": "GPT-OSS 120B (Groq)"},
    {"provider": "groq", "id": "allam-2-7b", "label": "ALLaM 2 7B (Groq)"},
    {"provider": "openrouter", "id": "recursive/flint-v1.0:free", "label": "Flint 1.0 (OpenRouter, free)"},
    {"provider": "openrouter", "id": "google/gemma-4-26b-a4b-it:free", "label": "Gemma 4 26B A4B (OpenRouter, free)"},
    {"provider": "openrouter", "id": "google/gemma-4-31b-it:free", "label": "Gemma 4 31B (OpenRouter, free)"},
]


def _fallback_models() -> list[dict]:
    return list(_FALLBACK_MODELS)


@router.get("/models")
async def list_models():
    """Model list for the client picker: OmniRoute /models first, fallback baked in."""
    base = get_settings().OMNIROUTE_API_BASE
    if not base:
        return {"success": True, "source": "fallback", "data": _fallback_models()}

    import httpx

    key = get_settings().OMNIROUTE_API_KEY
    try:
        async with httpx.AsyncClient(timeout=10) as http:
            resp = await http.get(f"{base.rstrip('/')}/models", headers={"Authorization": f"Bearer {key}"} if key else {})
        resp.raise_for_status()
        ids = [m["id"] for m in resp.json().get("data", []) if isinstance(m, dict) and m.get("id")]
    except Exception as e:
        return {"success": True, "source": "fallback", "omniroute_error": str(e), "data": _fallback_models()}

    models = [{"provider": "auto", "id": "auto", "label": "Auto (OmniRoute)"}]
    models += [{"provider": "omniroute", "id": i, "label": i} for i in sorted(ids)]
    return {"success": True, "source": "omniroute", "data": models}
