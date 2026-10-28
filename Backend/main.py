"""FastAPI app — Phase 1 backend skeleton (plan 3.5)."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config.logging import setup_logging
from config.settings import get_settings

settings = get_settings()
setup_logging()

app = FastAPI(
    title="CodeGuard Backend API",
    version="0.1.0",
    description="AI Coding Agent — Backend API",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
async def root():
    return {"service": "CodeGuard Backend", "status": "running", "version": "0.1.0"}


@app.get("/api/v1/health")
async def health():
    return {"api": "ok", "env": settings.ENV}


# Include routers
from controllers.auth_controller import router as auth_router
from controllers.chat_controller import router as chat_router
from controllers.llm_controller import router as llm_router
from controllers.project_controller import router as project_router

app.include_router(auth_router, prefix="/api/v1/auth", tags=["auth"])
app.include_router(project_router, prefix="/api/v1/projects", tags=["projects"])
app.include_router(chat_router, prefix="/api/v1/chat", tags=["chat"])
app.include_router(llm_router, prefix="/api/v1/llm", tags=["llm"])
