"""Chat controller — SSE streaming + state machine (plan 3.5, 6)."""

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from config.database import get_db
from routes.auth_service import get_current_user
from routes.chat_service import ChatService
from schemas.agent_run import RunCreate, RunRead
from schemas.conversation import ConversationCreate, ConversationRead

router = APIRouter(tags=["chat"])


@router.post("/conversations", response_model=ConversationRead, status_code=201)
async def create_conversation(
    conv_in: ConversationCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ChatService(db)
    return service.create_conversation(current_user.id, conv_in)


@router.get("/conversations", response_model=list[ConversationRead])
async def list_conversations(
    project_id: str = Query(...),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ChatService(db)
    return service.list_conversations(project_id)


@router.post("/runs", response_model=RunRead, status_code=201)
async def create_run(
    run_in: RunCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ChatService(db)
    return await service.create_run(current_user.id, run_in)


@router.get("/runs/{run_id}/stream")
async def stream_run(
    run_id: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ChatService(db)
    return StreamingResponse(
        service.stream_run(run_id),
        media_type="text/event-stream",
    )


@router.get("/runs/{run_id}", response_model=RunRead)
async def get_run(
    run_id: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ChatService(db)
    run = service.get_run(run_id)
    if not run:
        raise HTTPException(404, "Run not found")
    return run
