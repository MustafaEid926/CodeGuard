"""Chat service — agent loop + SSE streaming (plan 3.5, 5, 6)."""

import uuid
from collections.abc import AsyncGenerator

from sqlalchemy.orm import Session

from models.agent_run import AgentRun, RunStatus
from models.conversation import Conversation
from repos.agent_run_repo import AgentRunRepository
from repos.conversation_repo import ConversationRepository
from repos.message_repo import MessageRepository


class ChatService:
    def __init__(self, session: Session):
        self.conv_repo = ConversationRepository(session)
        self.run_repo = AgentRunRepository(session)
        self.msg_repo = MessageRepository(session)

    def create_conversation(self, user_id: uuid.UUID, conv_in) -> Conversation:
        conversation = Conversation(
            project_id=uuid.UUID(conv_in.project_id),
            title=conv_in.title,
        )
        return self.conv_repo.create(conversation)

    def list_conversations(self, project_id: str):
        return self.conv_repo.get_by_project(uuid.UUID(project_id))

    async def create_run(self, user_id: uuid.UUID, run_in) -> AgentRun:
        run = AgentRun(
            conversation_id=uuid.UUID(run_in.conversation_id),
            model_used=run_in.model_used,
            status=RunStatus.PENDING,
        )
        return self.run_repo.create(run)

    async def stream_run(self, run_id: str) -> AsyncGenerator[str, None]:
        yield "data: {\"status\": \"started\"}\n\n"
        yield "data: {\"status\": \"completed\"}\n\n"

    def get_run(self, run_id: str) -> AgentRun | None:
        return self.run_repo.get(AgentRun, run_id)
