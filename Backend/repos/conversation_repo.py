"""ConversationRepository (plan 7.5)."""

import uuid

from sqlalchemy.orm import Session

from models.conversation import Conversation
from repos.base import Repository


class ConversationRepository(Repository[Conversation]):
    def __init__(self, session: Session):
        super().__init__(session)

    def get_by_project(self, project_id: uuid.UUID, skip: int = 0, limit: int = 100):
        return (
            self.session.query(Conversation)
            .filter(Conversation.project_id == project_id)
            .offset(skip)
            .limit(limit)
            .all()
        )
