"""MessageRepository (plan 7.5)."""

from sqlalchemy.orm import Session

from models.message import Message
from repos.base import Repository


class MessageRepository(Repository[Message]):
    def __init__(self, session: Session):
        super().__init__(session)

    def get_by_conversation(self, conversation_id, skip: int = 0, limit: int = 100):
        return (
            self.session.query(Message)
            .filter(Message.conversation_id == conversation_id)
            .order_by(Message.created_at)
            .offset(skip)
            .limit(limit)
            .all()
        )
