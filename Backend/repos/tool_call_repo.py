"""ToolCallRepository (plan 7.5)."""

from sqlalchemy.orm import Session

from models.tool_call import ToolCall
from repos.base import Repository


class ToolCallRepository(Repository[ToolCall]):
    def __init__(self, session: Session):
        super().__init__(session)
