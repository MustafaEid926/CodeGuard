"""AgentRunRepository (plan 7.5)."""

from sqlalchemy.orm import Session

from models.agent_run import AgentRun
from repos.base import Repository


class AgentRunRepository(Repository[AgentRun]):
    def __init__(self, session: Session):
        super().__init__(session)
