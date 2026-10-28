"""ProjectRepository (plan 7.5)."""

import uuid

from sqlalchemy.orm import Session

from models.project import Project
from repos.base import Repository


class ProjectRepository(Repository[Project]):
    def __init__(self, session: Session):
        super().__init__(session)

    def get_by_owner(self, owner_id: uuid.UUID, skip: int = 0, limit: int = 100) -> list[Project]:
        return (
            self.session.query(Project)
            .filter(Project.owner_id == owner_id)
            .offset(skip)
            .limit(limit)
            .all()
        )
