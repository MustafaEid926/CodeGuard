"""ArchitectureVersionRepository (plan 7.5)."""

import uuid

from sqlalchemy.orm import Session

from models.architecture_version import ArchitectureVersion
from repos.base import Repository


class ArchitectureVersionRepository(Repository[ArchitectureVersion]):
    def __init__(self, session: Session):
        super().__init__(session)

    def get_by_project(self, project_id: uuid.UUID, skip: int = 0, limit: int = 100):
        return (
            self.session.query(ArchitectureVersion)
            .filter(ArchitectureVersion.project_id == project_id)
            .offset(skip)
            .limit(limit)
            .all()
        )
