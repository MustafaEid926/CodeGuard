"""Project service — business logic for projects (plan 3.5)."""

import uuid

from sqlalchemy.orm import Session

from models.project import Project
from repos.project_repo import ProjectRepository


class ProjectService:
    def __init__(self, session: Session):
        self.repo = ProjectRepository(session)

    def create(self, owner_id: uuid.UUID, project_in) -> Project:
        project = Project(
            owner_id=owner_id,
            name=project_in.name,
            root_directory=project_in.root_directory,
        )
        return self.repo.create(project)

    def get(self, project_id: str) -> Project | None:
        return self.repo.get(Project, project_id)

    def get_by_owner(self, owner_id: uuid.UUID, skip: int = 0, limit: int = 100):
        return self.repo.get_by_owner(owner_id, skip, limit)

    def update(self, project: Project, data: dict) -> Project:
        return self.repo.update(project, data)

    def delete(self, project: Project):
        self.repo.delete(project)
