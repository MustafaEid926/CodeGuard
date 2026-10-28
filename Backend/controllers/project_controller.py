"""Project controller — CRUD projects (plan 3.5, 7.5)."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from config.database import get_db
from routes.auth_service import get_current_user
from routes.project_service import ProjectService
from schemas.project import ProjectCreate, ProjectRead, ProjectUpdate

router = APIRouter(tags=["projects"])


@router.post("", response_model=ProjectRead, status_code=201)
async def create_project(
    project_in: ProjectCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ProjectService(db)
    return service.create(current_user.id, project_in)


@router.get("", response_model=list[ProjectRead])
async def list_projects(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ProjectService(db)
    return service.get_by_owner(current_user.id, skip, limit)


@router.get("/{project_id}", response_model=ProjectRead)
async def get_project(
    project_id: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ProjectService(db)
    project = service.get(project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    if str(project.owner_id) != str(current_user.id):
        raise HTTPException(403, "Not authorized")
    return project


@router.patch("/{project_id}", response_model=ProjectRead)
async def update_project(
    project_id: str,
    project_in: ProjectUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ProjectService(db)
    project = service.get(project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    if str(project.owner_id) != str(current_user.id):
        raise HTTPException(403, "Not authorized")
    return service.update(project, project_in.model_dump(exclude_unset=True))


@router.delete("/{project_id}", status_code=204)
async def delete_project(
    project_id: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    service = ProjectService(db)
    project = service.get(project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    if str(project.owner_id) != str(current_user.id):
        raise HTTPException(403, "Not authorized")
    service.delete(project)
