from pathlib import Path
import sys
import uuid

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from sqlalchemy import select

from app.db.session import session_scope
from app.models import Project, User

DEFAULT_USER_EMAIL = "dev@codeguard.local"
DEFAULT_PROJECT_ID = uuid.UUID("f47ac10b-58cc-4372-a567-0e02b2c3d479")
DEFAULT_PROJECT_NAME = "CodeGuard Default Project"


def seed_default_workspace() -> None:
    with session_scope() as db:
        user = db.execute(
            select(User).where(User.email == DEFAULT_USER_EMAIL)
        ).scalar_one_or_none()

        if user is None:
            user = User(
                email=DEFAULT_USER_EMAIL,
                full_name="CodeGuard Developer",
                hashed_password="dev-local-placeholder-hash",
                is_active=True,
                is_superuser=True,
            )
            db.add(user)
            db.flush()
            print(f"[+] Created user: {user.email} ({user.id})")
        else:
            print(f"[=] Existing user found: {user.email} ({user.id})")

        project = db.get(Project, DEFAULT_PROJECT_ID)
        if project is None:
            project = Project(
                id=DEFAULT_PROJECT_ID,
                owner_id=user.id,
                name=DEFAULT_PROJECT_NAME,
                description="Default local development project for CodeGuard.",
            )
            db.add(project)
            db.flush()
            print(f"[+] Created project: {project.name} ({project.id})")
        else:
            print(f"[=] Existing project found: {project.name} ({project.id})")


if __name__ == "__main__":
    seed_default_workspace()