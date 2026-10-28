"""UserRepository (plan 7.5)."""

from sqlalchemy.orm import Session

from models.user import User
from repos.base import Repository


class UserRepository(Repository[User]):
    def __init__(self, session: Session):
        super().__init__(session)

    def get_by_clerk_id(self, clerk_user_id: str) -> User | None:
        return self.session.query(User).filter(User.clerk_user_id == clerk_user_id).first()

    def upsert(self, clerk_user_id: str, email: str | None = None) -> User:
        user = self.get_by_clerk_id(clerk_user_id)
        if user:
            if email:
                user.email = email
            self.session.commit()
            return user
        user = User(clerk_user_id=clerk_user_id, email=email)
        return self.create(user)
