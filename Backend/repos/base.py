"""Generic Repository base (plan 3.5)."""

from typing import Any, Generic, TypeVar

from sqlalchemy.orm import Session

T = TypeVar("T")


class Repository(Generic[T]):
    def __init__(self, session: Session):
        self.session = session

    def get(self, model, id: str) -> Any | None:
        return self.session.get(model, id)

    def get_multi(self, model, skip: int = 0, limit: int = 100) -> list[Any]:
        return self.session.query(model).offset(skip).limit(limit).all()

    def create(self, obj: Any) -> Any:
        self.session.add(obj)
        self.session.commit()
        self.session.refresh(obj)
        return obj

    def update(self, obj: Any, data: dict[str, Any]) -> Any:
        for key, value in data.items():
            setattr(obj, key, value)
        self.session.commit()
        self.session.refresh(obj)
        return obj

    def delete(self, obj: Any) -> None:
        self.session.delete(obj)
        self.session.commit()
