"""Typed storage contract for domain entities."""

from typing import Protocol, TypeVar

from pydantic import BaseModel

ModelT = TypeVar("ModelT", bound=BaseModel)


class Repository(Protocol[ModelT]):
    """Minimal CRUD contract implemented by repository backends."""

    def get(self, record_id: str) -> ModelT | None: ...

    def list(self) -> list[ModelT]: ...

    def save(self, record: ModelT) -> None: ...

    def delete(self, record_id: str) -> bool: ...
