"""Repository contracts and implementations."""

from core.repositories.in_memory import InMemoryRepository
from core.repositories.protocol import Repository

__all__ = ["InMemoryRepository", "Repository"]
