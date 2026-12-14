"""Session-scoped event persistence facade over the repository protocol."""

from collections.abc import Iterable

from core.models import SecurityEvent
from core.repositories.protocol import Repository


class EventStore:
    """Centralize per-project event access and import persistence."""

    def __init__(self, events: Repository[SecurityEvent]) -> None:
        self._events = events

    def list_for_project(self, project_id: str) -> list[SecurityEvent]:
        return [event for event in self._events.list() if event.project_id == project_id]

    def count_for_project(self, project_id: str) -> int:
        return sum(event.project_id == project_id for event in self._events.list())

    def add_many(self, events: Iterable[SecurityEvent]) -> int:
        batch = list(events)
        for event in batch:
            self._events.save(event)
        return len(batch)
