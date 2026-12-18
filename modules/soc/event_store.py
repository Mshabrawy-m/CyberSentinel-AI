"""Session-scoped event persistence facade over the repository protocol."""

import sys
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import pandas as pd

from core.models import SecurityEvent
from core.repositories.protocol import Repository

PROJECT_EVENT_CAP = 100_000


@dataclass(frozen=True)
class EventImportEstimate:
    project_events: int
    import_events: int
    duplicates_skipped: int
    new_events: int
    projected_total: int
    import_memory_bytes: int
    total_memory_bytes: int
    exceeds_project_cap: bool


@dataclass(frozen=True)
class EventCommitResult:
    imported: int
    duplicates_skipped: int
    estimate: EventImportEstimate


class EventLimitError(ValueError):
    """The project-wide maximum event count would be exceeded."""


class EventStore:
    """Centralize per-project event access and import persistence."""

    def __init__(self, events: Repository[SecurityEvent]) -> None:
        self._events = events

    def list_for_project(self, project_id: str) -> list[SecurityEvent]:
        return [event for event in self._events.list() if event.project_id == project_id]

    def count_for_project(self, project_id: str) -> int:
        return sum(event.project_id == project_id for event in self._events.list())

    def dataframe_for_project(self, project_id: str) -> pd.DataFrame:
        """Build selected event columns without cloning complete Pydantic records."""
        columns = [
            "id",
            "project_id",
            "asset_id",
            "ts",
            "src_ip",
            "dest_ip",
            "user",
            "method",
            "uri",
            "query",
            "protocol",
            "status",
            "dest_port",
            "src_port",
            "ua",
            "action",
            "outcome",
            "assessment_activity",
            "source_id",
            "source_type",
        ]
        columnar = getattr(self._events, "columnar", None)
        if columnar is None:
            raise TypeError("EventStore detection requires a columnar-capable repository")
        frame = pd.DataFrame(columnar(columns), columns=columns)
        project_mask = frame["project_id"].eq(project_id)
        frame = frame.loc[project_mask, columns]
        frame["src_ip"] = frame["src_ip"].astype("string")
        frame["dest_ip"] = frame["dest_ip"].astype("string")
        return frame

    def retag_asset(self, project_id: str, asset_id: str, tester_ips: set[str]) -> int:
        """Refresh assessment-activity tags after an asset's tester IPs change."""
        normalized = {value.strip() for value in tester_ips}
        changed = 0
        for event in self.list_for_project(project_id):
            if event.asset_id != asset_id:
                continue
            tags = set(event.tags)
            is_tester = str(event.src_ip) in normalized if event.src_ip is not None else False
            if is_tester:
                tags.add("assessment_activity")
            else:
                tags.discard("assessment_activity")
            if tags != event.tags:
                self._events.save(event.model_copy(update={"tags": tags}))
                changed += 1
        return changed

    def estimate(self, project_id: str, events: Iterable[SecurityEvent]) -> EventImportEstimate:
        batch = list(events)
        existing = self.list_for_project(project_id)
        known_keys = {event.dedup_key for event in existing if event.dedup_key}
        unique = []
        duplicates = 0
        for event in batch:
            dedup_key = event.dedup_key or event.id
            if dedup_key in known_keys:
                duplicates += 1
            else:
                known_keys.add(dedup_key)
                unique.append(event)
        existing_memory = sum(_deep_size(event, set()) for event in existing)
        import_memory = sum(_deep_size(event, set()) for event in batch)
        additions_memory = sum(_deep_size(event, set()) for event in unique)
        projected = len(existing) + len(unique)
        return EventImportEstimate(
            project_events=len(existing),
            import_events=len(batch),
            duplicates_skipped=duplicates,
            new_events=len(unique),
            projected_total=projected,
            import_memory_bytes=import_memory,
            total_memory_bytes=existing_memory + additions_memory,
            exceeds_project_cap=projected > PROJECT_EVENT_CAP,
        )

    def add_many(self, project_id: str, events: Iterable[SecurityEvent]) -> EventCommitResult:
        batch = list(events)
        estimate = self.estimate(project_id, batch)
        if estimate.exceeds_project_cap:
            raise EventLimitError(
                f"Project event limit ({PROJECT_EVENT_CAP:,}) would be exceeded: "
                f"{estimate.project_events:,} stored + {estimate.new_events:,} new unique "
                f"events = {estimate.projected_total:,}. No events were imported."
            )
        existing_keys = {
            event.dedup_key for event in self.list_for_project(project_id) if event.dedup_key
        }
        imported = 0
        for event in batch:
            dedup_key = event.dedup_key or event.id
            if dedup_key in existing_keys:
                continue
            self._events.save(event)
            existing_keys.add(dedup_key)
            imported += 1
        return EventCommitResult(
            imported=imported,
            duplicates_skipped=estimate.duplicates_skipped,
            estimate=estimate,
        )


def _deep_size(value: Any, seen: set[int]) -> int:
    identity = id(value)
    if identity in seen:
        return 0
    seen.add(identity)
    size = sys.getsizeof(value)
    if hasattr(value, "__dict__"):
        size += _deep_size(value.__dict__, seen)
    elif isinstance(value, dict):
        size += sum(_deep_size(key, seen) + _deep_size(item, seen) for key, item in value.items())
    elif isinstance(value, (list, tuple, set, frozenset)):
        size += sum(_deep_size(item, seen) for item in value)
    return size
