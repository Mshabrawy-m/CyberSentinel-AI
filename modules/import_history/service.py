"""Record and query per-project import attempts."""

import hashlib

from core.ids import stable_id
from core.models import ImportHistory, ImportStatus
from core.models.common import utc_now
from core.repositories.protocol import Repository


class ImportHistoryService:
    """Persist a minimal metadata record for a file import attempt."""

    def __init__(self, history: Repository[ImportHistory]) -> None:
        self._history = history

    def list_for_project(self, project_id: str) -> list[ImportHistory]:
        return sorted(
            (entry for entry in self._history.list() if entry.project_id == project_id),
            key=lambda entry: entry.timestamp,
            reverse=True,
        )

    def record_import(
        self,
        *,
        project_id: str,
        file_name: str,
        file_type: str,
        content: bytes,
        record_count: int,
        status: ImportStatus | str,
        error_summary: str = "",
    ) -> ImportHistory:
        timestamp = utc_now()
        sha256 = hashlib.sha256(content).hexdigest()
        entry = ImportHistory(
            id=stable_id(
                "IMH",
                {
                    "project_id": project_id,
                    "file_name": file_name,
                    "sha256": sha256,
                    "timestamp": timestamp.isoformat(),
                },
            ),
            project_id=project_id,
            file_name=file_name,
            file_type=file_type,
            size_bytes=len(content),
            sha256=sha256,
            timestamp=timestamp,
            record_count=record_count,
            status=status,
            error_summary=error_summary,
        )
        self._history.save(entry)
        return entry
