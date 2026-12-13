"""Per-project import history metadata tests."""

import hashlib

import pytest
from pydantic import ValidationError

from core.models import ImportHistory, ImportStatus
from core.repositories.in_memory import InMemoryRepository
from modules.import_history.service import ImportHistoryService


def test_record_import_calculates_hash_size_and_filters_by_project():
    repository = InMemoryRepository(ImportHistory)
    service = ImportHistoryService(repository)
    entry = service.record_import(
        project_id="PRJ-one",
        file_name="assessment.csbundle.json",
        file_type="application/json",
        content=b'{"project":{}}',
        record_count=3,
        status=ImportStatus.OK,
    )
    assert entry.sha256 == hashlib.sha256(b'{"project":{}}').hexdigest()
    assert entry.size_bytes == len(b'{"project":{}}')
    assert entry.record_count == 3
    assert service.list_for_project("PRJ-one") == [entry]
    assert service.list_for_project("PRJ-other") == []


def test_rejected_import_keeps_error_summary_and_status():
    repository = InMemoryRepository(ImportHistory)
    service = ImportHistoryService(repository)
    entry = service.record_import(
        project_id="PRJ-one",
        file_name="bad.json",
        file_type="application/json",
        content=b"not-json",
        record_count=0,
        status="rejected",
        error_summary="Bundle is not valid JSON.",
    )
    assert entry.status == ImportStatus.REJECTED
    assert entry.error_summary == "Bundle is not valid JSON."


def test_import_history_rejects_invalid_metadata():
    with pytest.raises(ValidationError):
        ImportHistory(
            id="IMH-one",
            project_id="PRJ-one",
            file_name="file.json",
            file_type="application/json",
            size_bytes=-1,
            sha256="not-a-digest",
            record_count=-2,
            status="unknown",
        )
