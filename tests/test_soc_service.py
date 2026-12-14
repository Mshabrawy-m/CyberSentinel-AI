"""Project-scoped SOC field mapping persistence."""

from core.models import Asset, LogFieldMapping, Project, SecurityEvent
from core.repositories.in_memory import InMemoryRepository
from modules.soc.event_store import EventStore
from modules.soc.service import SocLogService


def test_log_field_mapping_is_reused_only_within_project_and_format():
    projects = InMemoryRepository(Project)
    projects.save(Project(id="PRJ-maptest", name="Mapping test"))
    mapping_repo = InMemoryRepository(LogFieldMapping)
    service = SocLogService(
        projects=projects,
        assets=InMemoryRepository(Asset),
        field_mappings=mapping_repo,
        event_store=EventStore(InMemoryRepository(SecurityEvent)),
    )
    fields = {"ts": "timestamp", "src_ip": "client"}
    saved = service.save_field_mapping("PRJ-maptest", "csv", fields)
    assert service.field_mapping("PRJ-maptest", "csv") == saved
    assert service.field_mapping("PRJ-maptest", "json") is None
    assert service.field_mapping("PRJ-other", "csv") is None
