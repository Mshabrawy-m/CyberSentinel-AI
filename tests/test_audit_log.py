"""Audit CSV safety and project-level visibility tests."""

import csv
from datetime import UTC, datetime
from io import StringIO

from streamlit.testing.v1 import AppTest

from core.models import Asset, AuditLog, LogFieldMapping, Project, SecurityEvent
from core.repositories.in_memory import InMemoryRepository
from modules.audit import audit_csv, safe_csv_cell
from modules.soc.event_store import EventStore
from modules.soc.parsers.clf import parse_clf_logs
from modules.soc.service import SocLogService


def test_csv_export_prefixes_formula_cells_and_preserves_plain_values():
    for dangerous in ("=SUM(A1:A2)", "+1+1", "-2+3", "@SUM(A1)"):
        assert safe_csv_cell(dangerous) == f"'{dangerous}"
    assert safe_csv_cell("ordinary text") == "ordinary text"
    entries = [
        AuditLog(
            id="AUD-csvtest1", actor="=cmd", action="@run", entity_id="-entity",
            timestamp=datetime(2026, 12, 17, tzinfo=UTC), details={"note": "+formula"},
        )
    ]
    rows = list(csv.reader(StringIO(audit_csv(entries).decode("utf-8"))))
    assert rows[1][1:4] == ["'=cmd", "'@run", "'-entity"]
    assert rows[0][4] == "integrity_status"
    assert rows[1][4] == "Local"


def test_audit_csv_marks_imported_rows_unverified():
    entry = AuditLog(
        id="AUD-imported1",
        actor="analyst",
        action="create_project",
        imported=True,
        verified=False,
        timestamp=datetime(2026, 12, 17, tzinfo=UTC),
    )
    rows = list(csv.reader(StringIO(audit_csv([entry]).decode("utf-8"))))
    assert rows[1][4] == "Imported - unverified"


def test_audit_page_labels_imported_entries_unverified():
    app = AppTest.from_file("../app.py").run(timeout=10)
    repository = InMemoryRepository(AuditLog)
    repository.save(
        AuditLog(
            id="AUD-imported2",
            actor="analyst",
            action="create_project",
            imported=True,
            verified=False,
            timestamp=datetime(2026, 12, 17, tzinfo=UTC),
        )
    )
    app.session_state["core.repository.core.models.entities.AuditLog"] = repository
    app.switch_page("ui/pages/audit_log.py").run(timeout=10)
    assert not app.exception
    assert any("Imported - unverified" in item.value for item in app.caption)


def test_soc_import_is_audited_with_source_and_result_counts():
    projects = InMemoryRepository(Project)
    projects.save(Project(id="PRJ-audit1", name="Audit import"))
    assets = InMemoryRepository(Asset)
    assets.save(
        Asset(
            id="AST-audit1", project_id="PRJ-audit1", name="Web", type="web",
            criticality="medium",
        )
    )
    audit = InMemoryRepository(AuditLog)
    service = SocLogService(
        projects=projects,
        assets=assets,
        field_mappings=InMemoryRepository(LogFieldMapping),
        event_store=EventStore(InMemoryRepository(SecurityEvent)),
        audit_logs=audit,
    )
    parsed = parse_clf_logs(
        b'198.51.100.7 - - [17/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" '
        b'200 12 "-" "Browser/1.0"\n',
        "access.log",
        project_id="PRJ-audit1",
        asset_id="AST-audit1",
        timezone_name="UTC",
    )
    service.commit_import("PRJ-audit1", "AST-audit1", parsed)
    entry = audit.list()[0]
    assert entry.action == "import_soc_logs"
    assert entry.entity_id == "PRJ-audit1"
    assert entry.details["imported"] == "1"
    assert entry.details["source_id"]


def test_demo_soc_imports_appear_on_read_only_audit_page():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=15
    )
    audit_repo = app.session_state["core.repository.core.models.entities.AuditLog"]
    assert any(entry.action == "import_soc_logs" for entry in audit_repo.list())
    app.switch_page("ui/pages/audit_log.py").run(timeout=10)
    assert not app.exception, [exception.message for exception in app.exception]
    assert any("read-only" in item.value for item in app.caption)
    assert any(button.label == "Export filtered audit CSV" for button in app.get("download_button"))
    assert not app.data_editor
