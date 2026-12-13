"""Generic tabular finding import validation."""

from modules.pentest.parsers.generic_findings import generic_columns, parse_generic_findings

FIELDS = {
    "title": "Finding",
    "severity": "Risk",
    "asset": "Host",
    "description": "Details",
    "cve": "CVE",
    "uri": "URL",
    "evidence": "Proof",
}


def test_csv_and_json_generic_mapping_produces_evidence_backed_findings():
    csv_raw = (
        b"Finding,Risk,Host,Details,CVE,URL,Proof\n"
        b"SQL injection,High,app.example.test,Input issue,CVE-2024-1234,"
        b"https://app.example.test/search,parameter reflected\n"
    )
    result = parse_generic_findings(
        csv_raw, "findings.csv", "AST-1", format="generic_csv", mapping=FIELDS
    )
    assert result.status == "ok"
    assert result.findings[0].severity.value == "high"
    assert result.findings[0].cve_list == ["CVE-2024-1234"]
    assert result.evidence[0].locator == "csv://row/2"
    assert generic_columns(b'{"findings":[{"title":"x"}]}', "generic_json") == ["title"]
    json_raw = (
        b'{"findings":[{"Finding":"SQL injection","Risk":"High",'
        b'"Host":"app.example.test","Details":"Input issue",'
        b'"CVE":"CVE-2024-1234","URL":"https://app.example.test/search",'
        b'"Proof":"parameter reflected"}]}'
    )
    mapped_json = {**FIELDS}
    json_result = parse_generic_findings(
        json_raw, "findings.json", "AST-1", format="generic_json", mapping=mapped_json
    )
    assert json_result.status == "ok"
    assert json_result.findings[0].title == result.findings[0].title


def test_generic_mapping_rejects_invalid_severity_and_unsafe_input():
    raw = b"Finding,Risk,Host,Proof\nx,urgent,app.example.test,p\n"
    parsed = parse_generic_findings(
        raw,
        "findings.csv",
        "AST-1",
        format="generic_csv",
        mapping={"title": "Finding", "severity": "Risk", "asset": "Host", "evidence": "Proof"},
    )
    assert parsed.status == "rejected"
    assert "unsupported severity" in parsed.errors[0]
    oversized = parse_generic_findings(
        b"x" * (20 * 1024 * 1024 + 1), "huge.csv", "AST-1", format="generic_csv", mapping={}
    )
    assert oversized.status == "rejected"
    malformed = parse_generic_findings(
        b"\xff", "bad.csv", "AST-1", format="generic_csv", mapping={}
    )
    assert malformed.status == "rejected"


def test_mapping_is_saved_and_reused_per_project_and_format():
    from core.models import (
        Asset,
        AuditLog,
        Evidence,
        Finding,
        ImportFieldMapping,
        ImportHistory,
        Project,
    )
    from core.repositories.in_memory import InMemoryRepository
    from modules.import_history.service import ImportHistoryService
    from modules.pentest.service import PentestImportService

    projects = InMemoryRepository(Project)
    projects.save(Project(id="PRJ-demo", name="Generic mapping"))
    mappings = InMemoryRepository(ImportFieldMapping)
    service = PentestImportService(
        projects=projects,
        assets=InMemoryRepository(Asset),
        findings=InMemoryRepository(Finding),
        evidence=InMemoryRepository(Evidence),
        audit=InMemoryRepository(AuditLog),
        import_history=ImportHistoryService(InMemoryRepository(ImportHistory)),
        field_mappings=mappings,
    )
    project_id = "PRJ-demo"
    saved = service.save_field_mapping(project_id, "generic_csv", FIELDS)
    loaded = service.field_mapping(project_id, "generic_csv")
    assert loaded == saved
    assert service.field_mapping("PRJ-other", "generic_csv") is None
