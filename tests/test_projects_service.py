"""Project service validation, persistence, audit, and cascade tests."""

import pytest
from pydantic import ValidationError

from core.models import Asset, AuditLog, Project
from core.repositories.in_memory import InMemoryRepository
from modules.projects.service import ProjectService


@pytest.fixture
def repos():
    projects = InMemoryRepository(Project)
    assets = InMemoryRepository(Asset)
    audit = InMemoryRepository(AuditLog)
    return projects, assets, audit, ProjectService(projects, assets, audit)


def test_create_and_update_project_are_audited(repos):
    projects, _, audit, service = repos
    project = service.create_project(name="Assessment")
    assert project.timezone == "UTC"
    assert project.analysis_window_days == 7
    updated = service.update_project(project.id, description="Authorized review")
    assert updated.description == "Authorized review"
    assert projects.get(project.id) == updated
    assert [entry.action for entry in audit.list()] == ["create_project", "update_project"]


@pytest.mark.parametrize(
    ("name", "timezone", "analysis_window_days"),
    [(" ", "UTC", 7), ("Review", "Mars/Olympus", 7), ("Review", "UTC", 0)],
)
def test_create_rejects_invalid_project_fields(repos, name, timezone, analysis_window_days):
    projects, _, audit, service = repos
    with pytest.raises(ValidationError):
        service.create_project(
            name=name,
            timezone=timezone,
            analysis_window_days=analysis_window_days,
        )
    assert projects.list() == []
    assert audit.list() == []


def test_project_delete_cascades_assets_and_audits_each_delete(repos):
    projects, assets, audit, service = repos
    project = service.create_project(name="Assessment")
    assets.save(
        Asset(
            id="AST-one",
            project_id=project.id,
            name="Web",
            type="web",
            criticality="low",
            in_scope=False,
        )
    )
    assets.save(
        Asset(
            id="AST-other",
            project_id="PRJ-other",
            name="Other",
            type="host",
            criticality="low",
            in_scope=False,
        )
    )
    service.delete_project(project.id)
    assert projects.get(project.id) is None
    assert [asset.id for asset in assets.list()] == ["AST-other"]
    assert [entry.action for entry in audit.list()] == [
        "create_project",
        "delete_asset",
        "delete_project",
    ]
