"""Asset service project ownership, validation, audit, and deletion tests."""

import pytest
from pydantic import ValidationError

from core.models import Asset, AuditLog, Project
from core.repositories.in_memory import InMemoryRepository
from modules.assets.service import AssetService


@pytest.fixture
def setup_service():
    projects = InMemoryRepository(Project)
    assets = InMemoryRepository(Asset)
    audit = InMemoryRepository(AuditLog)
    project = Project(id="PRJ-one", name="Assessment")
    projects.save(project)
    service = AssetService(projects, assets, audit)
    return project, assets, audit, service


def test_create_update_list_and_delete_asset_are_audited(setup_service):
    project, assets, audit, service = setup_service
    asset = service.create_asset(
        project_id=project.id,
        name="Web app",
        type="web",
        ips=["192.0.2.10"],
        hostnames=["app.example.test"],
        base_url="https://app.example.test",
        criticality="high",
        in_scope=True,
        authorization_note="Approved test window",
        tester_ips=["198.51.100.7"],
    )
    assert service.list_assets(project.id) == [asset]
    assert str(asset.ips[0]) == "192.0.2.10"
    assert service.update_asset(asset.id, criticality="critical").criticality == "critical"
    service.delete_asset(asset.id)
    assert assets.get(asset.id) is None
    assert [entry.action for entry in audit.list()] == [
        "create_asset",
        "update_asset",
        "delete_asset",
    ]


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"ips": ["999.2.3.4"]}, "IP"),
        ({"base_url": "javascript:alert(1)"}, "URL"),
        ({"in_scope": True, "authorization_note": None}, "authorization note"),
    ],
)
def test_update_rejects_invalid_asset_values(setup_service, changes, message):
    project, _, _, service = setup_service
    asset = service.create_asset(
        project_id=project.id,
        name="Web app",
        type="web",
        ips=[],
        hostnames=[],
        base_url=None,
        criticality="medium",
        in_scope=False,
        authorization_note=None,
        tester_ips=[],
    )
    with pytest.raises(ValidationError, match=message):
        service.update_asset(asset.id, **changes)


def test_asset_requires_existing_project_and_cannot_move_projects(setup_service):
    project, _, _, service = setup_service
    with pytest.raises(ValueError, match="does not exist"):
        service.create_asset(
            project_id="PRJ-missing",
            name="Host",
            type="host",
            ips=[],
            hostnames=[],
            base_url=None,
            criticality="low",
            in_scope=False,
            authorization_note=None,
            tester_ips=[],
        )
    asset = service.create_asset(
        project_id=project.id,
        name="Host",
        type="host",
        ips=[],
        hostnames=[],
        base_url=None,
        criticality="low",
        in_scope=False,
        authorization_note=None,
        tester_ips=[],
    )
    with pytest.raises(ValueError, match="valid asset fields"):
        service.update_asset(asset.id, project_id="PRJ-other")


def test_create_rejects_invalid_ip_and_url(setup_service):
    project, _, _, service = setup_service
    with pytest.raises(ValidationError):
        service.create_asset(
            project_id=project.id,
            name="Host",
            type="host",
            ips=["not-an-ip"],
            hostnames=[],
            base_url=None,
            criticality="low",
            in_scope=False,
            authorization_note=None,
            tester_ips=[],
        )
    with pytest.raises(ValidationError):
        service.create_asset(
            project_id=project.id,
            name="Host",
            type="host",
            ips=[],
            hostnames=[],
            base_url="javascript:alert(1)",
            criticality="low",
            in_scope=False,
            authorization_note=None,
            tester_ips=[],
        )
