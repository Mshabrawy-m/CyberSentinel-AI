"""Project CRUD and lifecycle audit operations."""

from core.ids import stable_id
from core.models import Asset, AuditLog, Project
from core.models.common import utc_now
from core.repositories.protocol import Repository

_ACTOR = "workspace user"


class ProjectService:
    """Manage project records using injected repositories only."""

    def __init__(
        self,
        projects: Repository[Project],
        assets: Repository[Asset],
        audit_logs: Repository[AuditLog],
    ) -> None:
        self._projects = projects
        self._assets = assets
        self._audit_logs = audit_logs

    def list_projects(self) -> list[Project]:
        return self._projects.list()

    def create_project(
        self,
        *,
        name: str,
        description: str = "",
        timezone: str = "UTC",
        analysis_window_days: int = 7,
    ) -> Project:
        record = Project(
            id=stable_id(
                "PRJ",
                {
                    "name": name,
                    "description": description,
                    "timezone": timezone,
                    "analysis_window_days": analysis_window_days,
                    "created_at": utc_now().isoformat(),
                },
            ),
            name=name,
            description=description,
            timezone=timezone,
            analysis_window_days=analysis_window_days,
        )
        self._projects.save(record)
        self._audit("create", record.id, "project")
        return record

    def update_project(self, project_id: str, **changes: object) -> Project:
        current = self._require_project(project_id)
        allowed = {"name", "description", "timezone", "analysis_window_days"}
        if not changes or changes.keys() - allowed:
            raise ValueError("provide valid project fields to update")
        updated = Project.model_validate({**current.model_dump(), **changes})
        self._projects.save(updated)
        self._audit("update", updated.id, "project")
        return updated

    def delete_project(self, project_id: str) -> None:
        self._require_project(project_id)
        for asset in self._assets.list():
            if asset.project_id == project_id:
                self._assets.delete(asset.id)
                self._audit("delete", asset.id, "asset")
        self._projects.delete(project_id)
        self._audit("delete", project_id, "project")

    def _require_project(self, project_id: str) -> Project:
        project = self._projects.get(project_id)
        if project is None:
            raise ValueError(f"project {project_id} does not exist")
        return project

    def _audit(self, action: str, entity_id: str, entity_type: str) -> None:
        timestamp = utc_now()
        entry = AuditLog(
            id=stable_id(
                "AUD",
                {"action": action, "entity_id": entity_id, "timestamp": timestamp.isoformat()},
            ),
            action=f"{action}_{entity_type}",
            actor=_ACTOR,
            timestamp=timestamp,
            entity_id=entity_id,
            details={"entity_type": entity_type},
        )
        self._audit_logs.save(entry)
