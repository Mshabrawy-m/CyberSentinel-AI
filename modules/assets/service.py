"""Asset CRUD scoped to one existing project."""

from core.ids import stable_id
from core.models import Asset, AuditLog, Project
from core.models.common import utc_now
from core.repositories.protocol import Repository

_ACTOR = "workspace user"


class AssetService:
    """Manage assets without depending on Streamlit or a concrete storage backend."""

    def __init__(
        self,
        projects: Repository[Project],
        assets: Repository[Asset],
        audit_logs: Repository[AuditLog],
    ) -> None:
        self._projects = projects
        self._assets = assets
        self._audit_logs = audit_logs

    def list_assets(self, project_id: str) -> list[Asset]:
        self._require_project(project_id)
        return [asset for asset in self._assets.list() if asset.project_id == project_id]

    def create_asset(
        self,
        *,
        project_id: str,
        name: str,
        type: str,
        ips: list[str],
        hostnames: list[str],
        base_url: str | None,
        criticality: str,
        in_scope: bool,
        authorization_note: str | None,
        tester_ips: list[str],
    ) -> Asset:
        self._require_project(project_id)
        values = {
            "project_id": project_id,
            "name": name,
            "type": type,
            "ips": ips,
            "hostnames": hostnames,
            "base_url": base_url or None,
            "criticality": criticality,
            "in_scope": in_scope,
            "authorization_note": authorization_note or None,
            "tester_ips": tester_ips,
        }
        record = Asset(
            id=stable_id("AST", {**values, "created_at": utc_now().isoformat()}),
            **values,
        )
        if self._assets.get(record.id) is not None:
            raise ValueError("an asset with this identifier already exists")
        self._assets.save(record)
        self._audit("create", record.id)
        return record

    def update_asset(self, asset_id: str, **changes: object) -> Asset:
        current = self._assets.get(asset_id)
        if current is None:
            raise ValueError(f"asset {asset_id} does not exist")
        self._require_project(current.project_id)
        allowed = {
            "name",
            "type",
            "ips",
            "hostnames",
            "base_url",
            "criticality",
            "in_scope",
            "authorization_note",
            "tester_ips",
        }
        if not changes or changes.keys() - allowed:
            raise ValueError("provide valid asset fields to update")
        candidate = Asset.model_validate({**current.model_dump(), **changes})
        self._assets.save(candidate)
        self._audit("update", candidate.id)
        return candidate

    def delete_asset(self, asset_id: str) -> None:
        asset = self._assets.get(asset_id)
        if asset is None:
            raise ValueError(f"asset {asset_id} does not exist")
        self._require_project(asset.project_id)
        self._assets.delete(asset_id)
        self._audit("delete", asset_id)

    def _require_project(self, project_id: str) -> Project:
        project = self._projects.get(project_id)
        if project is None:
            raise ValueError(f"project {project_id} does not exist")
        return project

    def _audit(self, action: str, asset_id: str) -> None:
        timestamp = utc_now()
        self._audit_logs.save(
            AuditLog(
                id=stable_id(
                    "AUD",
                    {"action": action, "entity_id": asset_id, "timestamp": timestamp.isoformat()},
                ),
                action=f"{action}_asset",
                actor=_ACTOR,
                timestamp=timestamp,
                entity_id=asset_id,
                details={"entity_type": "asset"},
            )
        )
