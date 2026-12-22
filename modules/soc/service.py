"""Project-scoped mapped security log import operations."""

from typing import Literal

from core.ids import stable_id
from core.memory import release_memory
from core.models import Asset, AuditLog, LogFieldMapping, LogImportFormat, LogSourceType, Project
from core.models.common import utc_now
from core.repositories.protocol import Repository
from modules.soc.event_store import EventCommitResult, EventImportEstimate, EventStore
from modules.soc.parsers.auth_log import parse_auth_log
from modules.soc.parsers.clf import parse_clf_logs
from modules.soc.parsers.common import EventImportResult
from modules.soc.parsers.tabular import log_columns, parse_tabular_logs

TabularFormat = Literal["csv", "json", "ndjson"]


class SocLogService:
    """Validate project/asset binding and coordinate pure log parsers."""

    def __init__(
        self,
        *,
        projects: Repository[Project],
        assets: Repository[Asset],
        field_mappings: Repository[LogFieldMapping],
        event_store: EventStore,
        audit_logs: Repository[AuditLog] | None = None,
    ) -> None:
        self._projects = projects
        self._assets = assets
        self._field_mappings = field_mappings
        self._event_store = event_store
        self._audit_logs = audit_logs

    def columns(self, raw: bytes, format: TabularFormat) -> list[str]:
        return log_columns(raw, format)

    def field_mapping(self, project_id: str, format: TabularFormat) -> LogFieldMapping | None:
        return self._field_mappings.get(
            stable_id("LMAP", {"project": project_id, "format": format})
        )

    def save_field_mapping(
        self, project_id: str, format: TabularFormat, fields: dict[str, str]
    ) -> LogFieldMapping:
        if self._projects.get(project_id) is None:
            raise ValueError("Select an existing project to save log mapping.")
        mapping = LogFieldMapping(
            id=stable_id("LMAP", {"project": project_id, "format": format}),
            project_id=project_id,
            format=LogImportFormat(format),
            fields=fields,
        )
        self._field_mappings.save(mapping)
        if self._audit_logs is not None:
            self._record_audit(
                "soc_log_mapping_saved",
                project_id,
                "local-user",
                {"format": format, "fields": ",".join(sorted(fields))},
            )
        return mapping

    def parse_tabular(
        self,
        raw: bytes,
        filename: str,
        *,
        project_id: str,
        asset_id: str,
        format: TabularFormat,
        mapping: dict[str, str],
        timezone_name: str,
        source_type: LogSourceType | None = None,
    ) -> EventImportResult:
        project = self._projects.get(project_id)
        asset = self._assets.get(asset_id)
        if project is None:
            return _rejected("Select an existing project before importing logs.")
        if asset is None or asset.project_id != project.id:
            return _rejected("Selected asset does not belong to the selected project.")
        return parse_tabular_logs(
            raw,
            filename,
            project_id=project_id,
            asset_id=asset_id,
            format=format,
            mapping=mapping,
            timezone_name=timezone_name,
            source_type=source_type,
        )

    def parse_auth(
        self,
        raw: bytes,
        filename: str,
        *,
        project_id: str,
        asset_id: str,
        year: int,
        timezone_name: str,
    ) -> EventImportResult:
        project = self._projects.get(project_id)
        asset = self._assets.get(asset_id)
        if project is None:
            return _rejected("Select an existing project before importing logs.")
        if asset is None or asset.project_id != project.id:
            return _rejected("Selected asset does not belong to the selected project.")
        return parse_auth_log(
            raw,
            filename,
            project_id=project_id,
            asset_id=asset_id,
            year=year,
            timezone_name=timezone_name,
        )

    def parse_clf(
        self,
        raw: bytes,
        filename: str,
        *,
        project_id: str,
        asset_id: str,
        timezone_name: str,
    ) -> EventImportResult:
        project = self._projects.get(project_id)
        asset = self._assets.get(asset_id)
        if project is None:
            return _rejected("Select an existing project before importing logs.")
        if asset is None or asset.project_id != project.id:
            return _rejected("Selected asset does not belong to the selected project.")
        return parse_clf_logs(
            raw,
            filename,
            project_id=project_id,
            asset_id=asset_id,
            timezone_name=timezone_name,
        )

    def estimate_import(
        self, project_id: str, asset_id: str, result: EventImportResult
    ) -> EventImportEstimate:
        self._validate_binding(project_id, asset_id, result)
        return self._event_store.estimate(project_id, result.events)

    def commit_import(
        self, project_id: str, asset_id: str, result: EventImportResult
    ) -> EventCommitResult:
        if result.status == "rejected":
            raise ValueError("Rejected log parse results cannot be committed.")
        self._validate_binding(project_id, asset_id, result)
        asset = self._assets.get(asset_id)
        if asset is None:
            raise RuntimeError("Selected asset disappeared after binding validation.")
        tester_ips = {str(value) for value in asset.tester_ips}
        tagged_events = []
        for event in result.events:
            tags = set(event.tags)
            if event.src_ip is not None and str(event.src_ip) in tester_ips:
                tags.add("assessment_activity")
            else:
                tags.discard("assessment_activity")
            tagged_events.append(event.model_copy(update={"tags": tags}))
        committed = self._event_store.add_many(project_id, tagged_events)
        if self._audit_logs is not None:
            source_id = result.events[0].source_id if result.events else "unknown"
            self._record_audit(
                "import_soc_logs",
                project_id,
                "local-user",
                {
                    "asset_id": asset_id,
                    "source_id": source_id,
                    "imported": str(committed.imported),
                    "duplicates_skipped": str(committed.duplicates_skipped),
                    "records_seen": str(result.counts.get("records_seen", 0)),
                },
            )
        release_memory()
        return committed

    def _record_audit(
        self, action: str, project_id: str, actor: str, details: dict[str, str]
    ) -> None:
        if self._audit_logs is None:
            return
        timestamp = utc_now()
        self._audit_logs.save(
            AuditLog(
                id=stable_id("AUD", {"action": action, "entity": project_id,
                                      "timestamp": timestamp.isoformat(), "details": details}),
                action=action,
                actor=actor,
                timestamp=timestamp,
                entity_id=project_id,
                details=details,
            )
        )

    def _validate_binding(self, project_id: str, asset_id: str, result: EventImportResult) -> None:
        project = self._projects.get(project_id)
        asset = self._assets.get(asset_id)
        if project is None or asset is None or asset.project_id != project.id:
            raise ValueError("Selected asset does not belong to the selected project.")
        if any(
            event.project_id != project_id or event.asset_id != asset_id for event in result.events
        ):
            raise ValueError("Parsed events are not bound to the selected project and asset.")


def _rejected(message: str) -> EventImportResult:
    return EventImportResult(
        events=[],
        errors=[message],
        counts={"records_seen": 0, "events": 0, "invalid_rows": 0},
        status="rejected",
    )
