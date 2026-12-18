"""Create a clearly labeled demo project and import its scanner reports normally."""

from dataclasses import dataclass
from datetime import UTC, datetime

from core.models import Asset, LogSourceType, Project
from modules.assets.service import AssetService
from modules.pentest.service import PentestImportService
from modules.projects.service import ProjectService
from modules.soc.service import SocLogService
from tools.gen_demo_data import build_demo_files


@dataclass(frozen=True)
class DemoLoadResult:
    project: Project
    asset: Asset
    finding_count: int
    event_count: int


class DemoDatasetService:
    """Build demo records through CRUD services and pentest parsers."""

    def __init__(
        self,
        projects: ProjectService,
        assets: AssetService,
        pentest_import: PentestImportService,
        soc_logs: SocLogService,
    ) -> None:
        self._projects = projects
        self._assets = assets
        self._pentest_import = pentest_import
        self._soc_logs = soc_logs

    def load(self, seed: int = 281) -> DemoLoadResult:
        files = build_demo_files(seed)
        project = self._projects.create_project(
            name=f"Synthetic demo assessment ({seed})",
            description=(
                "Clearly labeled synthetic web and authentication events for demonstration."
            ),
        )
        asset = self._assets.create_asset(
            project_id=project.id,
            name="Synthetic demo web application",
            type="web",
            ips=["10.20.0.10"],
            hostnames=["app.example.test"],
            base_url="https://app.example.test",
            criticality="medium",
            in_scope=True,
            authorization_note="Synthetic demonstration asset; no real target.",
            tester_ips=["10.99.0.5"],
        )
        finding_count = 0
        for filename, format_name, mime_type in (
            ("nmap_demo.xml", "nmap_xml", "application/xml"),
            ("zap_demo.json", "zap_json", "application/json"),
        ):
            raw = files[filename]
            parsed = self._pentest_import.parse(raw, filename, asset.id, format_name)
            if parsed.status.value == "rejected":
                raise ValueError(f"Generated demo report {filename} was rejected: {parsed.errors}")
            parsed.findings = [
                finding.model_copy(update={"scan_at": datetime(2026, 12, 13, 10, tzinfo=UTC)})
                for finding in parsed.findings
            ]
            imported, _duplicates = self._pentest_import.commit_import(
                project_id=project.id,
                asset_id=asset.id,
                filename=filename,
                file_type=mime_type,
                raw=raw,
                format=format_name,
                result=parsed,
            )
            finding_count += imported
        event_count = 0
        parsed_logs = (
            self._soc_logs.parse_clf(
                files["apache_combined.log"], "apache_combined.log", project_id=project.id,
                asset_id=asset.id, timezone_name=project.timezone
            ),
            self._soc_logs.parse_auth(
                files["auth.log"], "auth.log", project_id=project.id, asset_id=asset.id,
                year=2026, timezone_name=project.timezone
            ),
        )
        for parsed in parsed_logs:
            if parsed.status == "rejected":
                raise ValueError(f"Generated demo log was rejected: {parsed.errors}")
            event_count += self._soc_logs.commit_import(project.id, asset.id, parsed).imported

        mapping = {"ts": "ts", "src_ip": "src", "dest_ip": "dest_ip", "dest_port": "dest_port"}
        self._soc_logs.save_field_mapping(project.id, "csv", mapping)
        connection_result = self._soc_logs.parse_tabular(
            files["firewall.csv"], "firewall.csv", project_id=project.id, asset_id=asset.id,
            format="csv", mapping=mapping, timezone_name=project.timezone,
            source_type=LogSourceType.FIREWALL,
        )
        if connection_result.status == "rejected":
            raise ValueError(
                f"Generated demo connection log was rejected: {connection_result.errors}"
            )
        event_count += self._soc_logs.commit_import(
            project.id, asset.id, connection_result
        ).imported
        return DemoLoadResult(
            project=project, asset=asset, finding_count=finding_count, event_count=event_count
        )
