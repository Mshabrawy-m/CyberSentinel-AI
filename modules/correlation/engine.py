"""Deterministic correlation over asset-bound EventStore columns."""

from datetime import timedelta
from urllib.parse import urlsplit

import pandas as pd

from core.ids import stable_id
from core.models import (
    Alert,
    Correlation,
    CorrelationScore,
    CorrelationState,
    Finding,
    LogSourceType,
)
from modules.correlation.config import ClassMappings, CorrelationConfig, load_classes, load_config

EVENT_LIMIT = 50
_COLUMNS = ["id", "asset_id", "ts", "src_ip", "uri", "query", "status", "source_id",
            "source_type", "assessment_activity", "action", "outcome"]


def classify_score(
    score: int, independent_sources: int, config: CorrelationConfig
) -> CorrelationState:
    """Return an automatic state. Confirmation always requires a separate analyst action."""
    thresholds = config.thresholds
    if score < thresholds.potentially_related:
        return CorrelationState.NO_RELATED_EVIDENCE
    if score >= thresholds.corroborated and independent_sources >= (
        thresholds.minimum_independent_sources
    ):
        return CorrelationState.CORROBORATED
    return CorrelationState.POTENTIALLY_RELATED


class CorrelationEngine:
    """Score imported evidence without changing the input frame or approving results."""

    def __init__(
        self, config: CorrelationConfig | None = None, classes: ClassMappings | None = None
    ) -> None:
        self.config = config or load_config()
        self.classes = classes or load_classes()

    def rule_ids_for(self, finding: Finding) -> set[str]:
        text = f"{finding.title} {finding.description}".casefold()
        cwes = {value.upper().removeprefix("CWE-") for value in finding.cwe_list}
        return {
            rule_id
            for mapping in self.classes.classes
            if cwes.intersection(mapping.cwe_ids)
            or any(term.casefold() in text for term in mapping.terms)
            for rule_id in mapping.rule_ids
        }

    def correlate(
        self,
        finding: Finding,
        events: pd.DataFrame,
        alerts: list[Alert],
        *,
        window_days: int | None = None,
    ) -> Correlation:
        """Correlate one finding with a project-scoped EventStore frame."""
        days = self.config.window_days if window_days is None else window_days
        if not 1 <= days <= 365:
            raise ValueError("Analysis window must be between 1 and 365 days.")
        missing = set(_COLUMNS) - set(events.columns)
        if missing:
            raise ValueError(f"Missing correlation columns: {', '.join(sorted(missing))}")
        asset_events = events.loc[events["asset_id"].eq(finding.asset_id), _COLUMNS]
        if asset_events.empty:
            return self._empty(finding, "no log source bound")
        if finding.scan_at is None:
            return self._empty(finding, "Scan date is unknown. Record it before scoring.")
        if asset_events["ts"].dt.tz is None:
            raise ValueError("Correlation timestamps must be timezone-aware.")

        start = finding.scan_at - timedelta(days=days)
        end = finding.scan_at + timedelta(days=days)
        eligible = asset_events.loc[
            ~asset_events["assessment_activity"].fillna(False).astype(bool)
            & asset_events["ts"].between(start, end)
        ].sort_values(["ts", "id"])
        rules = self.rule_ids_for(finding)
        alert_event_ids = {
            event_id
            for alert in alerts
            if alert.asset_id == finding.asset_id and alert.rule_id in rules
            for event_id in alert.event_ids
        }
        paths = _finding_paths(finding.uri)
        uri_match = (
            eligible["uri"].fillna("").isin(paths)
            if paths else pd.Series(False, index=eligible.index)
        )
        pattern = eligible["id"].isin(alert_event_ids)
        if paths:
            pattern &= uri_match
        pattern_sources = eligible.loc[pattern, "src_ip"].dropna().astype(str).unique()
        related = eligible.loc[
            pattern | uri_match | eligible["src_ip"].astype("string").isin(pattern_sources)
        ]
        related_pattern = pattern.loc[related.index]
        related_uri = related["uri"].fillna("").isin(paths) if paths else related_pattern & False
        sources = set(related["source_type"].dropna().astype(str)) & {
            item.value for item in LogSourceType
        }
        count = len(related)
        p = self.config.points
        repeated_ip = bool(related["src_ip"].dropna().astype(str).duplicated().any())
        burst = bool(
            (related["ts"] - related["ts"].shift(2)).le(
                pd.Timedelta(minutes=self.config.burst_minutes)
            ).any()
        )
        pattern_count = int(related_pattern.sum())
        sequence = _has_sequence(related, related_pattern, self.config.burst_minutes)
        source_points = (
            p.three_sources if len(sources) >= 3 else p.two_sources if len(sources) == 2
            else p.one_source if len(sources) == 1 else 0
        )
        weak = count == 1 and not pattern_count or (count > 0 and not pattern_count and not paths)
        score = CorrelationScore(
            time=(p.in_window if count else 0) + (p.burst if burst else 0),
            indicators=(p.repeated_source if repeated_ip else 0)
            + (p.source_in_alert if pattern_count and len(pattern_sources) else 0)
            + (p.matching_uri if related_uri.any() else 0),
            pattern=(p.matching_class if pattern_count else 0)
            + (p.repeated_pattern if pattern_count >= 3 else 0)
            + (p.sequence if sequence else 0),
            independent_sources=source_points,
            penalty=p.weak_penalty if weak else 0,
        )
        total = max(0, score.total)
        direct = _has_direct_indicator(related, related_pattern, self.config.burst_minutes)
        ids = related["id"].astype(str).tolist()
        finding_evidence = finding.evidence_ids[:1]
        stored_events = ids[: EVENT_LIMIT - len(finding_evidence)]
        known = []
        if count:
            known.append(f"{count:,} related events fall inside the analysis window.")
        if pattern_count:
            known.append(f"{pattern_count:,} events match a mapped detection rule.")
        if sources:
            known.append(f"Related events span {len(sources)} log source types.")
        return Correlation(
            id=stable_id("COR", {
                "finding": finding.id, "scan_at": finding.scan_at.isoformat(), "days": days,
                "events": ids, "score": score.model_dump(), "direct": direct,
                "version": self.config.version,
            }),
            finding_id=finding.id,
            event_ids=stored_events,
            state=classify_score(total, len(sources), self.config),
            score=total,
            score_breakdown=score,
            known=known,
            unknown=["Outcomes outside imported application and authentication logs are unknown."],
            not_proven=["Exploitation is not proven without direct evidence and analyst approval."],
            evidence_ids=[*finding_evidence, *stored_events],
            matched_event_count=count,
            independent_source_count=len(sources),
            direct_indicator=direct,
            component_reasons={
                "time": f"{count:,} events in the window; five-minute burst: {burst}.",
                "indicators": (
                    f"Repeated source IP: {repeated_ip}; URI match: {bool(related_uri.any())}."
                ),
                "pattern": f"{pattern_count:,} mapped-rule events; sequence: {sequence}.",
                "independent_sources": f"{len(sources)} distinct related log source types.",
                "penalty": (
                    "Weak evidence penalty applied." if weak else "No weak evidence penalty."
                ),
            },
        )

    def _empty(self, finding: Finding, reason: str) -> Correlation:
        return Correlation(
            id=stable_id("COR", {"finding": finding.id, "reason": reason,
                                 "version": self.config.version}),
            finding_id=finding.id,
            state=CorrelationState.NO_RELATED_EVIDENCE,
            score=0,
            score_breakdown=CorrelationScore(
                time=0, indicators=0, pattern=0, independent_sources=0, penalty=0
            ),
            evidence_ids=list(finding.evidence_ids[:EVENT_LIMIT]),
            unknown=[reason],
            not_proven=["Exploitation is not proven."],
            component_reasons={"gate": reason},
        )


def _finding_paths(uri: str | None) -> set[str]:
    if not uri:
        return set()
    paths = set()
    for value in uri.split(";"):
        try:
            path = urlsplit(value).path
        except ValueError:
            continue
        if path.startswith("/") and path != "/":
            paths.add(path)
    return paths


def _has_sequence(events: pd.DataFrame, pattern: pd.Series, minutes: int) -> bool:
    """Find a mapped probe, then a server error, then a success from one source."""
    if events.empty:
        return False
    source = events["src_ip"].astype("string")
    probe_time = events["ts"].where(pattern).groupby(source).ffill().groupby(source).shift()
    error = (
        probe_time.notna()
        & (events["ts"] - probe_time).le(pd.Timedelta(minutes=minutes))
        & events["status"].between(500, 599).fillna(False)
    )
    error_time = events["ts"].where(error).groupby(source).ffill().groupby(source).shift()
    return bool((
        error_time.notna()
        & (events["ts"] - error_time).le(pd.Timedelta(minutes=minutes))
        & events["status"].between(200, 299).fillna(False)
    ).any())


def _has_direct_indicator(events: pd.DataFrame, pattern: pd.Series, minutes: int) -> bool:
    """Require a successful mapped request followed by explicit access from the same IP."""
    if events.empty:
        return False
    probes = events.loc[
        pattern & events["status"].between(200, 299).fillna(False), ["ts", "src_ip"]
    ].dropna()
    access = events.loc[
        events["action"].isin(["auth_success", "ssh_authentication", "data_access"])
        & events["outcome"].astype("string").str.startswith(("accepted", "success"), na=False),
        ["ts", "src_ip"],
    ].dropna()
    if probes.empty or access.empty:
        return False
    probes = probes.assign(
        src_ip=probes["src_ip"].astype(str), probe_time=probes["ts"]
    ).sort_values("ts")
    access = access.assign(src_ip=access["src_ip"].astype(str)).sort_values("ts")
    matched = pd.merge_asof(
        access, probes, on="ts", by="src_ip", direction="backward",
        tolerance=pd.Timedelta(minutes=minutes), allow_exact_matches=False,
    )
    return bool(matched["probe_time"].notna().any())
