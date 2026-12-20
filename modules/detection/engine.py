"""Vectorized, deterministic detection over selected EventStore columns."""

from dataclasses import dataclass, field
from datetime import timedelta
from ipaddress import ip_address

import numpy as np
import pandas as pd

from core.ids import stable_id
from core.models import Alert, Severity
from modules.detection.schema import DetectionRule, RuleThreshold

MAX_IOC_BYTES = 1_048_576


@dataclass
class DetectionResult:
    alerts: list[Alert] = field(default_factory=list)
    suppressed_count: int = 0
    not_applicable: dict[str, str] = field(default_factory=dict)
    matched_by_rule: dict[str, int] = field(default_factory=dict)


class DetectionEngine:
    """Run validated rules against a DataFrame from the EventStore."""

    @staticmethod
    def required_event_columns(
        rules: list[DetectionRule], enabled_rule_ids: set[str] | None = None
    ) -> tuple[str, ...]:
        """Return the deterministic event projection needed by the selected rules."""
        columns = {"id", "ts", "assessment_activity", "asset_id", "src_ip"}
        for rule in rules:
            if enabled_rule_ids is not None and rule.id not in enabled_rule_ids:
                continue
            detection = rule.detection
            specifications = [detection, *detection.sequence]
            for specification in specifications:
                columns.update(specification.fields)
                columns.update(specification.filters)
            thresholds = [detection.threshold, *detection.severity_escalations]
            for threshold in thresholds:
                if threshold is None:
                    continue
                columns.update(threshold.group_by)
                if threshold.distinct_field:
                    columns.add(threshold.distinct_field)
            if rule.id == "R006":
                columns.add("dest_port")
            if detection.use_project_admin_paths:
                columns.add("uri")
        if "outcome" in columns:
            columns.add("status")
        return tuple(sorted(columns))

    def run(
        self,
        events: pd.DataFrame,
        rules: list[DetectionRule],
        *,
        enabled_rule_ids: set[str] | None = None,
        ioc_ips: set[str] | None = None,
        timezone_name: str = "UTC",
        admin_path_prefixes: list[str] | None = None,
        allowed_hours_start: int = 8,
        allowed_hours_end: int = 18,
    ) -> DetectionResult:
        """Evaluate rules without mutating the input frame or event records."""
        required = {"id", "ts", "assessment_activity"}
        if not required.issubset(events.columns):
            missing = ", ".join(sorted(required - set(events.columns)))
            raise ValueError(f"Event columns are missing: {missing}")
        if not events.empty and events["ts"].dt.tz is None:
            raise ValueError("EventStore timestamps must be timezone-aware UTC values.")

        suppressed_mask = events["assessment_activity"].fillna(False).astype(bool)
        eligible = events
        result = DetectionResult(suppressed_count=int(suppressed_mask.sum()))
        prefixes = admin_path_prefixes or ["/admin"]
        regex_cache: dict[tuple[str, int], pd.Series] = {}

        for rule in sorted(rules, key=lambda item: item.id):
            if enabled_rule_ids is not None and rule.id not in enabled_rule_ids:
                continue
            if rule.id == "R006" and (
                "dest_port" not in events.columns or events["dest_port"].notna().sum() == 0
            ):
                result.not_applicable[rule.id] = "rule not applicable: no destination port data"
                continue
            if rule.id == "R012" and not ioc_ips:
                result.not_applicable[rule.id] = "rule not applicable: upload an IOC list"
                continue
            if rule.detection.sequence:
                alerts = self._sequence_alerts(
                    rule,
                    eligible,
                    regex_cache,
                    timezone_name,
                    prefixes,
                    allowed_hours_start,
                    allowed_hours_end,
                )
            else:
                candidates = self._matches(
                    rule.detection.fields,
                    rule.detection.regex_any,
                    rule.detection.decode_passes,
                    rule.detection.filters,
                    eligible,
                    regex_cache,
                    ioc_ips or set(),
                )
                if rule.detection.use_project_admin_paths:
                    candidates = candidates.loc[
                        candidates["uri"].fillna("").astype("string").str.startswith(
                            tuple(prefixes), na=False
                        )
                    ]
                    local = candidates["ts"].dt.tz_convert(timezone_name)
                    hour = local.dt.hour
                    if allowed_hours_start <= allowed_hours_end:
                        in_hours = hour.ge(allowed_hours_start) & hour.lt(allowed_hours_end)
                    else:
                        in_hours = hour.ge(allowed_hours_start) | hour.lt(allowed_hours_end)
                    candidates = candidates.loc[~in_hours]
                result.matched_by_rule[rule.id] = len(candidates)
                alerts = self._threshold_alerts(rule, candidates)
            if rule.detection.sequence:
                result.matched_by_rule[rule.id] = sum(alert.total_count for alert in alerts)
            result.alerts.extend(alerts)
        result.alerts.sort(
            key=lambda alert: (
                alert.rule_id,
                alert.window_end,
                tuple(sorted(alert.group_key.items())),
                alert.id,
            )
        )
        return result

    def _matches(
        self,
        fields: list[str],
        regex_any: list[str],
        decode_passes: int,
        filters: dict[str, str | list[str]],
        frame: pd.DataFrame,
        cache: dict[tuple[str, int], pd.Series],
        ioc_ips: set[str],
    ) -> pd.DataFrame:
        mask = ~frame["assessment_activity"].fillna(False).astype(bool)
        for field_name, expected in filters.items():
            if field_name not in frame.columns:
                mask &= False
                continue
            values = frame[field_name]
            if expected == "present":
                mask &= values.notna()
            elif field_name == "status" and expected == "5xx":
                mask &= values.ge(500) & values.lt(600)
            elif field_name == "status":
                try:
                    mask &= values.eq(int(expected))
                except (TypeError, ValueError):
                    mask &= values.astype("string").eq(str(expected))
            elif field_name == "outcome" and expected == "success":
                outcome = values.astype("string").fillna("")
                status = frame["status"] if "status" in frame else pd.Series(index=frame.index)
                successful_outcome = outcome.str.startswith("accepted_") | outcome.eq("success")
                mask &= successful_outcome | status.between(200, 299)
            elif isinstance(expected, list):
                mask &= values.astype("string").isin([str(value) for value in expected])
            else:
                mask &= values.astype("string").eq(str(expected))
        if fields == ["src_ip"] and ioc_ips:
            mask &= frame["src_ip"].astype("string").isin(ioc_ips)
        if regex_any:
            regex_mask = pd.Series(False, index=frame.index, dtype=bool)
            for field_name in fields:
                if field_name not in frame.columns:
                    continue
                cache_key = (field_name, decode_passes)
                values = cache.get(cache_key)
                if values is None:
                    values = frame[field_name].astype("string").fillna("")
                    for _ in range(decode_passes):
                        values = _vectorized_unquote(values)
                    cache[cache_key] = values
                for pattern in regex_any:
                    regex_mask |= values.str.contains(pattern, regex=True, na=False)
            mask &= regex_mask
        return frame.loc[mask]

    def _threshold_alerts(self, rule: DetectionRule, candidates: pd.DataFrame) -> list[Alert]:
        threshold = rule.detection.threshold
        if threshold is None or candidates.empty:
            return []
        alerts: list[Alert] = []
        levels = [threshold, *rule.detection.severity_escalations]
        for level in levels:
            alerts.extend(self._threshold_level(rule, candidates, level))
        return alerts

    def _threshold_level(
        self, rule: DetectionRule, candidates: pd.DataFrame, threshold: RuleThreshold
    ) -> list[Alert]:
        alerts = []
        for key, group in _grouped(candidates, threshold.group_by):
            ordered = group.sort_values(["ts", "id"], kind="mergesort")
            times = ordered["ts"].to_numpy(dtype="datetime64[ns]")
            width = pd.Timedelta(_window_delta(threshold.window)).to_timedelta64()
            if threshold.distinct_field:
                counts = _sliding_distinct_counts(ordered, times, threshold, width)
            else:
                left = np.searchsorted(times, times - width, side="left")
                counts = np.arange(1, len(times) + 1) - left
            previous_hits = np.r_[True, counts[:-1] < threshold.count]
            hits = np.flatnonzero((counts >= threshold.count) & previous_hits)
            key_values = _group_key(key, threshold.group_by)
            for index in hits:
                start_index = np.searchsorted(times, times[index] - width, side="left")
                end_index = np.searchsorted(times, times[index] + width, side="right")
                alert_events = ordered.iloc[start_index:end_index]
                alerts.append(
                    _make_alert(
                        rule,
                        alert_events,
                        key_values,
                        threshold.severity_if_met,
                        ordered["ts"].iloc[start_index].to_pydatetime(),
                        alert_events["ts"].iloc[-1].to_pydatetime(),
                        len(alert_events),
                    )
                )
        return alerts

    def _sequence_alerts(
        self,
        rule: DetectionRule,
        frame: pd.DataFrame,
        regex_cache: dict[tuple[str, int], pd.Series],
        timezone_name: str,
        prefixes: list[str],
        allowed_hours_start: int,
        allowed_hours_end: int,
    ) -> list[Alert]:
        threshold = rule.detection.threshold
        stages = rule.detection.sequence
        if threshold is None or len(stages) < 2:
            return []
        first, final = stages[0], stages[-1]
        first_rows = self._matches(
            first.fields,
            first.regex_any,
            first.decode_passes,
            first.filters,
            frame,
            regex_cache,
            set(),
        )
        final_rows = self._matches(
            final.fields,
            final.regex_any,
            final.decode_passes,
            final.filters,
            frame,
            regex_cache,
            set(),
        )
        groups = threshold.group_by
        qualifying = []
        width = pd.Timedelta(_window_delta(threshold.window)).to_timedelta64()
        first_groups = {key: group for key, group in _grouped(first_rows, groups)}
        for key, final_group in _grouped(final_rows, groups):
            prior = first_groups.get(key)
            if prior is None or prior.empty:
                continue
            prior_times = prior["ts"].sort_values().to_numpy(dtype="datetime64[ns]")
            current = final_group.sort_values(["ts", "id"], kind="mergesort")
            current_times = current["ts"].to_numpy(dtype="datetime64[ns]")
            counts = np.searchsorted(prior_times, current_times, side="right") - np.searchsorted(
                prior_times, current_times - width, side="left"
            )
            selected = current.loc[counts >= first.minimum]
            if not selected.empty:
                qualifying.append(selected)
        if not qualifying:
            return []
        candidates = pd.concat(qualifying, axis=0)
        if rule.detection.use_project_admin_paths:
            candidates = candidates.loc[
                candidates["uri"].fillna("").astype("string").str.startswith(
                    tuple(prefixes), na=False
                )
            ]
        return self._threshold_alerts(rule, candidates)


def parse_ioc_list(raw: bytes) -> set[str]:
    """Validate a bounded UTF-8 list containing one IP address per line."""
    if len(raw) > MAX_IOC_BYTES:
        raise ValueError(f"IOC list exceeds the {MAX_IOC_BYTES:,}-byte upload cap.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("IOC list must be UTF-8 text.") from exc
    addresses = set()
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        value = raw_line.strip()
        if not value or value.startswith("#"):
            continue
        try:
            addresses.add(str(ip_address(value)))
        except ValueError as exc:
            raise ValueError(f"IOC line {line_number} is not a valid IP address.") from exc
    return addresses


def _vectorized_unquote(values: pd.Series) -> pd.Series:
    """Decode percent escapes with pandas string operations for rule indicators."""
    decoded = values
    escape_codes = (
        "2e", "2f", "3c", "3e", "27", "22", "20", "3d", "3a", "3b", "28", "29", "23", "25"
    )
    for codepoint in escape_codes:
        decoded = decoded.str.replace(f"%{codepoint}", chr(int(codepoint, 16)), regex=False)
        decoded = decoded.str.replace(f"%{codepoint.upper()}", chr(int(codepoint, 16)), regex=False)
    return decoded


def _grouped(frame: pd.DataFrame, fields: list[str]):
    if frame.empty:
        return iter(())
    grouping: str | list[str] = fields[0] if len(fields) == 1 else fields
    return frame.groupby(grouping, dropna=False, sort=True)


def _group_key(key: object, fields: list[str]) -> dict[str, str]:
    values = key if isinstance(key, tuple) else (key,)
    return {
        field_name: "<missing>" if pd.isna(value) else str(value)
        for field_name, value in zip(fields, values, strict=True)
    }


def _window_delta(value: str) -> timedelta:
    magnitude = int(value[:-1])
    unit = value[-1]
    return timedelta(**{"s": {"seconds": magnitude}, "m": {"minutes": magnitude},
                        "h": {"hours": magnitude}, "d": {"days": magnitude}}[unit])


def _sliding_distinct_counts(
    ordered: pd.DataFrame,
    times: np.ndarray,
    threshold: RuleThreshold,
    width: np.timedelta64,
) -> np.ndarray:
    distinct_field = threshold.distinct_field
    dimensions = ordered[distinct_field].astype("string")
    valid = dimensions.notna()
    data = ordered.loc[valid, ["ts", distinct_field]].copy()
    dimensions = data[distinct_field].astype("string")
    gaps = data.groupby(distinct_field, dropna=False)["ts"].diff().gt(pd.Timedelta(width))
    segment = gaps.groupby(dimensions, dropna=False).cumsum()
    data["_segment"] = segment.to_numpy()
    intervals = data.groupby([distinct_field, "_segment"], dropna=False)["ts"].agg(
        start="min", last="max"
    )
    starts = intervals["start"].to_numpy(dtype="datetime64[ns]")
    expires = (intervals["last"] + pd.Timedelta(width)).to_numpy(dtype="datetime64[ns]")
    starts.sort()
    expires.sort()
    return np.searchsorted(starts, times, side="right") - np.searchsorted(
        expires, times, side="left"
    )


def _make_alert(
    rule: DetectionRule,
    matched: pd.DataFrame,
    group_key: dict[str, str],
    severity: Severity,
    window_start,
    window_end,
    total_count: int,
) -> Alert:
    matched = matched.sort_values(["ts", "id"], kind="mergesort")
    event_ids = matched["id"].astype(str).tolist()
    identity = {
        "rule": rule.id,
        "version": str(rule.version),
        "group": group_key,
        "start": pd.Timestamp(window_start).isoformat(),
        "end": pd.Timestamp(window_end).isoformat(),
        "events": event_ids[:200],
        "total": total_count,
        "severity": severity.value,
    }
    return Alert(
        id=stable_id("ALT", identity),
        rule_id=rule.id,
        rule_version=str(rule.version),
        asset_id=(str(matched["asset_id"].iloc[0]) if "asset_id" in matched else None),
        src_ip=(str(matched["src_ip"].iloc[0]) if "src_ip" in matched else None),
        event_ids=event_ids[:200],
        evidence_ids=event_ids[:200],
        severity=severity,
        total_count=total_count,
        window_start=pd.Timestamp(window_start).to_pydatetime(),
        window_end=pd.Timestamp(window_end).to_pydatetime(),
        group_key=group_key,
    )

