"""Scoring configuration and mapping validation."""

import pytest
from pydantic import ValidationError

from modules.correlation.config import CorrelationConfig, load_classes, load_config


def test_config_and_reviewed_rule_mappings_load():
    config = load_config()
    assert config.window_days == 7
    assert config.caps.time == 20
    assert config.thresholds.confirmed == 80
    assert load_classes().classes


@pytest.mark.parametrize("change", ["unknown", "caps", "thresholds"])
def test_invalid_scoring_config_is_rejected(change):
    data = load_config().model_dump()
    if change == "unknown":
        data["unexpected"] = True
    elif change == "caps":
        data["caps"]["time"] = 19
    else:
        data["thresholds"]["corroborated"] = 19
    with pytest.raises(ValidationError):
        CorrelationConfig.model_validate(data)
