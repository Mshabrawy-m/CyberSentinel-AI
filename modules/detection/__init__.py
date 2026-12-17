"""Deterministic, YAML-configured event detection."""

from modules.detection.loader import load_rules
from modules.detection.schema import DetectionRule

__all__ = ["DetectionRule", "load_rules"]
