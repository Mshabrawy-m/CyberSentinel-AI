"""Pure parsers for supported security event logs."""

from modules.soc.parsers.tabular import log_columns, parse_tabular_logs

__all__ = ["log_columns", "parse_tabular_logs"]
