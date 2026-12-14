"""Pure parsers for supported security event logs."""

from modules.soc.parsers.auth_log import parse_auth_log
from modules.soc.parsers.clf import parse_clf_logs
from modules.soc.parsers.tabular import log_columns, parse_tabular_logs

__all__ = ["log_columns", "parse_auth_log", "parse_clf_logs", "parse_tabular_logs"]
