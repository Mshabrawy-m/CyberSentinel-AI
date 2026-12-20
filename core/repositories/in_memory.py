"""Isolated, per-instance in-memory repository for tests and session data."""

from pydantic import BaseModel


class InMemoryRepository[ModelT: BaseModel]:
    """Store deep copies of one model type without module-level mutable state."""

    def __init__(self, model_type: type[ModelT]) -> None:
        self._model_type = model_type
        self._records: dict[str, ModelT] = {}

    def get(self, record_id: str) -> ModelT | None:
        record = self._records.get(record_id)
        return record.model_copy(deep=True) if record is not None else None

    def list(self) -> list[ModelT]:
        return [record.model_copy(deep=True) for record in self._records.values()]

    def columnar(self, columns: tuple[str, ...]) -> dict[str, tuple[object, ...]]:
        """Read selected fields without cloning or serializing stored models."""
        self._validate_columns(columns)
        return {
            name: tuple(getattr(record, name) for record in self._records.values())
            for name in columns
        }

    def columnar_for_project(
        self, project_id: str, columns: tuple[str, ...]
    ) -> dict[str, tuple[object, ...]]:
        """Read selected project fields without materializing other projects."""
        self._validate_columns(columns)
        records = [
            record
            for record in self._records.values()
            if getattr(record, "project_id", None) == project_id
        ]
        return {
            name: tuple(getattr(record, name) for record in records)
            for name in columns
        }

    def _validate_columns(self, columns: tuple[str, ...]) -> None:
        computed = {"assessment_activity"}
        unknown = set(columns) - (set(self._model_type.model_fields) | computed)
        if unknown:
            raise ValueError(f"unknown repository columns: {', '.join(sorted(unknown))}")

    def save(self, record: ModelT) -> None:
        if not isinstance(record, self._model_type):
            raise TypeError(f"expected {self._model_type.__name__}, got {type(record).__name__}")
        record_id = getattr(record, "id", None)
        if not isinstance(record_id, str) or not record_id.strip():
            raise ValueError("repository records must have a non-empty string id")
        self._records[record_id] = record.model_copy(deep=True)

    def delete(self, record_id: str) -> bool:
        return self._records.pop(record_id, None) is not None
