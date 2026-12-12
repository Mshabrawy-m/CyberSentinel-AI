"""Tests for repository isolation and copy boundaries."""

import pytest

from core.models import Project
from core.repositories import InMemoryRepository


def test_in_memory_repository_saves_and_returns_isolated_copies() -> None:
    repository = InMemoryRepository(Project)
    project = Project(id="PRJ-1", name="Lab")
    repository.save(project)

    loaded = repository.get("PRJ-1")
    assert loaded == project
    assert loaded is not project
    assert repository.list() == [project]

    loaded.name = "Changed copy"
    assert repository.get("PRJ-1").name == "Lab"


def test_in_memory_repositories_do_not_share_state() -> None:
    first = InMemoryRepository(Project)
    second = InMemoryRepository(Project)
    first.save(Project(id="PRJ-1", name="Lab"))
    assert second.get("PRJ-1") is None


def test_in_memory_repository_rejects_wrong_model_type() -> None:
    repository = InMemoryRepository(Project)
    with pytest.raises(TypeError):
        repository.save("not a project")  # type: ignore[arg-type]


def test_in_memory_repository_deletes_by_id() -> None:
    repository = InMemoryRepository(Project)
    repository.save(Project(id="PRJ-1", name="Lab"))
    assert repository.delete("PRJ-1") is True
    assert repository.delete("PRJ-1") is False
