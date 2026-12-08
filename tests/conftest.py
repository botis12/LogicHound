"""Keep tests from writing a real memory/ folder into the project."""
import pytest


@pytest.fixture(autouse=True)
def _isolated_memory(tmp_path_factory, monkeypatch):
    from logichound import memory
    monkeypatch.setattr(memory, "DEFAULT_MEMORY_DIR",
                        str(tmp_path_factory.mktemp("memory")))
