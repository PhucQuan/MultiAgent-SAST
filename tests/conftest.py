"""Keep API test imports and writes away from the user's reports directory."""
import os
import sys
import tempfile

import pytest


_storage = tempfile.TemporaryDirectory(prefix="aegis-pytest-")
_previous_reports_dir = os.environ.get("AEGIS_REPORTS_DIR")
os.environ["AEGIS_REPORTS_DIR"] = _storage.name


@pytest.fixture(autouse=True)
def isolated_api_storage(tmp_path, monkeypatch):
    routes = sys.modules.get("aegis_sast.api.routes")
    if routes is None:
        yield
        return
    store = routes.ScanJobStore(tmp_path / "scans")
    monkeypatch.setattr(routes, "store", store)
    monkeypatch.setattr(routes, "REVIEWER_MEMORY_FILE", tmp_path / "reviewer_memory.json")
    yield
    store.executor.shutdown(wait=True)


def pytest_unconfigure(config):
    routes = sys.modules.get("aegis_sast.api.routes")
    if routes is not None:
        routes.store.executor.shutdown(wait=True)
    _storage.cleanup()
    if _previous_reports_dir is None:
        os.environ.pop("AEGIS_REPORTS_DIR", None)
    else:
        os.environ["AEGIS_REPORTS_DIR"] = _previous_reports_dir
