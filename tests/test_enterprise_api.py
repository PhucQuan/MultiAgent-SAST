"""Unit tests for the unified FastAPI backend endpoints in backend/api.py."""
import pytest
from fastapi.testclient import TestClient
from pathlib import Path
from backend.api import app, PROJECT_ROOT


@pytest.fixture
def client():
    return TestClient(app)


def test_api_status(client):
    res = client.get("/api/status")
    assert res.status_code == 200
    data = res.json()
    assert data["aegis"] is True
    assert "agentgg" in data
    assert "shannon" in data
    assert "semgrep" in data


def test_api_v1_status(client):
    res = client.get("/api/v1/status")
    assert res.status_code == 200
    data = res.json()
    assert "engines" in data
    assert "aegis" in data["engines"]


def test_start_scan_validation_failure(client):
    res = client.post("/api/v1/scan", json={"target": "/nonexistent/path/that/does/not/exist"})
    assert res.status_code == 400


def test_save_and_retrieve_disposition(client):
    fingerprint = "fp_test_12345"
    res = client.post(
        f"/api/v1/findings/{fingerprint}/disposition",
        json={"disposition": "confirmed", "note": "Verified exploit trace.", "reviewer": "soc-analyst-1"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["fingerprint"] == fingerprint
    assert data["disposition"] == "confirmed"


def test_list_scans(client):
    res = client.get("/api/scans")
    assert res.status_code == 200
    data = res.json()
    assert "scans" in data
    assert isinstance(data["scans"], list)
