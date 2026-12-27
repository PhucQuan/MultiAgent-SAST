import pytest


@pytest.fixture(autouse=True)
def _isolated_api_models(tmp_path, monkeypatch):
    # Kho nhãn API do LLM học được không được ghi vào thư mục làm việc thật của máy khi chạy kiểm thử.
    monkeypatch.setenv("AEGIS_API_MODELS", str(tmp_path / "api_models.learned.json"))
