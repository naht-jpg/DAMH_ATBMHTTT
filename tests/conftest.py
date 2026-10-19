import sys
from pathlib import Path

import matplotlib
import pytest

matplotlib.use("Agg")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from make_fixture import make_project  # noqa: E402


@pytest.fixture()
def project(tmp_path, monkeypatch):
    """Dự án thu nhỏ với dữ liệu giả; xóa mọi khóa API khỏi môi trường để test không gọi mạng."""
    for k in ("URLHAUS_AUTH_KEY", "URLHAUS_RECENT_CSV_URL", "VT_API_KEY", "DT087_CONFIG"):
        monkeypatch.delenv(k, raising=False)
    return make_project(tmp_path / "proj")


@pytest.fixture()
def cfg(project):
    from dt087.config import load_config
    return load_config(project)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Mọi test đều chạy không mạng: requests.get bị chặn trừ khi test tự thay thế."""
    import requests

    def blocked(*a, **k):
        raise AssertionError("Test không được gọi mạng")
    monkeypatch.setattr(requests, "get", blocked)
