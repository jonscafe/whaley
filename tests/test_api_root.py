"""`/api` drives the login form's "get your access token" link."""
import pytest

from app.config import settings
from app.main import api_root


@pytest.mark.parametrize("configured, exposed", [
    ("https://ctf.example.com/", "https://ctf.example.com"),
    ("", ""),
    (None, ""),
])
async def test_api_exposes_ctfd_url(monkeypatch, configured, exposed):
    monkeypatch.setattr(settings, "CTFD_URL", configured)
    assert (await api_root())["ctfd_url"] == exposed
