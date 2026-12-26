"""Static files of the admin UI."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app import __version__
from app.main import app


def test_admin_script_has_a_type_the_browser_will_run():
    r = TestClient(app).get("/static/admin.js")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/javascript")


def test_pages_link_the_script_of_the_running_version():
    page = TestClient(app).get("/login").text
    assert f"/static/admin.js?v={__version__}" in page
