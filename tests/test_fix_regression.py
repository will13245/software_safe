"""修复回归测试（对应 PDF：≥3 项；修复功能与安全行为，且原功能不退化）。"""

from __future__ import annotations

import pytest

from target_app.app import app


@pytest.fixture()
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_home_page_still_works(client):
    response = client.get("/")

    assert response.status_code == 200
    assert "物资领用演示系统" in response.get_data(as_text=True)


def test_security_headers_are_present(client):
    headers = client.get("/").headers

    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert headers["Referrer-Policy"] == "no-referrer"


def test_session_cookie_is_hardened(client):
    cookie = client.get("/login").headers.get("Set-Cookie", "")

    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_reflected_input_is_escaped(client):
    response = client.get("/search?q=<script>alert(1)</script>")
    body = response.get_data(as_text=True)

    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body


def test_api_endpoint_is_not_broken(client):
    response = client.get("/api/items")

    assert response.status_code == 200
    assert len(response.get_json()["items"]) == 3


def test_404_still_returns_custom_page(client):
    response = client.get("/not-a-page")

    assert response.status_code == 404
    assert "页面不存在" in response.get_data(as_text=True)
