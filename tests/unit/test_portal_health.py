from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from grc_engine.portal import app as portal_app


@pytest.fixture
def client() -> TestClient:
    return TestClient(portal_app.create_app())


def test_healthz(client: TestClient) -> None:
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_api_docs_disabled(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_readyz_unavailable_hides_details(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom() -> Any:
        raise RuntimeError("password=supersecret host=db")

    monkeypatch.setattr(portal_app, "get_engine", boom)
    r = client.get("/readyz")
    assert r.status_code == 503
    assert r.json() == {"status": "unavailable"}
    assert "supersecret" not in r.text


def test_celery_is_json_only() -> None:
    from grc_engine.scheduler.celery_app import celery_app
    from grc_engine.scheduler.jobs import ping

    assert celery_app.conf.accept_content == ["json"]
    assert ping.run() == "pong"
