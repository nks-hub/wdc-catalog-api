"""Client address behind proxies and access to /metrics."""

from __future__ import annotations

import ipaddress

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import ratelimit
from app.main import app

PROXIES = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "127.0.0.1/32")]


def _request(peer: str, *forwarded: str) -> Request:
    return Request(
        {
            "type": "http",
            "client": (peer, 1234),
            "headers": [(b"x-forwarded-for", f.encode()) for f in forwarded],
        }
    )


@pytest.mark.parametrize(
    ("peer", "forwarded", "expected"),
    [
        ("10.0.0.1", ["203.0.113.7"], "203.0.113.7"),
        # The client sent the first entry itself, the proxy appended the second.
        ("10.0.0.1", ["198.51.100.1, 203.0.113.7"], "203.0.113.7"),
        ("10.0.0.1", ["198.51.100.1", "203.0.113.7"], "203.0.113.7"),
        ("10.0.0.1", ["203.0.113.7, 10.0.0.2"], "203.0.113.7"),
        ("10.0.0.1", ["10.1.1.1, 10.0.0.2"], "10.1.1.1"),
        ("10.0.0.1", ["not-an-address"], "10.0.0.1"),
        ("10.0.0.1", ["not-an-address, 10.0.0.2"], "10.0.0.2"),
        ("10.0.0.1", [], "10.0.0.1"),
        ("203.0.113.9", ["198.51.100.1"], "203.0.113.9"),
        ("10.0.0.1", ["2001:db8::1"], "2001:db8::1"),
    ],
)
def test_client_ip(monkeypatch, peer, forwarded, expected):
    monkeypatch.setattr(ratelimit, "_TRUSTED", PROXIES)
    assert ratelimit.client_ip(_request(peer, *forwarded)) == expected


@pytest.mark.parametrize(
    ("peer", "forwarded", "allowed"),
    # Python counts the documentation ranges as private, hence real addresses.
    [
        ("127.0.0.1", None, True),
        ("172.20.0.5", None, True),
        ("9.9.9.9", None, False),
        ("10.0.0.1", "8.8.4.4", False),
        ("10.0.0.1", "10.0.0.7", True),
        # A proxy that is not configured as trusted: the real client is unknown.
        ("172.20.0.1", "10.0.0.7", False),
    ],
)
def test_metrics_without_a_token_are_for_local_clients(
    monkeypatch, peer, forwarded, allowed
):
    monkeypatch.delenv("NKS_WDC_METRICS_TOKEN", raising=False)
    monkeypatch.setattr(ratelimit, "_TRUSTED", PROXIES)
    headers = {"X-Forwarded-For": forwarded} if forwarded else {}
    r = TestClient(app, client=(peer, 1234)).get("/metrics", headers=headers)
    assert r.status_code == (200 if allowed else 404)


def test_metrics_token_works_from_anywhere(monkeypatch):
    monkeypatch.setenv("NKS_WDC_METRICS_TOKEN", "scrape-token")
    client = TestClient(app, client=("9.9.9.9", 1234))
    good = client.get("/metrics", headers={"Authorization": "Bearer scrape-token"})
    bad = client.get("/metrics", headers={"Authorization": "Bearer špatně".encode()})
    assert (good.status_code, bad.status_code) == (200, 401)


def test_metrics_label_routes_not_paths(monkeypatch):
    monkeypatch.delenv("NKS_WDC_METRICS_TOKEN", raising=False)
    client = TestClient(app, client=("127.0.0.1", 1234))
    client.get("/api/v1/catalog/no-such-app-1234")
    client.get("/no-such-page-1234")
    text = client.get("/metrics").text
    assert 'route="/api/v1/catalog/{app_name}"' in text
    assert 'route="unmatched"' in text
    assert "no-such" not in text
