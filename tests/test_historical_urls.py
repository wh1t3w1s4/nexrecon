from __future__ import annotations

import json

from nexrecon.http_client import FetchResult
from nexrecon.modules import historical_urls as hu

DOMAIN = "t.example"

_CDX_ROWS = [
    ["original"],
    [f"https://{DOMAIN}/search?q=old"],
    [f"https://api.{DOMAIN}/v1/users?id=1"],
    [f"https://{DOMAIN}/about"],                        # sin query: se descarta
    ["https://evil.example/search?q=x"],                 # otro dominio: se descarta
]


class FakeClient:
    def __init__(self, text=None, ok=True, status_code=200, alive_status=200):
        self._text = text
        self._ok = ok
        self._status_code = status_code
        self._alive_status = alive_status
        self.requested_params: dict | None = None

    def request(self, method, url, params=None, timeout=None, **_):
        self.requested_params = params
        return FetchResult(ok=self._ok, status_code=self._status_code, text=self._text or "")

    def status_only(self, url, **_):
        return self._alive_status


def test_query_wayback_uses_wildcard_subdomain_pattern_and_bypasses_proxy(monkeypatch):
    client = FakeClient(text=json.dumps(_CDX_ROWS))
    captured = {}
    orig_request = client.request

    def spy(method, url, params=None, timeout=None, bypass_proxy=None, **kw):
        captured["bypass_proxy"] = bypass_proxy
        captured["url_param"] = params.get("url")
        return orig_request(method, url, params=params, timeout=timeout, **kw)
    client.request = spy

    urls = hu.query_wayback(client, DOMAIN)
    assert captured["bypass_proxy"] is True
    assert captured["url_param"] == f"*.{DOMAIN}/*"
    assert len(urls) == 4


def test_query_wayback_returns_empty_on_non_200():
    client = FakeClient(ok=True, status_code=404, text="")
    assert hu.query_wayback(client, DOMAIN) == []


def test_query_wayback_returns_empty_on_malformed_json():
    client = FakeClient(text="not json")
    assert hu.query_wayback(client, DOMAIN) == []


def test_query_wayback_returns_empty_when_only_header_row():
    client = FakeClient(text=json.dumps([["original"]]))
    assert hu.query_wayback(client, DOMAIN) == []


def test_to_endpoints_keeps_only_same_domain_with_query():
    urls = [row[0] for row in _CDX_ROWS[1:]]
    endpoints = hu.to_endpoints(urls, DOMAIN)
    urls_kept = {ep.url for ep in endpoints}
    assert urls_kept == {f"https://{DOMAIN}/search", f"https://api.{DOMAIN}/v1/users"}
    assert all(ep.source == "archive" for ep in endpoints)


def test_to_endpoints_dedups_identical_endpoints():
    urls = [f"https://{DOMAIN}/x?id=1", f"https://{DOMAIN}/x?id=1"]
    endpoints = hu.to_endpoints(urls, DOMAIN)
    assert len(endpoints) == 1


def test_check_alive_filters_out_dead_urls():
    urls = [f"https://{DOMAIN}/search?q=old"]
    endpoints = hu.to_endpoints(urls, DOMAIN)
    client = FakeClient(alive_status=404)
    assert hu.check_alive(client, endpoints) == []


def test_check_alive_keeps_responding_urls():
    urls = [f"https://{DOMAIN}/search?q=old"]
    endpoints = hu.to_endpoints(urls, DOMAIN)
    client = FakeClient(alive_status=200)
    assert len(hu.check_alive(client, endpoints)) == 1


def test_discover_end_to_end(monkeypatch):
    client = FakeClient(text=json.dumps(_CDX_ROWS), alive_status=200)
    endpoints = hu.discover(client, DOMAIN)
    assert {ep.url for ep in endpoints} == {
        f"https://{DOMAIN}/search", f"https://api.{DOMAIN}/v1/users",
    }
