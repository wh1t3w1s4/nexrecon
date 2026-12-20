from __future__ import annotations

import subprocess

from nexrecon.http_client import FetchResult
from nexrecon.modules import subdomains

SHODAN_HTML = """
<html><body>
<ul id="subdomains">
  <li>www</li>
  <li>api</li>
  <li>*</li>
</ul>
</body></html>
"""

CRTSH_JSON = (
    '[{"name_value": "www.t.example\\n*.api.t.example"}, '
    '{"name_value": "www.t.example"}]'
)


class FakeClient:
    def __init__(self, responses: dict):
        self._responses = responses  # url (sin query exacta) -> FetchResult
        self.calls: list[str] = []

    def get(self, url, timeout=None, bypass_proxy=False, headers=None, **_):
        self.calls.append(url)
        for key, res in self._responses.items():
            if key in url:
                return res
        return FetchResult(ok=False, error="sin respuesta configurada")

    def status_only(self, url, allow_redirects=True, headers=None, **_):
        for key, status in self._responses.items():
            if key in url:
                return status
        return 0


# -------------------------------------------------------------- merge_sources

def test_merge_sources_dedups_and_lowercases():
    result = subdomains.merge_sources(
        "t.example",
        ["WWW.t.example", "api.t.example"],
        ["www.t.example", "admin.t.example"],
    )
    assert result == ["admin.t.example", "api.t.example", "www.t.example"]


def test_merge_sources_keeps_exact_domain_match():
    result = subdomains.merge_sources("t.example", ["t.example"])
    assert result == ["t.example"]


def test_merge_sources_discards_unrelated_hosts():
    # crt.sh devuelve SAN de OTROS dominios que comparten certificado —
    # sin este filtro se escanearían hosts ajenos al target.
    result = subdomains.merge_sources("t.example", ["evil.com", "nott.example", "sub.t.example"])
    assert result == ["sub.t.example"]


def test_merge_sources_with_no_sources_is_empty():
    assert subdomains.merge_sources("t.example") == []


def test_merge_sources_strips_whitespace():
    result = subdomains.merge_sources("t.example", ["  sub.t.example  \n"])
    assert result == ["sub.t.example"]


# -------------------------------------------------------------- run_subfinder

def test_run_subfinder_returns_sorted_unique_lines(monkeypatch):
    class Proc:
        stdout = "b.t.example\na.t.example\na.t.example\n"
    monkeypatch.setattr(subdomains.subprocess, "run", lambda *a, **k: Proc())
    assert subdomains.run_subfinder("t.example") == ["a.t.example", "b.t.example"]


def test_run_subfinder_missing_binary_returns_empty(monkeypatch):
    def fake_run(*a, **k):
        raise FileNotFoundError
    monkeypatch.setattr(subdomains.subprocess, "run", fake_run)
    assert subdomains.run_subfinder("t.example") == []


def test_run_subfinder_timeout_returns_empty(monkeypatch):
    def fake_run(*a, **k):
        raise subprocess.TimeoutExpired(cmd="subfinder", timeout=120)
    monkeypatch.setattr(subdomains.subprocess, "run", fake_run)
    assert subdomains.run_subfinder("t.example") == []


# -------------------------------------------------------------- query_crtsh

def test_query_crtsh_parses_json_strips_wildcard_and_dedups(monkeypatch):
    monkeypatch.setattr(subdomains.time, "sleep", lambda *_: None)
    client = FakeClient({"output=json": FetchResult(ok=True, status_code=200, text=CRTSH_JSON)})
    result = subdomains.query_crtsh(client, "t.example")
    assert result == ["api.t.example", "www.t.example"]


def test_query_crtsh_falls_back_to_csv_when_json_never_works(monkeypatch):
    monkeypatch.setattr(subdomains.time, "sleep", lambda *_: None)
    csv_text = "name_value\nwww.t.example\nsub.t.example\n"
    client = FakeClient({
        "output=json": FetchResult(ok=True, status_code=200, text=""),
        "output=csv": FetchResult(ok=True, status_code=200, text=csv_text),
    })
    result = subdomains.query_crtsh(client, "t.example")
    assert result == ["sub.t.example", "www.t.example"]


def test_query_crtsh_total_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(subdomains.time, "sleep", lambda *_: None)
    client = FakeClient({})
    assert subdomains.query_crtsh(client, "t.example") == []


def test_query_crtsh_retries_with_backoff_before_succeeding(monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(subdomains.time, "sleep", sleeps.append)
    attempts = {"n": 0}

    class FlakyClient:
        calls: list[str] = []

        def get(self, url, timeout=None, bypass_proxy=False, **_):
            self.calls.append(url)
            attempts["n"] += 1
            if "output=json" in url and attempts["n"] < 3:
                return FetchResult(ok=False, error="timeout")
            if "output=json" in url:
                return FetchResult(ok=True, status_code=200, text=CRTSH_JSON)
            return FetchResult(ok=False, error="no debería llegar aquí")

    result = subdomains.query_crtsh(FlakyClient(), "t.example")
    assert result == ["api.t.example", "www.t.example"]
    assert sleeps == [3, 6]  # backoff exponencial: 3, luego 6


# -------------------------------------------------------------- scrape_shodan

def test_scrape_shodan_parses_subdomain_list():
    client = FakeClient({"shodan.io": FetchResult(ok=True, status_code=200, text=SHODAN_HTML)})
    result = subdomains.scrape_shodan(client, "t.example")
    assert result == ["api.t.example", "www.t.example"]


def test_scrape_shodan_missing_container_returns_empty():
    client = FakeClient({"shodan.io": FetchResult(ok=True, status_code=200, text="<html></html>")})
    assert subdomains.scrape_shodan(client, "t.example") == []


def test_scrape_shodan_connection_failure_returns_empty():
    client = FakeClient({})
    assert subdomains.scrape_shodan(client, "t.example") == []


# -------------------------------------------------------------- check_alive

def test_check_alive_filters_out_dead_and_404():
    client = FakeClient({
        "www.t.example": 200,
        "api.t.example": 404,
        "down.t.example": 0,
        "admin.t.example": 403,
    })
    result = subdomains.check_alive(
        client, ["www.t.example", "api.t.example", "down.t.example", "admin.t.example"], "https",
    )
    assert result == ["admin.t.example", "www.t.example"]


def test_check_alive_empty_input_is_empty():
    client = FakeClient({})
    assert subdomains.check_alive(client, [], "https") == []
