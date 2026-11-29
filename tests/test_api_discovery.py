from __future__ import annotations

from nexrecon.models import HostResult
from nexrecon.modules import api_discovery

BASE = "https://t.example"


class FakeClient:
    def __init__(self, statuses: dict[str, int]):
        self._statuses = statuses
        self.status_calls: list[str] = []

    def status_only(self, url, **_):
        self.status_calls.append(url)
        return self._statuses.get(url, 404)


def test_api_root_exists_returns_first_hit():
    client = FakeClient({f"{BASE}/api": 401})
    assert api_discovery.api_root_exists(client, BASE) == "api"


def test_api_root_exists_none_when_all_404():
    client = FakeClient({})  # todo 404 por defecto
    assert api_discovery.api_root_exists(client, BASE) is None
    assert len(client.status_calls) == len(api_discovery.config.API_PROBE_PATHS)


def test_discover_short_circuits_without_api_root(monkeypatch):
    client = FakeClient({})  # ninguna señal de /api

    def boom(*a, **k):
        raise AssertionError("no debería llamar a ffuf sin señal de /api")
    monkeypatch.setattr(api_discovery.fuzzing, "run_ffuf", boom)

    host = HostResult(hostname="t.example")
    findings = api_discovery.discover(client, host, BASE)
    assert findings == []
    assert host.endpoints == []


def _fake_ffuf_result(results):
    from nexrecon.modules.fuzzing import FuzzRun
    return FuzzRun(results=results)


def test_discover_merges_clean_hits_and_creates_api_endpoints(monkeypatch):
    client = FakeClient({f"{BASE}/api": 200})
    results = [
        {"url": f"{BASE}/api/v1/users", "status": 200, "words": 1, "lines": 1},
        {"url": f"{BASE}/api/v1/admin", "status": 200, "words": 1, "lines": 1},
    ]
    captured = {}

    def fake_run_ffuf(base_url, wordlist=None, max_seconds=None, cookie_header=None, threads=None):
        captured["base_url"] = base_url
        captured["wordlist"] = wordlist
        return _fake_ffuf_result(results)

    monkeypatch.setattr(api_discovery.fuzzing, "run_ffuf", fake_run_ffuf)

    host = HostResult(hostname="t.example")
    findings = api_discovery.discover(client, host, BASE)

    # anclaje correcto: la URL base, NUNCA base + "/api"
    assert captured["base_url"] == BASE
    assert captured["wordlist"] == api_discovery.config.WORDLIST_API

    urls = {ep.url for ep in host.endpoints}
    assert urls == {f"{BASE}/api/v1/users", f"{BASE}/api/v1/admin"}
    assert all(ep.source == "api" for ep in host.endpoints)
    assert {d.url for d in host.directories_clean} == urls

    assert any("2 ruta(s)" in f.title for f in findings)
    assert any("admin" in f.title and "sensible" in f.title for f in findings)


def test_discover_dedups_against_existing_directories_and_endpoints(monkeypatch):
    client = FakeClient({f"{BASE}/api": 200})
    results = [{"url": f"{BASE}/api/v1/users", "status": 200, "words": 1, "lines": 1}]
    monkeypatch.setattr(api_discovery.fuzzing, "run_ffuf",
                       lambda *a, **k: _fake_ffuf_result(results))

    host = HostResult(hostname="t.example")
    from nexrecon.models import DirectoryHit, Endpoint
    host.directories_clean.append(DirectoryHit(url=f"{BASE}/api/v1/users", status=200, words=1, lines=1))
    host.endpoints.append(Endpoint(url=f"{BASE}/api/v1/users", method="GET", source="api"))

    api_discovery.discover(client, host, BASE)
    assert len(host.directories_clean) == 1
    assert len(host.endpoints) == 1


def test_discover_flags_broken_access_control_when_unauthenticated(monkeypatch):
    client = FakeClient({f"{BASE}/api": 200})
    results = [
        {"url": f"{BASE}/api/v1/secret1", "status": 401, "words": 1, "lines": 1},
        {"url": f"{BASE}/api/v1/secret2", "status": 401, "words": 1, "lines": 1},
        {"url": f"{BASE}/api/v1/open", "status": 200, "words": 1, "lines": 1},
    ]
    monkeypatch.setattr(api_discovery.fuzzing, "run_ffuf",
                       lambda *a, **k: _fake_ffuf_result(results))

    host = HostResult(hostname="t.example")
    findings = api_discovery.discover(client, host, BASE, cookie_header=None)
    assert any("control de acceso roto" in f.title.lower() for f in findings)


def test_discover_no_broken_access_control_finding_when_authenticated(monkeypatch):
    client = FakeClient({f"{BASE}/api": 200})
    results = [
        {"url": f"{BASE}/api/v1/secret1", "status": 401, "words": 1, "lines": 1},
        {"url": f"{BASE}/api/v1/secret2", "status": 401, "words": 1, "lines": 1},
        {"url": f"{BASE}/api/v1/open", "status": 200, "words": 1, "lines": 1},
    ]
    monkeypatch.setattr(api_discovery.fuzzing, "run_ffuf",
                       lambda *a, **k: _fake_ffuf_result(results))

    host = HostResult(hostname="t.example")
    findings = api_discovery.discover(client, host, BASE, cookie_header="PHPSESSID=abc")
    assert not any("control de acceso roto" in f.title.lower() for f in findings)


def test_discover_ffuf_missing_returns_info_finding(monkeypatch):
    client = FakeClient({f"{BASE}/api": 200})

    def boom(*a, **k):
        raise FileNotFoundError("ffuf no está en el PATH")
    monkeypatch.setattr(api_discovery.fuzzing, "run_ffuf", boom)

    host = HostResult(hostname="t.example")
    findings = api_discovery.discover(client, host, BASE)
    assert len(findings) == 1 and findings[0].severity.value == "info"
