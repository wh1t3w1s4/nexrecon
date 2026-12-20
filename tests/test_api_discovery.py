from __future__ import annotations

from nexrecon.http_client import FetchResult
from nexrecon.models import HostResult, Severity
from nexrecon.modules import api_discovery

BASE = "https://t.example"


class FakeClient:
    """`get()`/`request()` devuelven 404 por defecto: así `discover_openapi`/
    `discover_graphql` (que corren siempre, antes del gate de ffuf) no
    encuentran nada y los tests existentes del fuzz siguen midiendo solo
    eso — exactamente igual que antes de añadir esas dos fuentes.
    """
    def __init__(self, statuses: dict[str, int]):
        self._statuses = statuses
        self.status_calls: list[str] = []

    def status_only(self, url, **_):
        self.status_calls.append(url)
        return self._statuses.get(url, 404)

    def get(self, url, **_):
        status = self._statuses.get(url, 404)
        return FetchResult(ok=True, status_code=status, text="")

    def request(self, method, url, **_):
        return FetchResult(ok=True, status_code=self._statuses.get(url, 404), text="")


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

    def fake_run_ffuf(base_url, wordlist=None, max_seconds=None, cookie_header=None, threads=None, proxy=None, rate_limit=None, scope_rules=None):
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


# ------------------------------------------------------- OpenAPI/Swagger

import json as _json

from nexrecon.models import Endpoint

_OPENAPI_SPEC = _json.dumps({
    "openapi": "3.0.0",
    "paths": {
        "/users": {
            "get": {"parameters": [{"name": "page", "in": "query"}]},
            "post": {"requestBody": {"content": {"application/json": {}}}},
        },
        "/users/{id}": {
            "delete": {},
        },
    },
})


class _SpecClient(FakeClient):
    def __init__(self, spec_path, spec_text):
        super().__init__({})
        self._spec_path = spec_path
        self._spec_text = spec_text

    def get(self, url, **_):
        if url == self._spec_path:
            return FetchResult(ok=True, status_code=200, text=self._spec_text)
        return FetchResult(ok=True, status_code=404, text="")

    def request(self, method, url, **_):
        return FetchResult(ok=True, status_code=404, text="")


def test_discover_openapi_adds_endpoints_with_correct_body_type():
    client = _SpecClient(f"{BASE}/openapi.json", _OPENAPI_SPEC)
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_openapi(client, host, BASE)

    assert len(findings) == 1
    assert "OpenAPI" in findings[0].title

    by_method = {ep.method: ep for ep in host.endpoints}
    assert by_method["GET"].params == {"page": ""}
    assert by_method["GET"].body_type == "form"
    assert by_method["POST"].body_type == "json"
    assert by_method["DELETE"].url == f"{BASE}/users/{{id}}"
    assert all(ep.source == "openapi" for ep in host.endpoints)


def test_discover_openapi_ignores_json_without_openapi_or_swagger_keys():
    client = _SpecClient(f"{BASE}/openapi.json", _json.dumps({"paths": {"/x": {"get": {}}}}))
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_openapi(client, host, BASE)
    assert findings == []
    assert host.endpoints == []


def test_discover_openapi_dedups_against_existing_endpoints():
    client = _SpecClient(f"{BASE}/openapi.json", _OPENAPI_SPEC)
    host = HostResult(hostname="t.example")
    host.endpoints.append(Endpoint(url=f"{BASE}/users", method="GET", params={"page": ""}, source="link"))
    api_discovery.discover_openapi(client, host, BASE)
    get_endpoints = [ep for ep in host.endpoints if ep.method == "GET" and ep.url == f"{BASE}/users"]
    assert len(get_endpoints) == 1  # no se duplicó


# --------------------------------------------------------------- GraphQL

class _GraphQLClient(FakeClient):
    def __init__(self, graphql_path, introspection_enabled, accepts_get=False):
        super().__init__({})
        self._path = graphql_path
        self._introspection_enabled = introspection_enabled
        self._accepts_get = accepts_get

    def request(self, method, url, json_body=None, **_):
        if url != self._path:
            return FetchResult(ok=True, status_code=404, text="")
        if self._introspection_enabled:
            return FetchResult(ok=True, status_code=200,
                               text=_json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}}))
        return FetchResult(ok=True, status_code=200, text=_json.dumps({"errors": ["bad query"]}))

    def get(self, url, **_):
        if self._accepts_get and url.startswith(self._path):
            return FetchResult(ok=True, status_code=200,
                               text=_json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}}))
        return FetchResult(ok=True, status_code=404, text="")


def test_discover_graphql_introspection_enabled():
    client = _GraphQLClient(f"{BASE}/graphql", introspection_enabled=True)
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_graphql(client, host, BASE)
    assert any("introspección HABILITADA" in f.title for f in findings)
    assert any(ep.url == f"{BASE}/graphql" and ep.method == "POST" and ep.body_type == "json"
              for ep in host.endpoints)


def test_discover_graphql_introspection_disabled_still_registers_endpoint():
    client = _GraphQLClient(f"{BASE}/graphql", introspection_enabled=False)
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_graphql(client, host, BASE)
    assert any("introspección deshabilitada" in f.title for f in findings)
    assert len(host.endpoints) == 1


def test_discover_graphql_flags_get_accepted_as_csrf_risk():
    client = _GraphQLClient(f"{BASE}/graphql", introspection_enabled=True, accepts_get=True)
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_graphql(client, host, BASE)
    assert any("vía GET" in f.title for f in findings)


def test_discover_graphql_no_endpoint_found_returns_empty():
    client = _GraphQLClient("https://nowhere.example/graphql", introspection_enabled=True)
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_graphql(client, host, BASE)
    assert findings == []
    assert host.endpoints == []


# ------------------------------------------------------ OAuth/OIDC metadata

_OIDC_METADATA = _json.dumps({
    "issuer": "https://t.example",
    "authorization_endpoint": "https://t.example/oauth/authorize",
    "token_endpoint": "https://t.example/oauth/token",
    "jwks_uri": "https://t.example/oauth/jwks",
    "registration_endpoint": "https://t.example/oauth/register",
})


class _OAuthMetadataClient(FakeClient):
    def __init__(self, metadata_path, metadata_text):
        super().__init__({})
        self._path = metadata_path
        self._text = metadata_text

    def get(self, url, **_):
        if url == self._path:
            return FetchResult(ok=True, status_code=200, text=self._text)
        return FetchResult(ok=True, status_code=404, text="")


def test_discover_oauth_metadata_adds_endpoints_and_flags_registration():
    client = _OAuthMetadataClient(f"{BASE}/.well-known/openid-configuration", _OIDC_METADATA)
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_oauth_metadata(client, host, BASE)

    assert any("Metadatos OAuth/OIDC" in f.title for f in findings)
    assert any("registro dinámico" in f.title.lower() for f in findings)
    urls = {ep.url for ep in host.endpoints}
    assert urls == {
        "https://t.example/oauth/authorize", "https://t.example/oauth/token",
        "https://t.example/oauth/jwks", "https://t.example/oauth/register",
    }
    assert all(ep.source == "oauth_metadata" for ep in host.endpoints)


def test_discover_oauth_metadata_tries_rfc8414_path_too():
    client = _OAuthMetadataClient(f"{BASE}/.well-known/oauth-authorization-server", _OIDC_METADATA)
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_oauth_metadata(client, host, BASE)
    assert findings
    assert host.endpoints


def test_discover_oauth_metadata_ignores_json_without_issuer():
    client = _OAuthMetadataClient(f"{BASE}/.well-known/openid-configuration",
                                  _json.dumps({"token_endpoint": "https://t.example/oauth/token"}))
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_oauth_metadata(client, host, BASE)
    assert findings == []
    assert host.endpoints == []


def test_discover_oauth_metadata_no_registration_finding_when_absent():
    metadata = _json.dumps({"issuer": "https://t.example",
                            "token_endpoint": "https://t.example/oauth/token"})
    client = _OAuthMetadataClient(f"{BASE}/.well-known/openid-configuration", metadata)
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_oauth_metadata(client, host, BASE)
    assert not any("registro dinámico" in f.title.lower() for f in findings)


def test_no_api_fuzz_still_runs_openapi_and_graphql(monkeypatch):
    """--no-api-fuzz (fuzz_enabled=False) desactiva SOLO el fuzz caro de
    api-endpoints.txt — OpenAPI/GraphQL son unas pocas peticiones fijas
    y deben seguir corriendo.
    """
    client = _SpecClient(f"{BASE}/openapi.json", _OPENAPI_SPEC)

    def boom(*a, **k):
        raise AssertionError("no debería llamar a ffuf con fuzz_enabled=False")
    monkeypatch.setattr(api_discovery.fuzzing, "run_ffuf", boom)

    host = HostResult(hostname="t.example")
    findings = api_discovery.discover(client, host, BASE, fuzz_enabled=False)
    assert any("OpenAPI" in f.title for f in findings)


# ---------------------------------------------------- security.txt (ítem 20)

class _PathTextClient(FakeClient):
    """Como `FakeClient`, pero `get()` sirve texto distinto por ruta exacta
    en vez de solo status codes — lo necesitan security.txt/assetlinks, que
    prueban varias rutas con contenido real cada una.
    """
    def __init__(self, texts: dict[str, str]):
        super().__init__({})
        self._texts = texts

    def get(self, url, **_):
        if url in self._texts:
            return FetchResult(ok=True, status_code=200, text=self._texts[url])
        return FetchResult(ok=True, status_code=404, text="")


_REAL_SECURITY_TXT = """# Nuestra política de divulgación
Contact: mailto:security@t.example
Contact: https://t.example/security/report
Expires: 2099-12-31T23:59:59.000Z
Policy: https://t.example/security/policy
Acknowledgments: https://t.example/security/hall-of-fame
"""


def test_discover_security_txt_wellknown_path_parses_fields():
    client = _PathTextClient({f"{BASE}/.well-known/security.txt": _REAL_SECURITY_TXT})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_security_txt(client, host, BASE)
    hit = [f for f in findings if "security.txt publicado" in f.title]
    assert len(hit) == 1
    assert "security@t.example" in hit[0].detail
    assert "policy" in hit[0].detail.lower()


def test_discover_security_txt_falls_back_to_legacy_root_path():
    client = _PathTextClient({f"{BASE}/security.txt": _REAL_SECURITY_TXT})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_security_txt(client, host, BASE)
    assert any("security.txt publicado: /security.txt" in f.title for f in findings)


def test_discover_security_txt_requires_contact_field():
    # Un 200 "no encontrado" genérico sin pinta de security.txt real no debe colarse.
    client = _PathTextClient({f"{BASE}/.well-known/security.txt": "<html>404</html>"})
    host = HostResult(hostname="t.example")
    assert api_discovery.discover_security_txt(client, host, BASE) == []


def test_discover_security_txt_flags_expired():
    expired = "Contact: mailto:security@t.example\nExpires: 2000-01-01T00:00:00.000Z\n"
    client = _PathTextClient({f"{BASE}/.well-known/security.txt": expired})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_security_txt(client, host, BASE)
    assert any("caducado" in f.title for f in findings)
    assert any(f.severity == Severity.LOW for f in findings if "caducado" in f.title)


def test_discover_security_txt_not_expired_no_extra_finding():
    client = _PathTextClient({f"{BASE}/.well-known/security.txt": _REAL_SECURITY_TXT})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_security_txt(client, host, BASE)
    assert not any("caducado" in f.title for f in findings)


def test_discover_security_txt_malformed_expiry_does_not_crash():
    text = "Contact: mailto:security@t.example\nExpires: no-es-una-fecha\n"
    client = _PathTextClient({f"{BASE}/.well-known/security.txt": text})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_security_txt(client, host, BASE)
    assert any("security.txt publicado" in f.title for f in findings)


def test_discover_security_txt_nothing_found_returns_empty():
    client = _PathTextClient({})
    host = HostResult(hostname="t.example")
    assert api_discovery.discover_security_txt(client, host, BASE) == []


# ------------------------------------- assetlinks/apple-app-site-association

_REAL_ASSETLINKS = _json.dumps([{
    "relation": ["delegate_permission/common.handle_all_urls"],
    "target": {"namespace": "android_app", "package_name": "com.example.app",
               "sha256_cert_fingerprints": ["AA:BB:CC"]},
}])

_AASA_SCOPED = _json.dumps({
    "applinks": {"apps": [], "details": [
        {"appID": "TEAMID.com.example.app", "paths": ["/products/*", "/offers/*"]},
    ]},
})

_AASA_WILDCARD = _json.dumps({
    "applinks": {"apps": [], "details": [
        {"appID": "TEAMID.com.example.app", "paths": ["*"]},
    ]},
})

_AASA_LEGACY_APPIDS = _json.dumps({
    "applinks": {"apps": [], "details": [
        {"appIDs": ["TEAMID.com.example.legacy"], "paths": ["/legacy/*"]},
    ]},
})


def test_discover_app_associations_assetlinks_extracts_package_name():
    client = _PathTextClient({f"{BASE}/.well-known/assetlinks.json": _REAL_ASSETLINKS})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_app_associations(client, host, BASE)
    hit = [f for f in findings if "assetlinks.json publicado" in f.title]
    assert len(hit) == 1
    assert "com.example.app" in hit[0].detail


def test_discover_app_associations_aasa_wellknown_path_extracts_app_id():
    client = _PathTextClient({f"{BASE}/.well-known/apple-app-site-association": _AASA_SCOPED})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_app_associations(client, host, BASE)
    hit = [f for f in findings if "apple-app-site-association publicado" in f.title]
    assert len(hit) == 1
    assert "TEAMID.com.example.app" in hit[0].detail
    assert not any("cualquier ruta" in f.title for f in findings)


def test_discover_app_associations_aasa_legacy_root_path():
    client = _PathTextClient({f"{BASE}/apple-app-site-association": _AASA_SCOPED})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_app_associations(client, host, BASE)
    assert any("apple-app-site-association publicado" in f.title for f in findings)


def test_discover_app_associations_aasa_legacy_appIDs_field():
    client = _PathTextClient({f"{BASE}/.well-known/apple-app-site-association": _AASA_LEGACY_APPIDS})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_app_associations(client, host, BASE)
    hit = [f for f in findings if "apple-app-site-association publicado" in f.title]
    assert "TEAMID.com.example.legacy" in hit[0].detail


def test_discover_app_associations_flags_wildcard_paths():
    client = _PathTextClient({f"{BASE}/.well-known/apple-app-site-association": _AASA_WILDCARD})
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_app_associations(client, host, BASE)
    wildcard_hits = [f for f in findings if "cualquier ruta" in f.title]
    assert len(wildcard_hits) == 1
    assert wildcard_hits[0].severity == Severity.LOW


def test_discover_app_associations_both_sources_together():
    client = _PathTextClient({
        f"{BASE}/.well-known/assetlinks.json": _REAL_ASSETLINKS,
        f"{BASE}/.well-known/apple-app-site-association": _AASA_SCOPED,
    })
    host = HostResult(hostname="t.example")
    findings = api_discovery.discover_app_associations(client, host, BASE)
    assert any("assetlinks.json publicado" in f.title for f in findings)
    assert any("apple-app-site-association publicado" in f.title for f in findings)


def test_discover_app_associations_malformed_json_does_not_crash():
    client = _PathTextClient({
        f"{BASE}/.well-known/assetlinks.json": "{not valid json",
        f"{BASE}/.well-known/apple-app-site-association": "{not valid json",
    })
    host = HostResult(hostname="t.example")
    assert api_discovery.discover_app_associations(client, host, BASE) == []


def test_discover_app_associations_nothing_found_returns_empty():
    client = _PathTextClient({})
    host = HostResult(hostname="t.example")
    assert api_discovery.discover_app_associations(client, host, BASE) == []
