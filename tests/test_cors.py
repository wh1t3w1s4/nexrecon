from __future__ import annotations

from nexrecon.http_client import FetchResult
from nexrecon.models import Confidence, Endpoint, HostResult, Severity
from nexrecon.modules import cors

BASE = "https://t.example"


class FakeClient:
    def __init__(self, by_origin: dict[str, dict[str, str]]):
        """`by_origin`: {origin enviado -> headers de respuesta}."""
        self._by_origin = by_origin
        self.calls: list[str] = []

    def get(self, url, headers=None, **_):
        origin = (headers or {}).get("Origin", "")
        self.calls.append(origin)
        resp_headers = self._by_origin.get(origin)
        if resp_headers is None:
            return FetchResult(ok=False, error="sin respuesta configurada")
        return FetchResult(ok=True, status_code=200, headers=resp_headers, text="")


def host():
    return HostResult(hostname="t.example")


def test_reflected_origin_with_credentials_is_critical_certain():
    client = FakeClient({
        cors._EVIL_ORIGIN: {"Access-Control-Allow-Origin": cors._EVIL_ORIGIN,
                            "Access-Control-Allow-Credentials": "true"},
        "null": {},
    })
    findings = cors.check(client, host(), BASE)
    crit = [f for f in findings if f.severity == Severity.CRITICAL]
    assert len(crit) == 1
    assert crit[0].confidence == Confidence.CERTAIN
    assert "reflejado con credenciales" in crit[0].title


def test_reflected_origin_without_credentials_is_medium_firm():
    client = FakeClient({
        cors._EVIL_ORIGIN: {"Access-Control-Allow-Origin": cors._EVIL_ORIGIN},
        "null": {},
    })
    findings = cors.check(client, host(), BASE)
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].confidence == Confidence.FIRM


def test_wildcard_without_credentials_is_low():
    client = FakeClient({
        cors._EVIL_ORIGIN: {"Access-Control-Allow-Origin": "*"},
        "null": {},
    })
    findings = cors.check(client, host(), BASE)
    assert len(findings) == 1
    assert findings[0].severity == Severity.LOW


def test_null_origin_with_credentials_is_high():
    client = FakeClient({
        cors._EVIL_ORIGIN: {},
        "null": {"Access-Control-Allow-Origin": "null", "Access-Control-Allow-Credentials": "true"},
    })
    findings = cors.check(client, host(), BASE)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "null" in findings[0].title


def test_no_cors_headers_no_findings():
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}})
    assert cors.check(client, host(), BASE) == []


def test_sends_the_expected_set_of_origins():
    # Los dos originales (arbitrario total + null) más las 4 variantes de
    # bypass (sufijo, prefijo, subdominio arbitrario, HTTP sobre HTTPS).
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}})
    cors.check(client, host(), BASE)
    assert set(client.calls) == {
        cors._EVIL_ORIGIN, "null",
        "https://evilt.example",
        "https://t.example.nxr-evil.invalid",
        "https://nxr-cors-canary.t.example",
        "http://t.example",
    }


def test_connection_failure_returns_no_findings_not_an_exception():
    client = FakeClient({})  # ninguna respuesta configurada -> ok=False siempre
    assert cors.check(client, host(), BASE) == []


# -------------------------------------------------------- variantes de bypass

def test_suffix_bypass_reflected_is_high_certain():
    suffix_origin = "https://evilt.example"
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}, suffix_origin: {
        "Access-Control-Allow-Origin": suffix_origin,
    }})
    findings = cors.check(client, host(), BASE)
    hits = [f for f in findings if "sufijo" in f.title]
    assert len(hits) == 1
    assert hits[0].severity == Severity.HIGH
    assert hits[0].confidence == Confidence.CERTAIN


def test_suffix_bypass_with_credentials_is_critical():
    suffix_origin = "https://evilt.example"
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}, suffix_origin: {
        "Access-Control-Allow-Origin": suffix_origin,
        "Access-Control-Allow-Credentials": "true",
    }})
    findings = cors.check(client, host(), BASE)
    hits = [f for f in findings if "sufijo" in f.title]
    assert hits[0].severity == Severity.CRITICAL


def test_prefix_bypass_reflected_is_high_certain():
    prefix_origin = "https://t.example.nxr-evil.invalid"
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}, prefix_origin: {
        "Access-Control-Allow-Origin": prefix_origin,
    }})
    findings = cors.check(client, host(), BASE)
    hits = [f for f in findings if "prefijo" in f.title]
    assert len(hits) == 1
    assert hits[0].severity == Severity.HIGH
    assert hits[0].confidence == Confidence.CERTAIN


def test_arbitrary_subdomain_reflected_is_medium_firm():
    arbitrary_origin = "https://nxr-cors-canary.t.example"
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}, arbitrary_origin: {
        "Access-Control-Allow-Origin": arbitrary_origin,
    }})
    findings = cors.check(client, host(), BASE)
    hits = [f for f in findings if f.title == cors._ARBITRARY_SUBDOMAIN_TITLE]
    assert len(hits) == 1
    assert hits[0].severity == Severity.MEDIUM
    assert hits[0].confidence == Confidence.FIRM


def test_arbitrary_subdomain_with_credentials_is_high():
    arbitrary_origin = "https://nxr-cors-canary.t.example"
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}, arbitrary_origin: {
        "Access-Control-Allow-Origin": arbitrary_origin,
        "Access-Control-Allow-Credentials": "true",
    }})
    findings = cors.check(client, host(), BASE)
    hits = [f for f in findings if f.title == cors._ARBITRARY_SUBDOMAIN_TITLE]
    assert hits[0].severity == Severity.HIGH


def test_http_downgrade_reflected_is_medium_certain():
    http_origin = "http://t.example"
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}, http_origin: {
        "Access-Control-Allow-Origin": http_origin,
    }})
    findings = cors.check(client, host(), BASE)
    hits = [f for f in findings if "HTTP sin TLS" in f.title]
    assert len(hits) == 1
    assert hits[0].severity == Severity.MEDIUM
    assert hits[0].confidence == Confidence.CERTAIN


def test_http_downgrade_not_probed_when_base_url_is_already_http():
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}})
    cors.check(client, host(), "http://t.example")
    assert "http://t.example" not in client.calls


def test_no_bypass_findings_when_nothing_is_reflected():
    client = FakeClient({cors._EVIL_ORIGIN: {}, "null": {}})
    assert cors.check(client, host(), BASE) == []


# ------------------------------------------- correlate_with_takeover

def _result_with_hosts(hosts: dict[str, HostResult]):
    from nexrecon.models import ScanResult
    result = ScanResult(target="t.example", mode="full")
    result.hosts = hosts
    return result


def test_correlate_escalates_when_arbitrary_subdomain_and_takeover_both_present():
    root = HostResult(hostname="t.example")
    root.add_finding(cors._ARBITRARY_SUBDOMAIN_TITLE, Severity.MEDIUM,
                     module=cors.MODULE_NAME, confidence=Confidence.FIRM)
    sub = HostResult(hostname="old.t.example")
    sub.add_finding("Posible subdomain takeover: old.t.example -> Heroku", Severity.HIGH,
                    module="takeover", confidence=Confidence.CERTAIN)
    result = _result_with_hosts({"t.example": root, "old.t.example": sub})

    cors.correlate_with_takeover(result)

    combo = [f for f in root.findings if "lectura cross-origin explotable" in f.title]
    assert len(combo) == 1
    assert combo[0].severity == Severity.CRITICAL
    assert "old.t.example" in combo[0].detail


def test_correlate_does_nothing_without_the_arbitrary_subdomain_finding():
    root = HostResult(hostname="t.example")
    sub = HostResult(hostname="old.t.example")
    sub.add_finding("Posible subdomain takeover: old.t.example -> Heroku", Severity.HIGH,
                    module="takeover", confidence=Confidence.CERTAIN)
    result = _result_with_hosts({"t.example": root, "old.t.example": sub})

    cors.correlate_with_takeover(result)
    assert root.findings == []


def test_correlate_does_nothing_without_a_confirmed_takeover():
    root = HostResult(hostname="t.example")
    root.add_finding(cors._ARBITRARY_SUBDOMAIN_TITLE, Severity.MEDIUM,
                     module=cors.MODULE_NAME, confidence=Confidence.FIRM)
    result = _result_with_hosts({"t.example": root})

    cors.correlate_with_takeover(result)
    assert len(root.findings) == 1  # solo el original, sin escalar


def test_correlate_ignores_takeover_findings_that_are_not_certain():
    root = HostResult(hostname="t.example")
    root.add_finding(cors._ARBITRARY_SUBDOMAIN_TITLE, Severity.MEDIUM,
                     module=cors.MODULE_NAME, confidence=Confidence.FIRM)
    sub = HostResult(hostname="old.t.example")
    # FIRM, no CERTAIN (servicio ya no explotable, ver takeover.py) -> no combina
    sub.add_finding("Posible subdomain takeover: old.t.example -> Shopify", Severity.HIGH,
                    module="takeover", confidence=Confidence.FIRM)
    result = _result_with_hosts({"t.example": root, "old.t.example": sub})

    cors.correlate_with_takeover(result)
    assert len(root.findings) == 1


# ------------------------------------------- check_endpoints (ítem: lab real)

class FakeMultiUrlClient:
    """`by_url_origin`: {(url, origin) -> headers de respuesta}. A
    diferencia de `FakeClient`, `check_endpoints` manda las mismas 6
    pruebas contra VARIAS URLs (cada endpoint descubierto), no solo
    `base_url` — hace falta diferenciar por URL además de por Origin.
    """
    def __init__(self, by_url_origin: dict[tuple[str, str], dict[str, str]]):
        self._by = by_url_origin
        self.calls: list[tuple[str, str]] = []

    def get(self, url, headers=None, **_):
        origin = (headers or {}).get("Origin", "")
        self.calls.append((url, origin))
        resp_headers = self._by.get((url, origin))
        if resp_headers is None:
            return FetchResult(ok=False, error="sin respuesta configurada")
        return FetchResult(ok=True, status_code=200, headers=resp_headers, text="")


def _endpoint(url, method="GET", source="js") -> Endpoint:
    return Endpoint(url=url, method=method, source=source)


def test_check_endpoints_finds_cors_on_a_non_root_ajax_endpoint():
    # Caso real: la raíz es inocua, pero /accountDetails (descubierto vía
    # JS, nunca enlazado desde la raíz) refleja el origen con credenciales.
    account_url = "https://t.example/accountDetails"
    client = FakeMultiUrlClient({
        (account_url, cors._EVIL_ORIGIN): {
            "Access-Control-Allow-Origin": cors._EVIL_ORIGIN,
            "Access-Control-Allow-Credentials": "true",
        },
    })
    host = HostResult(hostname="t.example")
    host.endpoints = [_endpoint(account_url, source="js")]

    findings = cors.check_endpoints(client, host)
    hits = [f for f in findings if "reflejado con credenciales" in f.title]
    assert len(hits) == 1
    assert account_url in hits[0].title
    assert hits[0].severity == Severity.CRITICAL


def test_check_endpoints_skips_non_get_endpoints():
    client = FakeMultiUrlClient({})
    host = HostResult(hostname="t.example")
    host.endpoints = [_endpoint("https://t.example/api/update", method="POST")]
    assert cors.check_endpoints(client, host) == []
    assert client.calls == []


def test_check_endpoints_prioritizes_js_api_openapi_sources_within_the_cap(monkeypatch):
    monkeypatch.setattr(cors, "_ENDPOINT_PROBE_MAX", 1)
    client = FakeMultiUrlClient({})
    host = HostResult(hostname="t.example")
    host.endpoints = [
        _endpoint("https://t.example/form-link", source="link"),
        _endpoint("https://t.example/js-endpoint", source="js"),
    ]
    cors.check_endpoints(client, host)
    urls_tested = {url for url, _ in client.calls}
    assert urls_tested == {"https://t.example/js-endpoint"}


def test_check_endpoints_caps_the_number_of_endpoints_probed(monkeypatch):
    monkeypatch.setattr(cors, "_ENDPOINT_PROBE_MAX", 2)
    client = FakeMultiUrlClient({})
    host = HostResult(hostname="t.example")
    host.endpoints = [_endpoint(f"https://t.example/ep{i}") for i in range(5)]
    cors.check_endpoints(client, host)
    urls_tested = {url for url, _ in client.calls}
    assert len(urls_tested) == 2


def test_check_endpoints_no_vulnerable_endpoints_returns_empty():
    client = FakeMultiUrlClient({})
    host = HostResult(hostname="t.example")
    host.endpoints = [_endpoint("https://t.example/clean")]
    assert cors.check_endpoints(client, host) == []


def test_check_endpoints_empty_endpoints_returns_empty():
    client = FakeMultiUrlClient({})
    host = HostResult(hostname="t.example")
    assert cors.check_endpoints(client, host) == []
    assert client.calls == []
