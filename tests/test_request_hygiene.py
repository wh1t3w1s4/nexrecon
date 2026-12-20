from __future__ import annotations

from nexrecon.http_client import FetchResult
from nexrecon.models import Confidence, HostResult, Severity
from nexrecon.modules import request_hygiene

BASE = "https://t.example"


class FakeClient:
    """`responses`: {(method, clave) -> FetchResult}. `clave` es el valor de
    la cabecera inyectada (Host/X-Forwarded-Host) para GET normales, o la
    URL completa para la petición de CRLF (que varía por la ruta, no por
    cabecera), o None para OPTIONS/TRACE sobre `base_url` sin más.
    """

    def __init__(self, responses: dict):
        self._responses = responses
        self.calls: list[tuple[str, str, str]] = []  # (method, url, header_value)

    def get(self, url, headers=None, allow_redirects=True, **_):
        header_value = next(iter((headers or {}).values()), "")
        self.calls.append(("GET", url, header_value))
        key = ("GET", url, header_value)
        return self._responses.get(key, FetchResult(ok=False, error="sin respuesta configurada"))

    def request(self, method, url, headers=None, **_):
        header_value = next(iter((headers or {}).values()), "")
        self.calls.append((method, url, header_value))
        key = (method, url, header_value)
        return self._responses.get(key, FetchResult(ok=False, error="sin respuesta configurada"))


def host():
    return HostResult(hostname="t.example")


# --------------------------------------------- Host header injection

def test_host_header_injection_reflected_in_body_is_high_certain():
    canary = request_hygiene._HOST_INJECTION_CANARY
    responses = {
        ("GET", BASE, canary): FetchResult(ok=True, status_code=200, headers={},
                                           text=f"<a href='https://{canary}/reset'>reset</a>"),
    }
    client = FakeClient(responses)
    findings = request_hygiene.check_host_header_injection(client, BASE)
    # La misma respuesta configurada responde tanto a Host como a
    # X-Forwarded-Host (mismo canario) — ambas cabeceras se prueban por
    # separado, así que un target que refleje cualquiera de las dos lo
    # confirma dos veces, una por cabecera. Es el comportamiento correcto.
    hits = [f for f in findings if "Host header injection" in f.title]
    assert len(hits) == 2
    assert all(f.severity == Severity.HIGH and f.confidence == Confidence.CERTAIN for f in hits)
    assert {f.title for f in hits} == {
        "Host header injection confirmado (cabecera: Host)",
        "Host header injection confirmado (cabecera: X-Forwarded-Host)",
    }


def test_host_header_injection_reflected_in_location_header():
    canary = request_hygiene._HOST_INJECTION_CANARY
    responses = {
        ("GET", BASE, canary): FetchResult(ok=True, status_code=302,
                                           headers={"Location": f"https://{canary}/"}, text=""),
    }
    client = FakeClient(responses)
    findings = request_hygiene.check_host_header_injection(client, BASE)
    assert len(findings) == 2  # Host y X-Forwarded-Host, mismo canario configurado
    assert all("la cabecera Location" in f.detail for f in findings)


def test_host_header_injection_also_tries_x_forwarded_host():
    canary = request_hygiene._HOST_INJECTION_CANARY
    client = FakeClient({})
    request_hygiene.check_host_header_injection(client, BASE)
    assert ("GET", BASE, canary) in [(m, u, h) for m, u, h in client.calls]
    assert len(client.calls) == 2  # Host y X-Forwarded-Host


def test_host_header_injection_no_reflection_no_finding():
    canary = request_hygiene._HOST_INJECTION_CANARY
    client = FakeClient({("GET", BASE, canary): FetchResult(ok=True, status_code=200,
                                                             headers={}, text="página normal")})
    assert request_hygiene.check_host_header_injection(client, BASE) == []


# --------------------------------------------- CRLF injection

def test_crlf_injection_confirmed_when_header_reflected():
    probe_url = BASE + request_hygiene._CRLF_PATH_SUFFIX
    client = FakeClient({
        ("GET", probe_url, ""): FetchResult(
            ok=True, status_code=200,
            headers={"X-Nxr-Crlf-Poc": "injected"}, text="",
        ),
    })
    findings = request_hygiene.check_crlf_injection(client, BASE)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].confidence == Confidence.CERTAIN


def test_crlf_injection_not_reflected_no_finding():
    probe_url = BASE + request_hygiene._CRLF_PATH_SUFFIX
    client = FakeClient({
        ("GET", probe_url, ""): FetchResult(ok=True, status_code=404, headers={}, text=""),
    })
    assert request_hygiene.check_crlf_injection(client, BASE) == []


def test_crlf_injection_connection_failure_no_finding():
    client = FakeClient({})
    assert request_hygiene.check_crlf_injection(client, BASE) == []


# --------------------------------------------- Métodos peligrosos

def test_options_advertising_trace_is_low_firm():
    client = FakeClient({
        ("OPTIONS", BASE, ""): FetchResult(ok=True, status_code=200,
                                           headers={"Allow": "GET, POST, TRACE"}, text=""),
    })
    findings = request_hygiene.check_dangerous_methods(client, BASE)
    hits = [f for f in findings if "anunciados" in f.title]
    assert len(hits) == 1
    assert hits[0].severity == Severity.LOW
    assert hits[0].confidence == Confidence.FIRM
    assert "TRACE" in hits[0].title


def test_options_without_dangerous_methods_no_finding():
    client = FakeClient({
        ("OPTIONS", BASE, ""): FetchResult(ok=True, status_code=200,
                                           headers={"Allow": "GET, POST, HEAD"}, text=""),
    })
    assert request_hygiene.check_dangerous_methods(client, BASE) == []


def test_trace_actually_functional_is_medium_certain():
    canary = request_hygiene._TRACE_CANARY
    client = FakeClient({
        ("TRACE", BASE, canary): FetchResult(
            ok=True, status_code=200,
            text=f"TRACE / HTTP/1.1\r\nX-Nxr-Trace-Poc: {canary}\r\n", headers={},
        ),
    })
    findings = request_hygiene.check_dangerous_methods(client, BASE)
    hits = [f for f in findings if "Cross-Site Tracing" in f.title]
    assert len(hits) == 1
    assert hits[0].severity == Severity.MEDIUM
    assert hits[0].confidence == Confidence.CERTAIN


def test_trace_not_echoed_no_finding():
    client = FakeClient({
        ("TRACE", BASE, request_hygiene._TRACE_CANARY): FetchResult(
            ok=True, status_code=405, text="Method Not Allowed", headers={},
        ),
    })
    assert request_hygiene.check_dangerous_methods(client, BASE) == []


def test_both_options_and_trace_findings_can_combine():
    canary = request_hygiene._TRACE_CANARY
    client = FakeClient({
        ("OPTIONS", BASE, ""): FetchResult(ok=True, status_code=200,
                                           headers={"Allow": "GET, TRACE, PUT"}, text=""),
        ("TRACE", BASE, canary): FetchResult(
            ok=True, status_code=200, text=f"...X-Nxr-Trace-Poc: {canary}...", headers={},
        ),
    })
    findings = request_hygiene.check_dangerous_methods(client, BASE)
    assert len(findings) == 2


# --------------------------------------------- check() combinado

def test_check_combines_all_three_subchecks():
    client = FakeClient({})  # nada configurado -> sin hallazgos, sin excepciones
    assert request_hygiene.check(client, host(), BASE) == []
