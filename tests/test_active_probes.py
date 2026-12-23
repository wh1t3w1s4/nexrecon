import argparse

import pytest

from nexrecon.auth import AuthContext
from nexrecon.http_client import FetchResult
from nexrecon.models import Confidence, Endpoint, HostResult, Severity
from nexrecon.modules import active_probes as ap


class FakeClient:
    """Simula un HttpClient: `responder(method, url, params)` decide la
    respuesta según los parámetros que llegarían realmente (vía query o
    data), igual que un servidor real reaccionando al payload.
    """
    def __init__(self, responder, auth=None):
        self.auth = auth
        self._responder = responder
        self.calls: list[dict] = []

    def request(self, method, url, params=None, data=None, json_body=None, **_):
        payload = params or data or json_body or {}
        self.calls.append({"method": method, "url": url, "params": payload})
        return self._responder(method, url, payload)

    def post(self, url, data=None, **_):
        self.calls.append({"method": "POST", "url": url, "params": data})
        return self._responder("POST", url, data or {})


def ep(params, method="GET", hidden=None):
    return Endpoint(url="https://t.example/search", method=method,
                    params=params, source="manual", hidden=hidden or [])


def ok(text="normal response", status=200):
    return FetchResult(ok=True, status_code=status, headers={}, text=text)


# --------------------------------------------------------------- SQLi

def test_sqli_detected_on_new_db_error():
    def responder(method, url, params):
        if params.get("q", "").endswith("'"):
            return ok("You have an error in your SQL syntax near ''' at line 1")
        return ok("results: none")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"q": "x"}), authenticated=False)
    titles = [f.title for f in findings]
    assert any("SQLi" in t for t in titles)
    assert findings[[("SQLi" in t) for t in titles].index(True)].severity == Severity.HIGH


def test_sqli_not_flagged_when_error_present_in_baseline_too():
    def responder(method, url, params):
        return ok("sql syntax error always shown, buggy app")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"q": "x"}), authenticated=False)
    assert not any("SQLi" in f.title for f in findings)


# --------------------------------------------------------------- XSS

def test_xss_detected_on_unescaped_reflection():
    def responder(method, url, params):
        value = params.get("q", "")
        return ok(f"<div>Resultados para: {value}</div>")  # eco sin escapar
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"q": "x"}), authenticated=False)
    assert any("XSS" in f.title and f.severity == Severity.HIGH for f in findings)


def test_xss_not_flagged_when_html_escaped():
    def responder(method, url, params):
        value = params.get("q", "")
        escaped = value.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")
        return ok(f"<div>Resultados para: {escaped}</div>")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"q": "x"}), authenticated=False)
    assert not any("XSS" in f.title for f in findings)


# --------------------------------------------------------------- SSTI

def test_ssti_detected_needs_both_expressions():
    def responder(method, url, params):
        value = params.get("name", "")
        if "{{7*7}}" in value:
            return ok("hola 49")
        if "{{8*8}}" in value:
            return ok("hola 64")
        return ok("hola {{7*7}}")  # baseline: sin evaluar
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"name": "x"}), authenticated=False)
    assert any(f.title.startswith("Posible SSTI") and f.severity == Severity.CRITICAL for f in findings)


def test_ssti_falls_through_to_erb_when_jinja_does_not_evaluate():
    # El target usa ERB, no Jinja2/Twig — {{7*7}} se refleja tal cual (no
    # evalúa) pero <%= 7*7 %> sí. No debe quedarse en el primer estilo.
    def responder(method, url, params):
        value = params.get("name", "")
        if "<%= 7*7 %>" in value:
            return ok("hola 49")
        if "<%= 8*8 %>" in value:
            return ok("hola 64")
        return ok(f"hola {value}")  # Jinja2/Freemarker: eco literal, sin evaluar
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"name": "x"}), authenticated=False)
    ssti = [f for f in findings if f.title.startswith("Posible SSTI")]
    assert len(ssti) == 1 and "<%= 7*7 %>" in ssti[0].detail


def test_ssti_false_positive_avoided_when_second_expression_fails():
    def responder(method, url, params):
        value = params.get("name", "")
        if "{{7*7}}" in value:
            return ok("un texto que casualmente contiene 49 por otra razón")
        return ok("un texto sin nada especial")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"name": "x"}), authenticated=False)
    assert not any(f.title.startswith("Posible SSTI") for f in findings)


# --------------------------------------------------------------- IDOR

def test_idor_detected_on_different_200_body():
    bodies = {"1": ok("factura de Alice"), "2": ok("factura de Bob")}

    def responder(method, url, params):
        return bodies.get(params.get("invoice_id"), ok("not found", 404))
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"invoice_id": "1"}), authenticated=False)
    idor = [f for f in findings if "IDOR" in f.title]
    assert len(idor) == 1 and idor[0].severity == Severity.MEDIUM


def test_idor_severity_high_when_authenticated():
    bodies = {"1": ok("factura de Alice"), "2": ok("factura de Bob")}

    def responder(method, url, params):
        return bodies.get(params.get("invoice_id"), ok("not found", 404))
    client = FakeClient(responder, auth=AuthContext({"SESSION": "abc123"}))
    findings = ap.probe_endpoint(client, ep({"invoice_id": "1"}), authenticated=True)
    idor = [f for f in findings if "IDOR" in f.title]
    assert idor[0].severity == Severity.HIGH


def test_idor_not_flagged_on_access_denied():
    def responder(method, url, params):
        if params.get("invoice_id") == "2":
            return ok("Acceso denegado a este recurso")
        return ok("factura de Alice")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"invoice_id": "1"}), authenticated=False)
    assert not any("IDOR" in f.title for f in findings)


def test_idor_skips_non_id_or_hidden_params():
    def responder(method, url, params):
        return ok(f"body-{params}")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(
        client, ep({"invoice_id": "1", "csrf": "1"}, hidden=["csrf"]), authenticated=False,
    )
    assert not any("IDOR" in f.title and "csrf" in f.detail for f in findings)


# --------------------------------------------------------------- SSRF (estático, sin red)

def test_ssrf_candidate_by_value_and_by_name_no_requests_sent():
    # `_probe_ssrf_candidates` es puramente estático (sin payload activo);
    # se prueba aislado, sin cliente, para dejar eso explícito.
    endpoint = ep({"callback": "x", "redirect_url": "https://internal.local/x", "q": "normal"})
    findings = ap._probe_ssrf_candidates(endpoint)
    titles = {f.title: f.severity for f in findings}
    assert any("callback" in t for t in titles)
    assert any("redirect_url" in t and sev == Severity.LOW for t, sev in titles.items())
    assert not any("'q'" in t for t in titles)


def test_ssrf_candidate_detected_even_in_hidden_field():
    # Caso real: PortSwigger pone el candidato típico (`stockApi`) en un
    # <input type="hidden">. Como esto no manda ninguna petición, SÍ debe
    # revisarse (a diferencia de SQLi/XSS/SSTI/IDOR, que sí se saltan hidden).
    endpoint = ep(
        {"stockApi": "http://localhost/product/stock/check?productId=1&storeId=1"},
        hidden=["stockApi"],
    )
    findings = ap._probe_ssrf_candidates(endpoint)
    assert len(findings) == 1 and "stockApi" in findings[0].title
    assert findings[0].severity == Severity.LOW


# ----------------------------------------------------------- manual / argparse

def test_argparse_param_builds_endpoint():
    result = ap.argparse_param("https://target.com/search?q=")
    assert result.url == "https://target.com/search" and result.params == {"q": ""}


def test_argparse_param_rejects_url_without_params():
    with pytest.raises(argparse.ArgumentTypeError):
        ap.argparse_param("https://target.com/search")


@pytest.mark.parametrize("bad", ["/filter?category=", "filter?category=", "filter?category=Pets"])
def test_argparse_param_rejects_relative_urls(bad):
    # Antes se aceptaban en silencio y luego fallaban sin aviso en cada
    # petición real, dando "sin hallazgos" sin pista de qué pasó.
    with pytest.raises(argparse.ArgumentTypeError):
        ap.argparse_param(bad)


def test_argparse_param_warns_on_likely_shell_escape_mistake(capsys):
    # El valor sigue siendo una URL "válida" tal cual (con backslashes
    # literales), así que no debe fallar — solo avisar por stderr.
    result = ap.argparse_param(r"https://target.com/filter\?category\=Gifts")
    assert result.params  # no lanza, solo avisa
    assert "\\?" in capsys.readouterr().err


def test_argparse_param_no_warning_for_normal_url(capsys):
    ap.argparse_param("https://target.com/filter?category=Gifts")
    assert capsys.readouterr().err == ""


def test_baseline_failure_reports_diagnostic_not_silence():
    def responder(method, url, params):
        return FetchResult(ok=False, error="MissingSchema")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"q": "x"}), authenticated=False)
    assert len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert "No se pudo probar" in findings[0].title


def test_xss_variant_matches_even_if_compound_marker_would_be_escaped():
    # La app escapa comillas pero no los ángulos: la variante antigua
    # (comillas+ángulos en un solo marcador) se habría perdido esto.
    def responder(method, url, params):
        value = params.get("q", "").replace("'", "&#39;").replace('"', "&quot;")
        return ok(f"<div>{value}</div>")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"q": "x"}), authenticated=False)
    assert any("XSS" in f.title for f in findings)


def test_run_manual_mode_targets_only_that_endpoint():
    calls = []

    def responder(method, url, params):
        calls.append(url)
        return ok("x")
    client = FakeClient(responder)
    from nexrecon.models import HostResult
    host = HostResult(hostname="target.com")
    host.endpoints = [ep({"other": "1"})]  # no debería tocarse en modo manual
    manual = ap.argparse_param("https://target.com/manual?z=")
    ap.run(client, host, manual=manual)
    assert all("manual" in c for c in calls)


def test_run_respects_max_endpoints_and_params_only_endpoints():
    host_endpoints = [ep({"a": "1"}) for _ in range(ap.MAX_ENDPOINTS + 5)]
    host_endpoints.append(Endpoint(url="https://t.example/no-params", method="GET", params={}, source="link"))
    from nexrecon.models import HostResult
    host = HostResult(hostname="t.example")
    host.endpoints = host_endpoints
    client = FakeClient(lambda *a, **k: ok("x"))
    ap.run(client, host)
    urls_hit = {c["url"] for c in client.calls}
    assert "https://t.example/no-params" not in urls_hit


# --------------------------------------------------------------- open redirect

def test_open_redirect_detected_on_redirect_param():
    def responder(method, url, params):
        if params.get("next", "").startswith("https://nxr-redirect.invalid"):
            return FetchResult(ok=True, status_code=302, headers={"Location": params["next"]}, text="")
        return ok("normal page")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"next": "/home"}), authenticated=False)
    redirects = [f for f in findings if "Open redirect" in f.title]
    assert len(redirects) == 1
    assert redirects[0].severity == Severity.MEDIUM


def test_open_redirect_oauth_like_param_is_high():
    def responder(method, url, params):
        if "nxr-redirect.invalid" in params.get("redirect_uri", ""):
            return FetchResult(ok=True, status_code=302,
                               headers={"Location": params["redirect_uri"]}, text="")
        return ok("normal page")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"redirect_uri": "/cb"}), authenticated=False)
    redirects = [f for f in findings if "Open redirect" in f.title]
    assert len(redirects) == 1 and redirects[0].severity == Severity.HIGH


def test_open_redirect_skipped_for_non_redirect_param_name():
    def responder(method, url, params):
        return FetchResult(ok=True, status_code=302, headers={"Location": "https://nxr-redirect.invalid/"}, text="")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"q": "x"}), authenticated=False)
    assert not any("Open redirect" in f.title for f in findings)


def test_open_redirect_not_flagged_when_redirect_stays_internal():
    def responder(method, url, params):
        return FetchResult(ok=True, status_code=302, headers={"Location": "/home"}, text="")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"next": "/home"}), authenticated=False)
    assert not any("Open redirect" in f.title for f in findings)


# --------------------------------------------------------------------- LFI

def test_lfi_etc_passwd_detected():
    def responder(method, url, params):
        if "etc/passwd" in params.get("file", "") or "etc%2fpasswd" in params.get("file", "").lower():
            return ok("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin")
        return ok("archivo no encontrado")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"file": "doc.txt"}), authenticated=False)
    lfi = [f for f in findings if "LFI" in f.title]
    assert len(lfi) == 1 and lfi[0].severity == Severity.HIGH


def test_lfi_not_flagged_when_passwd_string_already_in_baseline():
    def responder(method, url, params):
        return ok("root:x:0:0:root:/root:/bin/bash")  # siempre presente, incluso sin payload
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"file": "doc.txt"}), authenticated=False)
    assert not any("LFI" in f.title for f in findings)


def test_lfi_windows_variant_detected():
    def responder(method, url, params):
        if "win.ini" in params.get("file", ""):
            return ok("[extensions]\nfor 16-bit app support")
        return ok("not found")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"file": "doc.txt"}), authenticated=False)
    assert any("LFI" in f.title for f in findings)


# ---------------------------------------------- command injection (RCE)

def _simulate_shell(value: str, blocked_chars: tuple[str, ...] = ()) -> str | None:
    """Simula un backend que ejecuta `value` en un shell: devuelve el
    marcador si ninguno de los `blocked_chars` aparece en el payload (un
    filtro de verdad lo rechazaría antes de llegar al shell), None si no."""
    import re
    if any(ch in value for ch in blocked_chars):
        return None
    m = re.search(r"nxrcmd[0-9a-f]{10}", value)
    return m.group(0) if m else None


def test_command_injection_detected_on_classic_separator():
    def responder(method, url, params):
        marker = _simulate_shell(params.get("cmd", ""))
        return ok(marker or "sin salida")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"cmd": "hey"}), authenticated=False)
    hits = [f for f in findings if "comandos del sistema" in f.title]
    assert len(hits) == 1
    assert hits[0].severity == Severity.CRITICAL
    assert hits[0].confidence == Confidence.CERTAIN
    assert hits[0].evidence is not None


def test_command_injection_not_flagged_when_nothing_executes():
    client = FakeClient(lambda m, u, p: ok("cowsay: comando no encontrado"))
    findings = ap.probe_endpoint(client, ep({"cmd": "hey"}), authenticated=False)
    assert not any("comandos del sistema" in f.title for f in findings)


def test_command_injection_bypass_when_semicolon_and_pipe_filtered():
    def responder(method, url, params):
        marker = _simulate_shell(params.get("cmd", ""), blocked_chars=(";", "|"))
        return ok(marker or "sin salida")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"cmd": "hey"}), authenticated=False)
    # backticks / $(...) siguen funcionando aunque ';' y '|' estén bloqueados
    assert any("comandos del sistema" in f.title for f in findings)


def test_command_injection_bypass_when_space_filtered():
    def responder(method, url, params):
        val = params.get("cmd", "")
        if " " in val:
            return ok("bloqueado: espacio no permitido")
        marker = _simulate_shell(val)
        return ok(marker or "sin salida")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"cmd": "hey"}), authenticated=False)
    # solo la variante con ${IFS} (sin espacio literal) sobrevive a ese filtro
    assert any("comandos del sistema" in f.title for f in findings)


# --------------------------------------------------------- Evidence (PoC)

def test_sqli_finding_carries_reproducible_evidence():
    def responder(method, url, params):
        if params.get("q", "").endswith("'"):
            return ok("You have an error in your SQL syntax near ''' at line 1")
        return ok("results: none")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"q": "x"}), authenticated=False)
    sqli = next(f for f in findings if "SQLi" in f.title and "ciego" not in f.title)
    assert sqli.evidence is not None
    assert sqli.evidence.method == "GET"
    assert sqli.evidence.params["q"] == "x'"
    assert sqli.evidence.response_status == 200
    assert "curl" in sqli.evidence.as_curl()


def test_evidence_never_carries_cookie_value_only_names():
    def responder(method, url, params):
        if params.get("q", "").endswith("'"):
            return ok("sql syntax error near here")
        return ok("results: none")
    client = FakeClient(responder, auth=AuthContext({"SESSION": "s3cr3t-value"}))
    findings = ap.probe_endpoint(client, ep({"q": "x"}), authenticated=True)
    sqli = next(f for f in findings if "SQLi" in f.title and "ciego" not in f.title)
    assert sqli.evidence.cookie_names == ["SESSION"]
    assert "s3cr3t-value" not in sqli.evidence.as_curl()


# ------------------------------------------- método/body_type (feature 3)

class _RecordingClient:
    """Para comprobar qué kwarg exacto llevó el payload (data= vs
    json_body=), algo que FakeClient (más arriba) no distingue porque
    normaliza ambos a `params` en su `responder`.
    """
    def __init__(self):
        self.calls: list[dict] = []
        self.auth = None

    def request(self, method, url, params=None, data=None, json_body=None, **_):
        self.calls.append({
            "method": method, "params": params, "data": data, "json_body": json_body,
        })
        return FetchResult(ok=True, status_code=200, headers={}, text="ok")


def test_put_json_endpoint_sends_json_body_not_form_data():
    client = _RecordingClient()
    endpoint = ep({"name": "x"}, method="PUT")
    endpoint.body_type = "json"
    ap.probe_endpoint(client, endpoint, authenticated=False)
    assert client.calls, "no se mandó ninguna petición"
    assert all(call["data"] is None for call in client.calls)
    assert any(call["json_body"] is not None for call in client.calls)
    assert all(call["method"] == "PUT" for call in client.calls)


def test_post_form_endpoint_sends_data_not_json_body():
    client = _RecordingClient()
    endpoint = ep({"name": "x"}, method="POST")  # body_type="form" por defecto
    ap.probe_endpoint(client, endpoint, authenticated=False)
    assert client.calls
    assert all(call["json_body"] is None for call in client.calls)
    assert any(call["data"] is not None for call in client.calls)


# --------------------------------------------- SQLi ciego (feature 4)

def test_boolean_blind_sqli_detected_without_error_pattern():
    def responder(method, url, params):
        value = params.get("id", "")
        if value == "1":
            return ok("producto: Widget")
        if value.endswith("='1'") or value.endswith('="1"') or value.endswith("1=1"):
            return ok("producto: Widget")  # condición verdadera: mismo resultado que el original
        if value.endswith("='2'") or value.endswith('="2"') or value.endswith("1=2"):
            return ok("")  # condición falsa: sin resultados
        return ok("producto: Widget")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"id": "1"}), authenticated=False)
    boolean_findings = [f for f in findings if "boolean-based" in f.title]
    assert len(boolean_findings) == 1
    assert boolean_findings[0].confidence.value == "tentative"
    assert boolean_findings[0].evidence is not None


def test_boolean_blind_sqli_not_flagged_when_both_responses_match_baseline():
    def responder(method, url, params):
        return ok("producto: Widget")  # nunca cambia, pase lo que pase
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"id": "1"}), authenticated=False)
    assert not any("boolean-based" in f.title for f in findings)


def test_time_based_sqli_detected_via_elapsed_time():
    def responder(method, url, params):
        value = params.get("id", "")
        delayed = "SLEEP(" in value or "WAITFOR DELAY" in value
        elapsed = 3.5 if delayed else 0.05
        return FetchResult(ok=True, status_code=200, headers={}, text="producto: Widget",
                           elapsed=elapsed)
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"id": "1"}), authenticated=False)
    time_findings = [f for f in findings if "time-based" in f.title]
    assert len(time_findings) == 1
    assert time_findings[0].confidence.value == "tentative"
    assert time_findings[0].evidence is not None


def test_time_based_sqli_not_flagged_when_no_delay_observed():
    def responder(method, url, params):
        return FetchResult(ok=True, status_code=200, headers={}, text="producto: Widget",
                           elapsed=0.05)
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, ep({"id": "1"}), authenticated=False)
    assert not any("time-based" in f.title for f in findings)


# -------------------------------------- IDOR de doble sesión (--cookie2)

class _TwoSessionClient:
    """Dos FakeClient-como-objetos que comparten el mismo endpoint pero
    responden distinto según la sesión (A o B) — simula una API real donde
    la cookie decide qué cuenta ve el usuario.
    """
    def __init__(self, responder, auth=None):
        self.auth = auth
        self._responder = responder

    def request(self, method, url, params=None, data=None, json_body=None, **_):
        payload = params or data or json_body or {}
        return self._responder(self.auth, method, url, payload)

    def post(self, url, data=None, **_):
        return self._responder(self.auth, "POST", url, data or {})


def test_dual_session_idor_confirmed_when_b_sees_identical_content():
    def responder(auth, method, url, params):
        return ok("factura de Alice (owner_id=42)")  # mismo contenido para A y B

    client_a = _TwoSessionClient(responder, auth=AuthContext({"SESSION": "a-session"}))
    client_b = _TwoSessionClient(responder, auth=AuthContext({"SESSION": "b-session"}))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"invoice_id": "42"})]

    findings = ap.probe_dual_session(client_a, client_b, host)
    assert len(findings) == 1
    assert findings[0].confidence == Confidence.CERTAIN
    assert findings[0].severity == Severity.HIGH
    assert findings[0].evidence is not None


def test_dual_session_idor_not_flagged_when_b_denied():
    def responder(auth, method, url, params):
        if auth.cookies.get("SESSION") == "b-session":
            return ok("Access denied", status=403)
        return ok("factura de Alice")

    client_a = _TwoSessionClient(responder, auth=AuthContext({"SESSION": "a-session"}))
    client_b = _TwoSessionClient(responder, auth=AuthContext({"SESSION": "b-session"}))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"invoice_id": "42"})]

    assert ap.probe_dual_session(client_a, client_b, host) == []


def test_dual_session_idor_not_flagged_when_content_clearly_differs():
    def responder(auth, method, url, params):
        if auth.cookies.get("SESSION") == "b-session":
            return ok("")  # B no ve nada
        return ok("factura de Alice con muchos datos de verdad")

    client_a = _TwoSessionClient(responder, auth=AuthContext({"SESSION": "a-session"}))
    client_b = _TwoSessionClient(responder, auth=AuthContext({"SESSION": "b-session"}))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"invoice_id": "42"})]

    assert ap.probe_dual_session(client_a, client_b, host) == []


def test_dual_session_idor_ignores_non_id_params():
    def responder(auth, method, url, params):
        return ok("mismo contenido")

    client_a = _TwoSessionClient(responder, auth=AuthContext({"SESSION": "a"}))
    client_b = _TwoSessionClient(responder, auth=AuthContext({"SESSION": "b"}))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"q": "search term"})]  # no es un parámetro con forma de ID

    assert ap.probe_dual_session(client_a, client_b, host) == []


# ------------------------------------------- confirmación OOB (--oob-domain)

def test_run_oob_sends_ssrf_sqli_and_blind_xss_markers():
    client = FakeClient(lambda method, url, params: ok("ok"))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"stockApi": "http://internal/", "name": "x"})]

    findings = ap.run_oob(client, host, "abc.oast.fun")
    titles = [f.title for f in findings]
    assert any("SSRF" in t for t in titles)
    assert any("xp_dirtree" in t for t in titles)
    assert any("XSS ciego" in t for t in titles)
    assert all(f.severity == Severity.INFO and f.confidence == Confidence.TENTATIVE for f in findings)


def test_run_oob_markers_are_unique_per_attempt():
    client = FakeClient(lambda method, url, params: ok("ok"))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"name": "x"})]

    findings = ap.run_oob(client, host, "abc.oast.fun")
    markers = set()
    for f in findings:
        marker = f.detail.split("'")[1] if "'" in f.detail else None
        if marker:
            markers.add(marker)
    assert len(markers) == len(findings)  # cada intento usa un marcador distinto


def test_run_oob_respects_manual_param_target():
    client = FakeClient(lambda method, url, params: ok("ok"))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"other": "y"})]
    manual = ep({"q": "x"})

    findings = ap.run_oob(client, host, "abc.oast.fun", manual=manual)
    assert all("q" in f.detail or "'q'" in f.title for f in findings if "SSRF" not in f.title) or findings
    # el objetivo manual se usa en vez de host.endpoints
    assert all("other" not in f.detail for f in findings)


# ------------------------------- confirmación real vía --oob-server (requestrepo)

def test_extract_oob_markers_recovers_marker_id_from_each_finding():
    client = FakeClient(lambda method, url, params: ok("ok"))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"stockApi": "http://internal/", "name": "x"})]

    findings = ap.run_oob(client, host, "abc.oast.fun")
    registry = ap.extract_oob_markers(findings, "abc.oast.fun")
    assert len(registry) == len(findings)
    for marker_id, finding in registry.items():
        assert len(marker_id) == 12
        assert f"{marker_id}.abc.oast.fun" in finding.detail


def test_extract_oob_markers_ignores_findings_from_a_different_domain():
    client = FakeClient(lambda method, url, params: ok("ok"))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"name": "x"})]
    findings = ap.run_oob(client, host, "abc.oast.fun")
    assert ap.extract_oob_markers(findings, "other.oast.fun") == {}


def test_apply_oob_confirmations_upgrades_matched_finding():
    client = FakeClient(lambda method, url, params: ok("ok"))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"stockApi": "http://internal/"})]
    findings = ap.run_oob(client, host, "abc.oast.fun")
    registry = ap.extract_oob_markers(findings, "abc.oast.fun")
    marker_id, finding = next(iter(registry.items()))

    interactions = [{"type": "http", "headers": {"Host": f"{marker_id}.abc.oast.fun"}}]
    confirmed = ap.apply_oob_confirmations(registry, interactions)

    assert confirmed == 1
    assert finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.CERTAIN
    assert finding.title.startswith("[CONFIRMADO vía OOB]")
    assert "http" in finding.detail


def test_apply_oob_confirmations_leaves_unmatched_findings_untouched():
    client = FakeClient(lambda method, url, params: ok("ok"))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"name": "x"})]
    findings = ap.run_oob(client, host, "abc.oast.fun")
    registry = ap.extract_oob_markers(findings, "abc.oast.fun")
    original_severities = {id(f): f.severity for f in findings}

    confirmed = ap.apply_oob_confirmations(registry, [])

    assert confirmed == 0
    assert all(f.severity == original_severities[id(f)] for f in findings)


def test_apply_oob_confirmations_only_upgrades_the_matching_marker():
    client = FakeClient(lambda method, url, params: ok("ok"))
    host = HostResult(hostname="t.example")
    host.endpoints = [ep({"a": "x", "b": "y"})]
    findings = ap.run_oob(client, host, "abc.oast.fun")
    registry = ap.extract_oob_markers(findings, "abc.oast.fun")
    assert len(registry) >= 2
    target_marker, target_finding = next(iter(registry.items()))
    other_findings = [f for f in findings if f is not target_finding]

    interactions = [{"type": "dns", "name": f"{target_marker}.abc.oast.fun"}]
    ap.apply_oob_confirmations(registry, interactions)

    assert target_finding.confidence == Confidence.CERTAIN
    assert all(f.confidence == Confidence.TENTATIVE for f in other_findings)


# ------------------------------------------------- IDOR con ID en la ruta
# (`/orders/4`, estilo REST) — hueco real confirmado probando un lab propio:
# ni query string ni `--param` aceptaban un ID puesto directamente en la URL.

def path_ep(url="https://t.example/orders/4", method="GET"):
    return Endpoint(url=url, method=method, params={}, source="manual")


def test_path_id_segment_only_matches_pure_digits():
    assert ap._path_id_segment("https://t.example/orders/4") == "4"
    assert ap._path_id_segment("https://t.example/orders/4/") == "4"
    assert ap._path_id_segment("https://t.example/orders/abc") is None
    assert ap._path_id_segment("https://t.example/orders") is None


def test_neighbor_path_url_replaces_only_last_segment():
    assert ap._neighbor_path_url("https://t.example/orders/4", "5") == "https://t.example/orders/5"
    assert ap._neighbor_path_url("https://t.example/v1/orders/4", "5") == "https://t.example/v1/orders/5"


def test_path_idor_detected_on_different_200_body():
    def responder(method, url, params):
        if url.endswith("/5"):
            return ok("pedido de otro usuario")
        return ok("pedido original")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, path_ep(), authenticated=True)
    titles = [f.title for f in findings]
    assert any("ID de la ruta" in t for t in titles)
    assert findings[0].severity == Severity.HIGH  # authenticated=True
    assert findings[0].evidence.url == "https://t.example/orders/5"


def test_path_idor_severity_medium_when_unauthenticated():
    def responder(method, url, params):
        return ok("pedido de otro usuario" if url.endswith("/5") else "pedido original")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, path_ep(), authenticated=False)
    assert findings[0].severity == Severity.MEDIUM


def test_path_idor_not_flagged_when_denied():
    def responder(method, url, params):
        return ok("Access denied" if url.endswith("/5") else "pedido original")
    client = FakeClient(responder)
    findings = ap.probe_endpoint(client, path_ep(), authenticated=True)
    assert not any("ID de la ruta" in f.title for f in findings)


def test_path_idor_not_flagged_when_identical():
    client = FakeClient(lambda m, u, p: ok("mismo contenido siempre"))
    findings = ap.probe_endpoint(client, path_ep(), authenticated=True)
    assert not any("ID de la ruta" in f.title for f in findings)


def test_path_idor_ignored_for_non_get_methods():
    client = FakeClient(lambda m, u, p: ok("pedido de otro"))
    findings = ap.probe_endpoint(client, path_ep(method="POST"), authenticated=True)
    assert not any("ID de la ruta" in f.title for f in findings)


def test_run_includes_endpoints_with_a_path_id_but_no_params():
    client = FakeClient(lambda m, u, p: ok("ok"))
    host = HostResult(hostname="t.example")
    no_params_no_id = Endpoint(url="https://t.example/health", method="GET", params={})
    host.endpoints = [path_ep(), no_params_no_id]
    ap.run(client, host)
    requested_urls = {c["url"] for c in client.calls}
    assert "https://t.example/orders/4" in requested_urls  # tenía ID en la ruta: sí se probó
    assert "https://t.example/health" not in requested_urls  # ni params ni ID: no se prueba (igual que antes)


def test_argparse_param_accepts_a_bare_path_id():
    endpoint = ap.argparse_param("https://t.example/orders/4")
    assert endpoint.params == {}
    assert ap._path_id_segment(endpoint.url) == "4"


def test_argparse_param_still_rejects_url_without_query_or_path_id():
    with pytest.raises(argparse.ArgumentTypeError):
        ap.argparse_param("https://t.example/orders")


def test_dual_session_path_idor_confirmed_when_b_sees_identical_content():
    def responder(auth, method, url, params):
        return ok("pedido #4 de Bob")  # mismo contenido para alice y bob
    client_a = _TwoSessionClient(responder, auth=AuthContext({"session": "alice-session"}))
    client_b = _TwoSessionClient(responder, auth=AuthContext({"session": "bob-session"}))
    host = HostResult(hostname="t.example")
    host.endpoints = [path_ep()]

    findings = ap.probe_dual_session(client_a, client_b, host)
    assert len(findings) == 1
    assert "ruta" in findings[0].title.lower()
    assert findings[0].confidence == Confidence.CERTAIN
    assert findings[0].severity == Severity.HIGH


def test_dual_session_path_idor_not_flagged_when_b_denied():
    def responder(auth, method, url, params):
        if auth.cookies.get("session") == "bob-session":
            return ok("Access denied", status=403)
        return ok("pedido #4 de Bob")
    client_a = _TwoSessionClient(responder, auth=AuthContext({"session": "alice-session"}))
    client_b = _TwoSessionClient(responder, auth=AuthContext({"session": "bob-session"}))
    host = HostResult(hostname="t.example")
    host.endpoints = [path_ep()]

    assert ap.probe_dual_session(client_a, client_b, host) == []


def test_dual_session_checks_the_manual_param_endpoint_not_just_host_endpoints():
    # Bug real: `--param ".../orders/4" --cookie2 ...` no hacía NADA — esta
    # función solo miraba host.endpoints, nunca el endpoint manual. Afecta
    # igual a un `--param` con query string, no solo al de ID en la ruta.
    def responder(auth, method, url, params):
        return ok("mismo contenido para las dos sesiones")
    client_a = _TwoSessionClient(responder, auth=AuthContext({"session": "a"}))
    client_b = _TwoSessionClient(responder, auth=AuthContext({"session": "b"}))
    host = HostResult(hostname="t.example")
    host.endpoints = []  # vacío a propósito: el objetivo es SOLO el manual

    findings = ap.probe_dual_session(client_a, client_b, host, manual=path_ep())
    assert len(findings) == 1
    assert "ruta" in findings[0].title.lower()
    assert findings[0].confidence == Confidence.CERTAIN
