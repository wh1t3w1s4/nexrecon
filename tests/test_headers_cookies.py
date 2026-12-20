from __future__ import annotations

from nexrecon.auth import AuthContext
from nexrecon.http_client import FetchResult
from nexrecon.models import HostResult, Severity
from nexrecon.modules import headers_cookies

BASE = "https://t.example"


class FakeClient:
    def __init__(self, responses: dict, auth: AuthContext | None = None):
        self._responses = responses  # url -> FetchResult
        self.auth = auth
        self.calls: list[str] = []

    def get(self, url, **_):
        self.calls.append(url)
        return self._responses.get(url, FetchResult(ok=False, error="sin respuesta configurada"))


def _findings_titled(host: HostResult, substr: str) -> list:
    return [f for f in host.findings if substr in f.title]


# -------------------------------------------------------------- conectividad

def test_connection_failure_adds_info_finding_not_an_exception():
    client = FakeClient({})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    assert len(host.findings) == 1
    assert host.findings[0].severity == Severity.INFO
    assert host.headers == {}


# -------------------------------------------------------------- cabeceras de seguridad

def test_all_security_headers_present_no_findings():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={
        "Strict-Transport-Security": "max-age=31536000",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    })})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    assert host.findings == []


def test_missing_hsts_is_medium():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={})})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = _findings_titled(host, "HSTS ausente")
    assert len(hits) == 1 and hits[0].severity == Severity.MEDIUM


def test_missing_csp_is_medium():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={})})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = _findings_titled(host, "Content-Security-Policy ausente")
    assert len(hits) == 1 and hits[0].severity == Severity.MEDIUM


def test_missing_xcto_is_low():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={})})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = _findings_titled(host, "X-Content-Type-Options ausente")
    assert len(hits) == 1 and hits[0].severity == Severity.LOW


def test_missing_referrer_policy_is_low():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={})})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = _findings_titled(host, "Referrer-Policy ausente")
    assert len(hits) == 1 and hits[0].severity == Severity.LOW


def test_missing_xfo_without_frame_ancestors_is_medium():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={})})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = _findings_titled(host, "X-Frame-Options ausente")
    assert len(hits) == 1 and hits[0].severity == Severity.MEDIUM


def test_frame_ancestors_in_csp_counts_as_xfo_protection():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={
        "Content-Security-Policy": "frame-ancestors 'none'",
    })})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    assert _findings_titled(host, "X-Frame-Options ausente") == []


def test_static_wildcard_cors_with_credentials_is_critical():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    })})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = _findings_titled(host, "CORS mal configurado")
    assert len(hits) == 1 and hits[0].severity == Severity.CRITICAL


def test_wildcard_cors_without_credentials_is_not_flagged_here():
    # El chequeo ESTÁTICO de headers_cookies solo dispara con ACAC:true —
    # el caso "* sin credenciales" lo cubre cors.py por separado.
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={
        "Access-Control-Allow-Origin": "*",
    })})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    assert _findings_titled(host, "CORS mal configurado") == []


def test_x_powered_by_and_server_are_exposed_as_info():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={
        "X-Powered-By": "PHP/7.4.1",
        "Server": "nginx/1.18.0",
    })})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    titles = {f.title for f in host.findings if f.severity == Severity.INFO}
    assert "X-Powered-By expuesto: PHP/7.4.1" in titles
    assert "Server expuesto: nginx/1.18.0" in titles


# -------------------------------------------------------------- fallback a /login

def test_falls_back_to_login_when_root_has_no_cookies():
    login_url = BASE + "/login"
    client = FakeClient({
        BASE: FetchResult(ok=True, status_code=200, headers={}, set_cookie_raw=[]),
        login_url: FetchResult(ok=True, status_code=200, headers={},
                               set_cookie_raw=["session=abc; HttpOnly; Secure; SameSite=Lax"]),
    })
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    assert len(host.cookies) == 1
    assert host.cookies[0].name == "session"


def test_does_not_fall_back_to_login_when_root_already_has_cookies():
    client = FakeClient({
        BASE: FetchResult(ok=True, status_code=200, headers={},
                          set_cookie_raw=["a=1; HttpOnly; Secure; SameSite=Lax"]),
        BASE + "/login": FetchResult(ok=True, status_code=200, headers={},
                                     set_cookie_raw=["b=2; HttpOnly; Secure; SameSite=Lax"]),
    })
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    assert [c.name for c in host.cookies] == ["a"]
    assert (BASE + "/login") not in client.calls


# -------------------------------------------------------------- parseo y flags de cookies

def test_cookie_name_with_secure_as_substring_is_not_confused_with_the_flag():
    # Bug de regresión documentado en el propio módulo: una cookie llamada
    # "secure_token" (o con "secure" en el VALOR) no debe contar como si
    # tuviera el flag Secure real.
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={},
                                           set_cookie_raw=["secure_token=notsecure"])})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    cookie = host.cookies[0]
    assert cookie.name == "secure_token"
    assert cookie.secure is False
    assert cookie.has_no_protection is True


def test_fully_protected_cookie_no_findings():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={},
                                           set_cookie_raw=["s=1; HttpOnly; Secure; SameSite=Strict"])})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    cookie_findings = [f for f in host.findings if f.module == "cookies"]
    assert cookie_findings == []


def test_cookie_with_no_flags_at_all_is_critical():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={},
                                           set_cookie_raw=["s=1"])})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = [f for f in host.findings if "sin ninguna flag" in f.title]
    assert len(hits) == 1 and hits[0].severity == Severity.CRITICAL


def test_cookie_missing_httponly_only_is_high():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={},
                                           set_cookie_raw=["s=1; Secure; SameSite=Lax"])})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = [f for f in host.findings if "sin HttpOnly" in f.title]
    assert len(hits) == 1 and hits[0].severity == Severity.HIGH


def test_cookie_missing_secure_only_is_medium():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={},
                                           set_cookie_raw=["s=1; HttpOnly; SameSite=Lax"])})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = [f for f in host.findings if "sin Secure" in f.title]
    assert len(hits) == 1 and hits[0].severity == Severity.MEDIUM


def test_cookie_missing_samesite_only_is_medium():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={},
                                           set_cookie_raw=["s=1; HttpOnly; Secure"])})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = [f for f in host.findings if "sin SameSite" in f.title]
    assert len(hits) == 1 and hits[0].severity == Severity.MEDIUM


def test_samesite_none_without_secure_is_high():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={},
                                           set_cookie_raw=["s=1; HttpOnly; SameSite=None"])})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    hits = [f for f in host.findings if "SameSite=None sin Secure" in f.title]
    assert len(hits) == 1 and hits[0].severity == Severity.HIGH


def test_samesite_none_with_secure_is_fine():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={},
                                           set_cookie_raw=["s=1; HttpOnly; Secure; SameSite=None"])})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    assert [f for f in host.findings if f.module == "cookies"] == []


def test_multiple_cookies_are_each_evaluated_independently():
    client = FakeClient({BASE: FetchResult(ok=True, status_code=200, headers={}, set_cookie_raw=[
        "good=1; HttpOnly; Secure; SameSite=Strict",
        "bad=2",
    ])})
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    assert len(host.cookies) == 2
    assert len([f for f in host.findings if "sin ninguna flag" in f.title]) == 1


# -------------------------------------------------------------- redacción con --cookie

def test_cookie_value_is_redacted_when_server_echoes_our_own_session_cookie():
    auth = AuthContext(cookies={"PHPSESSID": "supersecretvalue123456"})
    client = FakeClient({
        BASE: FetchResult(ok=True, status_code=200, headers={},
                          set_cookie_raw=["PHPSESSID=supersecretvalue123456; HttpOnly; Secure; SameSite=Lax"]),
    }, auth=auth)
    host = HostResult(hostname="t.example")
    headers_cookies.analyze(client, host, BASE)
    assert "supersecretvalue123456" not in host.cookies[0].raw
