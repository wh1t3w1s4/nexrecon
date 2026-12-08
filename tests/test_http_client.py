from __future__ import annotations

import socket
import ssl
import subprocess
import threading

import requests

from nexrecon.http_client import HttpClient


def _make_self_signed_cert(tmp_path):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key), "-out", str(cert),
         "-days", "1", "-nodes", "-subj", "/CN=localhost"],
        capture_output=True, check=True, timeout=20,
    )
    return key, cert


def _serve_forever(server_sock, context, body):
    while True:
        try:
            conn, _ = server_sock.accept()
        except OSError:
            return
        try:
            with context.wrap_socket(conn, server_side=True) as tls_conn:
                tls_conn.recv(4096)
                tls_conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() +
                    b"\r\nConnection: close\r\n\r\n" + body
                )
        except Exception:
            pass


def test_get_succeeds_against_self_signed_cert_even_with_requests_ca_bundle_env(tmp_path, monkeypatch):
    """Regresión: `HttpClient` debe ignorar certificados autofirmados (es su
    propósito: muchos targets de pentest los usan) incluso cuando el ENTORNO
    define REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE (habitual en redes corporativas
    con CA propia) — `requests` ignora `session.verify=False` si esas env
    vars están puestas y no se pasa `verify=` explícito en cada petición.
    """
    key, cert = _make_self_signed_cert(tmp_path)
    fake_bundle = tmp_path / "unrelated-ca-bundle.crt"
    fake_bundle.write_text("not a real CA bundle")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(fake_bundle))
    monkeypatch.setenv("CURL_CA_BUNDLE", str(fake_bundle))

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(2)
    port = server_sock.getsockname()[1]

    thread = threading.Thread(target=_serve_forever, args=(server_sock, context, b"ok"), daemon=True)
    thread.start()
    try:
        client = HttpClient(timeout=5)
        result = client.get(f"https://localhost:{port}/")
    finally:
        server_sock.close()
        thread.join(timeout=5)

    assert result.ok is True
    assert result.status_code == 200
    assert result.text == "ok"


# ------------------------------------------------------------- --proxy

class _FakeResponse:
    def __init__(self):
        self.status_code = 200
        self.headers = {}
        self.text = "ok"
        self.url = "https://t.example/"
        self.content = b"ok"
        self.raw = type("Raw", (), {"headers": type("H", (), {"getlist": lambda self, k: []})()})()

        class _Elapsed:
            def total_seconds(self_inner):
                return 0.0
        self.elapsed = _Elapsed()


def test_proxy_applies_to_target_requests(monkeypatch):
    captured = {}

    def fake_request(self, method, url, **kwargs):
        captured["proxies"] = kwargs.get("proxies")
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    client = HttpClient(proxy="http://127.0.0.1:8080")
    client.get("https://target.example/")
    assert captured["proxies"] == {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}


def test_bypass_proxy_ignores_configured_proxy(monkeypatch):
    captured = {}

    def fake_request(self, method, url, **kwargs):
        captured["proxies"] = kwargs.get("proxies")
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    client = HttpClient(proxy="http://127.0.0.1:8080")
    client.get("https://crt.sh/", bypass_proxy=True)
    assert captured["proxies"] is None


def test_no_proxy_configured_means_no_proxies_kwarg_value(monkeypatch):
    captured = {}

    def fake_request(self, method, url, **kwargs):
        captured["proxies"] = kwargs.get("proxies")
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    client = HttpClient()
    client.get("https://target.example/")
    assert captured["proxies"] is None


# --------------------------------------------------- --rate-limit / --scope

def test_scope_blocks_excluded_host_without_making_a_request(monkeypatch):
    from nexrecon.scope import ScopeRules

    called = {"count": 0}

    def fake_request(self, method, url, **kwargs):
        called["count"] += 1
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    client = HttpClient(scope_rules=ScopeRules(excluded_hosts=("admin.target.example",)))
    result = client.get("https://admin.target.example/")
    assert result.ok is False
    assert called["count"] == 0


def test_default_logout_protection_blocks_without_any_scope_configured(monkeypatch):
    called = {"count": 0}

    def fake_request(self, method, url, **kwargs):
        called["count"] += 1
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    client = HttpClient()
    result = client.get("https://target.example/logout")
    assert result.ok is False
    assert called["count"] == 0


def test_scope_does_not_block_bypass_proxy_calls(monkeypatch):
    from nexrecon.scope import ScopeRules

    called = {"count": 0}

    def fake_request(self, method, url, **kwargs):
        called["count"] += 1
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    client = HttpClient(scope_rules=ScopeRules(excluded_hosts=("*",)))
    result = client.get("https://crt.sh/", bypass_proxy=True)
    assert result.ok is True
    assert called["count"] == 1


def test_rate_limit_sleeps_between_requests(monkeypatch):
    def fake_request(self, method, url, **kwargs):
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    sleeps = []
    monkeypatch.setattr("nexrecon.http_client.time.sleep", lambda s: sleeps.append(s))

    times = iter([0.0, 0.0, 0.05, 0.05])
    monkeypatch.setattr("nexrecon.http_client.time.monotonic", lambda: next(times, 10.0))

    client = HttpClient(rate_limit=10)  # 10 req/s -> 0.1s mínimo entre peticiones
    client.get("https://target.example/a")
    client.get("https://target.example/b")
    assert sleeps and sleeps[0] > 0


def test_no_rate_limit_never_sleeps(monkeypatch):
    def fake_request(self, method, url, **kwargs):
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    slept = {"called": False}
    monkeypatch.setattr("nexrecon.http_client.time.sleep", lambda s: slept.__setitem__("called", True))

    client = HttpClient()
    client.get("https://target.example/a")
    client.get("https://target.example/b")
    assert slept["called"] is False
