from __future__ import annotations

import threading

from nexrecon.modules import bypass403

BASE = "http://t.example"


class FakeClient:
    """Responde según coincida la URL completa o la cabecera enviada.
    `test_bypass` usa un ThreadPoolExecutor real, así que `calls` se
    protege con un lock — varios hilos llaman a status_only a la vez.
    """

    def __init__(self, url_status: dict[str, int] | None = None,
                 header_status: dict[tuple[str, str], int] | None = None,
                 default: int = 403):
        self._url_status = url_status or {}
        self._header_status = header_status or {}
        self._default = default
        self.calls: list[tuple[str, dict]] = []
        self._lock = threading.Lock()

    def status_only(self, url, headers=None, allow_redirects=True, **_):
        with self._lock:
            self.calls.append((url, headers or {}))
        for (name, value), status in self._header_status.items():
            if (headers or {}).get(name) == value:
                return status
        if url in self._url_status:  # coincidencia EXACTA — una URL es prefijo de otra
            return self._url_status[url]
        return self._default


# -------------------------------------------------------------- _path_variants

def test_path_variants_includes_configured_suffixes_and_case_tricks():
    variants = bypass403._path_variants("/admin")
    assert "/admin/" in variants
    assert "/admin%20" in variants
    assert "//admin" in variants
    assert "/./admin" in variants
    assert "/ADMIN" in variants


# -------------------------------------------------------------- test_bypass

def test_bypass_finds_path_variant_that_returns_200():
    target_url = f"{BASE}/admin/"
    client = FakeClient(url_status={target_url: 200}, default=403)
    findings = bypass403.test_bypass(client, BASE, "/admin")
    hits = [f for f in findings if f["detail"] == f"variación de ruta: {target_url}"]
    assert len(hits) == 1
    assert hits[0]["method"] == "path"
    assert hits[0]["status"] == 200


def test_bypass_no_findings_when_everything_stays_403():
    client = FakeClient(default=403)
    assert bypass403.test_bypass(client, BASE, "/admin") == []


def test_bypass_excludes_connection_failures_and_404():
    # status 0 (fallo de conexión) y 404 nunca cuentan como bypass real.
    client = FakeClient(default=0)
    assert bypass403.test_bypass(client, BASE, "/admin") == []
    client = FakeClient(default=404)
    assert bypass403.test_bypass(client, BASE, "/admin") == []


def test_bypass_ip_headers_get_a_fake_ip_value():
    client = FakeClient(header_status={("X-Forwarded-For", "127.0.0.1"): 200}, default=403)
    findings = bypass403.test_bypass(client, BASE, "/admin")
    hits = [f for f in findings if "X-Forwarded-For" in f["detail"]]
    assert len(hits) == 1


def test_bypass_host_header_gets_the_real_hostname():
    client = FakeClient(header_status={("X-Forwarded-Host", "t.example"): 200}, default=403)
    findings = bypass403.test_bypass(client, BASE, "/admin")
    hits = [f for f in findings if "X-Forwarded-Host" in f["detail"]]
    assert len(hits) == 1


def test_bypass_url_headers_get_the_bare_path():
    client = FakeClient(header_status={("X-Original-URL", "/admin"): 200}, default=403)
    findings = bypass403.test_bypass(client, BASE, "/admin")
    hits = [f for f in findings if "X-Original-URL" in f["detail"]]
    assert len(hits) == 1


def test_bypass_referer_gets_the_full_url():
    client = FakeClient(header_status={("Referer", f"{BASE}/admin"): 200}, default=403)
    findings = bypass403.test_bypass(client, BASE, "/admin")
    hits = [f for f in findings if "Referer" in f["detail"]]
    assert len(hits) == 1


def test_bypass_sends_every_configured_header_once():
    client = FakeClient(default=403)
    bypass403.test_bypass(client, BASE, "/admin")
    sent_headers = {next(iter(h)) for _, h in client.calls if h}
    from nexrecon import config
    assert sent_headers == set(config.BYPASS_403_HEADERS)
