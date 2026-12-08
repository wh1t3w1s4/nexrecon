"""--proxy (feature 1) nunca debe enrutar tráfico hacia terceros (crt.sh,
Shodan, OSV.dev, FIRST.org/EPSS, CISA KEV) — solo hacia el objetivo. Cada
sitio de llamada a esos terceros debe pasar `bypass_proxy=True`; este
fichero verifica eso explícitamente en cada uno, en vez de confiar solo
en la lectura del código.
"""
from __future__ import annotations

from nexrecon.http_client import FetchResult
from nexrecon.modules import cve_intel, ip_intel, osv, subdomains


class _RecordingClient:
    def __init__(self, text="", status_code=200):
        self.calls: list[dict] = []
        self._text = text
        self._status_code = status_code

    def get(self, url, **kwargs):
        self.calls.append({"method": "GET", "url": url, **kwargs})
        return FetchResult(ok=True, status_code=self._status_code, text=self._text)

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        return FetchResult(ok=True, status_code=self._status_code, text=self._text)


def test_query_crtsh_bypasses_proxy():
    client = _RecordingClient(text="[]")
    subdomains.query_crtsh(client, "t.example", max_retries=1)
    assert all(call.get("bypass_proxy") is True for call in client.calls)


def test_scrape_shodan_bypasses_proxy():
    client = _RecordingClient(text="<html></html>")
    subdomains.scrape_shodan(client, "t.example")
    assert client.calls and client.calls[0]["bypass_proxy"] is True


def test_query_internetdb_bypasses_proxy():
    client = _RecordingClient(text='{"ports": []}')
    ip_intel.query_internetdb(client, "1.2.3.4")
    assert client.calls and client.calls[0]["bypass_proxy"] is True


def test_query_osv_bypasses_proxy():
    client = _RecordingClient(text='{"vulns": []}')
    osv.query_osv(client, "npm", "jquery", "1.0.0")
    assert client.calls and client.calls[0]["bypass_proxy"] is True


def test_fetch_epss_bypasses_proxy():
    client = _RecordingClient(text='{"data": []}')
    cve_intel.fetch_epss(client, ["CVE-2020-11022"])
    assert client.calls and client.calls[0]["bypass_proxy"] is True


def test_fetch_kev_bypasses_proxy():
    client = _RecordingClient(text='{"vulnerabilities": []}')
    cve_intel.fetch_kev(client)
    assert client.calls and client.calls[0]["bypass_proxy"] is True
