from __future__ import annotations

from nexrecon.http_client import FetchResult
from nexrecon.modules import ip_intel


class FakeAnswer:
    def __init__(self, text):
        self.strings = [text.encode()]


class FakeClient:
    def get(self, url, **_):
        return FetchResult(ok=True, status_code=404, headers={}, text="")


def test_query_asn_parses_cymru_response(monkeypatch):
    responses = {
        "4.3.2.1.origin.asn.cymru.com": [FakeAnswer("15169 | 1.2.3.0/24 | US | arin | 2000-01-01")],
        "AS15169.asn.cymru.com": [FakeAnswer("15169 | US | arin | 2000-01-01 | GOOGLE")],
    }

    def fake_resolve(name, rtype, lifetime=5.0):
        return responses[name]

    monkeypatch.setattr(ip_intel.dns.resolver, "resolve", fake_resolve)
    result = ip_intel.query_asn("1.2.3.4")
    assert result == {"asn": "AS15169", "country": "US", "org": "GOOGLE"}


def test_query_asn_none_on_failure(monkeypatch):
    def boom(*a, **k):
        raise Exception("NXDOMAIN")
    monkeypatch.setattr(ip_intel.dns.resolver, "resolve", boom)
    assert ip_intel.query_asn("1.2.3.4") is None


def test_query_asn_rejects_ipv6():
    assert ip_intel.query_asn("::1") is None


def test_gather_ip_intel_wires_ptr_and_asn(monkeypatch):
    monkeypatch.setattr(ip_intel, "run_ipinfo", lambda ip: "")
    monkeypatch.setattr(ip_intel.dns_recon, "reverse_dns", lambda ip, **_: "host.example.com")
    monkeypatch.setattr(ip_intel, "query_asn", lambda ip, **_: {"asn": "AS15169", "org": "GOOGLE", "country": "US"})
    intel = ip_intel.gather_ip_intel(FakeClient(), "1.2.3.4")
    assert intel.ptr == "host.example.com"
    assert intel.asn == "AS15169" and intel.asn_org == "GOOGLE"


def test_gather_ip_intel_resilient_when_asn_lookup_fails(monkeypatch):
    monkeypatch.setattr(ip_intel, "run_ipinfo", lambda ip: "")
    monkeypatch.setattr(ip_intel.dns_recon, "reverse_dns", lambda ip, **_: None)
    monkeypatch.setattr(ip_intel, "query_asn", lambda ip, **_: None)
    intel = ip_intel.gather_ip_intel(FakeClient(), "1.2.3.4")
    assert intel.ptr is None and intel.asn is None and intel.asn_org is None
