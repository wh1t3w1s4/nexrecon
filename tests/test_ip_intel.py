from __future__ import annotations

from nexrecon import config
from nexrecon.http_client import FetchResult
from nexrecon.models import IpIntel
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
    monkeypatch.setattr(ip_intel, "run_ipsort_json", lambda ip, **_: {})
    monkeypatch.setattr(ip_intel.dns_recon, "reverse_dns", lambda ip, **_: "host.example.com")
    monkeypatch.setattr(ip_intel, "query_asn", lambda ip, **_: {"asn": "AS15169", "org": "GOOGLE", "country": "US"})
    intel = ip_intel.gather_ip_intel(FakeClient(), "1.2.3.4")
    assert intel.ptr == "host.example.com"
    assert intel.asn == "AS15169" and intel.asn_org == "GOOGLE"


def test_gather_ip_intel_resilient_when_asn_lookup_fails(monkeypatch):
    monkeypatch.setattr(ip_intel, "run_ipsort_json", lambda ip, **_: {})
    monkeypatch.setattr(ip_intel.dns_recon, "reverse_dns", lambda ip, **_: None)
    monkeypatch.setattr(ip_intel, "query_asn", lambda ip, **_: None)
    intel = ip_intel.gather_ip_intel(FakeClient(), "1.2.3.4")
    assert intel.ptr is None and intel.asn is None and intel.asn_org is None


# ------------------------------------------------- ipsort --json (reescrito)

def test_run_ipsort_json_parses_first_result(monkeypatch):
    def fake_run(args, **kwargs):
        class Proc:
            stdout = '[{"valid": true, "ip": "1.2.3.4", "is_hosting": true}]'
        return Proc()
    monkeypatch.setattr(ip_intel.subprocess, "run", fake_run)
    assert ip_intel.run_ipsort_json("1.2.3.4") == {"valid": True, "ip": "1.2.3.4", "is_hosting": True}


def test_run_ipsort_json_reports_reason_on_missing_binary(monkeypatch):
    # Antes devolvía {} a secas, indistinguible en el reporte de cualquier
    # otro fallo — ahora lleva el motivo en "error" (bug real: un fallo
    # silencioso de ipsort en labs se veía igual que "nunca se intentó").
    def fake_run(args, **kwargs):
        raise FileNotFoundError()
    monkeypatch.setattr(ip_intel.subprocess, "run", fake_run)
    result = ip_intel.run_ipsort_json("1.2.3.4")
    assert "valid" not in result
    assert "PATH" in result["error"]


def test_run_ipsort_json_reports_reason_on_timeout(monkeypatch):
    import subprocess as subprocess_module

    def fake_run(args, **kwargs):
        raise subprocess_module.TimeoutExpired(cmd=args, timeout=kwargs.get("timeout", 15))
    monkeypatch.setattr(ip_intel.subprocess, "run", fake_run)
    result = ip_intel.run_ipsort_json("1.2.3.4", timeout=15)
    assert "valid" not in result
    assert "15s" in result["error"]


def test_run_ipsort_json_reports_reason_on_non_json_output(monkeypatch):
    def fake_run(args, **kwargs):
        class Proc:
            stdout = "not json at all"
        return Proc()
    monkeypatch.setattr(ip_intel.subprocess, "run", fake_run)
    result = ip_intel.run_ipsort_json("1.2.3.4")
    assert "valid" not in result
    assert "error" in result


def test_gather_ip_intel_uses_is_hosting_bool_from_json(monkeypatch):
    monkeypatch.setattr(ip_intel, "run_ipsort_json",
                        lambda ip, **_: {"valid": True, "is_hosting": False, "range_provider": None})
    monkeypatch.setattr(ip_intel.dns_recon, "reverse_dns", lambda ip, **_: None)
    monkeypatch.setattr(ip_intel, "query_asn", lambda ip, **_: None)
    intel = ip_intel.gather_ip_intel(FakeClient(), "1.2.3.4")
    assert intel.is_hosting is False  # antes era irrepresentable: el script nunca imprimía "No"
    assert intel.cdn_provider is None


def test_gather_ip_intel_wires_cdn_from_range_provider(monkeypatch):
    monkeypatch.setattr(ip_intel, "run_ipsort_json",
                        lambda ip, **_: {"valid": True, "is_hosting": True, "range_provider": "Cloudflare"})
    monkeypatch.setattr(ip_intel.dns_recon, "reverse_dns", lambda ip, **_: None)
    monkeypatch.setattr(ip_intel, "query_asn", lambda ip, **_: None)
    intel = ip_intel.gather_ip_intel(FakeClient(), "1.2.3.4")
    assert intel.cdn_provider == "Cloudflare"


def test_gather_ip_intel_wires_cdn_from_asn_hosting_hit(monkeypatch):
    # Bug real en labs: una IP de Cloudflare fuera de los rangos estáticos
    # de ipsort, detectada solo por la heurística ASN/org ("asn_hosting_hit":
    # "cloudflare") — antes nexrecon solo miraba range_provider y la perdía
    # por completo (is_hosting salía bien, pero cdn_provider se quedaba en
    # None, así que ni siquiera se omitía el escaneo de puertos de Shodan).
    monkeypatch.setattr(ip_intel, "run_ipsort_json", lambda ip, **_: {
        "valid": True, "is_hosting": True, "range_provider": None, "asn_hosting_hit": "cloudflare",
    })
    monkeypatch.setattr(ip_intel.dns_recon, "reverse_dns", lambda ip, **_: None)
    monkeypatch.setattr(ip_intel, "query_asn", lambda ip, **_: None)
    intel = ip_intel.gather_ip_intel(FakeClient(), "1.2.3.4")
    assert intel.cdn_provider == "cloudflare"


def test_gather_ip_intel_plain_cloud_hosting_is_not_treated_as_cdn(monkeypatch):
    # DigitalOcean/AWS/Hetzner/OVH... son IaaS: la IP SÍ suele ser el origen
    # real (solo que alquilado), así que NO debe gatear assess_exposed_ports
    # — solo los reverse-proxy/CDN de verdad (config.CDN_REVERSE_PROXY_NAMES).
    monkeypatch.setattr(ip_intel, "run_ipsort_json", lambda ip, **_: {
        "valid": True, "is_hosting": True, "range_provider": "DigitalOcean",
    })
    monkeypatch.setattr(ip_intel.dns_recon, "reverse_dns", lambda ip, **_: None)
    monkeypatch.setattr(ip_intel, "query_asn", lambda ip, **_: None)
    intel = ip_intel.gather_ip_intel(FakeClient(), "1.2.3.4")
    assert intel.cdn_provider is None
    assert intel.is_hosting is True


def test_gather_ip_intel_hosting_none_when_ipsort_unavailable(monkeypatch):
    monkeypatch.setattr(ip_intel, "run_ipsort_json", lambda ip, **_: {})
    monkeypatch.setattr(ip_intel.dns_recon, "reverse_dns", lambda ip, **_: None)
    monkeypatch.setattr(ip_intel, "query_asn", lambda ip, **_: None)
    intel = ip_intel.gather_ip_intel(FakeClient(), "1.2.3.4")
    assert intel.is_hosting is None
    assert intel.cdn_provider is None


def test_summarize_ipsort_builds_readable_text():
    data = {
        "valid": True, "ip": "1.2.3.4", "version": 4,
        "range_provider": "Cloudflare", "reverse_dns": "edge.cloudflare.com",
        "geo": {"country": "US", "regionName": "CA", "city": "SF", "isp": "Cloudflare",
                "org": "Cloudflare", "as": "AS13335"},
        "is_proxy_or_vpn": True,
    }
    summary = ip_intel.summarize_ipsort(data)
    assert "Cloudflare" in summary
    assert "AS13335" in summary
    assert "Proxy/VPN" in summary


def test_summarize_ipsort_handles_invalid_input():
    assert "no es una dirección IP válida" not in ip_intel.summarize_ipsort({"valid": False})
    assert ip_intel.summarize_ipsort({"valid": False}) == "(ipsort no disponible)"


# --------------------------------------------- assess_exposed_ports (#18)

class _FakeClientForPorts:
    def __init__(self, responses: dict[str, FetchResult] | None = None):
        self._responses = responses or {}
        self.urls_requested: list[str] = []

    def get(self, url, **_):
        self.urls_requested.append(url)
        return self._responses.get(url, FetchResult(ok=True, status_code=404, text=""))


def test_skips_entirely_when_cdn_detected():
    intel = IpIntel(ip="1.2.3.4", cdn_provider="Cloudflare", shodan_ports=[6379, 8080])
    client = _FakeClientForPorts()
    findings = ip_intel.assess_exposed_ports(client, intel)
    assert findings == []
    assert client.urls_requested == []


def test_flags_known_admin_ports_when_no_cdn():
    intel = IpIntel(ip="1.2.3.4", cdn_provider=None, shodan_ports=[6379, 27017, 445])
    client = _FakeClientForPorts()
    findings = ip_intel.assess_exposed_ports(client, intel)
    titles = " ".join(f.title for f in findings)
    assert "Redis" in titles and "MongoDB" in titles and "SMB" in titles


def test_unknown_ports_with_no_response_are_not_flagged():
    # 443/80 ya no son "ignorados por número" — se prueban igual que
    # cualquier otro puerto, pero el fake de 404 por defecto no genera hallazgo.
    intel = IpIntel(ip="1.2.3.4", cdn_provider=None, shodan_ports=[443, 80])
    client = _FakeClientForPorts()
    assert ip_intel.assess_exposed_ports(client, intel) == []


def test_detects_additional_web_service_on_alt_port():
    intel = IpIntel(ip="1.2.3.4", cdn_provider=None, shodan_ports=[8080])
    client = _FakeClientForPorts({
        "https://1.2.3.4:8080/": FetchResult(ok=True, status_code=200, text="<html>hello</html>"),
    })
    findings = ip_intel.assess_exposed_ports(client, intel)
    assert any("Servicio web adicional" in f.title and "8080" in f.title for f in findings)


def test_alt_port_with_no_response_is_not_flagged():
    intel = IpIntel(ip="1.2.3.4", cdn_provider=None, shodan_ports=[8080])
    client = _FakeClientForPorts()  # ambos esquemas devuelven 404 por defecto
    assert ip_intel.assess_exposed_ports(client, intel) == []


def test_probes_any_port_not_just_the_common_alt_http_list():
    # Bug real en labs: un Plesk real en el 8880 (su puerto HTTP por
    # defecto, distinto del 8443) nunca se comprobaba porque 8880 no estaba
    # en config.SHODAN_ALT_HTTP_PORTS. Ahora se prueba CUALQUIER puerto de
    # Shodan que no sea ya un puerto de administración conocido por número.
    assert 8880 not in config.SHODAN_ALT_HTTP_PORTS
    intel = IpIntel(ip="1.2.3.4", cdn_provider=None, shodan_ports=[8880])
    client = _FakeClientForPorts({
        "https://1.2.3.4:8880/": FetchResult(ok=True, status_code=200, text="<title>Plesk Obsidian</title>"),
    })
    findings = ip_intel.assess_exposed_ports(client, intel)
    assert any("Plesk" in f.title and "8880" in f.title for f in findings)


def test_panel_signature_escalates_to_admin_panel_finding():
    intel = IpIntel(ip="1.2.3.4", cdn_provider=None, shodan_ports=[8443])
    client = _FakeClientForPorts({
        "https://1.2.3.4:8443/": FetchResult(ok=True, status_code=200, text="<html>Plesk login</html>"),
    })
    findings = ip_intel.assess_exposed_ports(client, intel)
    titles = " ".join(f.title for f in findings)
    assert "Panel de administración expuesto: Plesk" in titles
    assert not any("Servicio web adicional" in f.title for f in findings)


def test_no_panel_signature_falls_back_to_generic_finding():
    intel = IpIntel(ip="1.2.3.4", cdn_provider=None, shodan_ports=[8080])
    client = _FakeClientForPorts({
        "https://1.2.3.4:8080/": FetchResult(ok=True, status_code=200, text="<html>some app</html>"),
    })
    findings = ip_intel.assess_exposed_ports(client, intel)
    assert any("Servicio web adicional" in f.title for f in findings)
    assert not any("Panel de administración" in f.title for f in findings)
